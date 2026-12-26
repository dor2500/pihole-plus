"""Attack mode: Pi-hole Plus tries to break into the computer it runs on, and reports what worked.

Each "attacker" makes real attempts, but only against this computer's own addresses (there is no way to name another target),
and never with anything that deletes, writes or overloads. A finding may carry a fix, which runs only when the user asks for it,
is followed by the same attack again, and can be undone.
"""
import glob
import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import threading
import time

import pp_system as osys

app = None  # the main module, set by it at start-up
FILE = "/var/lib/pihole-plus/attack.json"
BACKUPS = "/var/backups/pihole-plus-attack"
SMB_CONF = "/etc/samba/smb.conf"
SSH_FIX = "/etc/ssh/sshd_config.d/01-pihole-plus.conf"
NOBODY = 65534
SEVERITY = {"high": 0, "medium": 1, "low": 2}

AGENTS = [  # id, icon, name (he, en), what it does (he, en)
    ("scout", "fa-binoculars", "הסייר", "The scout", "מחפש דלתות פתוחות בשרת", "Looks for open doors on the server"),
    ("login", "fa-key", "פורץ הסיסמאות", "The password breaker", "מנחש סיסמאות ומנסה להיכנס בלי סיסמה", "Guesses passwords and tries to get in without one"),
    ("web", "fa-globe", "תוקף האתר", "The web attacker", "תוקף את ממשק הניהול ואת מסך החסימה", "Attacks the interface and the block page"),
    ("dns", "fa-route", "זייפן ה-DNS", "The DNS forger", "מנסה להעביר תשובות מזויפות ולעקוף את החסימה", "Tries forged answers and ways around the blocking"),
    ("files", "fa-folder-open", "גנב הקבצים", "The file thief", "מתחבר לתיקיות המשותפות בלי סיסמה", "Connects to shared folders without a password"),
    ("insider", "fa-user-secret", "הפולש מבפנים", "The insider", "מתחזה למשתמש חלש בשרת ומחפש סודות", "Acts as a powerless user on the server and looks for secrets"),
]

_lock = threading.Lock()  # one attack or fix at a time
_data_lock = threading.Lock()
_run = {"running": False, "agent": None, "stop": False}


class Stopped(Exception):
    pass


# ------------------------------------------------------------------ what is kept
def _load():
    d = app.read_json(FILE, {})
    d = d if isinstance(d, dict) else {}
    for k in ("log", "findings", "fixes"):
        d.setdefault(k, [])
    return d


def _change(fn):
    with _data_lock:
        d = _load()
        fn(d)
        os.makedirs(os.path.dirname(FILE), exist_ok=True)
        app.write_json(FILE, d)


def say(agent, kind, he, en):
    """kind: try (an attempt begins), safe (it failed), hit (it worked), info."""
    if _run["stop"]:
        raise Stopped()
    line = {"t": int(time.time()), "agent": agent, "kind": kind, "he": he, "en": en}
    _change(lambda d: d["log"].append(line))


def found(agent, fid, sev, title, why, todo, fix=None):
    """todo: what the fix button does, or without a fix what the user should do. fix: [action, argument]. Texts are (he, en)."""
    f = {"id": fid, "agent": agent, "sev": sev, "title": title, "why": why, "todo": todo, "fix": fix}

    def put(d):
        d["findings"] = [x for x in d["findings"] if x["id"] != fid] + [f]
    _change(put)
    say(agent, "hit", title[0], title[1])


# ------------------------------------------------------------------ tools of the attackers
def _sh(cmd, timeout=20, **kw):
    return osys._run(cmd, timeout, **kw)


def _as_nobody(cmd):
    """Whether a command works for a user without any rights."""
    try:
        return subprocess.run(cmd, capture_output=True, timeout=10, user=NOBODY, group=NOBODY, extra_groups=[], cwd="/").returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def target():
    return osys.lan_ip() or "127.0.0.1"


def _open(ip, port, timeout=1.0):
    try:
        with socket.create_connection((ip, port), timeout) as s:
            return s.getsockname() != s.getpeername()  # in the temporary range a socket can meet itself
    except OSError:
        return False


def _http(ip, port, path="/", method="GET", headers=None, body=None, timeout=6):
    """(status, headers, first 200 KB) without following redirects; status 0 when there is no HTTP answer."""
    c = http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        h = {"Host": ip, **(headers or {})}
        if body is not None:
            h["Content-Length"] = str(len(body))
        for k, v in h.items():
            c.putheader(k, v)
        c.endheaders(body)
        r = c.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read(200000).decode("utf-8", "replace")
    except (OSError, http.client.HTTPException, ValueError):
        return 0, {}, ""
    finally:
        c.close()


def dns_ask(name, tcp=False, server="127.0.0.1"):
    """(rcode, [IPv4 answers]) from Pi-hole, or (None, [])."""
    qid = secrets.randbelow(65536)
    pkt = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
            s.settimeout(6)
            s.connect((server, 53))
            if tcp:
                s.sendall(struct.pack(">H", len(pkt)) + pkt)
                f = s.makefile("rb")
                r = f.read(struct.unpack(">H", f.read(2))[0])
            else:
                s.send(pkt)
                r = s.recv(4096)
        return dns_parse(r, qid)
    except (OSError, struct.error, IndexError):
        return None, []


def dns_parse(r, qid):
    rid, flags, _, count = struct.unpack(">HHHH", r[:8])
    if rid != qid:
        return None, []

    def skip(i):
        while r[i]:
            if r[i] >= 192:
                return i + 2
            i += r[i] + 1
        return i + 1
    i, out = skip(12) + 4, []
    for _ in range(count):
        i = skip(i)
        typ, _, _, n = struct.unpack(">HHIH", r[i:i + 10])
        i += 10
        if typ == 1 and n == 4:
            out.append(".".join(map(str, r[i:i + 4])))
        i += n
    return flags & 15, sorted(out)


def web_port():
    """Where a browser reaches the interface: the block page service in front of Pi-hole, or Pi-hole itself."""
    m = re.search(r":(\d+)/", app.FTL)
    return 80 if _open(target(), 80) else int(m.group(1)) if m else 80


# ------------------------------------------------------------------ the scout
NAMES = {21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 139: "SMB", 443: "HTTPS", 445: "SMB", 853: "DNS over TLS", 2375: "Docker", 3389: "RDP",
         4000: "NoMachine", 5900: "VNC", 6379: "Redis", 32400: "Plex"}
MEANT_PUBLIC = {"51820", "41641", "1194", "5353"}  # VPNs are made to be reached from outside; mDNS never leaves the home network
CONTROL = {"21", "22", "23", "53", "80", "139", "443", "445", "2375", "3389", "4000", "5900", "6379"}  # control of the computer, its files or Pi-hole


def wide_rules():
    """What ufw lets anyone in the world reach: ["4000/tcp", "80"], with "*" for everything, or None without ufw."""
    if not shutil.which("ufw"):
        return None
    out = _sh(["ufw", "status"], env=dict(os.environ, LC_ALL="C")).stdout
    return wide_parse(out) if "Status: active" in out else None


def wide_parse(out):
    rules = {p + proto for p, proto in re.findall(r"^(\d[\d:,]*)(/tcp|/udp)?(?: \(v6\))?\s+ALLOW(?: IN)?\s+Anywhere", out, re.M)}
    if re.search(r"^Anywhere(?: \(v6\))?\s+ALLOW(?: IN)?\s+Anywhere", out, re.M):
        rules.add("*")
    return sorted(r for r in rules if r.split("/")[0] not in MEANT_PUBLIC)


def scan(ip):
    out = []
    for p in range(1, 65536):
        if p % 512 == 0 and _run["stop"]:
            raise Stopped()
        if _open(ip, p, 0.3):
            out.append(p)
    return {p: ", ".join(sorted(who)) for p, who in ((p, osys.port_owners(p)) for p in out) if who}


def attack_scout():
    a, ip = "scout", target()
    say(a, "try", f"סורק את כל 65,535 הפורטים של {ip}", f"Scanning all 65,535 ports of {ip}")
    ports = scan(ip)
    say(a, "info", f"{len(ports)} פורטים עונים בבית: " + ", ".join(map(str, ports)), f"{len(ports)} ports answer inside the home: " + ", ".join(map(str, ports)))

    say(a, "try", "מחפש שירותים מסוכנים שעונים בלי סיסמה", "Looking for dangerous services that answer without a password")
    bad = False
    for p, who in ports.items():
        if p == 23:
            bad = True
            found(a, "telnet", "high", ("שירות Telnet פתוח", "Telnet is open"),
                  ("כל מה שמקלידים בו, כולל סיסמאות, עובר ברשת גלוי.", "Everything typed in it, passwords included, crosses the network in the open."),
                  ("הסר את Telnet והשתמש ב-SSH.", "Remove Telnet and use SSH."))
        elif p == 2375 and _http(ip, p, "/version")[0] == 200:
            bad = True
            found(a, "docker-api", "high", ("Docker פתוח לרשת בלי סיסמה", "Docker is open to the network without a password"),
                  ("כל מכשיר בבית יכול להשתלט דרכו על השרת כולו.", "Any device at home can take over the whole server through it."),
                  ("הסר את -H tcp://0.0.0.0:2375 מהגדרות Docker.", "Remove -H tcp://0.0.0.0:2375 from Docker's settings."))
        elif p == 6379:
            try:
                with socket.create_connection((ip, p), 2) as s:
                    s.sendall(b"PING\r\n")
                    answers = s.recv(64).startswith(b"+PONG")
            except OSError:
                answers = False
            if answers:
                bad = True
                found(a, "redis", "high", ("מסד הנתונים Redis פתוח בלי סיסמה", "The Redis database is open without a password"),
                      ("כל מכשיר בבית יכול לקרוא ולשנות את הנתונים, ולפעמים גם להשתלט על השרת.", "Any device at home can read and change its data, and sometimes take over the server."),
                      ("הגדר ב-redis.conf: bind 127.0.0.1", "Set in redis.conf: bind 127.0.0.1"))
        elif p not in (22, 53, 80, 443, 853):
            code, h, text = _http(ip, p, timeout=2)
            if code == 200 and "text/html" in h.get("content-type", "") and not re.search(r"password|log.?in|sign.?in|סיסמ|התחבר|כניסה", text, re.I):
                bad = True
                found(a, f"noauth-{p}", "low", (f"אתר בפורט {p} נפתח בלי כניסה ({who})", f"A site on port {p} opens without a login ({who})"),
                      ("כל מי שמחובר לרשת הביתית, גם אורח, רואה אותו. ייתכן שזה בכוונה.", "Anyone on the home network, guests included, can see it. That may be on purpose."),
                      ("אם יש בו משהו פרטי, הוסף לו סיסמה.", "If there is anything private in it, give it a password."))
    if not bad:
        say(a, "safe", "לא נמצא שירות כזה", "No such service found")
    if not osys.CONTAINER:  # the host has the firewall
        _attack_firewall(a, ports)


def _attack_firewall(a, ports):
    say(a, "try", "בודק מה חומת האש פותחת לכל העולם", "Checking what the firewall opens to the whole world")
    rules = wide_rules()
    if rules is None:
        if _sh(["sh", "-c", "firewall-cmd --state >/dev/null 2>&1 || nft list ruleset 2>/dev/null | grep -q 'hook input'"]).returncode == 0:
            say(a, "info", "יש חומת אש אחרת (לא ufw), והכללים שלה לא נבדקו", "There is another firewall (not ufw); its rules were not checked")
        else:
            found(a, "no-firewall", "medium", ("אין חומת אש בשרת", "The server has no firewall"),
                  ("רק הראוטר מפריד בין השרת לאינטרנט.", "Only the router stands between the server and the internet."),
                  ("הפעל ufw. לפני כן אשר בו את הרשת הביתית ואת SSH, אחרת תינעל בחוץ.", "Turn on ufw. First allow the home network and SSH in it, or you will be locked out."))
        return
    if not rules:
        say(a, "safe", "חומת האש לא פותחת כלום לכל העולם", "The firewall opens nothing to the whole world")
    nets = _home_nets()
    for r in rules:
        if r == "*":
            found(a, "fw-all", "high", ("חומת האש מכניסה את כולם", "The firewall lets everyone in"),
                  ("יש בה כלל שמאשר כל חיבור מכל מקום.", "One of its rules allows any connection from anywhere."),
                  ("מחק את הכלל Anywhere ALLOW Anywhere, אחרי שהרשת הביתית מאושרת בנפרד.", "Delete the rule Anywhere ALLOW Anywhere, once the home network is allowed separately."))
            continue
        port = r.split("/")[0]
        single = port.isdigit()
        live = not single or r.endswith("/udp") or int(port) in ports
        name = (NAMES.get(int(port)) or ports.get(int(port)) or "") if single else ""
        label = f"{r} ({name})" if name else r
        if live:
            why = ("השרת לא יעצור ניסיון חיבור מהאינטרנט. האם ניסיון כזה מגיע עד השרת תלוי בראוטר, וזה לא נבדק.", "The server will not stop a connection from the internet. Whether one gets this far depends on the router, which was not checked.")
        else:
            why = ("אף תוכנה לא מקשיבה שם עכשיו, אבל הדלת פתוחה.", "No program listens there now, but the door is open.")
        if nets and single:
            plex = port == "32400"
            todo = ("הפורט יישאר פתוח מהבית ומ-Tailscale וייסגר לכל השאר. חיבור אליו מבחוץ בלי Tailscale" + (", למשל צפייה ב-Plex מחוץ לבית," if plex else "") + " יפסיק לעבוד.",
                    "The port stays open from home and Tailscale and closes to everyone else. Connecting to it from outside without Tailscale" + (", such as watching Plex away from home," if plex else "") + " stops working.")
        else:
            todo = ("צמצם את הכלל ב-ufw לרשת הביתית.", "Narrow the rule in ufw to the home network.")
        found(a, "fw-" + r, "low" if not live else "high" if port in CONTROL else "medium",
              (f"חומת האש פותחת לכל העולם את {label}", f"The firewall opens {label} to the whole world"), why, todo, ["firewall", r] if nets and single else None)


# ------------------------------------------------------------------ the password breaker
COMMON = ["", "admin", "password", "123456", "12345678", "1234", "pihole", "pi-hole", "raspberry", "raspberrypi", "qwerty", "admin123", "Aa123456"]


def _try_password(ip, port, pw):
    """(HTTP status, whether it opened a session). The session is closed at once."""
    code, _, text = _http(ip, port, "/api/auth", "POST", {"Content-Type": "application/json"}, json.dumps({"password": pw}).encode())
    try:
        s = json.loads(text).get("session") or {}
    except (ValueError, AttributeError):
        s = {}
    if s.get("sid"):
        _http(ip, port, "/api/auth", "DELETE", {"X-FTL-SID": s["sid"]})
    return code, bool(s.get("valid"))


def attack_login():
    a, ip = "login", target()
    port = web_port()
    if not app.has_password():
        found(a, "no-password", "high", ("הממשק פתוח בלי סיסמה", "The interface has no password"),
              ("כל מכשיר ברשת יכול לשנות הכול.", "Any device on the network can change everything."),
              ("הגדר סיסמה בשרת: sudo pihole setpassword", "Set one on the server: sudo pihole setpassword"))
    else:
        _attack_password(a, ip, port)
    if not osys.CONTAINER and _open(ip, 22):
        _attack_ssh(a)


def _attack_password(a, ip, port):
    words = COMMON + [socket.gethostname()]
    say(a, "try", f"מנסה {len(words)} סיסמאות נפוצות בממשק", f"Trying {len(words)} common passwords on the interface")
    hit, reached = False, False
    for pw in words:
        for _ in range(4):
            code, hit = _try_password(ip, port, pw)
            reached = reached or code in (400, 401)
            if code != 429:
                break
            time.sleep(1.1)
        if hit:
            break
        if _run["stop"]:
            raise Stopped()
        time.sleep(0.4)  # slower than Pi-hole's limit, so the user can still log in meanwhile
    if hit:
        found(a, "weak-password", "high", ("הסיסמה לממשק נוחשה", "The interface password was guessed"),
              ("היא מופיעה ברשימה קצרה של סיסמאות נפוצות.", "It is on a short list of common passwords."),
              ("החלף אותה: sudo pihole setpassword", "Change it: sudo pihole setpassword"))
    elif not reached:
        say(a, "info", "דף הכניסה לא ענה, אז הסיסמה לא נבדקה", "The login did not answer, so the password was not checked")
        return
    else:
        say(a, "safe", "אף סיסמה נפוצה לא עבדה", "No common password worked")

    say(a, "try", "מנחש סיסמאות ברצף מהיר", "Guessing passwords in quick succession")
    codes = [_try_password(ip, port, secrets.token_hex(8))[0] for _ in range(12)]
    if 429 in codes:
        say(a, "safe", "Pi-hole האט אותי אחרי כמה ניסיונות", "Pi-hole slowed me down after a few attempts")
    else:
        found(a, "no-throttle", "medium", ("אפשר לנחש סיסמאות בלי הגבלה", "Passwords can be guessed without a limit"),
              ("12 ניסיונות מהירים לא נעצרו.", "12 quick attempts were not stopped."),
              ("עדכן את Pi-hole, ובחר סיסמה ארוכה.", "Update Pi-hole, and choose a long password."))
    try:
        totp = json.loads(_http(ip, port, "/api/auth")[2])["session"].get("totp")
    except (ValueError, KeyError, TypeError, AttributeError):
        totp = None
    if totp is False:
        found(a, "no-2fa", "low", ("אין אימות דו-שלבי בממשק", "The interface has no two-step login"),
              ("מי שמשיג את הסיסמה נכנס מיד.", "Whoever gets the password is straight in."),
              ("הפעל 2FA בהגדרות של Pi-hole, תחת Web Interface / API.", "Turn on 2FA in Pi-hole's settings, under Web Interface / API."))

    say(a, "try", "מנסה לקרוא מידע בלי להתחבר", "Trying to read data without logging in")
    leaks = []
    for path in ("/api/queries", "/api/config", "/api/network/devices", "/api/teleporter", "/admin/plus/api?ep=devices", "/admin/plus/api?ep=security_state"):
        code, _, text = _http(ip, port, path, headers={"X-CSRF-TOKEN": "none", "Cookie": "sid=" + secrets.token_hex(12)})
        if code == 200 and not re.search(r'^\s*\{"error"|<html|<!doctype', text[:300], re.I):
            leaks.append(path)
    if leaks:
        found(a, "api-open", "high", ("אפשר לקרוא מידע בלי סיסמה", "Data can be read without a password"),
              ("ענו לי: " + ", ".join(leaks), "These answered me: " + ", ".join(leaks)),
              ("עדכן את Pi-hole ואת Pi-hole Plus.", "Update Pi-hole and Pi-hole Plus."))
    else:
        say(a, "safe", "הכול נעול בלי כניסה", "Everything is locked without a login")


def _attack_ssh(a):
    say(a, "try", "בודק איך SSH מכניס אנשים", "Checking how SSH lets people in")
    conf = _sh(["sshd", "-T"]).stdout.lower()
    on = lambda key: bool(re.search(rf"^{key} yes", conf, re.M))
    if not conf:
        say(a, "info", "אי אפשר לקרוא את ההגדרות של SSH", "SSH's settings could not be read")
        return
    ok = True
    if on("permitemptypasswords"):
        ok = False
        found(a, "ssh-empty", "high", ("SSH מקבל משתמשים בלי סיסמה", "SSH accepts users without a password"),
              ("חשבון שאין לו סיסמה פתוח לכולם.", "An account without a password is open to everyone."),
              ("כניסה בלי סיסמה תיחסם.", "Logging in without a password will be blocked."), ["ssh", "PermitEmptyPasswords no"])
    if on("passwordauthentication") and on("permitrootlogin"):
        ok = False
        found(a, "ssh-root", "high", ("אפשר לנחש ב-SSH את הסיסמה של root", "root's password can be guessed over SSH"),
              ("root הוא המשתמש שיכול הכול, ושמו ידוע לכל תוקף.", "root can do everything, and every attacker knows the name."),
              ("root יוכל להיכנס רק עם מפתח. אם אתה נכנס כ-root עם סיסמה, ודא קודם שיש לך משתמש אחר עם sudo.", "root will only get in with a key. If you log in as root with a password, first make sure you have another user with sudo."),
              ["ssh", "PermitRootLogin prohibit-password"])
    if on("passwordauthentication") and not osys.active("fail2ban"):
        ok = False
        found(a, "ssh-guess", "medium", ("אפשר לנחש סיסמאות ב-SSH ואף אחד לא עוצר", "SSH passwords can be guessed and nothing stops it"),
              ("SSH מקבל סיסמאות, ו-Fail2Ban לא פועל.", "SSH accepts passwords and Fail2Ban isn't running."),
              ("התקן Fail2Ban, או עבור לכניסה עם מפתח בלבד.", "Install Fail2Ban, or move to logging in by key only."))
    if ok:
        say(a, "safe", "SSH מוגדר היטב", "SSH is set up well")


# ------------------------------------------------------------------ the web attacker
TRAVERSAL = ["/admin/../../../../etc/passwd", "/admin/%2e%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd", "/admin/..%2f..%2f..%2f..%2fetc%2fpasswd", "/..%5c..%5c..%5cetc%5cpasswd",
             "/admin/plus/../../../../../etc/pihole-plus/token", "/admin/plus/..%2f..%2f..%2f..%2f..%2fetc%2fpihole-plus%2ftoken", "//etc/passwd"]
SECRETS = ["/.git/config", "/admin/.git/config", "/.env", "/admin/.env", "/ca-key.pem", "/apple-root.key", "/tls.pem", "/admin/plus/token", "/admin/plus/api.lp"]
XSS = '"><svg/onload=ppxss>'


def attack_web():
    a, ip = "web", target()
    port = web_port()
    try:
        with open(app.TOKEN_FILE, encoding="utf-8") as f:
            token = f.read().strip()
    except OSError:
        token = ""
    signs = re.compile(r"root:[^:\n]*:0:0:|PRIVATE KEY-----|\[core\]\s|io\.popen" + ("|" + re.escape(token) if token else ""))

    paths = TRAVERSAL + SECRETS
    say(a, "try", f"מנסה {len(paths)} דרכים לקרוא קבצים סודיים דרך האתר", f"Trying {len(paths)} ways to read secret files through the site")
    leaks = [p for p in paths if signs.search(_http(ip, port, p)[2])]
    if leaks:
        found(a, "web-files", "high", ("האתר מסר לי קובץ פנימי", "The site gave me an internal file"),
              ("דרך: " + ", ".join(leaks[:3]), "Through: " + ", ".join(leaks[:3])),
              ("עדכן את Pi-hole ואת Pi-hole Plus.", "Update Pi-hole and Pi-hole Plus."))
    else:
        say(a, "safe", "לא קיבלתי שום קובץ", "I got no file")

    say(a, "try", "מנסה להשתיל קוד בדפים", "Trying to plant code in the pages")
    tries = [("/" + XSS, {}), ("/admin/login?x=" + XSS, {}), ("/ca?" + XSS, {}), ("/", {"Host": "x" + XSS + ".example"}),
             ("/" + XSS, {"Host": "example.com", "Accept-Language": XSS, "User-Agent": XSS})]
    planted = [p for p, h in tries if XSS in _http(ip, port, p, headers=h)[2]]
    if planted:
        found(a, "web-xss", "high", ("אפשר להשתיל קוד בדף", "Code can be planted in a page"),
              ("קישור מזויף יכול להריץ קוד אצל מי שפותח אותו.", "A forged link could run code for whoever opens it."),
              ("עדכן את Pi-hole Plus. אם הוא מעודכן, דווח על זה ב-GitHub.", "Update Pi-hole Plus. If it is up to date, report this on GitHub."))
    else:
        say(a, "safe", "הקוד ששתלתי לא הופיע בשום דף", "The code I planted appeared in no page")

    say(a, "try", "מנסה לדבר ישירות עם המנוע של Pi-hole Plus", "Trying to talk straight to the Pi-hole Plus engine")
    if ip != "127.0.0.1" and _open(ip, 8095):
        found(a, "backend-open", "high", ("המנוע של Pi-hole Plus נגיש מהרשת", "The Pi-hole Plus engine can be reached from the network"),
              ("הוא אמור לענות רק לשרת עצמו.", "It should answer only the server itself."),
              ("התקן מחדש את Pi-hole Plus.", "Install Pi-hole Plus again."))
    elif any(_http("127.0.0.1", 8095, "/ping", "POST", {"X-Plus-Token": t}, b"{}")[0] == 200 for t in ("", "0" * 48, secrets.token_hex(24))):
        found(a, "backend-token", "high", ("המנוע קיבל מפתח מזויף", "The engine accepted a forged key"),
              ("כל תוכנה בשרת יכולה לשלוט ב-Pi-hole.", "Any program on the server can control Pi-hole."),
              ("התקן מחדש את Pi-hole Plus.", "Install Pi-hole Plus again."))
    else:
        say(a, "safe", "המנוע סגור לרשת ודחה מפתחות מזויפים", "The engine is closed to the network and refused forged keys")

    tls = [p for p in (443, 853) if _open(ip, p)]
    if not tls:
        return
    say(a, "try", "מנסה להוריד את ההצפנה לגרסה ישנה ושבורה", "Trying to push the encryption down to an old, broken version")
    old = ", ".join(str(p) for p in tls if _old_tls(ip, p))
    if old:
        found(a, "tls-old", "low", (f"הצפנה ישנה מתקבלת בפורט {old}", f"Old encryption is accepted on port {old}"),
              ("TLS 1.0 ו-1.1 נחשבות שבורות.", "TLS 1.0 and 1.1 are considered broken."),
              ("עדכן את התוכנה שמקשיבה שם.", "Update the program that listens there."))
    else:
        say(a, "safe", "רק הצפנה חדשה מתקבלת", "Only modern encryption is accepted")


def _old_tls(ip, port):
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version, ctx.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
        with socket.create_connection((ip, port), 4) as s, ctx.wrap_socket(s, server_hostname="pi.hole"):
            return True
    except (OSError, ValueError):
        return False


# ------------------------------------------------------------------ the DNS forger
def attack_dns():
    a = "dns"
    if dns_ask("example.com")[0] != 0:
        say(a, "info", "ה-DNS לא ענה, אז אין מה לתקוף", "DNS did not answer, so there is nothing to attack")
        return
    say(a, "try", "מבקש כתובת עם חתימה מזויפת", "Asking for an address with a forged signature")
    rc = dns_ask("dnssec-failed.org")[0]
    if rc == 0:
        found(a, "dnssec", "medium", ("תשובת DNS מזויפת התקבלה", "A forged DNS answer was accepted"),
              ("Pi-hole לא בודק חתימות, אז תשובה מזויפת יכולה להעביר אותך לאתר מתחזה.", "Pi-hole doesn't check signatures, so a forged answer could lead you to a fake site."),
              ("DNSSEC יופעל. אתרים מעטים שהחתימה שלהם שבורה יפסיקו להיפתח.", "DNSSEC will be turned on. The few sites with a broken signature will stop opening."), ["dnssec", ""])
    elif rc == 2:
        say(a, "safe", "Pi-hole דחה את הזיוף", "Pi-hole refused the forgery")
    else:
        say(a, "info", "הבדיקה לא הצליחה לרוץ", "The check could not run")

    say(a, "try", "מנסה לעקוף חסימה בתחפושות", "Trying to get around the blocking in disguise")
    own = {"0.0.0.0", "127.0.0.1"} | set(osys.own_ips())
    name = next((n for n in ("doubleclick.net", "googleadservices.com", "app-measurement.com") for ips in [set(dns_ask(n)[1])] if ips and ips <= own), None)
    if not name:
        say(a, "info", "אין כאן כתובת פרסום מוכרת שחסומה, אז דילגתי", "No well-known ad address is blocked here, so I skipped this")
    else:
        odd = "".join(c.upper() if i % 2 else c for i, c in enumerate(name))
        slipped = [how for how, r in ((odd, dns_ask(odd)), ("TCP", dns_ask(name, tcp=True))) if set(r[1]) - own]
        if slipped:
            found(a, "dns-bypass", "medium", ("עקפתי את החסימה", "I got around the blocking"),
                  ("הצליח עם: " + ", ".join(slipped), "It worked with: " + ", ".join(slipped)), ("עדכן את Pi-hole.", "Update Pi-hole."))
        else:
            say(a, "safe", "החסימה החזיקה", "The blocking held")

    say(a, "try", "מנסה לכוון אתר זר אל הרשת הביתית", "Trying to point an outside site at the home network")
    if "10.0.0.1" in dns_ask("10.0.0.1.nip.io")[1]:
        found(a, "rebind", "low", ("אתר זר יכול להצביע על כתובת בבית", "An outside site can point at an address in the home"),
              ("אתר זדוני יכול לנסות להגיע כך למכשירים בבית שאין להם סיסמה.", "A malicious site could use this to try to reach home devices that have no password."),
              ("אין כאן תיקון אוטומטי, כי חסימה של זה שוברת שירותים כמו Plex. ודא שלמכשירים בבית יש סיסמה.", "There is no automatic fix, because blocking this breaks services such as Plex. Make sure home devices have passwords."))
    else:
        say(a, "safe", "התשובה נחסמה", "The answer was blocked")


# ------------------------------------------------------------------ the file thief
def shares():
    """{name: {option: value}} as Samba itself understands its settings."""
    out, cur = {}, None
    for line in _sh(["testparm", "-s"], 15).stdout.splitlines():
        m = re.match(r"\[(.+)\]\s*$", line)
        if m:
            cur = out.setdefault(m.group(1), {})
        elif cur is not None and "=" in line:
            k, v = line.split("=", 1)
            cur[k.strip().lower()] = v.strip()
    return {k: v for k, v in out.items() if k not in ("global", "print$") and v.get("printable", "").lower() != "yes"}


def attack_files():
    a, ip = "files", target()
    if osys.CONTAINER or not shutil.which("testparm") or not _open(ip, 445):
        say(a, "info", "אין תיקיות משותפות בשרת", "The server shares no folders")
        return
    every, in_file = shares(), _smb_sections()
    say(a, "try", f"מנסה להיכנס ל-{len(every)} תיקיות משותפות בלי סיסמה", f"Trying to open {len(every)} shared folders without a password")
    for name, o in every.items():
        # this only lists; whether writing would work is read from the settings, so nothing is ever written
        if shutil.which("smbclient"):
            inside = _sh(["smbclient", "-N", f"//{ip}/{name}", "-c", "ls"], 15).returncode == 0
        else:
            inside = o.get("guest ok", "no").lower() == "yes"
        if not inside:
            say(a, "safe", f"{name}: נעולה", f"{name}: locked")
        elif o.get("read only", "yes").lower() == "no":
            can = name.lower() in in_file
            found(a, "smb-" + name, "high", (f"התיקייה {name} פתוחה בלי סיסמה, גם למחיקה ולשינוי", f"The folder {name} is open without a password, for deleting and changing too"),
                  ("כל מכשיר בבית, גם של אורח או מחשב שנדבק בתוכנת כופר, יכול למחוק או להצפין את מה שיש בה.", "Any device at home, a guest's or one with ransomware included, can delete or encrypt what is in it."),
                  ("בלי סיסמה יהיה אפשר רק לקרוא, כך שטלוויזיות ימשיכו לנגן. כדי להעתיק לתוכה או למחוק ממחשב אחר יצטרכו שם וסיסמה של Samba.", "Without a password it will be possible only to read, so TVs keep playing. Copying into it or deleting from another computer will need a Samba name and password.")
                  if can else ("הגדר read only = yes לתיקייה בהגדרות Samba.", "Set read only = yes for the folder in Samba's settings."), ["samba", name] if can else None)
        else:
            found(a, "smb-" + name, "low", (f"התיקייה {name} פתוחה לקריאה בלי סיסמה", f"The folder {name} can be read without a password"),
                  ("כל מכשיר בבית יכול לקרוא את מה שיש בה. ייתכן שזה בכוונה.", "Any device at home can read what is in it. That may be on purpose."),
                  ("אם יש בה משהו פרטי, הסר ממנה את guest ok בהגדרות Samba.", "If anything in it is private, remove guest ok from it in Samba's settings."))


# ------------------------------------------------------------------ the insider
def attack_insider():
    a = "insider"
    say(a, "try", "מתחזה למשתמש בלי הרשאות ומנסה לקרוא סודות", "Acting as a user without rights and trying to read secrets")
    if not _as_nobody(["true"]):
        say(a, "info", "אי אפשר להתחזות במערכת הזאת, דילגתי", "Impersonation doesn't work on this system, skipped")
        return
    paths = ["/etc/shadow", app.TOKEN_FILE, "/etc/pihole/cli_pw", "/etc/pihole/pihole.toml", "/etc/pihole/tls.pem", "/etc/pihole/pihole-FTL.db"]
    for g in (app.CONF_DIR + "/*.json", app.CONF_DIR + "/*.key", "/opt/pihole-blockpage/*key*", "/var/lib/pihole-plus/**/*key*", app.BACKUP_DIR + "/*", BACKUPS + "/*",
              "/root/.ssh/id_*", "/home/*/.ssh/id_*", "/root/.*credentials*", "/home/*/.*credentials*", "/etc/ssh/ssh_host_*_key"):
        paths += [p for p in glob.glob(g, recursive=True) if not p.endswith(".pub")]
    read = [p for p in dict.fromkeys(paths) if os.path.isfile(p) and not os.path.islink(p) and _as_nobody(["head", "-c", "1", p])]
    for p in read:
        found(a, "read-" + p, "high", (f"כל משתמש בשרת יכול לקרוא את {p}", f"Any user on the server can read {p}"),
              ("יש שם סיסמאות, מפתחות או היסטוריית גלישה.", "It holds passwords, keys or browsing history."),
              ("הגישה לקובץ תישאר רק לבעלים ולקבוצה שלו.", "Only the file's owner and its group will keep access."), ["chmod", [p, 0o7]])
    if not read:
        say(a, "safe", "לא הצלחתי לקרוא אף סוד", "I could not read any secret")

    say(a, "try", "מחפש קבצי מערכת שאפשר להחליף", "Looking for system files that can be replaced")
    where = [p for p in ("/etc", "/opt", "/usr/local", "/root", *glob.glob("/home/*/.ssh")) if os.path.isdir(p)]
    out = _sh(["find", *where, "-xdev", "(", "-type", "f", "-o", "-type", "d", ")", "-perm", "-0002", "!", "-perm", "-1000"], 60).stdout
    writable = [p for p in out.splitlines() if _as_nobody(["test", "-w", p])]
    for p in writable[:20]:
        found(a, "write-" + p, "high", (f"כל משתמש בשרת יכול לשנות את {p}", f"Any user on the server can change {p}"),
              ("אם המערכת מריצה או קוראת אותו, אפשר להשתלט דרכו על השרת.", "If the system runs or reads it, the server can be taken over through it."),
              ("ההרשאה לשנות תוסר מכל מי שאינו הבעלים או הקבוצה.", "Everyone but the owner and the group loses the right to change it."), ["chmod", [p, 0o2]])
    if not writable:
        say(a, "safe", "אין קובץ מערכת שאפשר להחליף", "No system file can be replaced")


# ------------------------------------------------------------------ fixes: each returns what is needed to undo it
def _home_nets():
    """The home network's IPv4 ranges, when they are private (on a rented server the neighbours are strangers)."""
    nets = set()
    for line in _sh(["ip", "-o", "-4", "addr"], 10).stdout.splitlines():
        m = re.match(r"\d+:\s+(\S+?)(?:@\S+)?\s+inet\s+(\S+)", line)
        if m and not osys.VIRTUAL.match(m.group(1)):
            n = ipaddress.ip_interface(m.group(2)).network
            if n.is_private and 8 <= n.prefixlen <= 30:
                nets.add(str(n))
    return sorted(nets)


def _ufw(*args):
    r = _sh(["ufw", *args], 30, env=dict(os.environ, LC_ALL="C"))
    if r.returncode:
        raise app.ApiError(app.L("חומת האש סירבה: ", "The firewall refused: ") + (r.stderr or r.stdout).strip()[:200])
    return r.stdout


def fix_firewall(rule):
    if rule not in (wide_rules() or []):
        raise app.ApiError(app.L("הכלל הזה כבר לא קיים", "That rule no longer exists"))
    port, _, proto = rule.partition("/")
    tail = ["to", "any", "port", port] + (["proto", proto] if proto else [])
    new = [["allow", "from", n, *tail] for n in _home_nets() + ["fd00::/8", "fe80::/10"]]
    if any(i.startswith("tailscale") for i, _ in osys.addresses()):
        new.append(["allow", "in", "on", "tailscale0", *tail])
    done = {"rule": rule, "added": []}
    try:
        for r in new:  # the home comes first, so nobody is cut off in between
            if "added" in _ufw(*r).lower():  # "Skipping adding existing rule" otherwise, and then it isn't ours to remove
                done["added"].append(r)
        _ufw("delete", "allow", rule)
        if rule in (wide_rules() or []):
            raise app.ApiError(app.L("הכלל לא נמחק", "The rule was not deleted"))
    except app.ApiError:
        undo_firewall(done)
        raise
    return done


def undo_firewall(u):
    _ufw("allow", u["rule"])
    for r in u["added"]:
        _ufw("delete", *r)


def _chmod(path, change):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)  # not through a link someone put there meanwhile
    try:
        old = stat.S_IMODE(os.fstat(fd).st_mode)
        os.fchmod(fd, change(old))
        return old
    finally:
        os.close(fd)


def fix_chmod(arg):
    path, bits = arg
    return {"path": path, "mode": _chmod(path, lambda m: m & ~bits)}


def undo_chmod(u):
    _chmod(u["path"], lambda m: u["mode"])


def _read(path):
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as f:
        return f.read()


def _smb_sections():
    try:
        return {m.strip().lower() for m in re.findall(r"^\s*\[(.+?)\]", _read(SMB_CONF), re.M)}
    except OSError:
        return set()


def smb_read_only(text, share, writers):
    """smb.conf with one share that anyone may read and only the given Samba users may change."""
    out, inside = [], False
    for line in text.splitlines():
        m = re.match(r"\s*\[(.+?)\]", line)
        if m:
            inside = m.group(1).strip().lower() == share.lower()
            out.append(line)
            if inside:
                out += ["   # Pi-hole Plus: without a password only reading", "   read only = yes", "   write list = " + " ".join(writers)]
            continue
        key = re.sub(r"\s+", "", line.split("=")[0]).lower() if inside and "=" in line else ""
        out.append("#pihole-plus# " + line if key in ("readonly", "writable", "writeable", "writeok", "writelist") else line)
    return "\n".join(out) + "\n"


def _replace(path, text):
    st = os.stat(path)
    tmp = path + ".pihole-plus"
    with open(tmp, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.write(text)
    os.chown(tmp, st.st_uid, st.st_gid)
    os.chmod(tmp, stat.S_IMODE(st.st_mode))
    os.replace(tmp, path)


def _hash(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def fix_samba(share):
    path = os.path.realpath(SMB_CONF)
    old = _read(path)
    users = [ln.split(":")[0] for ln in _sh(["pdbedit", "-L"]).stdout.splitlines() if re.match(r"[\w.-]+:\d+:", ln)]
    os.makedirs(BACKUPS, mode=0o700, exist_ok=True)
    keep = f"{BACKUPS}/smb.conf.{time.time_ns()}"
    with open(os.open(keep, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.write(old)
    _replace(path, smb_read_only(old, share, users or ["root"]))
    now = shares().get(share)
    if now is None or now.get("read only", "yes").lower() != "yes":  # testparm leaves out the default, which is yes
        _replace(path, old)
        raise app.ApiError(app.L("Samba לא קיבל את השינוי, והקובץ הוחזר לקדמותו", "Samba did not take the change, and the file was put back"))
    _sh(["smbcontrol", "smbd", "reload-config"])
    return {"path": path, "backup": keep, "hash": _hash(path)}


def undo_samba(u):
    if _hash(u["path"]) != u["hash"]:
        raise app.ApiError(app.L(f"הגדרות Samba השתנו מאז. הגרסה הקודמת שמורה ב-{u['backup']}", f"Samba's settings have changed since. The previous version is in {u['backup']}"))
    _replace(u["path"], _read(u["backup"]))
    _sh(["smbcontrol", "smbd", "reload-config"])


def _ssh_write(text):
    """Writes our settings file and reloads SSH, or puts back what was there if SSH does not accept it."""
    def put(t):
        if t:
            with open(SSH_FIX, "w", encoding="utf-8", newline="") as f:
                f.write(t)
        elif os.path.exists(SSH_FIX):
            os.remove(SSH_FIX)
    old = _read(SSH_FIX) if os.path.exists(SSH_FIX) else ""
    put(text)
    if _sh(["sshd", "-t"]).returncode:
        put(old)
        raise app.ApiError(app.L("SSH לא קיבל את ההגדרה, והיא בוטלה", "SSH did not accept the setting, and it was taken back"))
    for unit in ("ssh", "sshd"):
        if osys.active(unit):
            _sh(["systemctl", "reload", unit] if osys.INIT == "systemd" else ["rc-service", unit, "reload"])
            break


def fix_ssh(line):
    if not os.path.isdir(os.path.dirname(SSH_FIX)):
        raise app.ApiError(app.L(f"הוסף ל-/etc/ssh/sshd_config את השורה: {line}", f"Add this line to /etc/ssh/sshd_config: {line}"))
    old = _read(SSH_FIX) if os.path.exists(SSH_FIX) else ""
    _ssh_write((old or "# Pi-hole Plus, attack mode\n") + line + "\n")
    key, val = line.lower().split()
    now = re.search(rf"^{key} (\S+)", _sh(["sshd", "-T"]).stdout.lower(), re.M)
    if not now or now.group(1).replace("without-password", "prohibit-password") != val:
        _ssh_write(old)
        raise app.ApiError(app.L("הגדרה אחרת ב-SSH גוברת על התיקון, והוא בוטל", "Another SSH setting overrides the fix, and it was taken back"))
    return {"line": line}


def undo_ssh(u):
    if os.path.exists(SSH_FIX):
        left = [ln for ln in _read(SSH_FIX).splitlines() if ln != u["line"]]
        _ssh_write("\n".join(left) + "\n" if any(ln and not ln.startswith("#") for ln in left) else "")


def _set_dnssec(on):
    app.ftl.call("PATCH", "/config", {"config": {"dns": {"dnssec": on}}})
    for _ in range(15):  # Pi-hole restarts its DNS part
        time.sleep(2)
        if dns_ask("example.com")[0] == 0:
            return True
    return False


def fix_dnssec(_):
    if not _set_dnssec(True):
        _set_dnssec(False)
        raise app.ApiError(app.L("אתרים הפסיקו להיפתח עם DNSSEC, אז הוא כובה שוב", "Sites stopped opening with DNSSEC, so it was turned off again"))
    return {}


def undo_dnssec(_):
    _set_dnssec(False)


FIXES = {"firewall": (fix_firewall, undo_firewall), "chmod": (fix_chmod, undo_chmod), "samba": (fix_samba, undo_samba), "ssh": (fix_ssh, undo_ssh), "dnssec": (fix_dnssec, undo_dnssec)}
ATTACKS = {"scout": attack_scout, "login": attack_login, "web": attack_web, "dns": attack_dns, "files": attack_files, "insider": attack_insider}


# ------------------------------------------------------------------ running
def _attack(ids):
    for aid in ids:
        _run["agent"] = aid
        _change(lambda d: d.update(findings=[f for f in d["findings"] if f["agent"] != aid], done=[x for x in d.get("done", []) if x != aid]))
        try:
            ATTACKS[aid]()
        except Stopped:
            raise
        except Exception as e:
            app.log("attack mode,", aid, repr(e))
            say(aid, "info", f"התקיפה נקטעה בשגיאה: {e}", f"The attack broke off with an error: {e}")
            continue  # not "done": what it did not reach was not checked
        _change(lambda d: d["done"].append(aid))


def state(body=None):
    d = _load()
    i = 1 if app.lang() == "en" else 0
    done, now = set(d.get("done") or []), _run["agent"] if _lock.locked() else None
    return {"running": _run["running"], "busy": _lock.locked(), "started": d.get("started", 0), "finished": d.get("finished", 0), "stopped": bool(d.get("stopped")), "target": target(),
            "agents": [{"id": a[0], "icon": a[1], "name": a[2 + i], "what": a[4 + i], "hits": sum(f["agent"] == a[0] for f in d["findings"]),
                        "state": "running" if now == a[0] else "done" if a[0] in done else "waiting"} for a in AGENTS],
            "log": [{"t": ln["t"], "agent": ln["agent"], "kind": ln["kind"], "text": ln["en"] if i else ln["he"]} for ln in d["log"][-200:]],
            "findings": [{"id": f["id"], "agent": f["agent"], "sev": f["sev"], "title": f["title"][i], "why": f["why"][i], "todo": f["todo"][i], "fixable": bool(f["fix"])}
                         for f in sorted(d["findings"], key=lambda f: SEVERITY[f["sev"]])],
            "fixes": [{"id": x["id"], "t": x["t"], "title": x["title"][i]} for x in reversed(d["fixes"])]}


def _take():
    if not _lock.acquire(blocking=False):
        raise app.ApiError(app.L("תקיפה או תיקון עוד רצים. חכה שיסתיימו.", "An attack or a fix is still running. Wait for it to end."))
    _run["stop"] = False


def _release():
    _run.update(running=False, agent=None, stop=False)
    _lock.release()


def start(body=None):
    _take()
    _run["running"] = True

    def work():
        stopped = False
        try:
            _attack([a[0] for a in AGENTS])
        except Stopped:
            stopped = True
        except Exception as e:
            app.log("attack mode:", repr(e))
        finally:
            try:
                _change(lambda d: d.update(finished=int(time.time()), stopped=stopped))
            finally:
                _release()
    try:
        _change(lambda d: d.update(started=int(time.time()), finished=0, stopped=False, log=[], findings=[], done=[]))
        threading.Thread(target=work, daemon=True).start()
    except Exception:
        _release()
        raise
    return state()


def stop(body=None):
    if _run["running"]:
        _run["stop"] = True
    return state()


def fix(body):
    """Runs the fix of one finding, then sends the same attacker again. What to do comes from the saved finding, never from the request."""
    _take()
    try:
        f = next((x for x in _load()["findings"] if x["id"] == str(body.get("id") or "")), None)
        if not f or not f["fix"]:
            raise app.ApiError(app.L("אין תיקון אוטומטי לממצא הזה. הרץ שוב את התקיפה.", "There is no automatic fix for this finding. Run the attack again."))
        kind, arg = f["fix"]
        try:
            back = FIXES[kind][0](arg)
        except OSError as e:
            raise app.ApiError(app.L("התיקון לא הצליח: ", "The fix did not work: ") + str(e))
        _change(lambda d: d["fixes"].append({"id": secrets.token_hex(6), "t": int(time.time()), "kind": kind, "undo": back, "title": f["title"], "agent": f["agent"]}))
        app.af_log("מצב תקיפה, תוקן: " + f["title"][0], "Attack mode, fixed: " + f["title"][1])
        say(f["agent"], "info", "בוצע תיקון: " + f["title"][0] + ". תוקף שוב כדי לבדוק", "Fix applied: " + f["title"][1] + ". Attacking again to check")
        _attack([f["agent"]])
        return dict(state(), verified=f["agent"] in _load()["done"] and not any(x["id"] == f["id"] for x in _load()["findings"]))
    finally:
        _release()


def undo(body):
    _take()
    try:
        x = next((x for x in _load()["fixes"] if x["id"] == str(body.get("id") or "")), None)
        if not x:
            raise app.ApiError(app.L("התיקון הזה כבר בוטל", "That fix was already undone"))
        try:
            FIXES[x["kind"]][1](x["undo"])
        except OSError as e:
            raise app.ApiError(app.L("הביטול לא הצליח: ", "Undoing did not work: ") + str(e))
        _change(lambda d: d.update(fixes=[y for y in d["fixes"] if y["id"] != x["id"]]))
        app.af_log("מצב תקיפה, התיקון בוטל: " + x["title"][0], "Attack mode, fix undone: " + x["title"][1])
        say(x["agent"], "info", "התיקון בוטל: " + x["title"][0], "Fix undone: " + x["title"][1])
        _attack([x["agent"]])
        return state()
    finally:
        _release()
