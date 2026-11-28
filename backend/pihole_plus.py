#!/usr/bin/env python3
"""Pi-hole Plus backend.

Listens on 127.0.0.1:8095 only. The browser never talks to it directly: it calls
/admin/plus/api (a Lua page that Pi-hole serves only to logged-in users), which
forwards the request here with a shared token.

Features: AI assistant (free cloud APIs: Gemini / Groq / OpenRouter), per-device
internet cut-off (through a Pi-hole group), domain check, server health, updates.
"""
import json
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONF_DIR = "/etc/pihole-plus"
TOKEN_FILE = f"{CONF_DIR}/token"
AI_FILE = f"{CONF_DIR}/ai.json"
STATE_FILE = f"{CONF_DIR}/state.json"
CONFIG_FILE = f"{CONF_DIR}/config.json"
UPDATE_LOG = "/var/log/pihole-plus-update.log"
FTL = "http://127.0.0.1:80/api"
BLOCK_GROUP = "pihole-plus-no-internet"
BLOCK_REGEX_COMMENT = "pihole-plus: block everything for devices in pihole-plus-no-internet"
VERSION = "1.1.0"

# OpenAI-compatible chat endpoints. "keyless" providers work without any sign-up.
PROVIDERS = {
    "llm7": {"name": "LLM7 (ללא מפתח)", "url": "https://api.llm7.io/v1/chat/completions", "model": "default",
             "keyless": True, "signup": "https://token.llm7.io"},
    "pollinations": {"name": "Pollinations (ללא מפתח, איטי)", "url": "https://text.pollinations.ai/openai",
                     "model": "openai", "keyless": True, "signup": "https://enter.pollinations.ai"},
    "gemini": {"name": "Google Gemini", "url": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
               "model": "gemini-flash-latest", "signup": "https://aistudio.google.com/apikey"},
    "groq": {"name": "Groq", "url": "https://api.groq.com/openai/v1/chat/completions",
             "model": "llama-3.3-70b-versatile", "signup": "https://console.groq.com/keys"},
    "cerebras": {"name": "Cerebras", "url": "https://api.cerebras.ai/v1/chat/completions",
                 "model": "gpt-oss-120b", "signup": "https://cloud.cerebras.ai"},
    "mistral": {"name": "Mistral", "url": "https://api.mistral.ai/v1/chat/completions",
                "model": "mistral-small-latest", "signup": "https://console.mistral.ai/api-keys"},
    "openrouter": {"name": "OpenRouter", "url": "https://openrouter.ai/api/v1/chat/completions",
                   "model": "meta-llama/llama-3.3-70b-instruct:free", "signup": "https://openrouter.ai/keys"},
    "github": {"name": "GitHub Models", "url": "https://models.github.ai/inference/chat/completions",
               "model": "openai/gpt-4.1-mini", "signup": "https://github.com/settings/personal-access-tokens"},
    "sambanova": {"name": "SambaNova", "url": "https://api.sambanova.ai/v1/chat/completions",
                  "model": "Meta-Llama-3.3-70B-Instruct", "signup": "https://cloud.sambanova.ai/apis"},
    "cohere": {"name": "Cohere", "url": "https://api.cohere.ai/compatibility/v1/chat/completions",
               "model": "command-a-03-2025", "signup": "https://dashboard.cohere.com/api-keys"},
    "huggingface": {"name": "Hugging Face", "url": "https://router.huggingface.co/v1/chat/completions",
                    "model": "openai/gpt-oss-120b", "signup": "https://huggingface.co/settings/tokens"},
    "nvidia": {"name": "NVIDIA NIM", "url": "https://integrate.api.nvidia.com/v1/chat/completions",
               "model": "meta/llama-3.3-70b-instruct", "signup": "https://build.nvidia.com"},
    "custom": {"name": "שרת מותאם (OpenAI-compatible)", "url": "", "model": "", "signup": ""},
}
# Order tried in "auto" mode: providers you added a key for first, then the keyless ones.
AUTO_ORDER = ["gemini", "groq", "cerebras", "mistral", "openrouter", "github", "sambanova", "cohere",
              "huggingface", "nvidia", "custom", "llm7", "pollinations"]

# Services shown on the health page when they exist on this machine.
KNOWN_SERVICES = [
    ("pihole-FTL", "Pi-hole (DNS)"), ("pihole-plus", "Pi-hole Plus"), ("unbound", "Unbound DNS"),
    ("cloudflared", "Cloudflared"), ("plexmediaserver", "Plex"), ("jellyfin", "Jellyfin"), ("emby-server", "Emby"),
    ("smbd", "שיתוף קבצים (Samba)"), ("nfs-server", "NFS"), ("tailscaled", "Tailscale VPN"),
("openvpn", "OpenVPN"), ("ssh", "SSH"), ("sshd", "SSH"), ("fail2ban", "Fail2Ban"),
    ("docker", "Docker"), ("nginx", "Nginx"), ("apache2", "Apache"), ("lighttpd", "Lighttpd"),
    ("rustdesk", "RustDesk"), ("xrdp", "שולחן עבודה מרוחק (xrdp)"), ("transmission-daemon", "Transmission"),
    ("qbittorrent-nox", "qBittorrent"),
]
_services_cache = {"list": None, "at": 0}


def detect_services():
    """Known services installed on this machine, plus extra ones listed in config.json."""
    if _services_cache["list"] is not None and time.time() - _services_cache["at"] < 3600:
        return _services_cache["list"]
    out = subprocess.run(["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"],
                         capture_output=True, text=True).stdout
    active = subprocess.run(["systemctl", "list-units", "--type=service", "--state=active", "--no-legend",
                             "--no-pager", "--plain"], capture_output=True, text=True).stdout
    running = {l.split()[0][:-8] for l in active.splitlines() if l.split() and l.split()[0].endswith(".service")}
    installed = {l.split()[0][:-8] for l in out.splitlines()
                 if len(l.split()) > 1 and l.split()[0].endswith(".service")
                 and (l.split()[1] in ("enabled", "enabled-runtime", "alias") or l.split()[0][:-8] in running)}
    found, seen = [], set()
    for unit, label in KNOWN_SERVICES:
        if unit in installed:
            if label in seen:
                continue
            seen.add(label)
            found.append((unit, label))
    for extra in read_json(CONFIG_FILE, {}).get("services", []):
        if isinstance(extra, dict) and extra.get("unit"):
            found.append((str(extra["unit"]), str(extra.get("label") or extra["unit"])))
    _services_cache.update(list=found, at=time.time())
    return found


def own_ips():
    try:
        return set(subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split())
    except Exception:
        return set()


BLOCKED_STATUSES = {
    "GRAVITY", "REGEX", "DENYLIST", "EXTERNAL_BLOCKED_IP", "EXTERNAL_BLOCKED_NULL",
    "EXTERNAL_BLOCKED_NXRA", "GRAVITY_CNAME", "REGEX_CNAME", "DENYLIST_CNAME",
    "SPECIAL_DOMAIN", "DBBUSY",
}

state_lock = threading.Lock()


def log(*a):
    print(datetime.now().strftime("%H:%M:%S"), *a, flush=True)


def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def write_json(path, data, mode=0o600):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


class ApiError(Exception):
    pass


# --------------------------------------------------------------------------- FTL API
class FTLClient:
    def __init__(self):
        self.sid = None
        self.lock = threading.Lock()

    def _login(self):
        with open("/etc/pihole/cli_pw", encoding="utf-8") as f:
            pw = f.read().strip()
        r = self._raw("POST", "/auth", {"password": pw}, auth=False)
        self.sid = r["session"]["sid"]

    def _raw(self, method, path, body=None, auth=True):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(FTL + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        if auth and self.sid:
            req.add_header("X-FTL-SID", self.sid)
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else {}

    def call(self, method, path, body=None):
        with self.lock:
            if not self.sid:
                self._login()
        try:
            return self._raw(method, path, body)
        except urllib.error.HTTPError as e:
            if e.code == 401:
                with self.lock:
                    self._login()
                return self._raw(method, path, body)
            detail = ""
            try:
                detail = json.loads(e.read()).get("error", {}).get("message", "")
            except Exception:
                pass
            raise ApiError(f"Pi-hole API {e.code}: {detail or e.reason}")


ftl = FTLClient()


def q(s):
    return urllib.parse.quote(str(s), safe="")


# --------------------------------------------------------------------------- health
_updates_cache = {"count": None, "checked": 0, "packages": []}
_update_job = {"running": False, "started": 0, "finished": 0, "ok": None}


def refresh_updates(run_apt_update=True):
    try:
        if run_apt_update:
            subprocess.run(["apt-get", "update", "-qq"], capture_output=True, timeout=600)
        out = subprocess.run(["apt", "list", "--upgradable"], capture_output=True, text=True, timeout=120).stdout
        pkgs = [l.split("/")[0] for l in out.splitlines() if "/" in l and "upgradable" in l]
        _updates_cache.update(count=len(pkgs), checked=time.time(), packages=pkgs[:40])
    except Exception as e:
        log("updates check failed:", e)


def updates_loop():
    time.sleep(30)
    while True:
        if not _update_job["running"]:
            refresh_updates(True)
        time.sleep(6 * 3600)


def read_temp():
    best = None
    for base in ("/sys/class/hwmon",):
        try:
            for hw in os.listdir(base):
                p = os.path.join(base, hw)
                try:
                    name = open(os.path.join(p, "name")).read().strip()
                except Exception:
                    name = ""
                if name not in ("coretemp", "k10temp", "cpu_thermal", "acpitz", "zenpower"):
                    continue
                for fn in os.listdir(p):
                    if fn.startswith("temp") and fn.endswith("_input"):
                        try:
                            v = int(open(os.path.join(p, fn)).read()) / 1000
                            best = v if best is None else max(best, v)
                        except Exception:
                            pass
        except Exception:
            pass
    if best is None:
        try:
            best = int(open("/sys/class/thermal/thermal_zone0/temp").read()) / 1000
        except Exception:
            pass
    return round(best, 1) if best is not None else None


def health():
    load = [float(x) for x in open("/proc/loadavg").read().split()[:3]]
    cpus = os.cpu_count() or 1
    mem = {}
    for line in open("/proc/meminfo"):
        k, v = line.split(":", 1)
        mem[k] = int(v.split()[0]) * 1024
    st = os.statvfs("/")
    disk_total = st.f_blocks * st.f_frsize
    disk_free = st.f_bavail * st.f_frsize
    up = float(open("/proc/uptime").read().split()[0])
    svc = detect_services()
    res = subprocess.run(["systemctl", "is-active", *[n + ".service" for n, _ in svc]],
                         capture_output=True, text=True)
    states = res.stdout.split()
    services = []
    for i, (unit, label) in enumerate(svc):
        s = states[i] if i < len(states) else "unknown"
        services.append({"unit": unit, "label": label, "state": s})
    banned = None
    try:
        f2b = subprocess.run(["fail2ban-client", "status", "sshd"], capture_output=True, text=True, timeout=5)
        m = re.search(r"Currently banned:\s+(\d+)", f2b.stdout)
        banned = int(m.group(1)) if m else None
    except Exception:
        pass
    return {
        "hostname": os.uname().nodename,
        "cpu": {"load": load, "cores": cpus, "pct": min(100, round(load[0] / cpus * 100))},
        "ram": {"total": mem["MemTotal"], "used": mem["MemTotal"] - mem["MemAvailable"],
                "pct": round((1 - mem["MemAvailable"] / mem["MemTotal"]) * 100)},
        "swap": {"total": mem.get("SwapTotal", 0), "used": mem.get("SwapTotal", 0) - mem.get("SwapFree", 0)},
        "disk": {"total": disk_total, "used": disk_total - disk_free,
                 "pct": round((1 - disk_free / disk_total) * 100) if disk_total else 0},
        "temp": read_temp(),
        "uptime": int(up),
        "services": services,
        "updates": {"count": _updates_cache["count"], "checked": int(_updates_cache["checked"]),
                    "packages": _updates_cache["packages"], "job": dict(_update_job)},
        "reboot_required": os.path.exists("/var/run/reboot-required"),
        "fail2ban_banned": banned,
        "autofix": autofix_state(),
    }


def run_system_update():
    if _update_job["running"]:
        return {"status": "already_running"}

    def job():
        _update_job.update(running=True, started=int(time.time()), finished=0, ok=None)
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        ok = True
        with open(UPDATE_LOG, "w") as logf:
            for cmd in (["apt-get", "update"],
                        ["apt-get", "-y", "-o", "Dpkg::Options::=--force-confdef",
                         "-o", "Dpkg::Options::=--force-confold", "full-upgrade"],
                        ["apt-get", "-y", "autoremove"]):
                logf.write(f"\n$ {' '.join(cmd)}\n")
                logf.flush()
                r = subprocess.run(cmd, stdout=logf, stderr=subprocess.STDOUT, env=env)
                if r.returncode != 0:
                    ok = False
                    break
        _update_job.update(running=False, finished=int(time.time()), ok=ok)
        refresh_updates(False)

    threading.Thread(target=job, daemon=True).start()
    return {"status": "started"}


def update_log_tail():
    try:
        with open(UPDATE_LOG, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()[-25:]
    except Exception:
        lines = []
    return {"job": dict(_update_job), "lines": lines}


# --------------------------------------------------------------------------- devices
def load_state():
    return read_json(STATE_FILE, {"blocked": {}})


def save_state(s):
    write_json(STATE_FILE, s)


def all_groups():
    return ftl.call("GET", "/groups").get("groups", [])


def ensure_block_group():
    gid = None
    for g in all_groups():
        if g["name"] == BLOCK_GROUP:
            gid = g["id"]
    if gid is None:
        r = ftl.call("POST", "/groups", {"name": BLOCK_GROUP, "enabled": True,
                                          "comment": "Pi-hole Plus: מכשירים שהאינטרנט שלהם מנותק"})
        gid = r["groups"][0]["id"]
    regs = ftl.call("GET", "/domains/deny/regex").get("domains", [])
    mine = [d for d in regs if d.get("comment") == BLOCK_REGEX_COMMENT]
    if not mine:
        ftl.call("POST", "/domains/deny/regex", {"domain": ".*", "comment": BLOCK_REGEX_COMMENT,
                                                 "groups": [gid], "enabled": True})
    elif mine[0].get("groups") != [gid] or not mine[0].get("enabled"):
        ftl.call("PUT", "/domains/deny/regex/" + q(mine[0]["domain"]),
                 {"comment": BLOCK_REGEX_COMMENT, "groups": [gid], "enabled": True})
    return gid


def normal_group_ids():
    return [g["id"] for g in all_groups() if g["name"] != BLOCK_GROUP]


def find_client(ip):
    for c in ftl.call("GET", "/clients").get("clients", []):
        if c["client"].lower() == ip.lower():
            return c
    return None


IP_RE = re.compile(r"^[0-9a-fA-F:.]{3,45}$")


def block_device(ip, minutes=0, name=""):
    if not IP_RE.match(ip or ""):
        raise ApiError("כתובת IP לא תקינה")
    if ip in ("127.0.0.1", "::1") or ip in own_ips():
        raise ApiError("אי אפשר לנתק את השרת עצמו")
    with state_lock:
        st = load_state()
        gid = ensure_block_group()
        existing = find_client(ip)
        if ip not in st["blocked"]:
            st["blocked"][ip] = {
                "existed": existing is not None,
                "prev_groups": existing["groups"] if existing else None,
                "prev_comment": existing.get("comment") if existing else None,
            }
        st["blocked"][ip].update(until=int(time.time() + minutes * 60) if minutes else 0,
                                 name=name, since=int(time.time()))
        comment = f"Pi-hole Plus: מנותק ({name})" if name else "Pi-hole Plus: מנותק"
        if existing:
            ftl.call("PUT", "/clients/" + q(ip), {"groups": [gid], "comment": comment})
        else:
            ftl.call("POST", "/clients", {"client": ip, "groups": [gid], "comment": comment})
        save_state(st)
    return {"status": "blocked", "ip": ip, "until": st["blocked"][ip]["until"]}


def unblock_device(ip):
    with state_lock:
        st = load_state()
        info = st["blocked"].pop(ip, None)
        existing = find_client(ip)
        if info and info.get("existed") and existing:
            ftl.call("PUT", "/clients/" + q(ip), {"groups": info.get("prev_groups") or [0],
                                                  "comment": info.get("prev_comment") or ""})
        elif existing:
            ftl.call("DELETE", "/clients/" + q(ip))
        save_state(st)
    return {"status": "unblocked", "ip": ip}


def set_device_name(mac, name):
    mac = (mac or "").lower().strip()
    if not re.match(r"^[0-9a-f:]{11,17}$|^ip-", mac):
        raise ApiError("מזהה מכשיר לא תקין")
    name = (name or "").strip()[:40]
    with state_lock:
        st = load_state()
        st.setdefault("names", {})
        if name:
            st["names"][mac] = name
        else:
            st["names"].pop(mac, None)
        save_state(st)
    return {"status": "ok", "mac": mac, "name": name}


def unblock_loop():
    while True:
        time.sleep(20)
        try:
            st = load_state()
            now = time.time()
            for ip, info in list(st["blocked"].items()):
                if info.get("until") and info["until"] <= now:
                    log("timer expired, unblocking", ip)
                    unblock_device(ip)
        except Exception as e:
            log("unblock loop error:", e)


def devices():
    data = ftl.call("GET", "/network/devices?max_devices=80&max_addresses=4")
    st = load_state()["blocked"]
    names = load_state().get("names", {})
    out = []
    cutoff = time.time() - 30 * 86400
    for d in data.get("devices", []):
        ips = [a for a in d.get("ips", []) if a.get("ip") and a["ip"] not in ("::", "0.0.0.0", "127.0.0.1", "::1")]
        if not ips:
            continue
        last = max([d.get("lastQuery") or 0] + [a.get("lastSeen") or 0 for a in ips])
        if last < cutoff:
            continue
        v4 = [a for a in ips if "." in a["ip"]]
        main = (v4 or ips)[0]
        name = names.get((d.get("hwaddr") or "").lower()) or next((a.get("name") for a in ips if a.get("name") and a.get("name") != "pi.hole"), "") or ""
        blocked = next((st[a["ip"]] for a in ips if a["ip"] in st), None)
        if main["ip"] in ("127.0.0.1", "::1"):
            continue
        out.append({
            "ip": main["ip"], "ips": [a["ip"] for a in ips], "name": name,
            "mac": d.get("hwaddr", ""), "vendor": d.get("macVendor") or "",
            "last": int(last), "queries": d.get("numQueries", 0),
            "blocked": bool(blocked), "until": (blocked or {}).get("until", 0),
        })
    out.sort(key=lambda x: (not x["blocked"], -x["last"]))
    return {"devices": out}


# --------------------------------------------------------------------------- domains
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9_-]{1,63}\.)*[a-zA-Z0-9_-]{1,63}\.?$")


def clean_domain(d):
    d = (d or "").strip().lower()
    d = re.sub(r"^[a-z]+://", "", d)
    d = d.split("/")[0].split("?")[0].split(":")[0].strip(".")
    if not DOMAIN_RE.match(d):
        raise ApiError("שם אתר לא תקין")
    return d


def check_domain(domain):
    d = clean_domain(domain)
    res = ftl.call("GET", f"/search/{q(d)}?partial=false&N=20&debug=false").get("search", {})
    lists = []
    for g in res.get("gravity", []):
        lists.append({"address": g.get("address"), "comment": g.get("comment") or "",
                      "type": g.get("type"), "enabled": g.get("enabled"), "id": g.get("id"),
                      "match": g.get("domain")})
    rules = []
    for r in res.get("domains", []):
        rules.append({"domain": r.get("domain"), "type": r.get("type"), "kind": r.get("kind"),
                      "comment": r.get("comment") or "", "enabled": r.get("enabled"), "id": r.get("id")})
    # Regex rules are not always reported by search, test them here too.
    seen = {(r["domain"], r["type"]) for r in rules}
    for typ in ("deny", "allow"):
        try:
            for r in ftl.call("GET", f"/domains/{typ}/regex").get("domains", []):
                if r.get("comment") == BLOCK_REGEX_COMMENT or (r["domain"], typ) in seen:
                    continue
                try:
                    if re.search(r["domain"], d):
                        rules.append({"domain": r["domain"], "type": typ, "kind": "regex",
                                      "comment": r.get("comment") or "", "enabled": r.get("enabled"),
                                      "id": r.get("id")})
                except re.error:
                    pass
        except Exception:
            pass
    allow = any(r["type"] == "allow" and r["enabled"] for r in rules)
    deny_rule = any(r["type"] == "deny" and r["enabled"] for r in rules)
    in_lists = any(l["type"] == "block" and l["enabled"] for l in lists)
    if allow:
        verdict = "allowed"
    elif deny_rule or in_lists:
        verdict = "blocked"
    else:
        verdict = "clean"
    return {"domain": d, "verdict": verdict, "lists": lists, "rules": rules}


def add_domain_rule(domain, kind):
    d = clean_domain(domain)
    groups = normal_group_ids()
    path = "/domains/allow/exact" if kind == "allow" else "/domains/deny/exact"
    comment = "נוסף דרך Pi-hole Plus"
    try:
        ftl.call("POST", path, {"domain": d, "comment": comment, "groups": groups, "enabled": True})
    except ApiError as e:
        if "UNIQUE" in str(e) or "already" in str(e).lower():
            ftl.call("PUT", f"{path}/{q(d)}", {"comment": comment, "groups": groups, "enabled": True})
        else:
            raise
    # an exact rule of the other type would contradict this one
    other = "/domains/deny/exact" if kind == "allow" else "/domains/allow/exact"
    try:
        ftl.call("DELETE", f"{other}/{q(d)}")
    except Exception:
        pass
    return {"status": "ok", "domain": d, "kind": kind}


def pause_blocking(minutes):
    minutes = max(1, min(int(minutes), 24 * 60))
    ftl.call("POST", "/dns/blocking", {"blocking": False, "timer": minutes * 60})
    return {"status": "paused", "minutes": minutes}


def resume_blocking():
    ftl.call("POST", "/dns/blocking", {"blocking": True, "timer": None})
    return {"status": "enabled"}


def bg(cmd):
    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


# --------------------------------------------------------------------------- diagnostics & self-repair
_af = {"checks": [], "last_run": 0, "running": False, "attempts": {}}
af_lock = threading.Lock()


def af_enabled():
    return bool(read_json(CONFIG_FILE, {}).get("autofix", True))


def af_log(msg, ok=True):
    with state_lock:
        st = load_state()
        st.setdefault("fixlog", []).insert(0, {"t": int(time.time()), "ok": ok, "msg": msg})
        st["fixlog"] = st["fixlog"][:40]
        save_state(st)
    log("autofix:", msg)


def _may_attempt(key, per_hour=3):
    """Limit repeated repair attempts so a broken service is not restarted forever."""
    now = time.time()
    hist = [t for t in _af["attempts"].get(key, []) if now - t < 3600]
    if len(hist) >= per_hour:
        return False
    hist.append(now)
    _af["attempts"][key] = hist
    return True


def _dns_ok():
    for name in ("pi-hole.net", "google.com"):
        try:
            r = subprocess.run(["dig", "+short", "+time=2", "+tries=1", "@127.0.0.1", name],
                               capture_output=True, text=True, timeout=6)
            if r.returncode == 0 and r.stdout.strip():
                return True
        except FileNotFoundError:
            r = subprocess.run(["getent", "hosts", name], capture_output=True, text=True, timeout=6)
            if r.returncode == 0:
                return True
        except Exception:
            pass
    return False


def _restart(unit, wait=4):
    subprocess.run(["systemctl", "restart", unit + ".service"], capture_output=True, timeout=90)
    time.sleep(wait)
    return subprocess.run(["systemctl", "is-active", "--quiet", unit + ".service"]).returncode == 0


def run_checks(fix=False):
    """Run every health check; when fix is True, try to repair what failed and re-check it."""
    checks = []

    def add(cid, level, label, fixable=False, fixed=None):
        checks.append({"id": cid, "level": level, "ok": level == "ok", "label": label,
                       "fixable": fixable, "fixed": fixed})

    # 1. DNS answers
    if _dns_ok():
        add("dns", "ok", "פענוח DNS עובד")
    elif fix and _may_attempt("dns"):
        ok = _restart("pihole-FTL", 6) and _dns_ok()
        af_log("שרת ה-DNS לא ענה והופעל מחדש" + ("" if ok else ", אבל עדיין לא עונה"), ok)
        add("dns", "ok" if ok else "bad", "ה-DNS תוקן (הופעל מחדש)" if ok else "שרת ה-DNS לא עונה", True, ok)
    else:
        add("dns", "bad", "שרת ה-DNS לא עונה לשאילתות", True)

    # 2. blocking switched off without a timer (could be on purpose, so only offer a fix)
    try:
        b = ftl.call("GET", "/dns/blocking")
        if b.get("blocking") == "disabled" and not b.get("timer"):
            add("blocking", "warn", "החסימה כבויה ללא הגבלת זמן", True)
        elif b.get("blocking") == "disabled":
            add("blocking", "ok", f"החסימה מושהית זמנית ({int(b['timer'] // 60)} דק' נותרו)")
        else:
            add("blocking", "ok", "החסימה פעילה")
    except Exception as e:
        add("blocking", "bad", f"אין חיבור ל-API של Pi-hole ({e})")

    # 3. blocklists age
    try:
        last = ftl.call("GET", "/stats/summary").get("gravity", {}).get("last_update") or 0
        days = (time.time() - last) / 86400 if last else 999
        if days <= 8:
            add("gravity", "ok", f"רשימות החסימה עדכניות (לפני {max(0, round(days))} ימים)")
        elif fix and _may_attempt("gravity", 1):
            bg(["pihole", "-g"])
            af_log(f"רשימות החסימה היו בנות {round(days)} ימים והעדכון שלהן התחיל")
            add("gravity", "ok", "רשימות החסימה מתעדכנות עכשיו", True, True)
        else:
            add("gravity", "warn", f"רשימות החסימה לא עודכנו {round(days)} ימים", True)
    except Exception:
        pass

    # 4. services that should run but don't
    down = []
    for unit, label in detect_services():
        if unit == "pihole-plus":
            continue
        active = subprocess.run(["systemctl", "is-active", "--quiet", unit + ".service"]).returncode == 0
        if active:
            continue
        enabled = subprocess.run(["systemctl", "is-enabled", "--quiet", unit + ".service"]).returncode == 0
        if not enabled:
            continue
        if fix and _may_attempt("svc:" + unit):
            ok = _restart(unit)
            af_log(f"{label} נעצר והופעל מחדש" + ("" if ok else " (ללא הצלחה)"), ok)
            if not ok:
                down.append(label)
        else:
            down.append(label)
    if down:
        add("services", "bad", "שירותים שלא פועלים: " + ", ".join(down), True)
    else:
        add("services", "ok", "כל השירותים פעילים")

    # 5. failed systemd units elsewhere on the system (report only)
    try:
        out = subprocess.run(["systemctl", "--failed", "--plain", "--no-legend", "--no-pager"],
                             capture_output=True, text=True, timeout=10).stdout
        failed = [(l.split()[0][:-8] if l.split()[0].endswith(".service") else l.split()[0]) for l in out.splitlines() if l.split()]
        if failed:
            add("failed_units", "warn", "רכיבי מערכת שנכשלו: " + ", ".join(failed[:6]))
        else:
            add("failed_units", "ok", "אין רכיבי מערכת שנכשלו")
    except Exception:
        pass

    # 6. disk space
    st = os.statvfs("/")
    free_pct = round(st.f_bavail / st.f_blocks * 100) if st.f_blocks else 100
    if free_pct >= 10:
        add("disk", "ok", f"מקום פנוי בדיסק: {free_pct}%")
    elif fix and _may_attempt("disk", 1):
        subprocess.run(["apt-get", "clean"], capture_output=True, timeout=120)
        subprocess.run(["journalctl", "--vacuum-size=200M"], capture_output=True, timeout=120)
        st = os.statvfs("/")
        new = round(st.f_bavail / st.f_blocks * 100)
        af_log(f"הדיסק כמעט מלא: נוקו מטמון עדכונים ויומנים ישנים ({free_pct}% → {new}% פנוי)", new > free_pct)
        add("disk", "ok" if new >= 10 else "bad", f"מקום פנוי בדיסק: {new}%", True, new > free_pct)
    else:
        add("disk", "bad", f"הדיסק כמעט מלא: רק {free_pct}% פנוי", True)

    # 7. clock sync (DNSSEC and HTTPS need a correct clock)
    try:
        r = subprocess.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
                           capture_output=True, text=True, timeout=5).stdout.strip()
        if r == "yes" or r == "":
            add("time", "ok", "שעון המערכת מסונכרן")
        elif fix and _may_attempt("time", 1):
            for u in ("systemd-timesyncd", "chrony", "chronyd", "ntp"):
                subprocess.run(["systemctl", "restart", u + ".service"], capture_output=True, timeout=30)
            af_log("השעון לא היה מסונכרן; שירות הזמן הופעל מחדש")
            add("time", "warn", "שעון המערכת לא מסונכרן (נשלחה בקשה לסנכרון)", True, True)
        else:
            add("time", "warn", "שעון המערכת לא מסונכרן", True)
    except Exception:
        pass

    # 8. memory pressure (report only)
    mem = {}
    for line in open("/proc/meminfo"):
        k, v = line.split(":", 1)
        mem[k] = int(v.split()[0])
    avail_pct = mem["MemAvailable"] / mem["MemTotal"] * 100
    swap_pct = (1 - mem.get("SwapFree", 0) / mem["SwapTotal"]) * 100 if mem.get("SwapTotal") else 0
    if avail_pct < 10:
        add("memory", "bad", f"הזיכרון כמעט מלא ({round(avail_pct)}% פנוי)")
    elif swap_pct > 90 and avail_pct < 30:
        add("memory", "warn", f"ה-Swap כמעט מלא ({round(swap_pct)}%): השרת עלול להיות איטי")
    else:
        add("memory", "ok", f"זיכרון תקין ({round(avail_pct)}% פנוי)")

    # 9. Pi-hole's own diagnosis messages
    try:
        msgs = ftl.call("GET", "/info/messages").get("messages", [])
        if msgs:
            add("messages", "warn", f"ל-Pi-hole יש {len(msgs)} הודעות אבחון: " + "; ".join(
                (m.get("plain") or m.get("type") or "")[:80] for m in msgs[:2]))
        else:
            add("messages", "ok", "אין הודעות אבחון מ-Pi-hole")
    except Exception:
        pass

    # 10. reboot needed (never automatic)
    if os.path.exists("/var/run/reboot-required"):
        add("reboot", "warn", "עדכונים מחכים להפעלה מחדש של השרת", True)

    _af.update(checks=checks, last_run=int(time.time()))
    return checks


def autofix_state():
    st = load_state()
    return {"enabled": af_enabled(), "last_run": _af["last_run"], "running": _af["running"],
            "checks": _af["checks"], "log": st.get("fixlog", [])[:15]}


def autofix_run(fix=True):
    if not af_lock.acquire(blocking=False):
        return autofix_state()
    try:
        _af["running"] = True
        run_checks(fix=fix)
    finally:
        _af["running"] = False
        af_lock.release()
    return autofix_state()


def autofix_fix_one(cid):
    """Explicit repair of one item from the UI (also for issues not fixed automatically)."""
    if cid == "blocking":
        resume_blocking()
        af_log("החסימה הופעלה מחדש")
    elif cid == "reboot":
        af_log("השרת מופעל מחדש לבקשת המשתמש")
        threading.Timer(3, lambda: subprocess.run(["systemctl", "reboot"])).start()
        return {"status": "rebooting"}
    else:
        _af["attempts"].pop(cid, None)
        _af["attempts"].pop("svc:" + cid, None)
        if cid == "gravity":
            _af["attempts"].pop("gravity", None)
    return autofix_run(fix=True)


def autofix_set(body):
    c = read_json(CONFIG_FILE, {})
    c["autofix"] = bool(body.get("enabled"))
    write_json(CONFIG_FILE, c, 0o644)
    return autofix_state()


def autofix_loop():
    time.sleep(90)
    while True:
        try:
            autofix_run(fix=af_enabled())
        except Exception as e:
            log("autofix loop error:", e)
        time.sleep(600)


# --------------------------------------------------------------------------- AI tools
def t_overview():
    s = ftl.call("GET", "/stats/summary")
    b = ftl.call("GET", "/dns/blocking")
    h = health()
    return {
        "queries_today": s.get("queries", {}).get("total"),
        "blocked_today": s.get("queries", {}).get("blocked"),
        "percent_blocked": s.get("queries", {}).get("percent_blocked"),
        "active_clients": s.get("clients", {}).get("active"),
        "domains_in_blocklists": s.get("gravity", {}).get("domains_being_blocked"),
        "blocking": b.get("blocking"), "blocking_timer_sec": b.get("timer"),
        "server": {"cpu_pct": h["cpu"]["pct"], "ram_pct": h["ram"]["pct"], "disk_pct": h["disk"]["pct"],
                   "temp_c": h["temp"], "uptime_h": h["uptime"] // 3600,
                   "updates_pending": h["updates"]["count"], "reboot_required": h["reboot_required"],
                   "services_down": [x["label"] for x in h["services"] if x["state"] != "active"]},
    }


def t_top(kind="blocked_domains", count=10):
    count = max(1, min(int(count or 10), 25))
    if kind == "blocked_domains":
        r = ftl.call("GET", f"/stats/top_domains?blocked=true&count={count}")
        return r.get("domains", [])
    if kind == "allowed_domains":
        return ftl.call("GET", f"/stats/top_domains?blocked=false&count={count}").get("domains", [])
    if kind == "blocked_clients":
        return ftl.call("GET", f"/stats/top_clients?blocked=true&count={count}").get("clients", [])
    return ftl.call("GET", f"/stats/top_clients?blocked=false&count={count}").get("clients", [])


def t_recent(client="", domain="", blocked_only=False, limit=30):
    limit = max(1, min(int(limit or 30), 60))
    params = {"length": 400 if blocked_only else limit}
    if client:
        params["client_ip" if re.match(r"^[0-9a-fA-F:.]+$", client) else "client_name"] = client
    if domain:
        params["domain"] = "*" + domain.strip() + "*"
    r = ftl.call("GET", "/queries?" + urllib.parse.urlencode(params))
    out = []
    for x in r.get("queries", []):
        if blocked_only and x.get("status") not in BLOCKED_STATUSES:
            continue
        out.append({"time": datetime.fromtimestamp(x["time"]).strftime("%d/%m %H:%M:%S"),
                    "domain": x.get("domain"),
                    "client": (x.get("client") or {}).get("name") or (x.get("client") or {}).get("ip"),
                    "status": x.get("status")})
        if len(out) >= limit:
            break
    return out


def t_lists():
    return [{"id": l["id"], "address": l["address"], "comment": l.get("comment"), "type": l.get("type"),
             "enabled": l.get("enabled"), "domains": l.get("number")}
            for l in ftl.call("GET", "/lists").get("lists", [])]


ACTION_TYPES = ["allow_domain", "deny_domain", "pause_blocking", "resume_blocking", "block_device",
                "unblock_device", "update_gravity", "restart_dns", "run_autofix"]

TOOLS = [
    {"type": "function", "function": {"name": "get_overview", "description": "סיכום היום: שאילתות, חסימות, מצב חסימה, מצב השרת", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "get_top", "description": "הכי נפוצים היום", "parameters": {"type": "object", "properties": {"kind": {"type": "string", "enum": ["blocked_domains", "allowed_domains", "clients", "blocked_clients"]}, "count": {"type": "integer"}}, "required": ["kind"]}}},
    {"type": "function", "function": {"name": "check_domain", "description": "בודק אם אתר חסום ולמה: באילו רשימות ובאילו חוקים הוא מופיע", "parameters": {"type": "object", "properties": {"domain": {"type": "string"}}, "required": ["domain"]}}},
    {"type": "function", "function": {"name": "recent_queries", "description": "שאילתות DNS אחרונות, אפשר לסנן לפי מכשיר (IP או שם), לפי חלק משם אתר, ורק חסומות", "parameters": {"type": "object", "properties": {"client": {"type": "string"}, "domain": {"type": "string"}, "blocked_only": {"type": "boolean"}, "limit": {"type": "integer"}}}}},
    {"type": "function", "function": {"name": "list_devices", "description": "המכשירים ברשת: שם, IP, יצרן, פעילות אחרונה, האם מנותק", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "server_health", "description": "מצב השרת: מעבד, זיכרון, דיסק, טמפרטורה, שירותים, עדכונים", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "run_diagnostics", "description": "מריץ את כל בדיקות האבחון (DNS, שירותים, דיסק, זיכרון, שעון, רשימות, הודעות Pi-hole) ומחזיר מה תקין ומה לא, ואת יומן התיקונים האוטומטיים", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "list_blocklists", "description": "רשימות החסימה המנויות ומספר הדומיינים בכל אחת", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "propose_action", "description": "מציע למשתמש פעולה שמשנה משהו. הפעולה לא מתבצעת עד שהמשתמש לוחץ אישור. allow_domain/deny_domain צריכים domain; pause_blocking צריך minutes; block_device צריך ip ואפשר minutes (0 = עד ביטול) ו-name; unblock_device צריך ip.", "parameters": {"type": "object", "properties": {"action": {"type": "string", "enum": ACTION_TYPES}, "domain": {"type": "string"}, "ip": {"type": "string"}, "name": {"type": "string"}, "minutes": {"type": "integer"}, "reason": {"type": "string", "description": "הסבר קצר בעברית למה כדאי"}}, "required": ["action", "reason"]}}},
]


def run_tool(name, args, proposals):
    if name == "get_overview":
        return t_overview()
    if name == "get_top":
        return t_top(args.get("kind", "blocked_domains"), args.get("count", 10))
    if name == "check_domain":
        return check_domain(args.get("domain", ""))
    if name == "recent_queries":
        return t_recent(args.get("client", ""), args.get("domain", ""), bool(args.get("blocked_only")),
                        args.get("limit", 30))
    if name == "list_devices":
        return devices()["devices"][:40]
    if name == "server_health":
        h = health()
        h["updates"].pop("packages", None)
        return h
    if name == "list_blocklists":
        return t_lists()
    if name == "run_diagnostics":
        run_checks(fix=False)
        return autofix_state()
    if name == "propose_action":
        a = {k: args.get(k) for k in ("action", "domain", "ip", "name", "minutes", "reason") if args.get(k) is not None}
        if a.get("action") not in ACTION_TYPES:
            return {"error": "unknown action"}
        a["id"] = f"a{len(proposals) + 1}_{int(time.time())}"
        proposals.append(a)
        return {"status": "shown to user, waiting for their confirmation"}
    return {"error": "unknown tool"}


def execute_action(a):
    act = a.get("action")
    if act == "allow_domain":
        return add_domain_rule(a.get("domain"), "allow")
    if act == "deny_domain":
        return add_domain_rule(a.get("domain"), "deny")
    if act == "pause_blocking":
        return pause_blocking(a.get("minutes") or 5)
    if act == "resume_blocking":
        return resume_blocking()
    if act == "block_device":
        return block_device(a.get("ip", ""), int(a.get("minutes") or 0), a.get("name") or "")
    if act == "unblock_device":
        return unblock_device(a.get("ip", ""))
    if act == "update_gravity":
        bg(["pihole", "-g"])
        return {"status": "started"}
    if act == "restart_dns":
        bg(["pihole", "reloaddns"])
        return {"status": "started"}
    if act == "run_autofix":
        return autofix_run(fix=True)
    if act == "system_update":
        return run_system_update()
    raise ApiError("פעולה לא מוכרת")


# --------------------------------------------------------------------------- AI client
def ai_conf():
    c = read_json(AI_FILE, {})
    if "key" in c and "keys" not in c:  # migrate v1.0 config {"provider", "key", "model"}
        old = c.get("provider", "gemini")
        c = {"mode": "auto", "keys": {old: c["key"]}, "models": {old: c["model"]} if c.get("model") else {}}
    c.setdefault("mode", "auto")
    c.setdefault("keys", {})
    c.setdefault("models", {})
    c.setdefault("custom", {})
    return c


def provider_ready(c, name):
    p = PROVIDERS.get(name)
    if not p:
        return False
    if name == "custom":
        return bool(c["custom"].get("url"))
    return bool(p.get("keyless") or c["keys"].get(name))


def provider_chain(c):
    if c["mode"] != "auto":
        return [c["mode"]] if provider_ready(c, c["mode"]) else []
    return [n for n in AUTO_ORDER if provider_ready(c, n)]


class ProviderError(ApiError):
    pass


def _call_provider(c, name, messages, tools, max_tokens):
    p = PROVIDERS[name]
    url = c["custom"].get("url") if name == "custom" else p["url"]
    model = (c["custom"].get("model") if name == "custom" else c["models"].get(name)) or p["model"] or "default"
    key = c["keys"].get(name)
    body = {"model": model, "messages": messages, "temperature": 0.3, "max_tokens": max_tokens}
    if name == "gemini":
        body["reasoning_effort"] = "low"  # Gemini "thinking" models otherwise spend the token budget thinking
    if tools:
        body["tools"] = tools
    headers = {"Content-Type": "application/json", "User-Agent": "pihole-plus/" + VERSION, "X-Title": "Pi-hole Plus"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            data = json.loads(r.read())
    except urllib.error.HTTPError as e:
        log("AI", name, e.code, e.read().decode(errors="replace")[:300])
        if e.code in (402, 429):
            _cooldown[name] = time.time() + 60
            raise ProviderError(f"{p['name']}: הגעת למגבלת השימוש החינמית לרגע זה")
        if e.code in (401, 403):
            raise ProviderError(f"{p['name']}: המפתח נדחה")
        raise ProviderError(f"{p['name']}: שגיאה {e.code}")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise ProviderError(f"{p['name']}: אין חיבור ({getattr(e, 'reason', e)})")
    except ValueError:
        raise ProviderError(f"{p['name']}: תשובה לא תקינה")
    if not data.get("choices"):
        raise ProviderError(f"{p['name']}: תשובה ריקה")
    data["_provider"] = name
    return data


_last_ok = {"name": None}
_cooldown = {}  # provider -> time until which it is skipped after hitting its free limit


def ai_request(messages, tools=None, max_tokens=1500):
    """Call the configured provider; in auto mode fall through to the next one on any failure."""
    c = ai_conf()
    chain = provider_chain(c)
    if not chain:
        raise ApiError("NEED_KEY")
    if _last_ok["name"] in chain:  # keep using the one that answered last (consistent tool rounds)
        chain = [_last_ok["name"]] + [n for n in chain if n != _last_ok["name"]]
    now = time.time()
    ready = [n for n in chain if _cooldown.get(n, 0) <= now]
    chain = ready + [n for n in chain if n not in ready]  # rate-limited ones only as a last resort
    errors = []
    for name in chain:
        try:
            r = _call_provider(c, name, messages, tools, max_tokens)
            _last_ok["name"] = name
            return r
        except ProviderError as e:
            errors.append(str(e))
            if _last_ok["name"] == name:
                _last_ok["name"] = None
    raise ApiError(" · ".join(errors[-3:]))


def system_prompt():
    now = datetime.now().strftime("%d/%m/%Y %H:%M")
    ips = ", ".join(sorted(i for i in own_ips() if ":" not in i)) or "?"
    return (
        "אתה 'עוזר AI' של שרת בית שמריץ Pi-hole (חסימת פרסומות ואתרים מזיקים לכל הרשת). "
        "המשתמש לא בהכרח טכני.\n"
        f"התאריך והשעה עכשיו: {now}. שם השרת: {os.uname().nodename}, כתובת: {ips}.\n"
        "כללים:\n"
        "- ענה תמיד בעברית, קצר, ברור וידידותי. אפשר להשתמש ברשימות ו-**הדגשות**.\n"
        "- לפני שאתה עונה על שאלה על הרשת, האתרים או השרת, הבא נתונים אמיתיים עם הכלים. לעולם אל תמציא נתונים.\n"
        "- כשאתר לא עובד או חסום: בדוק אותו עם check_domain, הסבר באיזו רשימה או חוק הוא נחסם, "
        "ואם הגיוני לפתוח אותו הצע allow_domain.\n"
        "- כל שינוי (פתיחת/חסימת אתר, השהיית חסימה, ניתוק מכשיר, עדכון רשימות) מוצע רק דרך propose_action. "
        "המשתמש יאשר בכפתור. אל תגיד שביצעת פעולה, אלא שהצעת אותה לאישור.\n"
        "- אל תציע לפתוח אתרי פורנו, הימורים, פישינג או נוזקות.\n"
        "- דומיינים כתוב כמו שהם באנגלית.\n"
        "- כשמשהו לא עובד בשרת, הרץ run_diagnostics. אם נמצאה בעיה שאפשר לתקן, הצע run_autofix "
        "(השרת גם מתקן בעיות נפוצות לבד כל 10 דקות)."
    )


def ai_chat(history):
    msgs = [{"role": "system", "content": system_prompt()}]
    for m in history[-16:]:
        if m.get("role") in ("user", "assistant") and isinstance(m.get("content"), str):
            msgs.append({"role": m["role"], "content": m["content"][:4000]})
    proposals, used, provider = [], [], None
    for _ in range(7):
        r = ai_request(msgs, TOOLS)
        provider = r.get("_provider")
        msg = r["choices"][0]["message"]
        calls = msg.get("tool_calls") or []
        if not calls:
            return {"reply": (msg.get("content") or "").strip() or "לא התקבלה תשובה.", "actions": proposals,
                    "tools": used, "provider": PROVIDERS.get(provider, {}).get("name", provider)}
        msgs.append({"role": "assistant", "content": msg.get("content") or "", "tool_calls": calls})
        for c in calls:
            fn = c.get("function", {})
            name = fn.get("name")
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except Exception:
                args = {}
            try:
                result = run_tool(name, args, proposals)
            except Exception as e:
                result = {"error": str(e)}
            used.append(name)
            msgs.append({"role": "tool", "tool_call_id": c.get("id") or name, "name": name,
                         "content": json.dumps(result, ensure_ascii=False, default=str)[:12000]})
    return {"reply": "הבדיקה ארכה יותר מדי. נסה לשאול בצורה ממוקדת יותר.", "actions": proposals, "tools": used}


_insight = {"text": None, "at": 0}


def ai_insight(force=False):
    if not provider_chain(ai_conf()):
        return {"need_key": True}
    if not force and _insight["text"] and time.time() - _insight["at"] < 3 * 3600:
        return {"text": _insight["text"], "at": int(_insight["at"])}
    data = {"overview": t_overview(), "top_blocked": t_top("blocked_domains", 8),
            "top_clients": t_top("clients", 6)}
    r = ai_request([
        {"role": "system", "content": "אתה אנליסט רשת ביתית. כתוב בעברית 3 עד 4 תובנות קצרות מאוד "
                                      "(שורה אחת כל אחת, כל שורה מתחילה באימוג'י מתאים) על מצב הרשת והשרת היום, "
                                      "על סמך הנתונים בלבד. ציין דברים חריגים או המלצה אחת שימושית. בלי כותרת."},
        {"role": "user", "content": json.dumps(data, ensure_ascii=False, default=str)},
    ], max_tokens=500)
    text = (r["choices"][0]["message"].get("content") or "").strip()
    _insight.update(text=text, at=time.time())
    return {"text": text, "at": int(_insight["at"])}


def ai_config_get():
    c = ai_conf()
    provs = {}
    for name, p in PROVIDERS.items():
        key = c["keys"].get(name) or ""
        provs[name] = {"name": p["name"], "signup": p["signup"], "keyless": bool(p.get("keyless")),
                       "default_model": p["model"], "model": c["models"].get(name, ""),
                       "has_key": bool(key), "key_hint": ("…" + key[-4:]) if key else "",
                       "ready": provider_ready(c, name)}
    return {"mode": c["mode"], "providers": provs, "order": AUTO_ORDER, "chain": provider_chain(c),
            "custom": {"url": c["custom"].get("url", ""), "model": c["custom"].get("model", "")},
            "last": _last_ok["name"]}


def ai_config_set(body):
    c = ai_conf()
    if body.get("mode") == "auto" or body.get("mode") in PROVIDERS:
        c["mode"] = body["mode"]
    prov = body.get("provider")
    if prov in PROVIDERS:
        if body.get("remove_key"):
            c["keys"].pop(prov, None)
            if prov == "custom":
                c["custom"] = {}
        elif body.get("key"):
            k = str(body["key"]).strip()
            if not re.match(r"^[A-Za-z0-9_\-.:]{8,400}$", k):
                raise ApiError("המפתח נראה לא תקין")
            c["keys"][prov] = k
        if prov == "custom" and not body.get("remove_key"):
            url = str(body.get("url") or c["custom"].get("url") or "").strip()
            if url and not re.match(r"^https?://[^\s'\"]+$", url):
                raise ApiError("כתובת לא תקינה")
            c["custom"] = {"url": url, "model": str(body.get("model") or c["custom"].get("model") or "").strip()[:120]}
        elif "model" in body:
            m = str(body.get("model") or "").strip()[:120]
            if m:
                c["models"][prov] = m
            else:
                c["models"].pop(prov, None)
    write_json(AI_FILE, c)
    _insight.update(text=None, at=0)
    _last_ok["name"] = None
    return ai_config_get()


def ai_test(body=None):
    c = ai_conf()
    prov = (body or {}).get("provider")
    msgs = [{"role": "user", "content": "ענה במילה אחת בעברית: האם אתה עובד?"}]
    if prov in PROVIDERS:
        if not provider_ready(c, prov):
            raise ApiError("הספק הזה עוד לא מוגדר")
        r = _call_provider(c, prov, msgs, None, 300)
    else:
        r = ai_request(msgs, max_tokens=300)
    return {"ok": True, "provider": PROVIDERS[r["_provider"]]["name"],
            "reply": (r["choices"][0]["message"].get("content") or "").strip()}


# --------------------------------------------------------------------------- HTTP
READ_ONLY = {
    "ping": lambda b: {"ok": True, "version": VERSION},
    "health": lambda b: health(),
    "devices": lambda b: devices(),
    "check_domain": lambda b: check_domain(b.get("domain", "")),
    "ai_config": lambda b: ai_config_get(),
    "ai_insight": lambda b: ai_insight(False),
    "update_log": lambda b: update_log_tail(),
    "autofix": lambda b: autofix_state(),
}
MUTATING = {
    "ai_chat": lambda b: ai_chat(b.get("messages") or []),
    "ai_insight_refresh": lambda b: ai_insight(True),
    "ai_config_set": ai_config_set,
    "ai_test": ai_test,
    "action": lambda b: execute_action(b),
    "set_name": lambda b: set_device_name(b.get("mac"), b.get("name")),
    "autofix_run": lambda b: autofix_fix_one(b["id"]) if b.get("id") else autofix_run(fix=True),
    "autofix_set": autofix_set,
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, obj):
        raw = json.dumps(obj, ensure_ascii=False, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        try:
            token = open(TOKEN_FILE).read().strip()
        except Exception:
            token = None
        if not token or self.headers.get("X-Plus-Token") != token:
            return self._send(403, {"error": "forbidden"})
        ep = self.path.strip("/").split("?")[0]
        n = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}") if n else {}
            if not isinstance(body, dict):
                body = {}
        except Exception:
            body = {}
        method = self.headers.get("X-Orig-Method", "POST")
        fn = READ_ONLY.get(ep)
        if fn is None:
            fn = MUTATING.get(ep)
            if fn is None:
                return self._send(404, {"error": "unknown endpoint"})
            if method != "POST":
                return self._send(405, {"error": "POST required"})
        try:
            self._send(200, fn(body))
        except ApiError as e:
            if str(e) == "NEED_KEY":
                self._send(200, {"need_key": True, "error": "צריך להגדיר מפתח AI בהגדרות Pi-hole Plus"})
            else:
                self._send(200, {"error": str(e)})
        except Exception as e:
            log("error in", ep, repr(e))
            self._send(200, {"error": f"שגיאה פנימית: {e}"})


def main():
    os.makedirs(CONF_DIR, exist_ok=True)
    if not os.path.exists(CONFIG_FILE):
        write_json(CONFIG_FILE, {"autofix": True, "services": [], "help": "Extra systemd services for the health page, "
                                 "e.g. {\"unit\": \"my-app\", \"label\": \"My app\"}"}, 0o644)
    threading.Thread(target=unblock_loop, daemon=True).start()
    threading.Thread(target=updates_loop, daemon=True).start()
    threading.Thread(target=autofix_loop, daemon=True).start()
    refresh_updates(False)
    srv = ThreadingHTTPServer(("127.0.0.1", 8095), Handler)
    log("pihole-plus", VERSION, "listening on 127.0.0.1:8095")
    srv.serve_forever()


if __name__ == "__main__":
    main()
