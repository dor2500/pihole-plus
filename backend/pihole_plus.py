#!/usr/bin/env python3
"""Pi-hole Plus backend.

Listens on 127.0.0.1:8095 only. The browser never talks to it directly: it calls
/admin/plus/api (a Lua page that Pi-hole serves only to logged-in users), which
forwards the request here with a shared token.

Features: AI assistant (free cloud APIs: Gemini / Groq / OpenRouter), per-device
internet cut-off (through a Pi-hole group), domain check, server health, updates.
"""
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pp_attack
import pp_system as osys  # everything that differs between operating systems

CONF_DIR = "/etc/pihole-plus"
TOKEN_FILE = f"{CONF_DIR}/token"
AI_FILE = f"{CONF_DIR}/ai.json"
STATE_FILE = f"{CONF_DIR}/state.json"
CONFIG_FILE = f"{CONF_DIR}/config.json"
INSIGHT_FILE = "/var/lib/pihole-plus/insight.json"
UPDATE_LOG = "/var/log/pihole-plus-update.log"
FTL = "http://127.0.0.1:80/api"  # replaced at start-up by ftl_base(), which reads webserver.port


def ftl_base():
    """Pi-hole's own web server address. webserver.port looks like "80o,443os,[::]:80o" or "127.0.0.1:8880o";
    take the first plain-HTTP IPv4 entry, so a reverse proxy in front of Pi-hole costs no extra hop."""
    try:
        raw = subprocess.run(["pihole-FTL", "--config", "webserver.port"], capture_output=True, text=True, timeout=10).stdout.strip()
        for part in raw.split(","):
            part = part.strip()
            m = re.match(r"^(?:(\d{1,3}(?:\.\d{1,3}){3}):)?(\d+)([a-z]*)$", part)
            if not m or "s" in m.group(3):
                continue
            host = m.group(1) if m.group(1) and m.group(1) != "0.0.0.0" else "127.0.0.1"
            return f"http://{host}:{m.group(2)}/api"
    except Exception as e:
        print("pihole-plus: could not read webserver.port:", e, flush=True)
    return "http://127.0.0.1:80/api"
BLOCK_GROUP = "pihole-plus-no-internet"
BLOCK_REGEX_COMMENT = "pihole-plus: block everything for devices in pihole-plus-no-internet"
VERSION = "1.23.0"
REPO = "dor2500/pihole-plus"
SELF_UPDATE_LOG = "/var/log/pihole-plus-selfupdate.log"
BACKUP_DIR = "/var/backups/pihole-plus"
APPLY = "/opt/pihole-plus/apply.sh"

# OpenAI-compatible chat endpoints. "keyless" providers work without any sign-up.
PROVIDERS = {
    "llm7": {"name": "LLM7", "url": "https://api.llm7.io/v1/chat/completions", "model": "default",
             "keyless": True, "signup": "https://token.llm7.io"},
    "pollinations": {"name": "Pollinations", "url": "https://text.pollinations.ai/openai",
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
    "custom": {"name": "Custom (OpenAI-compatible)", "url": "", "model": "", "signup": ""},
}
# Order tried in "auto" mode: providers you added a key for first, then the keyless ones.
AUTO_ORDER = ["gemini", "groq", "cerebras", "mistral", "openrouter", "github", "sambanova", "cohere",
              "huggingface", "nvidia", "custom", "pollinations", "llm7"]

# Services shown on the health page when they exist on this machine.
KNOWN_SERVICES = [
    ("pihole-FTL", "Pi-hole (DNS)", "Pi-hole (DNS)"), ("pihole-plus", "Pi-hole Plus", "Pi-hole Plus"),
    ("pihole-plus-youtube", "פרסומות יוטיוב בטלוויזיה", "YouTube ads on TVs"),
    ("pihole-plus-blockpage", "מסך חסימה ותעודת הבית", "Block page and home certificate"),
    ("unbound", "Unbound DNS", "Unbound DNS"), ("cloudflared", "Cloudflared", "Cloudflared"),
    ("plexmediaserver", "Plex", "Plex"), ("jellyfin", "Jellyfin", "Jellyfin"), ("emby-server", "Emby", "Emby"),
    ("smbd", "שיתוף קבצים (Samba)", "File sharing (Samba)"), ("nfs-server", "NFS", "NFS"),
    ("tailscaled", "Tailscale VPN", "Tailscale VPN"), ("openvpn", "OpenVPN", "OpenVPN"),
    ("ssh", "SSH", "SSH"), ("sshd", "SSH", "SSH"), ("fail2ban", "Fail2Ban", "Fail2Ban"), ("docker", "Docker", "Docker"),
    ("nginx", "Nginx", "Nginx"), ("apache2", "Apache", "Apache"), ("lighttpd", "Lighttpd", "Lighttpd"),
    ("rustdesk", "RustDesk", "RustDesk"), ("xrdp", "שולחן עבודה מרוחק (xrdp)", "Remote desktop (xrdp)"),
    ("transmission-daemon", "Transmission", "Transmission"), ("qbittorrent-nox", "qBittorrent", "qBittorrent"),
]
_services_cache = {"list": None, "at": 0}


def detect_services():
    """Known services installed on this machine, plus extra ones listed in config.json."""
    if _services_cache["list"] is not None and time.time() - _services_cache["at"] < 3600:
        return _services_cache["list"]
    installed = osys.installed_services()
    found, seen = [], set()
    for unit, he, en in KNOWN_SERVICES:
        if unit in installed:
            if en in seen:
                continue
            seen.add(en)
            found.append((unit, he, en))
    for extra in read_json(CONFIG_FILE, {}).get("services", []):
        if isinstance(extra, dict) and extra.get("unit"):
            lab = str(extra.get("label") or extra["unit"])
            found.append((str(extra["unit"]), lab, str(extra.get("label_en") or lab)))
    _services_cache.update(list=found, at=time.time())
    return found


def own_ips():
    return osys.own_ips()


BLOCKED_STATUSES = {
    "GRAVITY", "REGEX", "DENYLIST", "EXTERNAL_BLOCKED_IP", "EXTERNAL_BLOCKED_NULL",
    "EXTERNAL_BLOCKED_NXRA", "GRAVITY_CNAME", "REGEX_CNAME", "DENYLIST_CNAME",
    "SPECIAL_DOMAIN", "DBBUSY",
}

state_lock = threading.Lock()
_tl = threading.local()  # per-request UI language, set from the X-Lang header


def lang():
    return getattr(_tl, "lang", "he")


def L(he, en):
    return en if lang() == "en" else he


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
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:  # private from its first moment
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
        with urllib.request.urlopen(req, timeout=15) as resp:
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
        pkgs = osys.upgradable(run_apt_update)
        if pkgs is None:
            return
        _updates_cache.update(count=len(pkgs), checked=time.time(), packages=pkgs[:40])
    except Exception as e:
        log("updates check failed:", e)


_versions = {"t": 0, "data": None}


def pihole_versions():
    """Pi-hole core/web/FTL: installed vs. newest release (FTL checks GitHub itself). Cached 10 minutes."""
    if _versions["data"] and time.time() - _versions["t"] < 600:
        return _versions["data"]
    out, upd = [], False
    try:
        v = ftl.call("GET", "/info/version").get("version", {})
        for k, name in (("core", "Pi-hole"), ("web", "Web"), ("ftl", "FTL")):
            loc, rem = (v.get(k) or {}).get("local") or {}, (v.get(k) or {}).get("remote") or {}
            new = bool(rem.get("version") and loc.get("version") and rem["version"] != loc["version"])
            upd = upd or new
            out.append({"name": name, "local": loc.get("version"), "remote": rem.get("version"), "update": new})
    except Exception:
        pass
    data = {"components": out, "update": upd}
    if out:
        _versions.update(t=time.time(), data=data)
    return data


# --------------------------------------------------------------------------- Pi-hole Plus self-update
_plus_upd = {"checked": 0, "latest": None, "tag": None, "url": None, "notes": [], "error": None, "running": False, "started": 0}


def _vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v or "0"))[:3])


def _gh_get(url, headers=None, timeout=15):
    req = urllib.request.Request(url, headers=dict({"User-Agent": "pihole-plus/" + VERSION}, **(headers or {})))
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _latest_release():
    """The newest release. GitHub's API allows 60 requests an hour per internet address, which may be shared with other
    homes; when it refuses, the releases page still tells the version (without the notes)."""
    try:
        return json.loads(_gh_get(f"https://api.github.com/repos/{REPO}/releases/latest", {"Accept": "application/vnd.github+json"}))
    except urllib.error.HTTPError as e:
        if e.code not in (403, 429):
            raise
    req = urllib.request.Request(f"https://github.com/{REPO}/releases/latest", method="HEAD", headers={"User-Agent": "pihole-plus/" + VERSION})
    with urllib.request.urlopen(req, timeout=15) as r:  # redirects to /releases/tag/<version>
        url = r.geturl()
    tag, body = url.rsplit("/", 1)[-1], ""
    try:
        body = _feed_notes(_gh_get(f"https://github.com/{REPO}/releases.atom"), tag)
    except Exception as e:
        log("release notes from the feed:", e)
    return {"tag_name": tag, "html_url": url, "body": body}


def _feed_notes(feed, tag):
    """The notes of one release, as "- line" lines, from GitHub's release feed (it has no request limit)."""
    import html
    text = feed.decode("utf-8") if isinstance(feed, bytes) else feed
    for entry in re.findall(r"<entry>.*?</entry>", text, re.S):
        if re.search(r'href="[^"]*/releases/tag/' + re.escape(tag) + '"', entry):
            content = html.unescape((re.search(r"<content[^>]*>(.*?)</content>", entry, re.S) or ["", ""])[1])
            return "\n".join("- " + " ".join(html.unescape(re.sub(r"<[^>]+>", "", li)).split()) for li in re.findall(r"<li>(.*?)</li>", content, re.S))
    return ""


def plus_update_check(force=False):
    """Latest published GitHub release of Pi-hole Plus and its notes. Checked every 6 hours."""
    if not force and _plus_upd["checked"] and time.time() - _plus_upd["checked"] < (1800 if _plus_upd["error"] else 6 * 3600):
        return plus_update_state()
    try:
        rel = _latest_release()
        tag = str(rel.get("tag_name") or "")
        if not re.fullmatch(r"v?\d+\.\d+(\.\d+)?", tag):
            raise ValueError("unexpected release tag " + tag[:40])
        latest = tag.lstrip("v")
        notes = [textwrap.shorten(re.sub(r"^[-*]\s*", "", ln).strip(), 400, placeholder="…") for ln in (rel.get("body") or "").splitlines()
                 if re.match(r"^\s*[-*]\s+\S", ln)]
        _plus_upd.update(checked=time.time(), latest=latest, tag=tag, notes=notes[:8], url=rel.get("html_url"), error=None)
        if (load_state().get("plus_update_seen") or {}).get("v") != latest:
            with state_lock:
                st = load_state()
                st["plus_update_seen"] = {"v": latest, "t": int(time.time())}
                save_state(st)
        if _vtuple(latest) > _vtuple(VERSION) and load_state().get("plus_update_notified") != latest:
            with state_lock:
                st = load_state()
                st["plus_update_notified"] = latest
                save_state(st)
            af_log(f"גרסה חדשה של Pi-hole Plus זמינה: {latest} (מותקנת {VERSION})",
                   f"A new Pi-hole Plus version is available: {latest} (installed {VERSION})", kind="update")
    except Exception as e:
        _plus_upd.update(checked=time.time(), error=str(e)[:200])
        log("Pi-hole Plus update check failed:", e)
    return plus_update_state()


def plus_update_state():
    latest = _plus_upd["latest"]
    return {"current": VERSION, "latest": latest, "available": bool(latest and _vtuple(latest) > _vtuple(VERSION)),
            "notes": _plus_upd["notes"], "url": _plus_upd.get("url"), "checked": int(_plus_upd["checked"]), "error": _plus_upd["error"],
            "running": osys.detached_running("pihole-plus-selfupdate"), "container": osys.CONTAINER}


def plus_update_run():
    """Back up, then run the official installer from GitHub in its own unit (it restarts this service)."""
    stt = plus_update_check(True)
    if not stt["available"]:
        raise ApiError(L("Pi-hole Plus כבר מעודכן", "Pi-hole Plus is already up to date"))
    if stt["running"]:
        return {"status": "already_running"}
    if _update_job["running"]:
        raise ApiError(L("עדכון מערכת רץ עכשיו. חכה שיסתיים ואז נסה שוב.", "A system update is running. Wait for it to finish, then try again."))
    if osys.CONTAINER:
        raise ApiError(L("ב-Docker מעדכנים את ה-image: docker compose build --pull ואז docker compose up -d",
                         "In Docker the image is updated: docker compose build --pull, then docker compose up -d"))
    try:
        backup_now("pre-update")
    except Exception as e:
        log("pre-update backup failed:", e)
    tag = _plus_upd["tag"]
    # the release's own source tarball, installed by the installer inside it
    script = (f"set -e; echo \"=== $(date) updating Pi-hole Plus {VERSION} -> {tag}\"; D=$(mktemp -d); "
              f"trap 'rm -rf $D' EXIT; curl -fsSL https://codeload.github.com/{REPO}/tar.gz/refs/tags/{tag} | tar xz -C $D; "
              f"bash $D/*/install.sh --keep-theme; echo \"=== $(date) done\"")
    # starts 2 s later so this answer reaches the browser before the installer restarts the service
    err = osys.detach("pihole-plus-selfupdate", script, SELF_UPDATE_LOG)
    if err:
        raise ApiError(L("העדכון לא התחיל: ", "Update did not start: ") + err)
    _plus_upd.update(running=True, started=time.time())
    af_log(f"עדכון Pi-hole Plus ל-{stt['latest']} התחיל", f"Pi-hole Plus update to {stt['latest']} started", kind="update")
    return {"status": "started", "to": stt["latest"]}


def plus_update_loop():
    time.sleep(90)
    while True:
        plus_update_check(True)
        time.sleep(6 * 3600)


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
    states = osys.states([n for n, _, _ in svc])
    services = []
    for i, (unit, he, en) in enumerate(svc):
        s = states[i] if i < len(states) else "unknown"
        services.append({"unit": unit, "label": L(he, en), "state": s})
    banned = None
    try:
        f2b = subprocess.run(["fail2ban-client", "status", "sshd"], capture_output=True, text=True, timeout=5)
        m = re.search(r"Currently banned:\s+(\d+)", f2b.stdout)
        banned = int(m.group(1)) if m else None
    except Exception:
        pass
    return {
        "hostname": os.uname().nodename,
        "platform": osys.platform(),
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
        "pihole": pihole_versions(),
        "plus_version": VERSION,
        "plus_update": plus_update_state(),
        "reboot_required": osys.reboot_required(),
        "auto_update": auto_update_state(),
        "fail2ban_banned": banned,
        "autofix": autofix_state(),
    }


def run_system_update(pihole=True):
    if _update_job["running"]:
        return {"status": "already_running"}
    if not osys.PKG:
        raise ApiError(L("ב-Docker מעדכנים את ה-image, לא מתוך הממשק", "In Docker the image is updated, not from the interface"))

    ui = lang()
    _update_job.update(running=True, started=int(time.time()), finished=0, ok=None)

    def job():
        _tl.lang = ui
        _system_update(pihole)

    threading.Thread(target=job, daemon=True).start()
    return {"status": "started"}


def _system_update(pihole):
    """The update itself: backup, system packages, Pi-hole, then a check that everything works. Returns True when all of it went well."""
    # needrestart (Ubuntu) would restart this service in the middle of the update that it runs
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", NEEDRESTART_SUSPEND="1")
    ok = True
    try:
        with open(UPDATE_LOG, "w") as logf:
            logf.write("$ backup (before the update)\n")
            try:
                logf.write("  " + backup_now("pre-update")["name"] + "\n")
            except Exception as e:
                logf.write(f"  backup failed: {e}\n")
            cmds = osys.upgrade_commands()
            if pihole and pihole_versions()["update"]:
                cmds.append(["pihole", "-up"])
            for cmd in cmds:
                logf.write(f"\n$ {' '.join(cmd)}\n")
                logf.flush()
                r = subprocess.run(cmd, stdout=logf, stderr=subprocess.STDOUT, env=env, stdin=subprocess.DEVNULL)
                if r.returncode != 0:
                    ok = False
                    break
            logf.write("\n$ Pi-hole Plus: re-apply and verify\n")
            logf.flush()
            try:
                for c in post_update_verify():
                    logf.write(("  OK   " if c["ok"] else "  FAIL ") + L(c["he"], c["en"]) + "\n")
            except Exception as e:
                logf.write(f"  verify failed: {e}\n")
    except Exception as e:
        ok = False
        log("system update:", e)
    finally:
        _update_job.update(running=False, finished=int(time.time()), ok=ok)
    refresh_updates(False)
    return ok


# --------------------------------------------------------------------------- automatic nightly update
# Off until someone turns it on in "Server health". Once a night: system packages, Pi-hole and Pi-hole Plus, and a restart of
# the computer only when an update needs it. A night that was missed waits for the next one, so the home doesn't lose its
# internet to a restart in the middle of the day. Updating Pi-hole Plus restarts this service, so the step it is in is kept
# in state.json ("auto_update") and the new version carries on from it.
AUTO_UPDATE_MINUTE = 30


def auto_update_conf():
    c = read_json(CONFIG_FILE, {}).get("auto_update") or {}
    h = c.get("hour", 4)
    return {"on": bool(c.get("on")) and bool(osys.PKG), "hour": h if isinstance(h, int) and 0 <= h <= 23 else 4, "reboot": c.get("reboot", True) is not False}


def auto_update_state():
    st = load_state().get("auto_update") or {}
    return dict(auto_update_conf(), available=bool(osys.PKG), minute=AUTO_UPDATE_MINUTE, last=st.get("finished", 0), ok=st.get("ok"), running=bool(st.get("step")))


def auto_update_set(body):
    if not osys.PKG:
        raise ApiError(L("ב-Docker מעדכנים את ה-image, לא מתוך הממשק", "In Docker the image is updated, not from the interface"))
    full = read_json(CONFIG_FILE, {})
    c = auto_update_conf()
    for k in ("on", "reboot"):
        if k in body:
            c[k] = bool(body[k])
    if "hour" in body:
        try:
            c["hour"] = int(body["hour"])
        except (TypeError, ValueError):
            c["hour"] = -1
        if not 0 <= c["hour"] <= 23:
            raise ApiError(L("שעה לא תקינה", "Invalid hour"))
    full["auto_update"] = c
    write_json(CONFIG_FILE, full)
    return auto_update_state()


def _auto_update_note(**kw):
    with state_lock:
        st = load_state()
        a = dict(st.get("auto_update") or {}, **kw)
        st["auto_update"] = {k: v for k, v in a.items() if v is not None}
        save_state(st)
        return st["auto_update"]


def _auto_update_finish(ok):
    """The last step: restart the computer if an update needs it, all went well, and a restart for the same thing wasn't tried already."""
    _auto_update_note(step=None, finished=int(time.time()), ok=ok)
    if not ok:
        af_log("העדכון הלילי לא הושלם. הפרטים ב\"בריאות השרת\". הניסיון הבא בלילה הבא.",
               "The nightly update did not finish. Details are in Server health. It tries again next night.", ok=False, kind="update")
        return
    why = osys.reboot_reasons()
    if not why or not auto_update_conf()["reboot"]:
        return
    if (load_state().get("auto_update") or {}).get("rebooted_for") == why:
        log("nightly update: already restarted for", why)
        return
    if osys.packages_broken() or maint()["busy"]:
        log("nightly update: packages are not in order, no restart")
        return
    _auto_update_note(rebooted_for=why)
    af_log("השרת מופעל מחדש כדי להשלים עדכונים", "The server restarts to finish updates", kind="power")
    time.sleep(5)  # lets the phone notification out
    osys.power("reboot")


def auto_update_tick(now=None):
    """Called every half minute. One step at a time, so a restart of this service in between loses nothing."""
    now = now or datetime.now()
    st, day = load_state().get("auto_update") or {}, now.strftime("%Y-%m-%d")
    step = st.get("step")
    if step and st.get("day", "") < (now - timedelta(days=1)).strftime("%Y-%m-%d"):
        _auto_update_note(step=None, plus_to=None)  # left from an old backup that was restored
    elif step == "plus":  # Pi-hole Plus is being replaced, or was
        if plus_update_state()["running"]:
            return
        want = st.get("plus_to")
        _auto_update_note(plus_to=None)
        _auto_update_finish(bool(st.get("ok", True)) and (not want or _vtuple(VERSION) >= _vtuple(want)))
    elif step == "system":  # this service stopped in the middle of the system update
        _auto_update_finish(False)
    elif auto_update_conf()["on"] and now.hour == auto_update_conf()["hour"] and now.minute >= AUTO_UPDATE_MINUTE and st.get("day") != day:
        if _update_job["running"] or osys.packages_busy():
            return  # tries again in half a minute, until the hour ends
        _update_job.update(running=True, started=int(time.time()), finished=0, ok=None)
        _auto_update_note(day=day, step="system", ok=None)
        subprocess.run(["pihole", "updatechecker"], capture_output=True, timeout=120)
        _versions["data"] = None
        ok = _system_update(True)
        to = None
        # a version waits at least a day before it is installed with nobody watching: time to notice and withdraw a bad one
        if ok and plus_update_check(True)["available"] and time.time() - (load_state().get("plus_update_seen") or {}).get("t", time.time()) >= 20 * 3600:
            to = _plus_upd["latest"]
            _auto_update_note(step="plus", ok=ok, plus_to=to)  # before it starts: it restarts this service
            try:
                plus_update_run()
                return
            except Exception as e:
                ok = False
                log("nightly update of Pi-hole Plus:", e)
        _auto_update_note(plus_to=None)
        _auto_update_finish(ok)


def auto_update_loop():
    time.sleep(60)
    while True:
        try:
            auto_update_tick()
        except Exception as e:
            log("nightly update:", e)
            if _update_job["running"] and (load_state().get("auto_update") or {}).get("step") == "system":
                _update_job.update(running=False, finished=int(time.time()), ok=False)
        time.sleep(30)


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
                                          "comment": "Pi-hole Plus: devices whose internet is cut off"})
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


# Pi-hole looks a device up by the address it asks from, then by its MAC. An entry for the IPv4 address alone therefore misses
# everything the same device asks over IPv6, so its MAC and any other address that has an entry of its own get the same groups.
def _other_entries(ip):
    dev = next((d for d in devices()["devices"] if ip in d["ips"]), None)
    mac = (dev or {}).get("mac", "").lower()
    if not dev or _device_key(mac, "") != mac or not mac:
        return []
    near = {a.lower() for a, m in neigh_macs() if m == mac}
    if len({a for a in near | {ip} if "." in a}) > 3:
        return []  # more than one computer has: a Wi-Fi extender that answers for several devices with one MAC. Don't touch the others
    have = {c["client"].lower() for c in ftl.call("GET", "/clients").get("clients", [])}
    return [mac] + sorted(a for a in near | {x.lower() for x in dev["ips"]} if a in have and a != ip.lower())


def _others_set(info, others, groups, comment):
    """Gives the device's other entries these groups; info remembers how they were."""
    for c in others:
        cur = find_client(c)
        info.setdefault("more", {}).setdefault(c, {"groups": cur["groups"], "comment": cur.get("comment") or ""} if cur else None)
        if cur:
            ftl.call("PUT", "/clients/" + q(cur["client"]), {"groups": groups, "comment": comment})
        else:
            ftl.call("POST", "/clients", {"client": c, "groups": groups, "comment": comment})


def _others_restore(info):
    for c, was in (info.get("more") or {}).items():
        cur = find_client(c)
        if cur and was:
            ftl.call("PUT", "/clients/" + q(cur["client"]), {"groups": was["groups"] or [0], "comment": was["comment"]})
        elif cur:
            ftl.call("DELETE", "/clients/" + q(cur["client"]))


def block_device(ip, minutes=0, name="", schedule=None, pause=False):
    if not IP_RE.match(ip or ""):
        raise ApiError(L("כתובת IP לא תקינה", "Invalid IP address"))
    if ip in ("127.0.0.1", "::1") or ip in own_ips():
        raise ApiError(L("אי אפשר לנתק את השרת עצמו", "You can't cut off the server itself"))
    if ip in load_state().get("focus", {}):
        focus_stop(ip)  # otherwise its groups would come back, for good, when the device is reconnected
    others = _other_entries(ip)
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
                                 name=name, since=int(time.time()), schedule=schedule, pause=pause)
        comment = f"Pi-hole Plus: cut off ({name})" if name else "Pi-hole Plus: cut off"
        if existing:
            ftl.call("PUT", "/clients/" + q(ip), {"groups": [gid], "comment": comment})
        else:
            ftl.call("POST", "/clients", {"client": ip, "groups": [gid], "comment": comment})
        _others_set(st["blocked"][ip], others, [gid], comment)
        save_state(st)
    return {"status": "blocked", "ip": ip, "until": st["blocked"][ip]["until"]}


def unblock_device(ip, by_schedule=False):
    with state_lock:
        st = load_state()
        info = st["blocked"].pop(ip, None)
        if info and info.get("schedule") and not by_schedule:
            # reconnected by hand during bedtime: leave this window alone until it ends
            for sc in st.get("schedules", []):
                if sc["id"] == info["schedule"]:
                    now = datetime.now()
                    end = now.replace(hour=int(sc["end"][:2]), minute=int(sc["end"][3:]), second=0, microsecond=0)
                    if end <= now:
                        end = end.replace(day=now.day) + timedelta(days=1)
                    sc["skip_until"] = int(end.timestamp())
        existing = find_client(ip)
        if info and info.get("existed") and existing:
            ftl.call("PUT", "/clients/" + q(ip), {"groups": info.get("prev_groups") or [0],
                                                  "comment": info.get("prev_comment") or ""})
        elif existing:
            ftl.call("DELETE", "/clients/" + q(ip))
        _others_restore(info or {})
        save_state(st)
    return {"status": "unblocked", "ip": ip}


# "Family time": the internet of the chosen devices is off together, for a while
def pause_start(body):
    minutes = max(5, min(int(body.get("minutes") or 60), 600))
    want = [str(i) for i in (body.get("ips") or [])][:100]
    chosen = [d for d in devices()["devices"] if any(a in want for a in d["ips"])]
    if not chosen:
        raise ApiError(L("בחר לפחות מכשיר אחד", "Pick at least one device"))
    mine, cut, failed = own_ips(), 0, []
    for d in chosen:
        if d["blocked"] or d["ip"] in mine:
            continue
        try:
            block_device(d["ip"], minutes, d["name"] or d["vendor"], pause=True)
            cut += 1
        except Exception as e:
            log("family time:", d["ip"], repr(e))
            failed.append(d["name"] or d["ip"])
    with state_lock:
        st = load_state()
        st["pause_pick"] = [_device_key(d["mac"], d["ip"]) for d in chosen]
        save_state(st)
    if not cut:
        raise ApiError(L("אף מכשיר לא נותק: ", "No device was cut off: ") + (", ".join(failed) or L("כולם כבר מנותקים", "they already are")))
    af_log(f"זמן משפחה: האינטרנט ב-{cut} מכשירים כבוי ל-{minutes} דקות", f"Family time: internet off on {cut} devices for {minutes} min", kind="action")
    return {"status": "ok", "cut": cut, "failed": failed}


def pause_stop(body=None):
    n = 0
    for ip, info in list(load_state()["blocked"].items()):
        if info.get("pause"):
            unblock_device(ip)
            n += 1
    if n:
        af_log("זמן משפחה הסתיים", "Family time is over", kind="action")
    return {"status": "ok", "back": n}


def set_device_name(mac, name):
    mac = (mac or "").lower().strip()
    if not re.match(r"^[0-9a-f:]{11,17}$|^ip-", mac):
        raise ApiError(L("מזהה מכשיר לא תקין", "Invalid device id"))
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


def _device_key(mac, ip):
    """How a device is kept in Pi-hole's client list: by MAC, so a new address doesn't matter; by address when no MAC is known (VPN)."""
    mac = str(mac or "").lower()
    return mac if re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac) and mac != "00:00:00:00:00:00" else ip


def devices():
    data = ftl.call("GET", "/network/devices?max_devices=80&max_addresses=4")
    full = load_state()
    st = full["blocked"]
    names = full.get("names", {})
    focus = full.get("focus", {})
    waiting = full.get("quarantine", {})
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
            "pending": (d.get("hwaddr") or "").lower() in waiting,
            "paused": bool((blocked or {}).get("pause")),
            "picked": _device_key(d.get("hwaddr"), main["ip"]) in full.get("pause_pick", []),
            "apps": [{"id": a, "name": L(*APPS[a][:2])} for a in full.get("apps", {}).get(_device_key(d.get("hwaddr"), main["ip"]), []) if a in APPS],
            "blocked": bool(blocked) or (d.get("hwaddr") or "").lower() in waiting, "until": (blocked or {}).get("until", 0),
            "by_schedule": bool((blocked or {}).get("schedule")),
            "first": d.get("firstSeen") or 0,
            "focus": ({"until": focus[main["ip"]]["until"], "cats": focus[main["ip"]].get("cats", [])}
                      if main["ip"] in focus else None),
            "safe": full.get("safe_search", {}).get(_device_key(d.get("hwaddr"), main["ip"]), []),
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
        raise ApiError(L("שם אתר לא תקין", "Invalid site name"))
    return d


BLOCKED_ANSWERS = {"0.0.0.0", "::"}

# category of a blocklist / rule, from words in its URL or comment (first match wins)
CATEGORY_RULES = [
    ("phishing", ("phishing", "phish"), "פישינג (התחזות לגניבת סיסמאות)", "Phishing (fake sites that steal passwords)"),
    ("scam", ("scam", "fraud"), "הונאות", "Scams & fraud"),
    ("ransomware", ("ransomware",), "כופרה", "Ransomware"),
    ("malware", ("malware", "malicious", "antimalware", "urlhaus", "threat", "tweedge"), "נוזקות ואתרים זדוניים", "Malware & malicious sites"),
    ("crypto", ("crypto", "coin", "mining", "prigent"), "כריית מטבעות בדפדפן", "Crypto-mining"),
    ("porn", ("porn", "adult", "nsfw"), "תוכן למבוגרים", "Adult content"),
    ("gambling", ("gambling", "casino", "betting"), "הימורים", "Gambling"),
    ("drugs", ("drugs",), "סמים", "Drugs"),
    ("piracy", ("piracy",), "פיראטיות", "Piracy"),
    ("smarttv", ("smarttv", "smart-tv", "smart_tv", "lg-tv", "lgtv", "/tv", "tv.txt"), "מעקב של טלוויזיות חכמות", "Smart-TV tracking"),
    ("telemetry", ("telemetry", "spy", "windows"), "איסוף נתונים (טלמטריה)", "Telemetry (data collection)"),
    ("ads", ("stevenblack", "ads", "adaway", "easylist", "adguard", "tracking", "analytics", "2o7", "adlist", "hosts"),
     "פרסומות ומעקב", "Ads & tracking"),
]


def list_name(addr):
    a = re.sub(r"^https?://", "", addr or "")
    parts = a.split("/")
    if parts[0] in ("raw.githubusercontent.com", "github.com") and len(parts) > 2:
        return f"{parts[1]}/{parts[2]}"
    if parts[0].endswith("github.io") and len(parts) > 1:
        return parts[0].split(".")[0] + "/" + parts[-1].rsplit(".", 1)[0]
    return parts[0] + ("/" + parts[-1] if len(parts) > 1 else "")


def categorize(text):
    t = (text or "").lower()
    for key, words, he, en in CATEGORY_RULES:
        if any(w in t for w in words):
            return {"key": key, "label": L(he, en)}
    return {"key": "general", "label": L("רשימת חסימה כללית", "General blocklist")}


def _live_lookup(d):
    """Ask Pi-hole for the domain the same way a device does. blocked=None means 'could not tell'."""
    try:
        r = subprocess.run(["dig", "+time=2", "+tries=1", "@127.0.0.1", d, "A"], capture_output=True, text=True, timeout=6)
        answers = re.findall(r"^[^;\s]\S*\s+\d+\s+IN\s+A\s+(\S+)", r.stdout, re.M)
        status = (re.search(r"status: (\w+)", r.stdout) or [None, ""])[1]
        # Pi-hole marks a blocked answer (EDE 15), also when it answers with the server's own address to show the block page
        if any(a in BLOCKED_ANSWERS for a in answers) or re.search(r"EDE: 15\b", r.stdout):
            return {"blocked": True, "answer": answers[0] if answers else "", "status": status}
        if answers:
            return {"blocked": False, "answer": answers[0], "status": status}
        return {"blocked": None, "answer": "", "status": status}
    except Exception:
        return {"blocked": None, "answer": "", "status": ""}


def _group_names():
    try:
        return {g["id"]: g["name"] for g in all_groups()}
    except Exception:
        return {}


def check_domain(domain):
    """Is the domain really blocked right now, for whom, in which category and why."""
    d = clean_domain(domain)
    gnames = _group_names()
    internal = lambda c: (c or "").startswith("pihole-plus") or c == BLOCK_REGEX_COMMENT
    # 1. what Pi-hole actually answers
    live = _live_lookup(d)
    try:
        blk = ftl.call("GET", "/dns/blocking")
        blocking_on = blk.get("blocking") == "enabled"
    except Exception:
        blocking_on = True
    # 2. lists and rules that contain it (with the groups they apply to)
    res = ftl.call("GET", f"/search/{q(d)}?partial=false&N=20&debug=false").get("search", {})
    all_lists = {l["id"]: l for l in ftl.call("GET", "/lists").get("lists", [])}
    lists = []
    for g in res.get("gravity", []):
        full = all_lists.get(g.get("id"), {})
        addr = g.get("address") or full.get("address")
        lists.append({"address": addr, "comment": g.get("comment") or full.get("comment") or "", "type": g.get("type"),
                      "enabled": bool(g.get("enabled", full.get("enabled"))), "id": g.get("id"),
                      "groups": [gnames.get(x, str(x)) for x in full.get("groups", [])],
                      "category": categorize((addr or "") + " " + (full.get("comment") or ""))})
    rules = []
    for r in res.get("domains", []):
        if internal(r.get("comment")):
            continue
        rules.append({"domain": r.get("domain"), "type": r.get("type"), "kind": r.get("kind"),
                      "comment": r.get("comment") or "", "enabled": r.get("enabled"),
                      "groups": [gnames.get(x, str(x)) for x in r.get("groups", [])]})
    seen = {(r["domain"], r["type"]) for r in rules}
    for typ in ("deny", "allow"):
        try:
            for r in ftl.call("GET", f"/domains/{typ}/regex").get("domains", []):
                if internal(r.get("comment")) or (r["domain"], typ) in seen or not r.get("enabled"):
                    continue
                try:
                    hit = re.search(r["domain"], d)
                except re.error:
                    hit = None
                if hit:
                    rules.append({"domain": r["domain"], "type": typ, "kind": "regex", "comment": r.get("comment") or "",
                                  "enabled": True, "groups": [gnames.get(x, str(x)) for x in r.get("groups", [])]})
        except Exception:
            pass
    # 3. what really happened to devices that asked for it recently
    blocked_for, allowed_for, cname = set(), set(), False
    try:
        dev_names = {}
        for dv in devices()["devices"]:  # names you gave devices beat bogus reverse-DNS names like "pi.hole"
            for ip_ in dv["ips"]:
                dev_names[ip_] = dv["name"] or dv["vendor"]
    except Exception:
        dev_names = {}
    try:
        rq = ftl.call("GET", "/queries?" + urllib.parse.urlencode({"domain": d, "length": 200}))
        for x in rq.get("queries", []):
            if x.get("domain") != d:
                continue
            cl = x.get("client") or {}
            if cl.get("ip") in own_ips() or cl.get("ip") in ("127.0.0.1", "::1"):
                continue
            nm = cl.get("name") if cl.get("name") not in (None, "", "pi.hole") else ""
            who = dev_names.get(cl.get("ip")) or nm or cl.get("ip") or "?"
            if cl.get("ip") and who != cl.get("ip"):
                who = f"{who} ({cl['ip']})"
            if x.get("status") in BLOCKED_STATUSES:
                blocked_for.add(who)
                cname = cname or "CNAME" in (x.get("status") or "")
            elif x.get("status") not in ("UNKNOWN", "RETRIED", "RETRIED_DNSSEC", "IN_PROGRESS"):
                allowed_for.add(who)
    except Exception:
        pass
    me = own_ips() | {"localhost", "pi.hole", "127.0.0.1", "::1", os.uname().nodename}
    blocked_for -= me
    # sent to the engine's safe-search address (or to the YouTube ad remover): Pi-hole counts it as blocked, but the site opens
    st = load_state()
    kinds = {k for v in st.get("safe_search", {}).values() for k in v}
    if any(k in kinds and re.search(p, d) for k, p, _ in SAFE_RULES) or (st.get("youtube_web") and re.search(r"^(www|m)\.youtube\.com$", d)):
        blocked_for = set()
    allowed_for -= me
    # 4. verdict from reality, not from the mere presence in a list
    deny_on = [r for r in rules if r["type"] == "deny" and r["enabled"]]
    allow_on = [r for r in rules if r["type"] == "allow" and r["enabled"]]
    lists_on = [l for l in lists if l["type"] == "block" and l["enabled"]]
    if live["blocked"] is True:
        verdict = "blocked"
    elif blocked_for and (live["blocked"] is False or not blocking_on):
        verdict = "blocked_some"
    elif live["blocked"] is None and (deny_on or lists_on) and not allow_on:
        verdict = "blocked"
    else:
        verdict = "clean" if not allow_on else "allowed"
    # 5. category + human reason
    cats, reasons_he, reasons_en = [], [], []
    for l in lists_on:
        if l["category"] not in cats:
            cats.append(l["category"])
    for r in deny_on:
        c = {"key": "custom", "label": L("חוק חסימה שהוגדר ידנית", "A block rule set by hand")}
        if r.get("comment") and r["comment"] != r["domain"]:
            c = dict(c, label=c["label"] + f" ({r['comment']})")
        if c not in cats:
            cats.append(c)
    app = _app_of(d)
    if blocked_for and app and any(app in v for v in st.get("apps", {}).values()):
        cats.append({"key": "app", "label": L(f"חסימת אפליקציה: {APPS[app][0]}", f"App block: {APPS[app][1]}")})
    if cname and not cats:
        cats.append({"key": "cname", "label": L("הפניית CNAME לדומיין חסום", "A CNAME pointing to a blocked domain")})
    if verdict == "blocked":
        if lists_on:
            names = ", ".join(sorted({list_name(l["address"]) for l in lists_on}))[:160]
            reasons_he.append(f"הוא מופיע ברשימת החסימה: {names}")
            reasons_en.append(f"it is listed in the blocklist: {names}")
        for r in deny_on:
            kind_he, kind_en = ("ביטוי רגולרי", "a regex rule") if r["kind"] == "regex" else ("חוק מדויק", "an exact rule")
            reasons_he.append(f"יש {kind_he} שחוסם אותו: {r['domain']}")
            reasons_en.append(f"{kind_en} blocks it: {r['domain']}")
        if cname and not lists_on and not deny_on:
            reasons_he.append("הכתובת מפנה (CNAME) לדומיין שחסום ברשימה")
            reasons_en.append("its CNAME points to a domain that is on a blocklist")
    elif verdict == "blocked_some":
        reasons_he.append("חסום רק לחלק מהמכשירים: " + ", ".join(sorted(blocked_for))[:150])
        reasons_en.append("blocked only for some devices: " + ", ".join(sorted(blocked_for))[:150])
    else:
        if lists or rules:
            off = [l for l in lists if not l["enabled"]]
            if allow_on:
                reasons_he.append("יש חוק היתר שגובר על החסימה")
                reasons_en.append("an allow rule overrides the block")
            elif off:
                reasons_he.append("הוא מופיע רק ברשימה כבויה")
                reasons_en.append("it is only on a disabled list")
            else:
                reasons_he.append("הוא מופיע ברשימה או חוק שחלים רק על קבוצת מכשירים מסוימת")
                reasons_en.append("it is only on a list/rule that applies to a specific device group")
        if not blocking_on:
            reasons_he.append("החסימה כבויה כרגע")
            reasons_en.append("blocking is switched off right now")
    summary = {
        "blocked": L(f"{d} חסום. קטגוריה: {', '.join(c['label'] for c in cats) or 'לא ידועה'}. הסיבה: {'; '.join(reasons_he) or 'Pi-hole מחזיר עבורו 0.0.0.0'}.",
                     f"{d} is blocked. Category: {', '.join(c['label'] for c in cats) or 'unknown'}. Reason: {'; '.join(reasons_en) or 'Pi-hole answers 0.0.0.0 for it'}."),
        "blocked_some": L(f"{d} לא חסום לכולם. {'; '.join(reasons_he)}.", f"{d} is not blocked for everyone. {'; '.join(reasons_en)}."),
        "allowed": L(f"{d} לא חסום: מותר במפורש. {'; '.join(reasons_he)}.", f"{d} is not blocked: it is explicitly allowed. {'; '.join(reasons_en)}."),
        "clean": L(f"{d} לא חסום ע\"י Pi-hole" + (f" ({'; '.join(reasons_he)})" if reasons_he else "") + ". אם הוא לא נפתח, הבעיה כנראה באתר, בחיבור או בדפדפן.",
                   f"{d} is NOT blocked by Pi-hole" + (f" ({'; '.join(reasons_en)})" if reasons_en else "") + ". If it doesn't open, the problem is likely the site, the connection or the browser."),
    }[verdict]
    return {"domain": d, "verdict": verdict, "summary": summary, "categories": cats if verdict in ("blocked", "blocked_some") else [],
            "reasons": reasons_he if lang() == "he" else reasons_en, "live_answer": live["answer"], "blocking_on": blocking_on,
            "blocked_for": sorted(blocked_for), "allowed_for": sorted(allowed_for)[:10], "lists": lists, "rules": rules}


def add_domain_rule(domain, kind):
    d = clean_domain(domain)
    groups = normal_group_ids()
    path = "/domains/allow/exact" if kind == "allow" else "/domains/deny/exact"
    comment = "Added by Pi-hole Plus"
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


# --------------------------------------------------------------------------- VirusTotal
# A free key allows 4 requests a minute, so the screen asks every 20 seconds or so whether the scan has finished.
VT_FILE = f"{CONF_DIR}/virustotal.json"
VT_API = os.environ.get("PP_VT_URL", "https://www.virustotal.com/api/v3")
VT_LOCAL = re.compile(r"(^|\.)(local|lan|home|internal|localdomain|arpa|test|localhost|ts\.net)$|^[^.]+$|^[\d.]+$|^pi\.hole$")


class VtBusy(Exception):
    pass


def _vt(path, form=None, key=None):
    key = key or read_json(VT_FILE, {}).get("key")
    req = urllib.request.Request(VT_API + path, data=urllib.parse.urlencode(form).encode() if form else None,
                                 headers={"x-apikey": key or "", "Accept": "application/json", "User-Agent": "pihole-plus"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise VtBusy()
        if e.code in (401, 403):
            raise ApiError(L("VirusTotal לא קיבל את המפתח. החלף אותו.", "VirusTotal refused the key. Replace it."))
        if e.code == 404:
            return {}
        raise ApiError(L(f"VirusTotal החזיר שגיאה ({e.code})", f"VirusTotal returned an error ({e.code})"))
    except (OSError, ValueError):
        raise ApiError(L("אין כרגע חיבור ל-VirusTotal", "VirusTotal can't be reached right now"))


def vt_status(body=None):
    return {"ready": bool(read_json(VT_FILE, {}).get("key"))}


def vt_key(body):
    if body.get("remove"):
        if os.path.exists(VT_FILE):
            os.remove(VT_FILE)
        return vt_status()
    k = str(body.get("key") or "").strip()
    if not re.match(r"^[0-9a-zA-Z]{32,128}$", k):
        raise ApiError(L("המפתח נראה לא תקין", "That key doesn't look valid"))
    try:
        _vt("/domains/example.com", key=k)
    except VtBusy:
        pass  # only a real key has a limit to reach
    write_json(VT_FILE, {"key": k}, 0o600)
    return vt_status()


def vt_scan(body):
    """Sends the site to VirusTotal. The result is read with vt_result."""
    d = clean_domain(body.get("domain"))
    if VT_LOCAL.search(d):
        raise ApiError(L("זו כתובת של הרשת הביתית, ולכן היא לא נשלחת ל-VirusTotal", "This is an address of the home network, so it is not sent to VirusTotal"))
    if not vt_status()["ready"]:
        return {"need_key": True, "domain": d}
    try:
        r = _vt("/urls", {"url": f"http://{d}/"})
    except VtBusy:
        return {"domain": d, "busy": True}
    sid = (r.get("data") or {}).get("id")
    if not sid:
        raise ApiError(L("VirusTotal לא קיבל את האתר", "VirusTotal did not accept the site"))
    return {"domain": d, "id": sid}


def _vt_count(stats, results):
    flagged = sorted(n for n, r in (results or {}).items() if r.get("category") in ("malicious", "suspicious"))
    s = {k: int((stats or {}).get(k) or 0) for k in ("malicious", "suspicious", "harmless", "undetected")}
    return s, flagged


def vt_result(body):
    d = clean_domain(body.get("domain"))
    sid = str(body.get("id") or "")
    if not re.match(r"^[0-9A-Za-z_=-]{10,200}$", sid):
        raise ApiError(L("לא זמין", "Not available"))
    try:
        a = (_vt(f"/analyses/{sid}").get("data") or {}).get("attributes") or {}
        if a.get("status") != "completed":
            return {"domain": d, "wait": True}
        dom = (_vt(f"/domains/{q(d)}").get("data") or {}).get("attributes") or {}
    except VtBusy:
        return {"domain": d, "wait": True}
    # the page that was just scanned, and what is known about the whole domain: the worse of the two counts
    s1, f1 = _vt_count(a.get("stats"), a.get("results"))
    s2, f2 = _vt_count(dom.get("last_analysis_stats"), dom.get("last_analysis_results"))
    flagged = sorted(set(f1) | set(f2))
    bad = max(s1["malicious"], s2["malicious"])
    total = max(sum(s1.values()), sum(s2.values()))
    if bad >= 3:
        verdict = "bad"
    elif flagged or bad or s1["suspicious"] or s2["suspicious"]:
        verdict = "doubt"
    else:
        verdict = "clean" if sum(s1.values()) >= 10 else "unknown"
    out = {"domain": d, "verdict": verdict, "flagged": flagged[:12], "flagged_n": max(len(flagged), bad), "total": total,
           "link": f"https://www.virustotal.com/gui/domain/{d}", "blocked": [], "why": []}
    if verdict == "clean":
        c = check_domain(d)
        if c["verdict"] in ("blocked", "blocked_some"):
            out["blocked"].append(d)
            out["why"] = [x["label"] for x in c["categories"]]
        twin = d[4:] if d.startswith("www.") else "www." + d
        if (d.startswith("www.") or site_of(d) == d) and _live_lookup(twin)["blocked"] is True:
            out["blocked"].append(twin)  # the same site with or without www
        out["blocking_on"] = c["blocking_on"]
    return out


def pause_blocking(minutes):
    minutes = max(1, min(int(minutes), 24 * 60))
    ftl.call("POST", "/dns/blocking", {"blocking": False, "timer": minutes * 60})
    return {"status": "paused", "minutes": minutes}


def resume_blocking():
    ftl.call("POST", "/dns/blocking", {"blocking": True, "timer": None})
    return {"status": "enabled"}


def bg(cmd):
    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


# --------------------------------------------------------------------------- events log
def af_log(he, en, ok=True, kind="repair"):
    """Event log shown in the bell menu and the health panel (stored in both languages)."""
    with state_lock:
        st = load_state()
        st.setdefault("fixlog", []).insert(0, {"t": int(time.time()), "ok": ok, "msg": he, "msg_en": en, "kind": kind})
        st["fixlog"] = st["fixlog"][:60]
        save_state(st)
    log("event:", en)
    notify_event(he, en, ok, kind)


def events(limit=30):
    out = []
    for e in load_state().get("fixlog", [])[:limit]:
        out.append({"t": e["t"], "ok": e.get("ok", True), "kind": e.get("kind", "repair"),
                    "msg": L(e.get("msg", ""), e.get("msg_en") or e.get("msg", ""))})
    return out


# --------------------------------------------------------------------------- diagnostics & self-repair
_af = {"checks": [], "last_run": 0, "running": False, "attempts": {}}
af_lock = threading.Lock()


def af_enabled():
    return bool(read_json(CONFIG_FILE, {}).get("autofix", True))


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
    osys.service("restart", unit)
    time.sleep(wait)
    return osys.active(unit)


def run_checks(fix=False):
    """Run every health check; when fix is True, repair what failed (safely) and re-check it."""
    checks = []

    def add(cid, level, he, en, fixable=False, fixed=None):
        checks.append({"id": cid, "level": level, "ok": level == "ok", "he": he, "en": en,
                       "fixable": fixable, "fixed": fixed})

    # 1. DNS answers
    if _dns_ok():
        add("dns", "ok", "פענוח DNS עובד", "DNS resolution works")
    elif fix and _may_attempt("dns"):
        ok = _restart("pihole-FTL", 6) and _dns_ok()
        af_log("שרת ה-DNS לא ענה והופעל מחדש" + ("" if ok else ", אבל עדיין לא עונה"),
               "The DNS server stopped answering and was restarted" + ("" if ok else ", but it still doesn't answer"), ok)
        add("dns", "ok" if ok else "bad", "ה-DNS תוקן (הופעל מחדש)" if ok else "שרת ה-DNS לא עונה",
            "DNS fixed (restarted)" if ok else "The DNS server is not answering", True, ok)
    else:
        add("dns", "bad", "שרת ה-DNS לא עונה לשאילתות", "The DNS server is not answering", True)

    # 2. blocking switched off without a timer (could be on purpose, so only offer a fix)
    try:
        b = ftl.call("GET", "/dns/blocking")
        if b.get("blocking") == "disabled" and not b.get("timer"):
            add("blocking", "warn", "החסימה כבויה ללא הגבלת זמן", "Blocking is switched off with no timer", True)
        elif b.get("blocking") == "disabled":
            m = int(b["timer"] // 60)
            add("blocking", "ok", f"החסימה מושהית זמנית ({m} דק' נותרו)", f"Blocking is paused ({m} min left)")
        else:
            add("blocking", "ok", "החסימה פעילה", "Blocking is active")
    except Exception as e:
        add("blocking", "bad", f"אין חיבור ל-API של Pi-hole ({e})", f"Can't reach the Pi-hole API ({e})")

    # 3. blocklists age
    try:
        last = ftl.call("GET", "/stats/summary").get("gravity", {}).get("last_update") or 0
        days = (time.time() - last) / 86400 if last else 999
        d = max(0, round(days))
        if days <= 8:
            add("gravity", "ok", f"רשימות החסימה עדכניות (לפני {d} ימים)", f"Blocklists are up to date ({d} days old)")
        elif fix and _may_attempt("gravity", 1):
            bg(["pihole", "-g"])
            af_log(f"רשימות החסימה היו בנות {d} ימים והעדכון שלהן התחיל", f"Blocklists were {d} days old; update started")
            add("gravity", "ok", "רשימות החסימה מתעדכנות עכשיו", "Blocklists are updating now", True, True)
        else:
            add("gravity", "warn", f"רשימות החסימה לא עודכנו {d} ימים", f"Blocklists not updated for {d} days", True)
    except Exception:
        pass

    # 4. services that should run but don't
    down_he, down_en = [], []
    for unit, he, en in detect_services():
        if unit == "pihole-plus":
            continue
        if osys.active(unit):
            continue
        if not osys.enabled(unit):
            continue
        if fix and _may_attempt("svc:" + unit):
            ok = _restart(unit)
            af_log(f"{he} נעצר והופעל מחדש" + ("" if ok else " (ללא הצלחה)"),
                   f"{en} had stopped and was restarted" + ("" if ok else " (failed)"), ok)
            if ok:
                continue
        down_he.append(he)
        down_en.append(en)
    if down_he:
        add("services", "bad", "שירותים שלא פועלים: " + ", ".join(down_he), "Services not running: " + ", ".join(down_en), True)
    else:
        add("services", "ok", "כל השירותים פעילים", "All services are running")

    # 5. failed systemd units elsewhere on the system (report only)
    try:
        failed = osys.failed_services()
        if failed:
            add("failed_units", "warn", "רכיבי מערכת שנכשלו: " + ", ".join(failed[:6]), "Failed system units: " + ", ".join(failed[:6]))
        elif failed is not None:
            add("failed_units", "ok", "אין רכיבי מערכת שנכשלו", "No failed system units")
    except Exception:
        pass

    # 6. disk space
    st = os.statvfs("/")
    free_pct = round(st.f_bavail / st.f_blocks * 100) if st.f_blocks else 100
    if free_pct >= 10:
        add("disk", "ok", f"מקום פנוי בדיסק: {free_pct}%", f"Free disk space: {free_pct}%")
    elif fix and _may_attempt("disk", 1):
        osys.clean_cache()
        st = os.statvfs("/")
        new = round(st.f_bavail / st.f_blocks * 100)
        af_log(f"הדיסק כמעט מלא: נוקו מטמון עדכונים ויומנים ישנים ({free_pct}% → {new}% פנוי)",
               f"Disk almost full: cleaned update cache and old logs ({free_pct}% → {new}% free)", new > free_pct)
        add("disk", "ok" if new >= 10 else "bad", f"מקום פנוי בדיסק: {new}%", f"Free disk space: {new}%", True, new > free_pct)
    else:
        add("disk", "bad", f"הדיסק כמעט מלא: רק {free_pct}% פנוי", f"Disk almost full: only {free_pct}% free", True)

    # 7. clock sync (DNSSEC and HTTPS need a correct clock)
    try:
        synced = osys.clock_synced()
        if synced:
            add("time", "ok", "שעון המערכת מסונכרן", "System clock is synchronized")
        elif synced is None:
            pass
        elif fix and _may_attempt("time", 1):
            osys.resync_clock()
            af_log("השעון לא היה מסונכרן; שירות הזמן הופעל מחדש", "The clock was not synchronized; time service restarted")
            add("time", "warn", "שעון המערכת לא מסונכרן (נשלחה בקשה לסנכרון)", "Clock not synchronized (re-sync requested)", True, True)
        else:
            add("time", "warn", "שעון המערכת לא מסונכרן", "System clock is not synchronized", True)
    except Exception:
        pass

    # 8. memory pressure (report only)
    mem = {}
    for line in open("/proc/meminfo"):
        k, v = line.split(":", 1)
        mem[k] = int(v.split()[0])
    avail = round(mem["MemAvailable"] / mem["MemTotal"] * 100)
    swap = round((1 - mem.get("SwapFree", 0) / mem["SwapTotal"]) * 100) if mem.get("SwapTotal") else 0
    if avail < 10:
        add("memory", "bad", f"הזיכרון כמעט מלא ({avail}% פנוי)", f"Memory almost full ({avail}% free)")
    elif swap > 90 and avail < 30:
        add("memory", "warn", f"ה-Swap כמעט מלא ({swap}%): השרת עלול להיות איטי", f"Swap almost full ({swap}%): the server may be slow")
    else:
        add("memory", "ok", f"זיכרון תקין ({avail}% פנוי)", f"Memory is fine ({avail}% free)")

    # 9. Pi-hole's own diagnosis messages
    try:
        msgs = ftl.call("GET", "/info/messages").get("messages", [])
        if msgs:
            txt = "; ".join((m.get("plain") or m.get("type") or "")[:80] for m in msgs[:2])
            add("messages", "warn", f"ל-Pi-hole יש {len(msgs)} הודעות אבחון: {txt}", f"Pi-hole has {len(msgs)} diagnosis message(s): {txt}")
        else:
            add("messages", "ok", "אין הודעות אבחון מ-Pi-hole", "No Pi-hole diagnosis messages")
    except Exception:
        pass

    # 10. reboot needed (this check never restarts by itself; the nightly update may, when it is on)
    if osys.reboot_required():
        add("reboot", "warn", "עדכונים מחכים להפעלה מחדש של השרת", "Updates are waiting for a server reboot", True)

    # 11. Pi-hole Plus itself survived updates: web files, header hook, HTTPS cert, home DNS name
    try:
        issues = plus_integrity()
        if issues and fix:
            plus_repair(issues)
            issues = plus_integrity()
            if not issues:
                af_log("Pi-hole Plus הותקן מחדש אחרי עדכון", "Pi-hole Plus re-applied after an update")
                add("plus", "ok", "Pi-hole Plus שוחזר אחרי עדכון", "Pi-hole Plus restored after an update", True, True)
        if not any(c["id"] == "plus" for c in checks):
            if issues:
                add("plus", "warn", "Pi-hole Plus צריך תיקון: " + ", ".join(i[1] for i in issues),
                    "Pi-hole Plus needs a repair: " + ", ".join(i[2] for i in issues), True)
            else:
                add("plus", "ok", "Pi-hole Plus מותקן ושלם (שורד עדכונים)", "Pi-hole Plus is installed and intact (survives updates)")
    except Exception as e:
        log("integrity check:", e)

    _af.update(checks=checks, last_run=int(time.time()))
    return checks


def plus_integrity():
    """What a Pi-hole or system update could have undone. Returns [(id, he, en)]."""
    issues = []
    web = "/var/www/html/admin"
    try:
        hdr = open(f"{web}/scripts/lua/header.lp", encoding="utf-8", errors="replace").read()
    except Exception:
        hdr = ""
    if "PIHOLE-PLUS START" not in hdr or not os.path.exists(f"{web}/plus/plus.js") or not os.path.exists(f"{web}/plus/wa_hook.lp"):
        issues.append(("web", "קבצי הממשק", "interface files"))
    dom = read_json(CONFIG_FILE, {}).get("https_domain", "")
    if dom:
        try:
            cert = open(f"{CONF_DIR}/ts.crt").read().strip()
            first = cert.split("-----END CERTIFICATE-----")[0]
            if first and first not in open("/etc/pihole/tls.pem").read():
                issues.append(("tls", "תעודת HTTPS", "HTTPS certificate"))
        except Exception:
            pass
        hosts = dns_hosts()
        if hosts is not None and not any(dom in h.split()[1:] for h in hosts):
            issues.append(("dns", "כתובת הבית לטביעת אצבע", "home name for fingerprint login"))
        if not csp_has(dom):
            issues.append(("csp", "מעבר אוטומטי לטביעת אצבע", "automatic jump to fingerprint login"))
    return issues


def plus_repair(issues):
    ids = {i[0] for i in issues}
    if "web" in ids:
        subprocess.run([APPLY], capture_output=True, timeout=60)
    dom = read_json(CONFIG_FILE, {}).get("https_domain", "")
    if "dns" in ids and dom:
        ensure_lan_dns(dom)
    if "csp" in ids and dom and ensure_csp(dom) and "tls" not in ids:
        threading.Timer(2, osys.service, ("restart", "pihole-FTL")).start()
    if "tls" in ids and dom:
        try:
            subprocess.run(["cp", "-a", "/etc/pihole/tls.pem", f"{CONF_DIR}/tls.pem.replaced"])
            pem = open(f"{CONF_DIR}/ts.key").read() + open(f"{CONF_DIR}/ts.crt").read()
            with open("/etc/pihole/tls.pem", "w") as f:
                f.write(pem)
            subprocess.run(["chown", "pihole:pihole", "/etc/pihole/tls.pem"])
            os.chmod("/etc/pihole/tls.pem", 0o600)
            subprocess.run(["pihole-FTL", "--config", "webserver.domain", dom], capture_output=True)
            threading.Timer(2, osys.service, ("restart", "pihole-FTL")).start()
        except Exception as e:
            log("tls repair:", e)


def post_update_verify():
    """Runs right after an update: re-apply the interface, then repair anything the update undid."""
    subprocess.run([APPLY], capture_output=True, timeout=60)
    time.sleep(3)
    checks = autofix_run(fix=True)["checks"]
    bad = [c for c in checks if not c["ok"]]
    if bad:
        af_log("אחרי העדכון: " + ", ".join(c["he"] for c in bad), "After the update: " + ", ".join(c["en"] for c in bad), ok=False, kind="update")
    else:
        af_log("העדכון הסתיים, כל התכונות נבדקו ועובדות", "Update finished, every feature checked and working", kind="update")
    return checks


# --------------------------------------------------------------------------- backups
BACKUP_KEEP = 14


def backups():
    out = []
    try:
        for n in sorted(os.listdir(BACKUP_DIR), reverse=True):
            if n.endswith(".tar.gz"):
                st = os.stat(os.path.join(BACKUP_DIR, n))
                out.append({"name": n, "size": st.st_size, "time": int(st.st_mtime),
                            "reason": n[:-7].split("_", 1)[1] if "_" in n else ""})
    except FileNotFoundError:
        pass
    return {"backups": out, "dir": BACKUP_DIR, "auto": read_json(CONFIG_FILE, {}).get("auto_backup", True)}


def backup_now(reason="manual"):
    """Pi-hole Teleporter archive (lists, groups, clients, settings) + all Pi-hole Plus settings and passkeys."""
    import shutil
    import tarfile
    import tempfile
    reason = re.sub(r"[^a-z-]", "", str(reason or "manual"))[:20] or "manual"
    os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
    name = datetime.now().strftime("%Y%m%d-%H%M%S") + "_" + reason + ".tar.gz"
    tmp = tempfile.mkdtemp(prefix="pp-bak-")
    try:
        subprocess.run(["pihole-FTL", "--teleporter"], cwd=tmp, capture_output=True, timeout=120)
        with tarfile.open(os.path.join(BACKUP_DIR, name), "w:gz") as t:
            for f in os.listdir(tmp):
                if f.endswith(".zip"):
                    t.add(os.path.join(tmp, f), arcname="pihole-teleporter.zip")
            t.add(CONF_DIR, arcname="pihole-plus", filter=lambda ti: None if ti.name.endswith(("/token", "/ca/certs")) or ti.name in ("pihole-plus/backups", "pihole-plus/data") else ti)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    os.chmod(os.path.join(BACKUP_DIR, name), 0o600)
    keep = max(1, int(read_json(CONFIG_FILE, {}).get("backup_keep") or BACKUP_KEEP))  # config.json "backup_keep"
    for old in backups()["backups"][keep:]:
        try:
            os.remove(os.path.join(BACKUP_DIR, old["name"]))
        except Exception:
            pass
    if reason == "manual":
        af_log("נוצר גיבוי: " + name, "Backup created: " + name, kind="backup")
    return {"ok": True, "name": name}


def backup_restore(body):
    """Restores Pi-hole Plus settings (and, if asked, Pi-hole's Teleporter archive) from a backup."""
    import shutil
    import tarfile
    import tempfile
    name = os.path.basename(str(body.get("name") or ""))
    path = os.path.join(BACKUP_DIR, name)
    if not name.endswith(".tar.gz") or not os.path.isfile(path):
        raise ApiError(L("הגיבוי לא נמצא", "Backup not found"))
    backup_now("pre-restore")
    tmp = tempfile.mkdtemp(prefix="pp-rst-")
    try:
        with tarfile.open(path) as t:
            for m in t.getmembers():
                if m.name.startswith("/") or ".." in m.name.split("/") or not (m.isfile() or m.isdir()):
                    continue
                t.extract(m, tmp)
        src = os.path.join(tmp, "pihole-plus")
        if os.path.isdir(src):
            for f in os.listdir(src):
                if f != "token" and os.path.isfile(os.path.join(src, f)):
                    if f == "blockpage.json" and not certs_on():
                        continue  # describes ports that were set up by turning the component on; do that from its screen
                    shutil.copy2(os.path.join(src, f), os.path.join(CONF_DIR, f))
            # the home certificate, so devices that trust it keep working on a reinstalled server
            if os.path.isfile(os.path.join(src, "ca", "ca-key.pem")) and not os.path.exists(f"{BP_CA}/ca-key.pem"):
                shutil.copytree(os.path.join(src, "ca"), BP_CA, dirs_exist_ok=True)
                os.chmod(BP_CA, 0o700)
        tp = os.path.join(tmp, "pihole-teleporter.zip")
        if body.get("pihole") and os.path.isfile(tp):
            subprocess.run(["pihole-FTL", "--teleporter", tp], capture_output=True, timeout=180)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    af_log("שוחזר מגיבוי: " + name, "Restored from backup: " + name, kind="backup")
    threading.Timer(1, lambda: os._exit(0)).start()  # the service manager restarts the service with the restored settings
    return {"ok": True}


def backup_set(body):
    c = read_json(CONFIG_FILE, {})
    c["auto_backup"] = bool(body.get("auto"))
    write_json(CONFIG_FILE, c)
    return backups()


def backup_loop():
    time.sleep(300)
    while True:
        try:
            b = backups()
            last = b["backups"][0]["time"] if b["backups"] else 0
            if b["auto"] and time.time() - last > 24 * 3600:
                backup_now("daily")
        except Exception as e:
            log("backup loop:", e)
        time.sleep(3600)


def autofix_state():
    return {"enabled": af_enabled(), "last_run": _af["last_run"], "running": _af["running"],
            "checks": [dict(c, label=L(c["he"], c["en"])) for c in _af["checks"]], "log": events(15)}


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
        af_log("החסימה הופעלה מחדש", "Blocking was turned back on")
    elif cid == "reboot":
        return power("reboot")
    else:
        for k in (cid, "svc:" + cid, "gravity"):
            _af["attempts"].pop(k, None)
    return autofix_run(fix=True)


def autofix_set(body):
    c = read_json(CONFIG_FILE, {})
    c["autofix"] = bool(body.get("enabled"))
    write_json(CONFIG_FILE, c)
    return autofix_state()


def autofix_loop():
    time.sleep(90)
    while True:
        try:
            autofix_run(fix=af_enabled())
        except Exception as e:
            log("autofix loop error:", e)
        time.sleep(600)


# --------------------------------------------------------------------------- power
def power(what):
    if what not in ("reboot", "shutdown"):
        raise ApiError(L("פעולה לא מוכרת", "Unknown action"))
    if osys.CONTAINER:
        raise ApiError(L("Pi-hole רץ ב-Docker. הפעל מחדש או כבה את המחשב המארח עצמו.", "Pi-hole runs in Docker. Restart or shut down the host machine itself."))
    if maint()["busy"]:
        raise ApiError(L("עדכון מערכת רץ עכשיו. חכה שיסתיים ואז נסה שוב, כדי לא לשבור חבילות.",
                         "A system update is running. Wait for it to finish, then try again, so no packages break."))
    if what == "reboot":
        af_log("השרת מופעל מחדש לבקשת המשתמש", "Server reboot requested by the user", kind="power")
    else:
        af_log("השרת כובה לבקשת המשתמש", "Server shutdown requested by the user", kind="power")
    threading.Timer(3, osys.power, (what,)).start()
    return {"status": "rebooting" if what == "reboot" else "shutting_down"}


# --------------------------------------------------------------------------- bedtime schedules
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def _mins(hhmm):
    h, m = hhmm.split(":")
    return int(h) * 60 + int(m)


def schedule_active(s, now=None):
    """True while the schedule window is on. Windows may cross midnight (e.g. 21:30-07:00)."""
    now = now or datetime.now()
    cur = now.hour * 60 + now.minute
    start, end = _mins(s["start"]), _mins(s["end"])
    today, yesterday = now.weekday(), (now.weekday() - 1) % 7
    days = s.get("days") or list(range(7))
    if start < end:
        return today in days and start <= cur < end
    return (today in days and cur >= start) or (yesterday in days and cur < end)


def schedules():
    st = load_state()
    out = []
    for s in st.get("schedules", []):
        out.append(dict(s, active=bool(s.get("enabled", True)) and schedule_active(s)))
    return {"schedules": out}


def schedule_set(body):
    ip = (body.get("ip") or "").strip()
    if not IP_RE.match(ip):
        raise ApiError(L("כתובת IP לא תקינה", "Invalid IP address"))
    start, end = str(body.get("start", "")), str(body.get("end", ""))
    if not TIME_RE.match(start) or not TIME_RE.match(end) or start == end:
        raise ApiError(L("שעות לא תקינות", "Invalid times"))
    days = sorted({int(d) for d in body.get("days", list(range(7))) if 0 <= int(d) <= 6}) or list(range(7))
    with state_lock:
        st = load_state()
        lst = st.setdefault("schedules", [])
        sid = body.get("id") or f"s{int(time.time() * 1000)}"
        item = {"id": sid, "ip": ip, "name": (body.get("name") or "")[:40], "start": start, "end": end,
                "days": days, "enabled": bool(body.get("enabled", True))}
        lst[:] = [x for x in lst if x["id"] != sid] + [item]
        save_state(st)
    schedule_tick()
    return schedules()


def schedule_delete(body):
    sid = body.get("id")
    with state_lock:
        st = load_state()
        st["schedules"] = [x for x in st.get("schedules", []) if x["id"] != sid]
        save_state(st)
    for ip, info in list(load_state().get("blocked", {}).items()):
        if info.get("schedule") == sid:
            unblock_device(ip)
    return schedules()


def schedule_extra(body):
    """A little longer tonight: the device is back for some minutes, and then bedtime goes on."""
    ip, minutes = str(body.get("ip") or ""), max(5, min(int(body.get("minutes") or 30), 180))
    with state_lock:
        st = load_state()
        sid = st.get("blocked", {}).get(ip, {}).get("schedule")
        s = next((s for s in st.get("schedules", []) if sid and s["id"] == sid), None)
        if not s:
            raise ApiError(L("המכשיר לא מנותק עכשיו בגלל זמן שינה", "This device isn't cut off by bedtime right now"))
        s["skip_until"] = int(time.time() + minutes * 60)
        save_state(st)
    unblock_device(ip, by_schedule=True)
    who = s.get("name") or ip
    af_log(f"{who} קיבל עוד {minutes} דקות לפני זמן השינה", f"{who} got {minutes} more minutes before bedtime", kind="schedule")
    return {"status": "ok", "until": s["skip_until"]}


def schedule_tick():
    st = load_state()
    blocked = st.get("blocked", {})
    now = time.time()
    for s in st.get("schedules", []):
        on = s.get("enabled", True) and schedule_active(s) and s.get("skip_until", 0) < now
        info = blocked.get(s["ip"])
        if on and not info:
            block_device(s["ip"], 0, s.get("name") or "", schedule=s["id"])
            af_log(f"זמן שינה: האינטרנט של {s.get('name') or s['ip']} נותק ({s['start']}–{s['end']})",
                   f"Bedtime: internet cut for {s.get('name') or s['ip']} ({s['start']}–{s['end']})", kind="schedule")
        elif not on and info and info.get("schedule") == s["id"]:
            unblock_device(s["ip"], by_schedule=True)
            af_log(f"זמן שינה הסתיים: {s.get('name') or s['ip']} חזר לאינטרנט",
                   f"Bedtime over: {s.get('name') or s['ip']} is back online", kind="schedule")


def schedule_loop():
    time.sleep(20)
    while True:
        try:
            schedule_tick()
        except Exception as e:
            log("schedule loop error:", e)
        time.sleep(30)


# --------------------------------------------------------------------------- internet monitor
_net = {"samples": [], "down_since": 0}


def _ping(host):
    try:
        r = subprocess.run(["ping", "-c", "1", "-W", "2", host], capture_output=True, text=True, timeout=5)
        m = re.search(r"time=([\d.]+)\s*ms", r.stdout)
        return round(float(m.group(1)), 1) if m else None
    except Exception:
        return None


def _dns_time(name):
    """Resolution time through Pi-hole (ms), or None."""
    try:
        r = subprocess.run(["dig", "+time=2", "+tries=1", "@127.0.0.1", name], capture_output=True, text=True, timeout=6)
        m = re.search(r"Query time:\s*(\d+)", r.stdout)
        return int(m.group(1)) if m and "status: NOERROR" in r.stdout else None
    except Exception:
        return None


def net_sample():
    pings = [p for p in (_ping("1.1.1.1"), _ping("8.8.8.8")) if p is not None]
    # a random sub-name forces a real upstream lookup instead of a cached answer
    dns = _dns_time(f"pp{int(time.time()) % 100000}.example.com") or _dns_time("example.org")
    s = {"t": int(time.time()), "ping": min(pings) if pings else None, "dns": dns, "up": bool(pings) or dns is not None}
    _net["samples"] = (_net["samples"] + [s])[-90:]
    if not s["up"] and not _net["down_since"]:
        _net["down_since"] = s["t"]
        af_log("האינטרנט נפל", "The internet connection is down", ok=False, kind="internet")
    elif s["up"] and _net["down_since"]:
        mins = max(1, round((s["t"] - _net["down_since"]) / 60))
        _net["down_since"] = 0
        af_log(f"האינטרנט חזר אחרי כ-{mins} דקות", f"The internet is back after about {mins} min", kind="internet")
    return s


def net_status():
    if not _net["samples"]:
        net_sample()
    last = _net["samples"][-1]
    ok = [x for x in _net["samples"] if x["up"]]
    up_pct = round(len(ok) / len(_net["samples"]) * 100) if _net["samples"] else 100
    return {"now": last, "samples": _net["samples"][-60:], "uptime_pct": up_pct, "down_since": _net["down_since"],
            "avg_ping": round(sum(x["ping"] for x in ok if x["ping"]) / max(1, len([x for x in ok if x["ping"]])), 1) if ok else None}


# --------------------------------------------------------------------------- new devices on the network
def watch_new_devices():
    try:
        data = ftl.call("GET", "/network/devices?max_devices=200&max_addresses=2").get("devices", [])
    except Exception:
        return
    macs = {}
    for d in data:
        mac = (d.get("hwaddr") or "").lower()
        if not mac or mac.startswith("ip-") or mac == "00:00:00:00:00:00":
            continue
        ip = next((a["ip"] for a in d.get("ips", []) if a.get("ip") and "." in a["ip"]), "")
        macs[mac] = (d.get("macVendor") or "", ip)
    with state_lock:
        st = load_state()
        known = set(st.get("known_macs", []))
        first = not known
        new = [m for m in macs if m not in known]
        st["known_macs"] = sorted(known | set(macs))
        save_state(st)
    if first:
        return  # first run: remember what is there now, no alerts
    held = quarantine_add({m: macs[m] for m in new}) if new and quarantine_on() else set()
    for m in new[:5]:
        vendor, ip = macs[m]
        if m in held:
            af_log(f"מכשיר חדש ממתין לאישור שלך: {vendor or 'לא מזוהה'} ({ip or m}). האינטרנט בו חסום. לאישור: \"מכשירים בבית\"",
                   f"A new device waits for your approval: {vendor or 'unknown'} ({ip or m}). Its internet is blocked. To approve it: Home devices", kind="device")
            continue
        af_log(f"מכשיר חדש הצטרף לרשת: {vendor or 'לא מזוהה'} ({ip or m})",
               f"New device joined the network: {vendor or 'unknown'} ({ip or m})", kind="device")


# "Approve new devices" (off by default): a device never seen before gets no internet until someone lets it in. It is held by its
# MAC address, so a new IP address doesn't free it. Like every cut-off here it works through DNS.
def quarantine_on():
    return bool(read_json(CONFIG_FILE, {}).get("approve_devices"))


def quarantine_add(found):
    """Holds these new devices ({mac: (vendor, ip)}). Returns the MACs that are held."""
    mine, held = own_ips(), set()
    gid = ensure_block_group()
    with state_lock:
        have = {c["client"].lower() for c in ftl.call("GET", "/clients").get("clients", [])}
        st = load_state()
        for mac, (vendor, ip) in found.items():
            if ip in mine or mac in have or (ip and ip in have):  # the server itself, or a device someone already set up in Pi-hole
                continue
            ftl.call("POST", "/clients", {"client": mac, "groups": [gid], "comment": "Pi-hole Plus: new device, waiting for approval"})
            st.setdefault("quarantine", {})[mac] = {"t": int(time.time()), "vendor": vendor}
            held.add(mac)
            save_state(st)
    return held


def device_approve(body):
    """Lets a waiting device in."""
    mac = str(body.get("mac") or "").lower()
    with state_lock:
        st = load_state()
        if mac not in st.get("quarantine", {}):
            raise ApiError(L("המכשיר לא ממתין לאישור", "This device isn't waiting for approval"))
        if find_client(mac):
            ftl.call("DELETE", "/clients/" + q(mac))
        info = st["quarantine"].pop(mac)
        save_state(st)
    who = load_state().get("names", {}).get(mac) or info.get("vendor") or mac
    af_log(f"המכשיר אושר: {who}", f"Device approved: {who}", kind="action")
    return {"status": "ok"}


def quarantine_set(body):
    on = bool(body.get("on"))
    c = read_json(CONFIG_FILE, {})
    if on and not c.get("approve_devices"):
        watch_new_devices()  # whatever is here now is known and stays connected
    c["approve_devices"] = on
    write_json(CONFIG_FILE, c)
    if not on:
        for mac in list(load_state().get("quarantine", {})):
            device_approve({"mac": mac})
    return security_state()


# --------------------------------------------------------------------------- who uses the interface
_seen_login = {}


def _browser(ua):
    name = next((n for k, n in (("Edg", "Edge"), ("OPR/", "Opera"), ("SamsungBrowser", "Samsung Internet"), ("Firefox", "Firefox"), ("FxiOS", "Firefox"),
                                ("CriOS", "Chrome"), ("Chrome", "Chrome"), ("Safari", "Safari")) if k in ua), "")
    system = next((n for k, n in (("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"), ("Windows", "Windows"), ("Macintosh", "Mac"), ("CrOS", "ChromeOS"), ("Linux", "Linux")) if k in ua), "")
    return ", ".join(x for x in (name, system) if x) or "?"


def login_seen(ip, ua):
    """Called for requests of a logged-in browser: a device and browser that never used the interface before is reported once."""
    ip = ip.replace("::ffff:", "")
    k = (ip, ua)
    if not ip or time.time() - _seen_login.get(k, 0) < 600:
        return
    if len(_seen_login) > 500:
        _seen_login.clear()
    _seen_login[k] = time.time()
    if ip in ("127.0.0.1", "::1"):
        return
    mac = next((m for a, m in neigh_macs() if a.lower() == ip.lower()), "")
    browser, now = _browser(ua), int(time.time())
    key = f"{mac or ip} {browser}"
    with state_lock:
        st = load_state()
        seen = st.setdefault("logins", {})
        new, first = key not in seen, not seen
        name = st.get("names", {}).get(mac, "")
        seen[key] = dict(seen.get(key) or {"first": now}, ip=ip, mac=mac, browser=browser, last=now)
        for old in sorted(seen, key=lambda x: seen[x]["last"])[:-60]:
            del seen[old]
        save_state(st)
    if new and not first:
        who = f"{name} ({ip})" if name else ip
        af_log(f"כניסה לממשק ממכשיר או דפדפן חדש: {who}, {browser}. אם זה לא אתה: הגדרות, אבטחה, \"נתק את כל האחרים\", והחלף סיסמה",
               f"The interface was opened from a new device or browser: {who}, {browser}. If it wasn't you: Settings, Security, \"Log out all others\", and change the password", kind="login")


def security_state(body=None):
    st = load_state()
    names = st.get("names", {})
    return {"approve_devices": quarantine_on(), "waiting": len(st.get("quarantine", {})),
            "logins": sorted((dict(v, name=names.get(v.get("mac") or "", "")) for v in st.get("logins", {}).values()), key=lambda v: -v["last"])[:20]}


def netmon_loop():
    time.sleep(15)
    n = 0
    while True:
        try:
            net_sample()
            if n % 5 == 0 or quarantine_on():
                watch_new_devices()
        except Exception as e:
            log("netmon error:", e)
        n += 1
        time.sleep(60)


# --------------------------------------------------------------------------- security score
def has_password():
    """Without a password Pi-hole gives a session to anyone who asks."""
    try:
        return not ftl._raw("GET", "/auth", auth=False).get("session", {}).get("valid")
    except urllib.error.HTTPError as e:
        return e.code == 401
    except Exception:
        return True


def open_ports():
    """Ports that ufw opens to any address, or None when ufw isn't in use. mDNS and rules of one network card don't count."""
    if not shutil.which("ufw"):
        return None
    out = subprocess.run(["ufw", "status"], capture_output=True, text=True, env=dict(os.environ, LC_ALL="C")).stdout
    if "Status: active" not in out:
        return None
    ports = re.findall(r"^(\d[\d:,]*)(?:/(?:tcp|udp))?(?: \(v6\))?\s+ALLOW(?: IN)?\s+Anywhere", out, re.M)
    return sorted({p for p in ports if p != "5353"}, key=lambda p: int(re.match(r"\d+", p)[0]))


def security_score():
    items = []

    def add(pts, got, he, en, tip_he="", tip_en=""):
        items.append({"pts": pts, "got": pts if got else 0, "ok": bool(got), "label": L(he, en),
                      "tip": "" if got else L(tip_he, tip_en)})

    try:
        bj = ftl.call("GET", "/dns/blocking")
        b, timer = bj.get("blocking"), bj.get("timer")
    except Exception:
        b, timer = None, None
    if b != "enabled" and timer:
        m = max(1, round(timer / 60))
        add(20, False, "החסימה פעילה", "Blocking is on", f"החסימה מושהית, תחזור לבד בעוד {m} דק'", f"Blocking is paused and comes back in {m} min")
    else:
        add(20, b == "enabled", "החסימה פעילה", "Blocking is on", "הפעל את החסימה", "Turn blocking on")
    try:
        g = ftl.call("GET", "/stats/summary").get("gravity", {})
        fresh = g.get("last_update") and time.time() - g["last_update"] < 8 * 86400
        lists = (g.get("domains_being_blocked") or 0) > 50000
    except Exception:
        fresh = lists = False
    add(10, fresh, "רשימות החסימה עדכניות", "Blocklists are fresh", "עדכן את רשימות החסימה", "Update the blocklists")
    add(10, lists, "יש רשימות חסימה מספיקות", "Enough blocklists are subscribed", "הוסף רשימת חסימה מרכזית כמו StevenBlack", "Add a main list such as StevenBlack")
    try:
        dnssec = ftl.call("GET", "/config/dns/dnssec").get("config", {}).get("dns", {}).get("dnssec")
    except Exception:
        dnssec = None
    add(10, dnssec is True, "DNSSEC פעיל (הגנה מזיוף תשובות)", "DNSSEC is on (protects against forged answers)",
        "הפעל DNSSEC בהגדרות DNS", "Enable DNSSEC in DNS settings")
    upd = _updates_cache.get("count")
    if osys.PKG:
        add(15, upd == 0, "המערכת מעודכנת", "The system is up to date",
            f"התקן {upd} עדכונים ממתינים", f"Install the {upd} pending updates")
    add(5, not osys.reboot_required(), "אין הפעלה מחדש ממתינה", "No reboot pending",
        "הפעל מחדש כדי להשלים עדכונים", "Reboot to finish updates")
    if not osys.CONTAINER:  # the host takes care of these
        f2b = osys.active("fail2ban")
        add(10, f2b, "Fail2Ban מגן מניסיונות פריצה", "Fail2Ban guards against break-in attempts",
            "התקן והפעל Fail2Ban", "Install and enable Fail2Ban")
        try:
            cfg = open("/etc/ssh/sshd_config").read()
            cfg += "".join(open(os.path.join("/etc/ssh/sshd_config.d", f)).read()
                           for f in os.listdir("/etc/ssh/sshd_config.d") if f.endswith(".conf"))
            root_ok = bool(re.search(r"(?mi)^\s*PermitRootLogin\s+(no|prohibit-password)", cfg)) or not re.search(r"(?mi)^\s*PermitRootLogin\s+yes", cfg)
        except Exception:
            root_ok = True
        add(10, root_ok, "התחברות root עם סיסמה חסומה ב-SSH", "SSH root password login is blocked",
            "הגדר PermitRootLogin no ב-SSH", "Set PermitRootLogin no for SSH")
        fw = subprocess.run(["sh", "-c", "ufw status 2>/dev/null | grep -q 'Status: active' || firewall-cmd --state >/dev/null 2>&1 || nft list ruleset 2>/dev/null | grep -q 'hook input'"]).returncode == 0
        add(5, fw, "חומת אש פעילה בשרת", "A firewall is active on the server", "הפעל חומת אש (ufw)", "Turn on a firewall (ufw)")
        r = subprocess.run(["sshd", "-T"], capture_output=True, text=True) if shutil.which("sshd") else None
        if r and "passwordauthentication" in r.stdout and (osys.active("ssh") or osys.active("sshd")):
            add(5, "passwordauthentication no" in r.stdout, "כניסה ב-SSH רק עם מפתח", "SSH login by key only",
                "הגדר כניסה עם מפתח ואז PasswordAuthentication no", "Set up a key, then PasswordAuthentication no")
        wide = open_ports()
        if wide is not None:
            add(5, not wide, "אין פורטים פתוחים לכל העולם", "No ports are open to the whole world",
                f"חומת האש פותחת לכולם, לא רק לבית: {', '.join(wide)}. סגור ב-ufw את מה שלא צריך מבחוץ", f"The firewall opens these to everyone, not only the home: {', '.join(wide)}. Close in ufw whatever isn't needed from outside")
    add(15, has_password(), "יש סיסמה לממשק", "The interface has a password",
        "כל מי שברשת יכול לשנות הכול. הגדר סיסמה: sudo pihole setpassword", "Anyone on the network can change everything. Set one: sudo pihole setpassword")
    ho = _dns_handout.get("result")
    if ho:
        add(10, ho["ok"], "הראוטר נותן למכשירים רק את Pi-hole כשרת DNS",
            "The router gives devices only Pi-hole as their DNS",
            "הראוטר נותן גם " + ", ".join(ho["others"][:3]) + ", אז מכשירים עוקפים את החסימה לפעמים",
            "The router also hands out " + ", ".join(ho["others"][:3]) + ", so devices sometimes skip blocking")
    diag_bad = [c for c in _af["checks"] if c["level"] == "bad"]
    add(5, not diag_bad, "אין תקלות פתוחות באבחון", "No open problems in diagnostics", "פתח את בריאות השרת ותקן", "Open Server health and fix")
    score = sum(i["got"] for i in items)
    total = sum(i["pts"] for i in items)
    return {"score": round(score / total * 100), "items": items}


# --------------------------------------------------------------------------- phone notifications (ntfy)
NOTIFY_KINDS = {
    "device": ("מכשיר חדש ברשת", "New device on the network", "new"),
    "internet": ("אינטרנט", "Internet", "globe_with_meridians"),
    "repair": ("תיקון אוטומטי", "Self-repair", "wrench"),
    "update": ("עדכונים", "Updates", "package"),
    "power": ("שרת", "Server", "zap"),
    "schedule": ("זמן שינה", "Bedtime", "crescent_moon"),
    "login": ("כניסה לממשק ממכשיר חדש", "Interface opened from a new device", "key"),
    "daily": ("סיכום יומי", "Daily summary", "bar_chart"),
    "request": ("בקשות לפתיחת אתר", "Requests to open a site", "raising_hand"),
}
NOTIFY_DEFAULT = ["device", "internet", "repair", "update", "power", "request", "login"]


def notify_cfg():
    c = read_json(CONFIG_FILE, {}).get("notify") or {}
    if c.get("kinds") and not c.get("knows_login"):  # chosen before this kind existed
        c["kinds"] = c["kinds"] + ["login"]
    return {"enabled": bool(c.get("enabled")), "server": c.get("server") or "https://ntfy.sh",
            "topic": c.get("topic") or "", "kinds": c.get("kinds") or NOTIFY_DEFAULT,
            "lang": c.get("lang") or "he", "daily_at": c.get("daily_at") or "21:00"}


def notify_get():
    c = notify_cfg()
    c["url"] = f"{c['server'].rstrip('/')}/{c['topic']}" if c["topic"] else ""
    c["all_kinds"] = [{"id": k, "label": L(v[0], v[1])} for k, v in NOTIFY_KINDS.items()]
    return c


def notify_set(body):
    import secrets
    full = read_json(CONFIG_FILE, {})
    c = full.get("notify") or {}
    if "enabled" in body:
        c["enabled"] = bool(body["enabled"])
    if body.get("new_topic") or not c.get("topic"):
        c["topic"] = "pihole-plus-" + secrets.token_hex(8)  # hard to guess: anyone with the name could read it
    if isinstance(body.get("kinds"), list):
        c["kinds"] = [k for k in body["kinds"] if k in NOTIFY_KINDS]
        c["knows_login"] = True
    if body.get("lang") in ("he", "en"):
        c["lang"] = body["lang"]
    if body.get("server"):
        srv = str(body["server"]).strip().rstrip("/")
        if not re.match(r"^https://[a-zA-Z0-9.-]+(:\d+)?(/[\w.-]*)*$", srv):
            raise ApiError(L("כתובת שרת לא תקינה (צריך https://)", "Invalid server address (needs https://)"))
        c["server"] = srv
    if body.get("daily_at") and TIME_RE.match(str(body["daily_at"])):
        c["daily_at"] = body["daily_at"]
    full["notify"] = c
    write_json(CONFIG_FILE, full)
    return notify_get()


def push(title, msg, tags="", priority=3, force=False):
    c = notify_cfg()
    if not c["topic"] or not (c["enabled"] or force):
        return False
    req = urllib.request.Request(f"{c['server'].rstrip('/')}/{c['topic']}", data=msg.encode("utf-8"), method="POST",
                                 headers={"Title": _hdr(title),
                                          "Tags": tags, "Priority": str(priority), "User-Agent": "pihole-plus"})
    try:
        urllib.request.urlopen(req, timeout=15).read()
        return True
    except Exception as e:
        log("notify failed:", e)
        return False


def _hdr(text):
    """HTTP headers are latin-1; ntfy accepts RFC 2047 encoded words for anything else."""
    import base64
    try:
        text.encode("latin-1")
        return text
    except UnicodeEncodeError:
        return "=?UTF-8?B?" + base64.b64encode(text.encode("utf-8")).decode() + "?="


def notify_event(he, en, ok, kind):
    c = notify_cfg()
    if not c["enabled"] or kind not in c["kinds"]:
        return
    t = NOTIFY_KINDS.get(kind, ("Pi-hole Plus", "Pi-hole Plus", ""))
    title = ("⚠️ " if not ok else "") + (t[0] if c["lang"] == "he" else t[1])
    threading.Thread(target=push, args=(title, he if c["lang"] == "he" else en, t[2], 4 if not ok else 3), daemon=True).start()


def notify_test(body=None):
    c = notify_cfg()
    if not c["topic"]:
        notify_set({})
    he = c["lang"] == "he"
    ok = push("Pi-hole Plus", "זו הודעת בדיקה. אם היא הגיעה, ההתראות עובדות ✓" if he else "Test message. If you can read this, notifications work ✓",
              "white_check_mark", 3, force=True)
    if not ok:
        raise ApiError(L("השליחה נכשלה. בדוק שלשרת יש אינטרנט.", "Sending failed. Check that the server has internet access."))
    return {"ok": True}


def daily_summary_text(lang):
    he = lang == "he"
    try:
        s = ftl.call("GET", "/stats/summary")
        tot, blk = s["queries"]["total"], s["queries"]["blocked"]
        pct = s["queries"]["percent_blocked"]
        top = ftl.call("GET", "/stats/top_domains?blocked=true&count=3").get("domains", [])
    except Exception:
        return None
    today = datetime.now().date()
    new_dev = [e for e in load_state().get("fixlog", []) if e.get("kind") == "device"
               and datetime.fromtimestamp(e["t"]).date() == today]
    lines = [f"{tot:,} בקשות היום, {blk:,} נחסמו ({pct:.1f}%)" if he else f"{tot:,} requests today, {blk:,} blocked ({pct:.1f}%)"]
    if top:
        lines.append(("הכי נחסם: " if he else "Most blocked: ") + ", ".join(t["domain"] for t in top))
    if new_dev:
        lines.append((f"{len(new_dev)} מכשירים חדשים הצטרפו" if he else f"{len(new_dev)} new devices joined"))
    sec = security_score()
    lines.append((f"ציון אבטחה: {sec['score']}" if he else f"Security score: {sec['score']}"))
    return "\n".join(lines)


def notify_loop():
    sent_day = None
    while True:
        time.sleep(30)
        try:
            c = notify_cfg()
            if not (c["enabled"] and "daily" in c["kinds"]):
                continue
            now = datetime.now()
            if now.strftime("%H:%M") >= c["daily_at"] and sent_day != now.date():
                txt = daily_summary_text(c["lang"])
                if txt and push("סיכום יומי" if c["lang"] == "he" else "Daily summary", txt, "bar_chart", 2):
                    sent_day = now.date()
                elif not txt:
                    sent_day = now.date()
        except Exception as e:
            log("notify loop:", e)


# --------------------------------------------------------------------------- temporary allow
def temp_allow(domain, minutes):
    """Opens a blocked site for a while; afterwards everything goes back to exactly how it was."""
    d = clean_domain(domain)
    minutes = max(1, min(int(minutes or 10), 24 * 60))
    had_deny = had_allow = False
    try:
        had_deny = bool(ftl.call("GET", f"/domains/deny/exact/{q(d)}").get("domains"))
        had_allow = bool(ftl.call("GET", f"/domains/allow/exact/{q(d)}").get("domains"))
    except Exception:
        pass
    with state_lock:
        st = load_state()
        prev = st.setdefault("temp_allow", {}).get(d)
        if prev:  # extending: keep what was true before the first temporary allow
            had_deny, had_allow = prev.get("had_deny", False), prev.get("had_allow", False)
        st["temp_allow"][d] = {"until": int(time.time()) + minutes * 60, "had_deny": had_deny, "had_allow": had_allow}
        save_state(st)
    if not had_allow:
        add_domain_rule(d, "allow")
    af_log(f"{d} נפתח זמנית ל-{minutes} דק'", f"{d} allowed for {minutes} min", kind="action")
    return {"status": "ok", "domain": d, "until": int(time.time()) + minutes * 60}


# --------------------------------------------------------------------------- requests from the block page
_req_rate = {}


def unblock_request(body):
    """Someone on the network asked (from a block page) to open a site. Kept until handled; one entry per site."""
    d = clean_domain(body.get("domain"))
    ip = re.sub(r"[^0-9a-fA-F:.]", "", str(body.get("ip") or ""))[:45].replace("::ffff:", "")
    note = re.sub(r"[\x00-\x1f<>]", " ", str(body.get("note") or "")).strip()[:140]
    now = time.time()
    recent = [t for t in _req_rate.get(ip, []) if now - t < 3600]
    if len(recent) >= 10:
        raise ApiError(L("יותר מדי בקשות, נסה שוב מאוחר יותר", "Too many requests, try again later"))
    _req_rate[ip] = recent + [now]
    name = ""
    try:
        for dev in devices().get("devices", []):
            if ip and ip in (dev.get("ips") or [dev.get("ip")]):
                name = dev.get("name") or ""
                break
    except Exception:
        pass
    with state_lock:
        st = load_state()
        reqs = [r for r in st.get("unblock_requests", []) if r["domain"] != d]
        old = next((r for r in st.get("unblock_requests", []) if r["domain"] == d), None)
        reqs.insert(0, {"domain": d, "ip": ip, "name": name, "note": note, "t": int(now), "count": (old or {}).get("count", 0) + 1})
        st["unblock_requests"] = reqs[:30]
        save_state(st)
    if not old or now - old["t"] > 600:
        who = name or ip or L("מכשיר", "a device")
        af_log(f"{who} מבקש לפתוח את {d}" + (f": {note}" if note else ""),
               f"{who} asks to open {d}" + (f": {note}" if note else ""), kind="request")
    return {"ok": True}


_hasum = {"t": 0, "data": None}


def ha_summary():
    """Read-only numbers for dashboards such as Home Assistant (cached 30 s; no settings, no control)."""
    if _hasum["data"] and time.time() - _hasum["t"] < 30:
        return _hasum["data"]
    s = ftl.call("GET", "/stats/summary")
    qs, g = s.get("queries", {}), s.get("gravity", {})
    try:
        blocking = ftl.call("GET", "/dns/blocking").get("blocking", "unknown")
    except Exception:
        blocking = "unknown"
    upd = plus_update_state()
    data = {"queries_today": qs.get("total", 0), "blocked_today": qs.get("blocked", 0),
            "percent_blocked": round(qs.get("percent_blocked", 0) or 0, 1), "blocking": blocking,
            "clients_active": s.get("clients", {}).get("active", 0), "domains_blocked": g.get("domains_being_blocked", 0),
            "requests_pending": len(load_state().get("unblock_requests", [])),
            "plus_version": VERSION, "plus_update": upd["latest"] if upd["available"] else ""}
    _hasum.update(t=time.time(), data=data)
    return data


def unblock_requests():
    return {"requests": load_state().get("unblock_requests", [])}


def unblock_request_done(body):
    d = clean_domain(body.get("domain"))
    with state_lock:
        st = load_state()
        st["unblock_requests"] = [r for r in st.get("unblock_requests", []) if r["domain"] != d]
        save_state(st)
    return unblock_requests()


def temp_allow_end(d):
    with state_lock:
        st = load_state()
        info = st.get("temp_allow", {}).pop(d, None)
        save_state(st)
    if not info:
        return
    if not info.get("had_allow"):
        try:
            ftl.call("DELETE", f"/domains/allow/exact/{q(d)}")
        except Exception:
            pass
    if info.get("had_deny"):
        try:
            add_domain_rule(d, "deny")
        except Exception as e:
            log("restore deny failed:", d, e)
    log("temporary allow ended:", d)


def temp_allow_list():
    now = time.time()
    return {"items": [{"domain": d, "until": i["until"], "left": int(i["until"] - now)}
                      for d, i in load_state().get("temp_allow", {}).items()]}


def temp_allow_loop():
    while True:
        time.sleep(20)
        try:
            for d, i in list(load_state().get("temp_allow", {}).items()):
                if i["until"] <= time.time():
                    temp_allow_end(d)
        except Exception as e:
            log("temp allow loop:", e)


# --------------------------------------------------------------------------- DNS hand-out check
_dns_handout = {"result": None, "checked": 0}


def dns_handout_check():
    """Asks the network's DHCP server and IPv6 routers which DNS servers they give devices.
    Anything that isn't this server means devices can skip Pi-hole."""
    if osys.bridged():
        return None  # Docker's own network would answer, not the home's
    try:
        out = subprocess.run(["pihole-FTL", "dhcp-discover"], capture_output=True, text=True, timeout=40).stdout
    except Exception as e:
        log("dhcp-discover:", e)
        return None
    mine = own_ips()
    mine |= {"127.0.0.1", "::1"}
    seen = re.findall(r"dns-server:\s*([0-9a-fA-F:.]+)", out) + re.findall(r"Recursive DNS server \d+/\d+:\s*([0-9a-fA-F:.]+)", out)
    if not seen:
        return None
    others = []
    for ip in seen:
        if ip not in mine and ip not in others:
            others.append(ip)
    res = {"ok": not others, "others": others, "servers": list(dict.fromkeys(seen))}
    _dns_handout.update(result=res, checked=int(time.time()))
    return res


def dns_handout_loop():
    time.sleep(45)
    while True:
        dns_handout_check()
        time.sleep(6 * 3600)


# --------------------------------------------------------------------------- weekly report + device details
_weekly = {"t": 0, "data": None}


def device_names():
    """IP -> the name people see in Home devices (own name, else hostname, else vendor)."""
    out = {}
    try:
        for d in devices()["devices"]:
            n = d["name"] or d["vendor"] or ""
            for ip in d["ips"]:
                out[ip] = n
    except Exception:
        pass
    return out


def weekly():
    if _weekly["data"] and time.time() - _weekly["t"] < 600:
        return _weekly["data"]
    now = int(time.time())
    frm = int(datetime.combine(datetime.now().date() - timedelta(days=6), datetime.min.time()).timestamp())
    q = urllib.parse.urlencode({"from": frm, "until": now})
    hist = ftl.call("GET", "/history/database?" + q).get("history", [])
    days = {}
    for i in range(7):
        d = (datetime.now().date() - timedelta(days=6 - i)).isoformat()
        days[d] = {"date": d, "total": 0, "blocked": 0}
    hours = [0] * 24
    for h in hist:
        t = datetime.fromtimestamp(h["timestamp"])
        k = t.date().isoformat()
        if k in days:
            days[k]["total"] += h.get("total", 0)
            days[k]["blocked"] += h.get("blocked", 0)
        hours[t.hour] += h.get("total", 0)
    names = device_names()
    tb = ftl.call("GET", "/stats/database/top_domains?" + q + "&blocked=true&count=5")
    tc = ftl.call("GET", "/stats/database/top_clients?" + q + "&count=5")
    clients = [{"ip": c["ip"], "name": names.get(c["ip"]) or (c.get("name") if c.get("name") not in ("pi.hole", "") else "") or c["ip"],
                "count": c["count"]} for c in tc.get("clients", []) if c["ip"] not in ("::", "127.0.0.1", "::1")][:4]
    dup = {c["name"] for c in clients if sum(1 for x in clients if x["name"] == c["name"]) > 1}
    for c in clients:  # same name twice (e.g. two LG TVs): add the end of the address
        if c["name"] in dup and c["name"] != c["ip"]:
            c["name"] += " (" + c["ip"].split(".")[-1].split(":")[-1] + ")"
    total, blocked = tb.get("total_queries", 0), tb.get("blocked_queries", 0)
    data = {"days": list(days.values()), "total": total, "blocked": blocked,
            "pct": round(blocked / total * 100, 1) if total else 0,
            "busiest_hour": max(range(24), key=lambda i: hours[i]) if any(hours) else None,
            "top_blocked": tb.get("domains", [])[:5], "top_clients": clients}
    _weekly.update(t=time.time(), data=data)
    return data


def _day_queries(ip):
    """(queries, were there more) of a device in the last 24 hours, from all its addresses: many ask mostly over IPv6."""
    since, ips = int(time.time()) - 86400, [ip]
    for d in ftl.call("GET", "/network/devices?max_devices=200&max_addresses=40").get("devices", []):
        if any(a.get("ip") == ip for a in d.get("ips", [])):
            ips += [a["ip"] for a in d["ips"] if a.get("ip") and a["ip"] != ip and (a.get("lastSeen") or 0) >= since]
    out, capped = [], False
    for a in ips[:30]:
        qs = ftl.call("GET", "/queries?" + urllib.parse.urlencode({"client_ip": a, "length": 8000, "from": since})).get("queries", [])
        out, capped = out + qs, capped or len(qs) >= 8000
    return out, capped


def device_detail(ip):
    ip = str(ip or "").strip()
    if not re.match(r"^[0-9a-fA-F:.]{3,45}$", ip):
        raise ApiError(L("כתובת לא תקינה", "Invalid address"))
    qs, capped = _day_queries(ip)
    allowed, blocked, hours = {}, {}, [0] * 24
    for x in qs:
        dom = x.get("domain") or ""
        tgt = blocked if x.get("status") in BLOCKED_STATUSES else allowed
        tgt[dom] = tgt.get(dom, 0) + 1
        hours[datetime.fromtimestamp(x["time"]).hour] += 1
    top = lambda m, n: [{"domain": k, "count": v} for k, v in sorted(m.items(), key=lambda kv: -kv[1])[:n]]
    nb = sum(blocked.values())
    return {"ip": ip, "total": len(qs), "blocked": nb, "pct": round(nb / len(qs) * 100, 1) if qs else 0,
            "top": top(allowed, 8), "top_blocked": top(blocked, 5), "hours": hours, "capped": capped}


# --------------------------------------------------------------------------- rate limiting
FTL_LOGS = ("/var/log/pihole/FTL.log.1", "/var/log/pihole/FTL.log")
RL_RE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\.\d+ .*?INFO: (Rate-limiting|Still rate-limiting|Ending rate-limitation of) ([0-9a-fA-F:.]+)(?:.*?made additional (\d+) queries)?")
_rl_cache = {"t": 0, "data": None}


def _rl_episodes(hours=24):
    """Rate-limit episodes from FTL.log: [{ip, start, end|None, extra}] newest first."""
    since = time.time() - hours * 3600
    eps, open_ = [], {}
    for path in FTL_LOGS:
        try:
            with open(path, "rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - 3_000_000))
                lines = f.read().decode("utf-8", "replace").splitlines()
        except Exception:
            continue
        for ln in lines:
            if "rate-limit" not in ln.lower():
                continue
            m = RL_RE.match(ln)
            if not m:
                continue
            ts = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").timestamp()
            kind, ip = m.group(2), m.group(3)
            if kind == "Rate-limiting":
                if ip not in open_:
                    open_[ip] = {"ip": ip, "start": int(ts), "end": None, "extra": 0}
                    eps.append(open_[ip])
            elif kind == "Still rate-limiting":
                e = open_.get(ip)
                if e is None:  # started before the part of the log we read
                    e = open_[ip] = {"ip": ip, "start": int(ts) - 60, "end": None, "extra": 0}
                    eps.append(e)
                e["extra"] += int(m.group(4) or 0)
            else:
                e = open_.pop(ip, None)
                if e:
                    e["end"] = int(ts)
    # an episode FTL never closed (e.g. FTL restarted) counts as over after 10 minutes of silence
    for e in eps:
        if e["end"] is None and e in open_.values() and time.time() - e["start"] > 6 * 3600:
            e["end"] = e["start"] + 600
    return sorted([e for e in eps if (e["end"] or time.time()) >= since], key=lambda e: -e["start"])


def _rl_config():
    try:
        c = ftl.call("GET", "/config/dns/rateLimit").get("config", {}).get("dns", {}).get("rateLimit", {})
        return {"count": c.get("count"), "interval": c.get("interval")}
    except Exception:
        return {"count": None, "interval": None}


def _mac_vendor(ip):
    try:
        for d in ftl.call("GET", "/network/devices?max_devices=200&max_addresses=40").get("devices", []):
            for a in d.get("ips", []):
                if a.get("ip") == ip:
                    return d.get("hwaddr") or "", d.get("macVendor") or "", a.get("name") or ""
    except Exception:
        pass
    return "", "", ""


def ratelimit_status(force=False):
    if not force and _rl_cache["data"] and time.time() - _rl_cache["t"] < 30:
        return _rl_cache["data"]
    st = load_state().get("rl_relax")
    out = {"limit": _rl_config(), "relaxed": st if st and st.get("until", 0) > time.time() else None, "clients": []}
    names = device_names()
    seen = set()
    for e in _rl_episodes(24):
        if e["ip"] in seen:
            continue
        seen.add(e["ip"])
        frm, until = e["start"] - 120, (e["end"] or int(time.time())) + 5
        top, peak, blocked_top = [], 0, False
        try:
            prm = {"client_ip": e["ip"], "from": frm, "until": until, "length": 20000}
            if frm < time.time() - 22 * 3600:  # older than FTL's in-memory window: read the database
                prm["disk"] = "true"
            r = ftl.call("GET", "/queries?" + urllib.parse.urlencode(prm))
            qs = r.get("queries", [])
            doms, per_min, blk = {}, {}, {}
            for x in qs:
                d = x.get("domain") or ""
                doms[d] = doms.get(d, 0) + 1
                if x.get("status") in BLOCKED_STATUSES:
                    blk[d] = True
                k = int(x["time"]) // 60
                per_min[k] = per_min.get(k, 0) + 1
            top = [{"domain": k, "count": v, "type": "", "blocked": bool(blk.get(k))} for k, v in sorted(doms.items(), key=lambda kv: -kv[1])[:5]]
            peak = max(per_min.values()) if per_min else 0
            types = {}
            for x in qs:
                types[x.get("type") or "?"] = types.get(x.get("type") or "?", 0) + 1
            qtypes = sorted(types.items(), key=lambda kv: -kv[1])[:4]
        except Exception as ex:
            log("ratelimit query lookup failed:", ex)
            qtypes = []
        mac, vendor, host = _mac_vendor(e["ip"])
        ptr_sweep = sum(1 for t in top if t["domain"].endswith(".in-addr.arpa")) >= 3
        out["clients"].append({
            "ip": e["ip"], "name": names.get(e["ip"]) or (host if host not in ("", "pi.hole") else "") or vendor or e["ip"],
            "mac": mac, "vendor": vendor, "start": e["start"], "end": e["end"], "active": e["end"] is None,
            "dropped": e["extra"], "peak_rpm": peak, "top": top, "types": [{"type": k, "count": v} for k, v in qtypes],
            "pattern": "ptr_sweep" if ptr_sweep else ("blocked_retry" if top and top[0]["blocked"] else "burst"),
        })
    _rl_cache.update(t=time.time(), data=out)
    return out


def _set_rl_count(n):
    subprocess.run(["pihole-FTL", "--config", "dns.rateLimit.count", str(int(n))], capture_output=True, timeout=30)


def ratelimit_relax(minutes):
    minutes = max(5, min(int(minutes or 60), 24 * 60))
    with state_lock:
        st = load_state()
        cur = st.get("rl_relax")
        orig = cur["orig"] if cur else (_rl_config()["count"] or 1000)
        if orig == 0:
            raise ApiError(L("הגבלת הקצב כבויה ממילא", "Rate limiting is already off"))
        relaxed = max(orig * 4, 10000)
        st["rl_relax"] = {"until": int(time.time()) + minutes * 60, "orig": orig, "count": relaxed}
        save_state(st)
    _set_rl_count(relaxed)
    _rl_cache["t"] = 0
    af_log(f"הגבלת הקצב הורחבה ל-{relaxed} בדקה למשך {minutes} דק'", f"Rate limit relaxed to {relaxed}/min for {minutes} min", kind="action")
    return ratelimit_status(True)


def ratelimit_restore(auto=False):
    with state_lock:
        st = load_state()
        cur = st.pop("rl_relax", None)
        save_state(st)
    if cur:
        _set_rl_count(cur["orig"])
        af_log(f"הגבלת הקצב חזרה ל-{cur['orig']} בדקה", f"Rate limit back to {cur['orig']}/min", kind="action")
    _rl_cache["t"] = 0
    return ratelimit_status(True)


def ratelimit_loop():
    while True:
        time.sleep(30)
        try:
            cur = load_state().get("rl_relax")
            if cur and cur.get("until", 0) <= time.time():
                ratelimit_restore(auto=True)
        except Exception as e:
            log("ratelimit loop:", e)


# --------------------------------------------------------------------------- live diagnostics bar
_diag = {"t": 0, "data": None, "probe_t": 0, "probe": {}}


def _dns_probe(server, port=53, name="pi-hole.net", timeout=1.5):
    """One UDP A query; returns round-trip ms or None. No dig fork, so it is cheap enough to run every minute."""
    import random
    import socket
    qid = random.randint(0, 65535)
    pkt = qid.to_bytes(2, "big") + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    pkt += b"".join(len(p).to_bytes(1, "big") + p.encode() for p in name.split(".")) + b"\x00\x00\x01\x00\x01"
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        t0 = time.perf_counter()
        s.sendto(pkt, (server, port))
        while True:
            data, _ = s.recvfrom(1500)
            if data[:2] == pkt[:2]:
                return round((time.perf_counter() - t0) * 1000, 1)
    except Exception:
        return None
    finally:
        s.close()


def diag():
    now = time.time()
    if _diag["data"] and now - _diag["t"] < 10:
        return _diag["data"]
    out = {"upstreams": [], "avg_ms": None, "local_ms": None, "ftl": {}, "sys": {}}
    try:
        st = ftl.call("GET", "/stats/upstreams")
        tot = wsum = 0
        stats = {}
        for u in st.get("upstreams", []):
            if u.get("port", -1) == -1:
                continue
            stats[(u["ip"], u.get("port", 53))] = u
            rsp = (u.get("statistics") or {}).get("response") or 0
            if rsp > 0 and u.get("count"):
                wsum += rsp * 1000 * u["count"]
                tot += u["count"]
        out["avg_ms"] = round(wsum / tot, 1) if tot else None
        out["forwarded"] = st.get("forwarded_queries")
        out["total"] = st.get("total_queries")
        conf = ftl.call("GET", "/config/dns/upstreams").get("config", {}).get("dns", {}).get("upstreams", [])
        if now - _diag["probe_t"] > 60:
            probe = {}

            def one(up):
                host, _, port = up.partition("#")
                probe[up] = _dns_probe(host, int(port or 53))
            ths = [threading.Thread(target=one, args=(up,)) for up in conf]
            for t in ths:
                t.start()
            for t in ths:
                t.join(2)
            _diag.update(probe=probe, probe_t=now)
        for up in conf:
            host, _, port = up.partition("#")
            s = stats.get((host, int(port or 53))) or {}
            out["upstreams"].append({"addr": up, "name": s.get("name") or "", "count": s.get("count", 0),
                                     "avg_ms": round(((s.get("statistics") or {}).get("response") or 0) * 1000, 1) or None,
                                     "probe_ms": _diag["probe"].get(up)})
    except Exception as e:
        log("diag upstreams:", e)
    out["local_ms"] = _dns_probe("127.0.0.1", 53, "pi.hole")
    try:
        fi = ftl.call("GET", "/info/ftl").get("ftl", {})
        rss = 0
        try:
            for ln in open(f"/proc/{fi.get('pid')}/status"):
                if ln.startswith("VmRSS:"):
                    rss = int(ln.split()[1]) * 1024
        except Exception:
            pass
        out["ftl"] = {"rss": rss, "cpu": fi.get("%cpu"), "uptime": int(fi.get("uptime") or 0), "qpm": round((fi.get("query_frequency") or 0) * 60, 1) if fi.get("query_frequency") is not None else None}
    except Exception as e:
        log("diag ftl:", e)
    try:
        h_load = float(open("/proc/loadavg").read().split()[0])
        mem = {}
        for line in open("/proc/meminfo"):
            k, v = line.split(":", 1)
            mem[k] = int(v.split()[0]) * 1024
        out["sys"] = {"cpu": min(100, round(h_load / (os.cpu_count() or 1) * 100)),
                      "ram": round((1 - mem["MemAvailable"] / mem["MemTotal"]) * 100),
                      "swap": round((mem.get("SwapTotal", 0) - mem.get("SwapFree", 0)) / mem["SwapTotal"] * 100) if mem.get("SwapTotal") else 0,
                      "temp": read_temp()}
    except Exception:
        pass
    _diag.update(t=now, data=out)
    return out


# --------------------------------------------------------------------------- maintenance / reboot readiness
def maint():
    pkgs = []
    try:
        pkgs = [l.strip() for l in open("/var/run/reboot-required.pkgs") if l.strip()]
    except Exception:
        pass
    broken = osys.packages_broken()
    busy = bool(_update_job["running"]) or osys.packages_busy()
    return {"updates": _updates_cache["count"], "packages": _updates_cache["packages"][:40],
            "reboot_required": osys.reboot_required(), "platform": osys.platform(), "reboot_pkgs": sorted(set(pkgs))[:30],
            "dpkg_broken": bool(broken), "dpkg_audit": broken[:600], "busy": busy,
            "uptime": int(float(open("/proc/uptime").read().split()[0]))}


# --------------------------------------------------------------------------- homework (focus) mode
FOCUS_CATEGORIES = {
    "social": [r"(^|\.)(facebook|fbcdn|instagram|cdninstagram|tiktok|tiktokcdn|tiktokv|snapchat|sc-cdn|twitter|twimg|x|reddit|redditmedia|threads|pinterest|discord|discordapp)\.(com|net|gg|media)$"],
    "video": [r"(^|\.)(youtube|ytimg|googlevideo|youtube-nocookie|netflix|nflxvideo|twitch|twitchcdn|ttvnw|disneyplus|primevideo)\.(com|net|tv)$"],
    "games": [r"(^|\.)(roblox|rbxcdn|epicgames|fortnite|unrealengine|steampowered|steamcommunity|steamcontent|minecraft|mojang|playstation|xboxlive|supercell|brawlstars|clashofclans)\.(com|net)$"],
}


def ensure_focus_groups():
    groups = {g["name"]: g["id"] for g in all_groups()}
    regs = ftl.call("GET", "/domains/deny/regex").get("domains", [])
    ids = {}
    for cat, patterns in FOCUS_CATEGORIES.items():
        name = f"pihole-plus-focus-{cat}"
        if name not in groups:
            r = ftl.call("POST", "/groups", {"name": name, "enabled": True, "comment": f"Pi-hole Plus homework mode: {cat}"})
            groups[name] = r["groups"][0]["id"]
        gid = groups[name]
        ids[cat] = gid
        for pat in patterns:
            mine = [d for d in regs if d["domain"] == pat]
            if not mine:
                ftl.call("POST", "/domains/deny/regex", {"domain": pat, "comment": f"pihole-plus focus {cat}", "groups": [gid], "enabled": True})
            elif mine[0].get("groups") != [gid]:
                ftl.call("PUT", "/domains/deny/regex/" + q(pat), {"comment": f"pihole-plus focus {cat}", "groups": [gid], "enabled": True})
    return ids


def focus_start(ip, minutes, cats, name=""):
    if not IP_RE.match(ip or ""):
        raise ApiError(L("כתובת IP לא תקינה", "Invalid IP address"))
    cats = [c for c in (cats or []) if c in FOCUS_CATEGORIES] or ["social", "video", "games"]
    minutes = max(5, min(int(minutes or 60), 600))
    # the groups the device has by its MAC or its network: the entry made here for its address hides them from Pi-hole
    dev = next((d for d in devices()["devices"] if ip in d["ips"]), {"ips": [ip], "mac": ""})
    others = _other_entries(ip)
    usual = _client_groups(dev, [c for c in ftl.call("GET", "/clients").get("clients", []) if c["client"].lower() != ip.lower()])
    skip = {g["id"] for g in all_groups() if g["name"] == YT_GROUP or (g["name"] == SAFE_GROUPS["youtube"] and "video" in cats)}
    with state_lock:
        st = load_state()
        if ip in st.get("blocked", {}):
            raise ApiError(L("המכשיר מנותק כרגע מהאינטרנט", "This device is cut off right now"))
        ids = ensure_focus_groups()
        existing = find_client(ip)
        focus = st.setdefault("focus", {})
        if ip not in focus:
            focus[ip] = {"existed": existing is not None,
                         "prev_groups": existing["groups"] if existing else None,
                         "prev_comment": existing.get("comment") if existing else None, "usual": usual}
        base = [g for g in (focus[ip]["prev_groups"] or focus[ip].get("usual") or usual) if g not in ids.values() and g not in skip]
        groups = base + [ids[c] for c in cats]
        focus[ip].update(until=int(time.time() + minutes * 60), cats=cats, name=name)
        comment = f"Pi-hole Plus: homework mode ({name})" if name else "Pi-hole Plus: homework mode"
        if existing:
            ftl.call("PUT", "/clients/" + q(ip), {"groups": groups, "comment": comment})
        else:
            ftl.call("POST", "/clients", {"client": ip, "groups": groups, "comment": comment})
        _others_set(focus[ip], others, groups, comment)
        save_state(st)
    af_log(f"מצב שיעורים הופעל ל-{name or ip} ל-{minutes} דקות", f"Homework mode on for {name or ip} for {minutes} min", kind="action")
    return {"status": "focus", "ip": ip, "until": st["focus"][ip]["until"]}


def focus_stop(ip, auto=False):
    with state_lock:
        st = load_state()
        info = st.get("focus", {}).pop(ip, None)
        if not info:
            save_state(st)
            return {"status": "not_active"}
        existing = find_client(ip)
        if ip not in st.get("blocked", {}):
            if info.get("existed") and existing:
                ftl.call("PUT", "/clients/" + q(ip), {"groups": info.get("prev_groups") or [0], "comment": info.get("prev_comment") or ""})
            elif existing:
                ftl.call("DELETE", "/clients/" + q(ip))
            _others_restore(info)
        save_state(st)
    if auto:
        af_log(f"מצב שיעורים הסתיים ל-{info.get('name') or ip}", f"Homework mode ended for {info.get('name') or ip}", kind="action")
    return {"status": "stopped", "ip": ip}


def focus_loop():
    while True:
        time.sleep(20)
        try:
            for ip, info in list(load_state().get("focus", {}).items()):
                if info.get("until") and info["until"] <= time.time():
                    focus_stop(ip, auto=True)
        except Exception as e:
            log("focus loop error:", e)


# --------------------------------------------------------------------------- safe search, per device
# The search engines offer an address of their own that always filters adult results. A rule in a Pi-hole group answers a
# device in that group with that address, so nothing is installed on the device and it can't be switched off in the browser.
SAFE_GROUPS = {"search": "pihole-plus-safe-search", "youtube": "pihole-plus-safe-youtube"}
SAFE_COMMENT = "pihole-plus: safe search"
OWN_COMMENTS = (SAFE_COMMENT, "pihole-plus: rules for one device")  # client entries made here (the first one before 1.22)
SAFE_RULES = [
    ("search", r"^www\.google\.(com|cat|[a-z]{2}|com?\.[a-z]{2})$", "forcesafesearch.google.com"),
    ("search", r"^www\.bing\.com$", "strict.bing.com"),
    ("search", r"^(www\.)?duckduckgo\.com$", "safe.duckduckgo.com"),
    ("youtube", r"^((www|m)\.)?youtube\.com$", "restrictmoderate.youtube.com"),
    ("youtube", r"^www\.youtube-nocookie\.com$", "restrictmoderate.youtube.com"),
    ("youtube", r"^(youtubei|youtube)\.googleapis\.com$", "restrictmoderate.youtube.com"),
]
_safe_lock = threading.Lock()


def _public_ips(host):
    """The host's addresses on the internet; a blocked or home answer doesn't count."""
    import ipaddress
    import socket
    try:
        found = {a[4][0] for a in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    except OSError:
        return []
    return sorted(a for a in found if ipaddress.ip_address(a).is_global)


def _safe_ensure(kinds):
    """The groups and rules of these kinds, with the engines' current addresses. Returns {kind: group id}."""
    groups = {g["name"]: g["id"] for g in all_groups()}
    regs = [d for d in ftl.call("GET", "/domains/deny/regex").get("domains", []) if (d.get("comment") or "").startswith(SAFE_COMMENT)]
    ids, ips = {}, {}
    for kind in kinds:
        if SAFE_GROUPS[kind] not in groups:
            r = ftl.call("POST", "/groups", {"name": SAFE_GROUPS[kind], "enabled": True, "comment": "Managed by Pi-hole Plus: safe search for the devices in it"})
            groups[SAFE_GROUPS[kind]] = r["groups"][0]["id"]
        ids[kind] = groups[SAFE_GROUPS[kind]]
    for kind, pat, host in SAFE_RULES:
        if kind not in kinds:
            continue
        now = ips.setdefault(host, _public_ips(host))
        mine = [d for d in regs if d["domain"].startswith(pat + ";")]
        old = re.findall(r"reply=([^;]+)", mine[0]["domain"]) if mine else []
        want = []
        # IPv6 first: Pi-hole (FTL 6.9) reads "2001:..." after an IPv4 address as its first number and answers 200.x.x.x
        for v6 in (True, False):
            have = [a for a in now if (":" in a) == v6]
            keep = [a for a in old if (":" in a) == v6]
            pick = next((a for a in keep if a in have or not have), have[0] if have else None)
            if pick:
                want.append(pick)
        if not any("." in a for a in want):
            raise ApiError(L(f"לא התקבלה כתובת של {host}. בדוק את החיבור לאינטרנט ונסה שוב.", f"Could not look up {host}. Check the internet connection and try again."))
        rule = pat + "".join(";reply=" + a for a in want)
        if len(mine) == 1 and mine[0]["domain"] == rule and mine[0].get("groups") == [ids[kind]] and mine[0].get("enabled"):
            continue
        for d in mine:
            ftl.call("DELETE", "/domains/deny/regex/" + q(d["domain"]))
        ftl.call("POST", "/domains/deny/regex", {"domain": rule, "comment": f"{SAFE_COMMENT} ({kind})", "groups": [ids[kind]], "enabled": True})
    return ids


SAFE_NAMES = {"search": ["www.google.com", "www.google.co.il", "www.bing.com", "duckduckgo.com"], "youtube": ["www.youtube.com", "m.youtube.com", "youtubei.googleapis.com"]}


def _allowed_anyway(names, groups):
    """Allow rules made at home that win over a block for a device in these groups."""
    out = []
    for n in names:
        res = ftl.call("GET", f"/search/{q(n)}?partial=false&N=20&debug=false").get("search", {})
        if any(r.get("type") == "allow" and r.get("enabled") and set(r.get("groups") or []) & set(groups) for r in res.get("domains", [])):
            out.append(n)
    return out


def _device_extra(dev, key, ours, add):
    """Gives a device these groups on top of its own (ours: every group of this kind). Returns the groups it has without them."""
    clients = ftl.call("GET", "/clients").get("clients", [])
    base = [g for g in _client_groups(dev, clients) if g not in ours]
    names = {a.lower() for a in dev["ips"]} | {key}
    entries = [c for c in clients if c["client"].lower() in names]
    entries.sort(key=lambda c: c.get("comment") in OWN_COMMENTS)  # the one made here last, it may not be needed any more
    for c in entries:
        groups = [g for g in c["groups"] if g not in ours] + add
        rest = [x for x in clients if x is not c]
        if not add and c.get("comment") in OWN_COMMENTS and sorted(groups) == sorted(_client_groups(dev, rest)):
            ftl.call("DELETE", "/clients/" + q(c["client"]))
            clients = rest
        elif sorted(groups) != sorted(c["groups"]):
            ftl.call("PUT", "/clients/" + q(c["client"]), {"groups": groups, "comment": c.get("comment") or ""})
            c["groups"] = groups
    if add and not any(c["client"].lower() == key for c in entries):
        ftl.call("POST", "/clients", {"client": key, "groups": base + add, "comment": OWN_COMMENTS[1]})
    return base


def safe_set(body):
    """Turns safe search and restricted YouTube on or off for one device."""
    ip = str(body.get("ip") or "")
    kinds = [k for k in SAFE_GROUPS if k in (body.get("kinds") or [])]
    dev = next((d for d in devices()["devices"] if ip in d["ips"]), None)
    if not dev:
        raise ApiError(L("המכשיר לא נמצא", "Device not found"))
    st = load_state()
    if dev["pending"] or any(a in st.get("blocked", {}) or a in st.get("focus", {}) for a in dev["ips"]):
        raise ApiError(L("המכשיר מנותק או במצב שיעורים. סיים את זה קודם, ואז שנה את החיפוש הבטוח.",
                         "This device is cut off or in homework mode. End that first, then change safe search."))
    key = _device_key(dev["mac"], dev["ip"])
    if "youtube" in kinds and key in st.get("youtube_web", []):
        raise ApiError(L("במכשיר הזה פועלת הסרת פרסומות ביוטיוב, והיא לא עובדת יחד עם יוטיוב מוגבל. כבה אותה קודם במסך התעודות.",
                         "This device uses YouTube without ads, which doesn't work together with restricted YouTube. Turn it off first in the certificates screen."))
    if "youtube" in kinds and "youtube" in st.get("apps", {}).get(key, []):
        raise ApiError(L("יוטיוב חסום לגמרי במכשיר הזה. פתח אותו קודם ב\"חסימת אפליקציות\".", "YouTube is blocked on this device. Open it first under Block apps."))
    with _safe_lock:
        ids = _safe_ensure(kinds)
        ours = {g["id"] for g in all_groups() if g["name"] in SAFE_GROUPS.values()}
        with state_lock:
            base = _device_extra(dev, key, ours, list(ids.values()))
            st = load_state()
            safe = st.setdefault("safe_search", {})
            safe.pop(key, None)
            if kinds:
                safe[key] = kinds
            save_state(st)
    who = dev["name"] or dev["vendor"] or ip
    if kinds:
        af_log(f"חיפוש בטוח הופעל ל-{who}", f"Safe search on for {who}", kind="action")
    else:
        af_log(f"חיפוש בטוח כובה ל-{who}", f"Safe search off for {who}", kind="action")
    warn = ""
    try:
        names = ", ".join(_allowed_anyway([n for k in kinds for n in SAFE_NAMES[k]], base))
        if names:
            warn = L(f"יש אצלך כלל שמתיר תמיד את {names}, והוא חזק מהסינון. כדי שהסינון יעבוד גם שם, מחק את הכלל במסך הדומיינים.",
                     f"You have a rule that always allows {names}, and it wins over the filter. To filter there too, delete that rule under Domains.")
    except Exception as e:
        log("safe search exceptions:", e)
    return {"status": "ok", "safe": kinds, "warn": warn}


# --------------------------------------------------------------------------- apps, per device
# id: (Hebrew, English, the domains the app can't work without)
APPS = {
    "tiktok": ("טיקטוק", "TikTok", "tiktok.com tiktokv.com tiktokv.us tiktokv.eu tiktokcdn.com tiktokcdn-us.com tiktokcdn-eu.com tiktokw.us ttwstatic.com musical.ly muscdn.com byteoversea.com ibytedtos.com"),
    "instagram": ("אינסטגרם", "Instagram", "instagram.com cdninstagram.com ig.me threads.net threads.com"),
    "facebook": ("פייסבוק ומסנג'ר", "Facebook and Messenger", "facebook.com facebook.net fbcdn.net fbsbx.com fb.com fb.me messenger.com m.me"),
    "snapchat": ("סנאפצ'ט", "Snapchat", "snapchat.com sc-cdn.net sc-gw.com sc-jpl.com sc-prod.net snapkit.com snap-dev.net"),
    "whatsapp": ("וואטסאפ", "WhatsApp", "whatsapp.com whatsapp.net wa.me"),
    "discord": ("דיסקורד", "Discord", "discord.com discord.gg discord.media discordapp.com discordapp.net discordcdn.com"),
    "x": ("X (טוויטר)", "X (Twitter)", "x.com twitter.com twimg.com t.co"),
    "youtube": ("יוטיוב", "YouTube", "youtube.com youtu.be googlevideo.com ytimg.com youtube-nocookie.com youtubekids.com youtubei.googleapis.com youtube.googleapis.com"),
    "netflix": ("נטפליקס", "Netflix", "netflix.com netflix.net nflxvideo.net nflximg.net nflxext.com nflxso.net"),
    "twitch": ("טוויץ'", "Twitch", "twitch.tv ttvnw.net jtvnw.net twitchcdn.net"),
    "roblox": ("רובלוקס", "Roblox", "roblox.com rbxcdn.com rbx.com"),
    "fortnite": ("פורטנייט ו-Epic", "Fortnite and Epic", "epicgames.com epicgames.dev fortnite.com unrealengine.com"),
    "minecraft": ("מיינקראפט", "Minecraft", "minecraft.net minecraftservices.com minecraft-services.net mojang.com"),
    "supercell": ("בראול סטארס וקלאש", "Brawl Stars and Clash", "supercell.com supercell.net brawlstars.com brawlstarsgame.com clashofclans.com clashroyale.com clashroyaleapp.com"),
    "steam": ("סטים", "Steam", "steampowered.com steamcommunity.com steamcontent.com steamstatic.com steamusercontent.com steamserver.net steamgames.com"),
    "playstation": ("פלייסטיישן", "PlayStation", "playstation.com playstation.net sonyentertainmentnetwork.com"),
    "xbox": ("אקסבוקס", "Xbox", "xbox.com xboxlive.com xboxservices.com"),
    "aichat": ("צ'אט AI", "AI chat", "chatgpt.com openai.com oaistatic.com oaiusercontent.com claude.ai gemini.google.com copilot.microsoft.com character.ai perplexity.ai grok.com"),
}
APP_GROUP, APP_COMMENT = "pihole-plus-app-", "pihole-plus: app "
APP_RE = {a: re.compile(r"(^|\.)(" + "|".join(re.escape(x) for x in v[2].split()) + ")$") for a, v in APPS.items()}


def _app_of(domain):
    return next((a for a, r in APP_RE.items() if r.search(domain or "")), None)


def _apps_ensure(ids):
    """The group and the rule of each of these apps. Returns {app: group id}."""
    groups = {g["name"]: g["id"] for g in all_groups()}
    regs = [d for d in ftl.call("GET", "/domains/deny/regex").get("domains", []) if (d.get("comment") or "").startswith(APP_COMMENT)]
    out = {}
    for a in ids:
        if APP_GROUP + a not in groups:
            r = ftl.call("POST", "/groups", {"name": APP_GROUP + a, "enabled": True, "comment": f"Managed by Pi-hole Plus: {APPS[a][1]} is blocked for the devices in it"})
            groups[APP_GROUP + a] = r["groups"][0]["id"]
        gid = out[a] = groups[APP_GROUP + a]
        rule = r"(^|\.)(" + "|".join(x.replace(".", r"\.") for x in APPS[a][2].split()) + ")$"
        mine = [d for d in regs if d["comment"] == APP_COMMENT + a]
        if len(mine) == 1 and mine[0]["domain"] == rule and mine[0].get("groups") == [gid] and mine[0].get("enabled"):
            continue
        for d in mine:
            ftl.call("DELETE", "/domains/deny/regex/" + q(d["domain"]))
        ftl.call("POST", "/domains/deny/regex", {"domain": rule, "comment": APP_COMMENT + a, "groups": [gid], "enabled": True})
    return out


def _find_device(ip):
    dev = next((d for d in devices()["devices"] if ip in d["ips"]), None)
    if not dev:
        raise ApiError(L("המכשיר לא נמצא", "Device not found"))
    return dev


def apps_get(body):
    """All apps: which are blocked on this device, and which it used in the last 24 hours."""
    dev = _find_device(str(body.get("ip") or ""))
    on = load_state().get("apps", {}).get(_device_key(dev["mac"], dev["ip"]), [])
    seen = {}
    for x in _day_queries(dev["ip"])[0]:
        a = _app_of(x.get("domain"))
        if a:
            seen[a] = max(seen.get(a, 0), int(x["time"]))
    return {"apps": [{"id": a, "name": L(*v[:2]), "on": a in on, "seen": seen.get(a, 0)} for a, v in APPS.items()]}


def apps_set(body):
    """Blocks exactly these apps on one device."""
    want = [a for a in APPS if a in (body.get("apps") or [])]
    dev = _find_device(str(body.get("ip") or ""))
    key, st = _device_key(dev["mac"], dev["ip"]), load_state()
    if dev["pending"] or any(a in st.get("blocked", {}) or a in st.get("focus", {}) for a in dev["ips"]):
        raise ApiError(L("המכשיר מנותק או במצב שיעורים. סיים את זה קודם, ואז שנה את האפליקציות.",
                         "This device is cut off or in homework mode. End that first, then change the apps."))
    if "youtube" in want and ("youtube" in st.get("safe_search", {}).get(key, []) or key in st.get("youtube_web", [])):
        raise ApiError(L("במכשיר הזה פועל יוטיוב מוגבל או יוטיוב בלי פרסומות. כבה אותו קודם, ואז חסום את יוטיוב.",
                         "Restricted YouTube or YouTube without ads is on for this device. Turn it off first, then block YouTube."))
    with _safe_lock:
        ids = _apps_ensure(want)
        ours = {g["id"] for g in all_groups() if g["name"].startswith(APP_GROUP)}
        with state_lock:
            base = _device_extra(dev, key, ours, list(ids.values()))
            st = load_state()
            apps = st.setdefault("apps", {})
            apps.pop(key, None)
            if want:
                apps[key] = want
            save_state(st)
    who = dev["name"] or dev["vendor"] or dev["ip"]
    if want:
        af_log(f"אפליקציות חסומות ב-{who}: {', '.join(APPS[a][0] for a in want)}", f"Apps blocked on {who}: {', '.join(APPS[a][1] for a in want)}", kind="action")
    else:
        af_log(f"אין יותר אפליקציות חסומות ב-{who}", f"No apps are blocked on {who} any more", kind="action")
    warn = ""
    try:
        open_ = _allowed_anyway([h for a in want for x in APPS[a][2].split()[:4] for h in (x, "www." + x)], base)
        if open_:
            names = ", ".join(open_[:6])
            warn = L(f"יש אצלך כלל שמתיר תמיד את {names}, והוא חזק מהחסימה. כדי לחסום גם שם, מחק את הכלל במסך הדומיינים.",
                     f"You have a rule that always allows {names}, and it wins over the block. To block there too, delete that rule under Domains.")
    except Exception as e:
        log("app exceptions:", e)
    return {"status": "ok", "apps": want, "warn": warn}


def safe_loop():
    """Bing and DuckDuckGo move to other addresses from time to time."""
    pause = 120
    while True:
        time.sleep(pause)
        pause = 6 * 3600
        try:
            kinds = {k for v in load_state().get("safe_search", {}).values() for k in v}
            if kinds:
                with _safe_lock:
                    _safe_ensure([k for k in SAFE_GROUPS if k in kinds])
            used = {a for v in load_state().get("apps", {}).values() for a in v if a in APPS}
            if used:
                with _safe_lock:
                    _apps_ensure(sorted(used))  # a new version may know more of an app's addresses
        except Exception as e:
            log("safe search loop:", e)


# --------------------------------------------------------------------------- face ID / fingerprint login (WebAuthn passkeys)
import base64
import hashlib
import secrets

PASSKEY_FILE = f"{CONF_DIR}/passkeys.json"
_wa_challenges = {}  # challenge -> {"kind", "rp", "origin", "exp"}
_wa_lock = threading.Lock()
HOST_RE = re.compile(r"^[a-z0-9.-]{1,253}$")


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s):
    s = str(s)
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def cbor_decode(data, i=0):
    """Minimal CBOR decoder for WebAuthn attestation objects and COSE keys. Returns (value, next_index)."""
    ib = data[i]
    major, info = ib >> 5, ib & 31
    i += 1
    if info < 24:
        val = info
    elif info == 24:
        val, i = data[i], i + 1
    elif info == 25:
        val, i = int.from_bytes(data[i:i + 2], "big"), i + 2
    elif info == 26:
        val, i = int.from_bytes(data[i:i + 4], "big"), i + 4
    elif info == 27:
        val, i = int.from_bytes(data[i:i + 8], "big"), i + 8
    else:
        raise ValueError("unsupported CBOR length")
    if major == 0:
        return val, i
    if major == 1:
        return -1 - val, i
    if major == 2:
        return bytes(data[i:i + val]), i + val
    if major == 3:
        return bytes(data[i:i + val]).decode(), i + val
    if major == 4:
        out = []
        for _ in range(val):
            v, i = cbor_decode(data, i)
            out.append(v)
        return out, i
    if major == 5:
        out = {}
        for _ in range(val):
            k, i = cbor_decode(data, i)
            v, i = cbor_decode(data, i)
            out[k] = v
        return out, i
    if major == 7:
        return {20: False, 21: True, 22: None}.get(info), i
    raise ValueError("unsupported CBOR type")


def _passkeys():
    return read_json(PASSKEY_FILE, {"keys": []})


def _save_passkeys(d):
    write_json(PASSKEY_FILE, d)


def _wa_new_challenge(kind, rp, origin):
    if not HOST_RE.match(rp or "") or not str(origin).startswith("https://"):
        raise ApiError(L("כניסה ביומטרית עובדת רק בכתובת HTTPS עם שם (לא IP)", "Biometric login only works on an HTTPS address with a name (not an IP)"))
    host = origin[8:].split("/")[0].split(":")[0]
    if host != rp and not host.endswith("." + rp):
        raise ApiError("origin/rp mismatch")
    ch = secrets.token_bytes(32)
    with _wa_lock:
        now = time.time()
        for k in [k for k, v in _wa_challenges.items() if v["exp"] < now]:
            _wa_challenges.pop(k, None)
        _wa_challenges[b64u(ch)] = {"kind": kind, "rp": rp, "origin": origin, "exp": now + 180}
    return b64u(ch)


def _wa_take_challenge(client_data, kind):
    cd = json.loads(client_data)
    with _wa_lock:
        ent = _wa_challenges.pop(cd.get("challenge", ""), None)
    if not ent or ent["kind"] != kind or ent["exp"] < time.time():
        raise ApiError(L("פג תוקף הבקשה, נסה שוב", "The request expired, try again"))
    want_type = "webauthn.create" if kind == "reg" else "webauthn.get"
    if cd.get("type") != want_type or cd.get("origin") != ent["origin"]:
        raise ApiError(L("אימות נכשל", "Verification failed"))
    return ent


def _check_auth_data(auth_data, rp):
    if auth_data[:32] != hashlib.sha256(rp.encode()).digest():
        raise ApiError(L("אימות נכשל (דומיין)", "Verification failed (domain)"))
    flags = auth_data[32]
    if not flags & 0x01 or not flags & 0x04:  # user present + user verified (face / fingerprint / PIN)
        raise ApiError(L("הטלפון לא אימת את זהותך", "The phone did not verify you"))
    return flags, int.from_bytes(auth_data[33:37], "big")


def wa_status(body):
    rp = (body.get("rp") or "").lower()
    keys = [k for k in _passkeys()["keys"] if not rp or k["rp"] == rp]
    try:
        import cryptography  # noqa: F401
        crypto_ok = True
    except Exception:
        crypto_ok = False
    return {"available": crypto_ok, "enabled": bio_on(), "keys": [{"id": k["id"], "name": k["name"], "rp": k["rp"], "created": k["created"],
                                              "last_used": k.get("last_used", 0)} for k in keys], "https": https_status()}


def wa_reg_begin(body):
    _need_bio()
    rp, origin = (body.get("rp") or "").lower(), body.get("origin") or ""
    ch = _wa_new_challenge("reg", rp, origin)
    existing = [{"type": "public-key", "id": k["id"]} for k in _passkeys()["keys"] if k["rp"] == rp]
    return {"publicKey": {
        "challenge": ch, "rp": {"id": rp, "name": "Pi-hole Plus"},
        "user": {"id": b64u(b"pihole-admin"), "name": "admin", "displayName": "Pi-hole admin"},
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}],
        "authenticatorSelection": {"userVerification": "required", "residentKey": "preferred"},
        "timeout": 120000, "attestation": "none", "excludeCredentials": existing}}


def wa_reg_finish(body):
    cdj = unb64u(body["clientDataJSON"])
    ent = _wa_take_challenge(cdj, "reg")
    att, _ = cbor_decode(unb64u(body["attestationObject"]))
    ad = att["authData"]
    flags, _count = _check_auth_data(ad, ent["rp"])
    if not flags & 0x40:
        raise ApiError("no credential data")
    cred_len = int.from_bytes(ad[53:55], "big")
    cred_id = ad[55:55 + cred_len]
    cose, _ = cbor_decode(ad, 55 + cred_len)
    if cose.get(3) not in (-7, -257):
        raise ApiError(L("סוג מפתח לא נתמך", "Unsupported key type"))
    store = _passkeys()
    store["keys"].append({"id": b64u(cred_id), "rp": ent["rp"], "alg": cose[3],
                          "key": {str(k): (b64u(v) if isinstance(v, bytes) else v) for k, v in cose.items()},
                          "count": 0, "name": (body.get("name") or L("טלפון", "Phone"))[:40], "created": int(time.time())})
    _save_passkeys(store)
    af_log(f"נוסף מכשיר לכניסה ביומטרית: {body.get('name') or ''}", f"Biometric login added for: {body.get('name') or ''}", kind="power")
    return wa_status({"rp": ent["rp"]})


def bio_on():
    """Fingerprint / Face ID login can be switched off in the settings (config.json "bio_login": false)."""
    return read_json(CONFIG_FILE, {}).get("bio_login", True) is not False


def _need_bio():
    if not bio_on():
        raise ApiError(L("כניסה עם טביעת אצבע כבויה", "Fingerprint login is switched off"))


def wa_enable(body):
    c = read_json(CONFIG_FILE, {})
    c["bio_login"] = bool(body.get("on"))
    write_json(CONFIG_FILE, c)
    if c["bio_login"]:
        af_log("כניסה עם טביעת אצבע הופעלה", "Fingerprint login switched on", kind="power")
    else:
        af_log("כניסה עם טביעת אצבע כובתה", "Fingerprint login switched off", kind="power")
    return {"ok": True, "enabled": c["bio_login"]}


def wa_delete(body):
    store = _passkeys()
    store["keys"] = [k for k in store["keys"] if k["id"] != body.get("id")]
    _save_passkeys(store)
    return wa_status({})


def client_diag(body):
    """The browser reports what it supports, so biometric problems can be diagnosed from the server log."""
    log("client:", "page=" + str(body.get("page", ""))[:20], "host=" + str(body.get("host", ""))[:80],
        "secure=" + str(body.get("secure")), "passkeys=" + str(body.get("pk")), "uvpa=" + str(body.get("uvpa")),
        "ua=" + str(body.get("ua", ""))[:160])
    return {"ok": True}


def _client_resolves_secure(ip):
    """True when this browser can reach the secure name: it comes over Tailscale, or it uses Pi-hole
    as its DNS (Pi-hole answers the secure name with this server's LAN address)."""
    if not ip:
        return False
    try:
        import ipaddress
        a = ipaddress.ip_address(ip.replace("::ffff:", ""))
        if a in ipaddress.ip_network("100.64.0.0/10") or a.is_loopback:
            return True
        r = ftl.call("GET", "/queries?" + urllib.parse.urlencode({"client_ip": str(a), "length": 1,
                                                                   "from": int(time.time()) - 6 * 3600}))
        return bool(r.get("queries"))
    except Exception:
        return False


def wa_login_begin(body):
    rp, origin = (body.get("rp") or "").lower(), body.get("origin") or ""
    if body.get("diag"):
        client_diag(dict(body["diag"], page="login"))
    keys = [k for k in _passkeys()["keys"] if k["rp"] == rp]
    secure = read_json(CONFIG_FILE, {}).get("https_domain", "")
    if secure and rp != secure:
        # opened at the plain address (e.g. http://192.168.1.10): point the login page to the secure name
        return {"none": True, "off": not bio_on(), "https_url": f"https://{secure}/admin/login",
                "has_keys": bio_on() and any(k["rp"] == secure for k in _passkeys()["keys"]),
                "auto": _client_resolves_secure(getattr(_tl, "client", ""))}
    if not bio_on():
        return {"none": True, "off": True}
    if not keys:
        return {"none": True}
    ch = _wa_new_challenge("login", rp, origin)
    return {"publicKey": {"challenge": ch, "rpId": rp, "timeout": 120000, "userVerification": "required",
                          "allowCredentials": [{"type": "public-key", "id": k["id"]} for k in keys]}}


def _verify_sig(k, data, sig):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    key = {int(a): b for a, b in k["key"].items()}
    if k["alg"] == -7:
        pub = ec.EllipticCurvePublicNumbers(int.from_bytes(unb64u(key[-2]), "big"), int.from_bytes(unb64u(key[-3]), "big"),
                                            ec.SECP256R1()).public_key()
        pub.verify(sig, data, ec.ECDSA(hashes.SHA256()))
    else:
        pub = rsa.RSAPublicNumbers(int.from_bytes(unb64u(key[-2]), "big"), int.from_bytes(unb64u(key[-1]), "big")).public_key()
        pub.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())


def wa_login_finish(body):
    _need_bio()
    cdj = unb64u(body["clientDataJSON"])
    ent = _wa_take_challenge(cdj, "login")
    store = _passkeys()
    k = next((x for x in store["keys"] if x["id"] == body.get("id") and x["rp"] == ent["rp"]), None)
    if not k:
        raise ApiError(L("המכשיר הזה לא רשום לכניסה ביומטרית", "This device is not registered for biometric login"))
    ad = unb64u(body["authenticatorData"])
    _flags, count = _check_auth_data(ad, ent["rp"])
    try:
        _verify_sig(k, ad + hashlib.sha256(cdj).digest(), unb64u(body["signature"]))
    except Exception:
        log("webauthn: bad signature for", k["name"])
        raise ApiError(L("אימות נכשל", "Verification failed"))
    if count and k.get("count") and count <= k["count"]:
        raise ApiError(L("אימות נכשל (מונה)", "Verification failed (counter)"))
    k["count"], k["last_used"] = count, int(time.time())
    _save_passkeys(store)
    with open("/etc/pihole/cli_pw", encoding="utf-8") as f:
        pw = f.read().strip()
    sess = ftl._raw("POST", "/auth", {"password": pw}, auth=False).get("session", {})
    if not sess.get("sid"):
        raise ApiError(L("Pi-hole לא יצר התחברות", "Pi-hole did not create a session"))
    log("webauthn: login with", k["name"])
    return {"ok": True, "sid": sess["sid"], "validity": sess.get("validity", 1800)}


# --------------------------------------------------------------------------- HTTPS (needed for biometric login)
def https_status():
    out = {"tailscale": False, "logged_in": False, "dns_name": "", "cert_ready": False, "login_url": ""}
    try:
        r = subprocess.run(["tailscale", "status", "--json"], capture_output=True, text=True, timeout=8)
        if r.returncode in (0, 1) and r.stdout.strip().startswith("{"):
            d = json.loads(r.stdout)
            out["tailscale"] = True
            out["logged_in"] = d.get("BackendState") == "Running"
            out["login_url"] = d.get("AuthURL") or ""
            out["dns_name"] = ((d.get("Self") or {}).get("DNSName") or "").rstrip(".")
            out["cert_ready"] = bool(d.get("CertDomains"))
    except Exception:
        pass
    out["configured"] = read_json(CONFIG_FILE, {}).get("https_domain", "")
    return out


def https_setup(body=None):
    st = https_status()
    if not st["tailscale"]:
        raise ApiError(L("Tailscale לא מותקן בשרת", "Tailscale is not installed on the server"))
    if not st["logged_in"]:
        raise ApiError(L("Tailscale בשרת לא מחובר. התחבר קודם.", "Tailscale on the server is logged out. Log in first."))
    if not st["dns_name"]:
        raise ApiError(L("ב-Tailscale צריך להפעיל MagicDNS ו-HTTPS Certificates (בדף DNS בלוח הבקרה של Tailscale)",
                         "Enable MagicDNS and HTTPS Certificates in the Tailscale admin console (DNS page)"))
    dom = st["dns_name"]
    tmp_c, tmp_k = "/etc/pihole-plus/ts.crt", "/etc/pihole-plus/ts.key"
    r = subprocess.run(["tailscale", "cert", "--cert-file", tmp_c, "--key-file", tmp_k, dom], capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        msg = (r.stderr or r.stdout)
        if "does not support getting TLS certs" in msg:
            raise ApiError(L("ב-Tailscale צריך להפעיל HTTPS Certificates (בתחתית דף DNS בלוח הבקרה של Tailscale)",
                             "Enable HTTPS Certificates at the bottom of the DNS page in the Tailscale admin console"))
        raise ApiError(L("יצירת התעודה נכשלה: ", "Certificate request failed: ") + msg[-200:])
    ensure_lan_dns(dom)
    if ensure_csp(dom):
        threading.Timer(2, osys.service, ("restart", "pihole-FTL")).start()
    pem = open(tmp_k).read() + open(tmp_c).read()
    cur = open("/etc/pihole/tls.pem").read() if os.path.exists("/etc/pihole/tls.pem") else ""
    if cur == pem and read_json(CONFIG_FILE, {}).get("https_domain") == dom:
        return {"ok": True, "url": f"https://{dom}/admin/", "unchanged": True}  # nothing to renew
    if os.path.exists("/etc/pihole/tls.pem") and not os.path.exists("/etc/pihole-plus/tls.pem.orig"):
        subprocess.run(["cp", "-a", "/etc/pihole/tls.pem", "/etc/pihole-plus/tls.pem.orig"])
    with open("/etc/pihole/tls.pem", "w") as f:
        f.write(pem)
    subprocess.run(["chown", "pihole:pihole", "/etc/pihole/tls.pem"])
    os.chmod("/etc/pihole/tls.pem", 0o600)
    subprocess.run(["pihole-FTL", "--config", "webserver.domain", dom], capture_output=True)
    c = read_json(CONFIG_FILE, {})
    c["https_domain"] = dom
    write_json(CONFIG_FILE, c)
    threading.Timer(2, osys.service, ("restart", "pihole-FTL")).start()
    af_log(f"HTTPS הופעל: https://{dom}/admin/", f"HTTPS enabled: https://{dom}/admin/", kind="power")
    return {"ok": True, "url": f"https://{dom}/admin/"}


def lan_ip():
    return osys.lan_ip()


def dns_hosts():
    """Pi-hole's local DNS records (dns.hosts) from pihole.toml; None when it can't be read."""
    try:
        import tomllib
        with open("/etc/pihole/pihole.toml", "rb") as f:
            return list((tomllib.load(f).get("dns") or {}).get("hosts") or [])
    except Exception:
        pass
    try:  # Python < 3.11: the CLI prints JSON for an empty list, "[ a b ]" otherwise
        cur = subprocess.run(["pihole-FTL", "--config", "dns.hosts"], capture_output=True, text=True, timeout=20).stdout.strip()
        return json.loads(cur)
    except Exception:
        return None


def _toml_webserver_headers():
    try:
        import tomllib
        with open("/etc/pihole/pihole.toml", "rb") as f:
            return list((tomllib.load(f).get("webserver") or {}).get("headers") or [])
    except Exception:
        return None


def csp_has(dom):
    h = _toml_webserver_headers()
    if h is None:
        return True  # can't tell: don't report a problem
    csp = [x for x in h if x.lower().startswith("content-security-policy:")]
    return not csp or any(f"https://{dom}" in x for x in csp)


def ensure_csp(dom):
    """Lets the login page at the plain address test whether this device can reach the secure name (it loads
    the Pi-hole logo from there). The secure name is this same server. Returns True when the header changed."""
    h = _toml_webserver_headers()
    if not h or csp_has(dom):
        return False
    new = []
    for x in h:
        if x.lower().startswith("content-security-policy:") and "default-src 'self'" in x:
            x = x.replace("default-src 'self'", f"default-src 'self' https://{dom}", 1)
        new.append(x)
    r = subprocess.run(["pihole-FTL", "--config", "webserver.headers", json.dumps(new)], capture_output=True, text=True, timeout=30)
    log("CSP:", "added " + dom if r.returncode == 0 else r.stderr[-200:])
    return r.returncode == 0


def ensure_lan_dns(dom):
    """Make Pi-hole answer the secure name with the home IP, so phones at home reach the server directly
    over the LAN (no Tailscale app needed) while the certificate still matches the name."""
    ip = lan_ip()
    if not ip:
        return
    entry = f"{ip} {dom}"
    try:
        # pihole-FTL's own CLI (we run as root); the API refuses config changes from a CLI-password session
        hosts = dns_hosts()
        if hosts is None:
            return  # can't read the current list: never overwrite it blindly
        new =[h for h in hosts if not (len(h.split()) >= 2 and dom in h.split()[1:])] + [entry]
        if new != hosts:
            r = subprocess.run(["pihole-FTL", "--config", "dns.hosts", json.dumps(new)], capture_output=True, text=True, timeout=30)
            log("local DNS:", entry, "ok" if r.returncode == 0 else r.stderr[-200:])
    except Exception as e:
        log("local DNS record failed:", e)


CA_DNS = "ca.pi.hole"


def tailscale_ip():
    if not shutil.which("tailscale"):
        return ""
    try:
        out = subprocess.run(["tailscale", "ip", "-4"], capture_output=True, text=True, timeout=8).stdout.split()
        return out[0] if out else ""
    except Exception:
        return ""


def ensure_ca_dns(on=True):
    """The certificate page's short name (http://ca.pi.hole): one record per network, home and Tailscale. Pi-hole
    answers with the address of the network the question came from, so the same name works in both."""
    hosts = dns_hosts()
    if hosts is None:
        return  # can't read the current list: never overwrite it blindly
    want = [f"{ip} {CA_DNS}" for ip in (lan_ip(), tailscale_ip()) if ip] if on else []
    new = [h for h in hosts if CA_DNS not in h.split()[1:]] + want
    if new != hosts:
        r = subprocess.run(["pihole-FTL", "--config", "dns.hosts", json.dumps(new)], capture_output=True, text=True, timeout=30)
        log("local DNS:", CA_DNS, " ".join(want) or "removed", "ok" if r.returncode == 0 else r.stderr[-200:])


def ca_dns_loop():
    """Addresses change (a new Tailscale login, a new home address): keep the short name pointing at them."""
    time.sleep(60)
    while True:
        try:
            if certs_on():
                ensure_ca_dns()
        except Exception as e:
            log("ca name:", e)
        time.sleep(600)


def https_renew_loop():
    """Tailscale certificates last 90 days; tailscale reuses a valid one, so this only restarts FTL on a real renewal."""
    while True:
        time.sleep(24 * 3600)
        try:
            if read_json(CONFIG_FILE, {}).get("https_domain"):
                https_setup()
        except Exception as e:
            log("https renew:", e)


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
                "unblock_device", "update_gravity", "restart_dns", "run_autofix", "reboot_server"]

TOOLS = [
    {"type": "function", "function": {"name": "get_overview", "description": "Today's summary: queries, blocked, blocking state, server state", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "get_top", "description": "Top items today", "parameters": {"type": "object", "properties": {"kind": {"type": "string", "enum": ["blocked_domains", "allowed_domains", "clients", "blocked_clients"]}, "count": {"type": "integer"}}, "required": ["kind"]}}},
    {"type": "function", "function": {"name": "check_domain", "description": "Whether a domain is blocked and why: which lists and rules match it", "parameters": {"type": "object", "properties": {"domain": {"type": "string"}}, "required": ["domain"]}}},
    {"type": "function", "function": {"name": "recent_queries", "description": "Recent DNS queries; filter by device (IP or name), part of a domain, blocked only", "parameters": {"type": "object", "properties": {"client": {"type": "string"}, "domain": {"type": "string"}, "blocked_only": {"type": "boolean"}, "limit": {"type": "integer"}}}}},
    {"type": "function", "function": {"name": "list_devices", "description": "Devices on the network: name, IP, maker, last activity, cut off or not", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "server_health", "description": "Server state: CPU, memory, disk, temperature, services, updates", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "run_diagnostics", "description": "Runs all diagnostics (DNS, services, disk, memory, clock, lists, Pi-hole messages) and returns what is OK, what is not, and the self-repair log", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "list_blocklists", "description": "Subscribed blocklists and how many domains each has", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "internet_status", "description": "Internet connection: latency, DNS speed, outages in the last hour", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "security_score", "description": "Network security score 0-100 with what is missing and tips", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "list_schedules", "description": "Bedtime schedules that cut devices off at set hours", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "propose_action", "description": "Proposes a change to the user; nothing happens until they press Confirm. allow_domain/deny_domain need domain; pause_blocking needs minutes; block_device needs ip, optional minutes (0 = until reconnected) and name; unblock_device needs ip; reboot_server only when really needed.", "parameters": {"type": "object", "properties": {"action": {"type": "string", "enum": ACTION_TYPES}, "domain": {"type": "string"}, "ip": {"type": "string"}, "name": {"type": "string"}, "minutes": {"type": "integer"}, "reason": {"type": "string", "description": "short reason, in the user's language"}}, "required": ["action", "reason"]}}},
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
    if name == "list_schedules":
        return schedules()
    if name == "internet_status":
        n = net_status()
        n["samples"] = n["samples"][-10:]
        return n
    if name == "security_score":
        return security_score()
    if name == "run_diagnostics":
        run_checks(fix=False)
        return autofix_state()
    if name == "propose_action":
        return add_proposal(args, proposals)
    return {"error": "unknown tool"}


def add_proposal(args, proposals):
    a = {k: args.get(k) for k in ("action", "domain", "ip", "name", "minutes", "reason") if args.get(k) is not None}
    if a.get("action") not in ACTION_TYPES:
        return {"error": "unknown action"}
    a["id"] = f"a{len(proposals) + 1}_{int(time.time())}"
    proposals.append(a)
    return {"status": "shown to user, waiting for their confirmation"}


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
        af_log("עדכון רשימות החסימה התחיל", "Blocklist update started", kind="action")
        return {"status": "started"}
    if act == "restart_dns":
        threading.Thread(target=osys.service, args=("restart", "pihole-FTL"), daemon=True).start() if osys.CONTAINER else bg(["pihole", "restartdns"])
        af_log("שרת ה-DNS הופעל מחדש", "DNS server restarted", kind="action")
        return {"status": "started"}
    if act == "run_autofix":
        return autofix_run(fix=True)
    if act == "system_update":
        return run_system_update()
    if act == "ratelimit_relax":
        return ratelimit_relax(a.get("minutes") or 60)
    if act == "ratelimit_restore":
        return ratelimit_restore()
    if act == "reboot_server":
        return power("reboot")
    if act == "shutdown_server":
        return power("shutdown")
    raise ApiError(L("פעולה לא מוכרת", "Unknown action"))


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


def is_keyless(c, name):
    return bool(PROVIDERS[name].get("keyless")) and not c["keys"].get(name)


class ProviderError(ApiError):
    def __init__(self, msg, retry_after=0):
        super().__init__(msg)
        self.retry_after = retry_after


# When a provider's main model is overloaded, try this lighter one before giving up on the provider.
FALLBACK_MODELS = {"gemini": "gemini-flash-lite-latest", "groq": "llama-3.1-8b-instant"}


_use_fallback_until = {}  # provider -> time until which its lighter model is used (main model was down/slow)


def _call_provider(c, name, messages, tools, max_tokens, model=None):
    p = PROVIDERS[name]
    url = c["custom"].get("url") if name == "custom" else p["url"]
    user_model = c["custom"].get("model") if name == "custom" else c["models"].get(name)
    if not model and not user_model and _use_fallback_until.get(name, 0) > time.time():
        model = FALLBACK_MODELS.get(name)
    model = model or user_model or p["model"] or "default"
    fb = FALLBACK_MODELS.get(name) if not user_model and model != FALLBACK_MODELS.get(name) else None

    def try_fallback():
        _use_fallback_until[name] = time.time() + 600
        log("AI", name, "main model failed; using", fb, "for 10 minutes")
        return _call_provider(c, name, messages, tools, max_tokens, model=fb)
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
        with urllib.request.urlopen(req, timeout=60 if p.get("keyless") else 25) as r:
            data = json.loads(r.read())
    except urllib.error.HTTPError as e:
        txt = e.read().decode(errors="replace")[:400]
        log("AI", name, e.code, txt[:200])
        if e.code in (402, 429):
            m = re.search(r"(?:retry[_ ]after\D{0,4}|[Rr]etry (?:in|after) )(\d+)", txt)
            wait = int(m.group(1)) if m else 60
            _cooldown[name] = time.time() + min(wait, 86400)
            raise ProviderError(L(f"{p['name']}: הגיע למגבלת השימוש החינמית", f"{p['name']}: free limit reached"), wait)
        if e.code in (401, 403):
            raise ProviderError(L(f"{p['name']}: המפתח נדחה", f"{p['name']}: key rejected"))
        if e.code >= 500 or e.code == 404:
            if fb:
                return try_fallback()
            _cooldown[name] = time.time() + 60  # overloaded or down: skip it for a minute
        raise ProviderError(L(f"{p['name']}: שגיאה {e.code}", f"{p['name']}: error {e.code}"))
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        log("AI", name, model, "no answer:", getattr(e, "reason", e))
        if fb:
            return try_fallback()
        _cooldown[name] = time.time() + 60
        raise ProviderError(L(f"{p['name']}: אין תשובה", f"{p['name']}: no answer") + f" ({getattr(e, 'reason', e)})")
    except ValueError:
        raise ProviderError(L(f"{p['name']}: תשובה לא תקינה", f"{p['name']}: invalid reply"))
    if not data.get("choices"):
        raise ProviderError(L(f"{p['name']}: תשובה ריקה", f"{p['name']}: empty reply"))
    data["_provider"] = name
    return data


_last_ok = {"name": None}
_cooldown = {}  # provider -> time until which it is skipped after hitting its free limit


def ai_request(messages, tools=None, max_tokens=1500, only=None, wait_max=50):
    """Call providers in order; skip rate-limited ones. If all are rate-limited, wait once (<= wait_max s)."""
    c = ai_conf()
    chain = [n for n in provider_chain(c) if only is None or n in only]
    if not chain:
        raise ApiError("NEED_KEY")
    if _last_ok["name"] in chain:
        chain = [_last_ok["name"]] + [n for n in chain if n != _last_ok["name"]]
    for attempt in range(2):
        now = time.time()
        ready = [n for n in chain if _cooldown.get(n, 0) <= now]
        errors = []
        for name in ready:
            try:
                r = _call_provider(c, name, messages, tools, max_tokens)
                _last_ok["name"] = name
                return r
            except ProviderError as e:
                errors.append(str(e))
                if _last_ok["name"] == name:
                    _last_ok["name"] = None
        waits = [max(0, _cooldown[n] - time.time()) for n in chain if n in _cooldown]
        soonest = min(waits) if waits else None
        if attempt == 0 and soonest is not None and soonest <= wait_max:
            time.sleep(soonest + 1)  # everyone is busy: wait for the first free slot instead of failing
            continue
        raise ApiError(" · ".join(errors[-3:]) or L("כל ספקי ה-AI החינמיים עמוסים כרגע. נסה שוב בעוד דקה.",
                                                    "All free AI providers are busy right now. Try again in a minute."))


def system_prompt(lite=False):
    now = datetime.now().strftime("%d/%m/%Y %H:%M")
    ips = ", ".join(sorted(i for i in own_ips() if ":" not in i)) or "?"
    he = lang() == "he"
    base = (
        "You are the 'AI assistant' of a home server running Pi-hole (network-wide ad and malware blocking). "
        "The user is not necessarily technical.\n"
        f"Now: {now}. Server: {os.uname().nodename}, address: {ips}.\n"
        "Rules:\n"
        + ("- ALWAYS answer in Hebrew. " if he else "- ALWAYS answer in English. ")
        + "Be short, clear and friendly. Lists and **bold** are fine. Write domains as they are.\n"
        "- Never invent data; only use real data" + (" given to you below.\n" if lite else " fetched with the tools.\n")
        + "- Site questions: the check_domain result is the truth. Its 'verdict' says whether the site is REALLY blocked right now "
        "(it resolves the site through Pi-hole and reads what happened to the devices). Never assume a site is blocked just "
        "because the user says so or because it appears in some list. If verdict is 'clean' or 'allowed', say clearly that "
        "Pi-hole does NOT block it, and suggest other causes. If 'blocked', answer in this shape: the site is in category "
        "<categories> and is blocked because <reasons>. If 'blocked_some', say for which devices. Suggest allowing only if it makes sense.\n"
        "- Never suggest allowing porn, gambling, phishing or malware sites.\n"
        "- The server also repairs common problems by itself every 10 minutes (self-repair).\n"
        "- SCOPE: you only help with this home network and server: Pi-hole, blocked or slow sites, devices, internet "
        "connection, Wi-Fi/DNS, network security, parental controls and the server's health. If the user asks about "
        "anything else (general knowledge, homework, writing, coding, recipes, news, chit-chat...), politely decline in "
        "one or two short sentences, without answering it, and say what you can help with instead.\n"
    )
    if lite:
        return base + (
            "- If a change would help, add at the very end one line per change, exactly in this form:\n"
            'ACTION: {"action": "<allow_domain|deny_domain|pause_blocking|resume_blocking|block_device|unblock_device|update_gravity|restart_dns|run_autofix>", '
            '"domain": "...", "ip": "...", "minutes": 5, "reason": "..."}\n'
            "The user confirms with a button, so say you are suggesting it, not that you did it."
        )
    return base + (
        "- Before answering about the network, sites or server, fetch real data with the tools.\n"
        "- Every change is only proposed via propose_action; the user confirms with a button. "
        "Say you proposed it, never that you did it.\n"
        "- If something on the server is wrong, run run_diagnostics; if it can be fixed, propose run_autofix."
    )


DOMAIN_IN_TEXT = re.compile(r"\b((?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,})\b", re.I)


def lite_context(question):
    """One-shot context for keyless providers: collect the data the question most likely needs."""
    q = question.lower()
    ctx = {"overview": t_overview(), "top_blocked_today": t_top("blocked_domains", 8),
           "top_devices_today": t_top("clients", 6)}
    doms = [d for d in DOMAIN_IN_TEXT.findall(question) if not re.match(r"^\d", d)][:3]
    if doms:
        ctx["domain_checks"] = []
        for d in doms:
            try:
                r = check_domain(d)
                ctx["domain_checks"].append({k: r[k] for k in ("domain", "verdict", "summary", "categories", "reasons",
                                                                 "blocked_for", "live_answer")})
            except Exception as e:
                ctx["domain_checks"].append({"domain": d, "error": str(e)})
        ctx["recent_queries_for_domain"] = t_recent("", doms[0], False, 12)
    if re.search(r"device|phone|tv|tablet|laptop|kid|who|ip\b|מכשיר|טלפון|טלוויזיה|טאבלט|מחשב|ילד|מי ", q):
        ctx["devices"] = [dict({k: d[k] for k in ("name", "ip", "vendor", "blocked")},
                               last_seen_min=int((time.time() - d["last"]) / 60))
                          for d in devices()["devices"][:20]]
        ctx["bedtime_schedules"] = schedules()["schedules"]
    if re.search(r"server|slow|health|disk|memory|cpu|update|error|problem|fix|שרת|איטי|בריאות|דיסק|זיכרון|עדכון|שגיאה|בעיה|תקלה|תקן|לא עובד", q):
        h = health()
        h.pop("updates", None)
        ctx["health"] = {k: h[k] for k in ("cpu", "ram", "disk", "temp", "uptime", "reboot_required")}
        ctx["diagnostics"] = [{"id": c["id"], "level": c["level"], "label": c["en"]} for c in run_checks(fix=False)]
        ctx["recent_repairs"] = events(5)
    if re.search(r"internet|slow|speed|ping|wifi|אינטרנט|איטי|מהירות|אבטחה|security|secure|מאובטח", q):
        n = net_status()
        ctx["internet"] = {k: n[k] for k in ("now", "uptime_pct", "avg_ping", "down_since")}
        ctx["security"] = security_score()
    if re.search(r"suspicious|now|recent|block|חשוד|עכשיו|לאחרונה|נחסם|חסום", q):
        ctx["recent_blocked"] = t_recent("", "", True, 15)
    return ctx


ACTION_LINE = re.compile(r"^\s*ACTION:\s*(\{.*\})\s*$", re.M)


def ai_chat_lite(history):
    question = next((m["content"] for m in reversed(history) if m.get("role") == "user"), "")
    ctx = json.dumps(lite_context(question), ensure_ascii=False, default=str)[:7000]
    msgs = [{"role": "system", "content": system_prompt(lite=True) + "\n\nLIVE DATA (JSON):\n" + ctx}]
    for m in history[-6:]:
        if m.get("role") in ("user", "assistant") and isinstance(m.get("content"), str):
            msgs.append({"role": m["role"], "content": m["content"][:1500]})
    c = ai_conf()
    keyless = [n for n in provider_chain(c) if is_keyless(c, n)] or None
    r = ai_request(msgs, None, 900, only=keyless)
    text = (r["choices"][0]["message"].get("content") or "").strip()
    proposals = []
    for m in ACTION_LINE.finditer(text):
        try:
            add_proposal(json.loads(m.group(1)), proposals)
        except Exception:
            pass
    text = ACTION_LINE.sub("", text).strip()
    return {"reply": text or L("לא התקבלה תשובה.", "No answer received."), "actions": proposals, "tools": ["lite"],
            "provider": PROVIDERS.get(r.get("_provider"), {}).get("name", r.get("_provider"))}


def ai_chat(history):
    c = ai_conf()
    chain = provider_chain(c)
    keyed = [n for n in chain if not is_keyless(c, n)]
    if not chain:
        raise ApiError("NEED_KEY")
    if not keyed:
        return ai_chat_lite(history)
    try:
        return ai_chat_tools(history, keyed)
    except ApiError:
        if any(is_keyless(c, n) for n in chain):
            return ai_chat_lite(history)  # every keyed provider failed: fall back to a one-shot answer
        raise


def ai_chat_tools(history, providers):
    msgs = [{"role": "system", "content": system_prompt()}]
    for m in history[-16:]:
        if m.get("role") in ("user", "assistant") and isinstance(m.get("content"), str):
            msgs.append({"role": m["role"], "content": m["content"][:4000]})
    proposals, used, provider = [], [], None
    for _ in range(7):
        r = ai_request(msgs, TOOLS, only=providers, wait_max=20)
        provider = r.get("_provider")
        msg = r["choices"][0]["message"]
        calls = msg.get("tool_calls") or []
        if not calls:
            return {"reply": (msg.get("content") or "").strip() or L("לא התקבלה תשובה.", "No answer received."),
                    "actions": proposals, "tools": used, "provider": PROVIDERS.get(provider, {}).get("name", provider)}
        msgs.append({"role": "assistant", "content": msg.get("content") or "", "tool_calls": calls})
        for call in calls:
            fn = call.get("function", {})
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
            msgs.append({"role": "tool", "tool_call_id": call.get("id") or name, "name": name,
                         "content": json.dumps(result, ensure_ascii=False, default=str)[:12000]})
    return {"reply": L("הבדיקה ארכה יותר מדי. נסה לשאול בצורה ממוקדת יותר.", "That took too long. Try a more specific question."),
            "actions": proposals, "tools": used}


_insight = {}


def ai_insight(force=False):
    if not provider_chain(ai_conf()):
        return {"need_key": True}
    if not _insight:  # survive backend restarts: an insight costs a slow call to the AI provider
        try:  # an insight written before the last boot describes a server state that is gone (updates, uptime)
            boot = time.time() - float(open("/proc/uptime").read().split()[0])
        except Exception:
            boot = 0
        _insight.update({k: v for k, v in read_json(INSIGHT_FILE, {}).items() if v.get("at", 0) > boot})
    cached = _insight.get(lang())
    if not force and cached and time.time() - cached["at"] < 3 * 3600:
        return cached
    c = ai_conf()
    if not force and all(is_keyless(c, n) for n in provider_chain(c)):
        return {"ask": True}  # no provider was chosen here, so nothing about the home goes to a public service until someone asks for it
    fresh = [dict(e, hours_ago=round((time.time() - e["t"]) / 3600, 1)) for e in events(6) if time.time() - e["t"] < 12 * 3600][:3]
    rl = []
    try:
        rl = [{"device": c["name"], "ip": c["ip"], "still_limited": c["active"], "peak_per_min": c["peak_rpm"],
               "top_domain": c["top"][0]["domain"] if c["top"] else "", "hours_ago": round((time.time() - c["start"]) / 3600, 1)}
              for c in ratelimit_status()["clients"]]
    except Exception:
        pass
    data = {"overview": t_overview(), "top_blocked": t_top("blocked_domains", 8),
            "top_clients": t_top("clients", 6), "recent_events": fresh, "rate_limited_last_24h": rl}
    r = ai_request([
        {"role": "system", "content": "You analyse a home network. Write 3 to 4 very short insights (one line each, "
                                      "each starting with a fitting emoji) about today's network and server state, "
                                      "based only on the data. Mention anything unusual or one useful tip. No title. "
                                      + ("Write in Hebrew." if lang() == "he" else "Write in English.")},
        {"role": "user", "content": json.dumps(data, ensure_ascii=False, default=str)[:5000]},
    ], max_tokens=500)
    text = (r["choices"][0]["message"].get("content") or "").strip()
    _insight[lang()] = {"text": text, "at": int(time.time())}
    try:
        write_json(INSIGHT_FILE, _insight)
    except Exception:
        pass
    return _insight[lang()]


def ai_config_get():
    c = ai_conf()
    provs = {}
    for name, p in PROVIDERS.items():
        key = c["keys"].get(name) or ""
        provs[name] = {"name": p["name"], "signup": p["signup"], "keyless": bool(p.get("keyless")),
                       "default_model": p["model"], "model": c["models"].get(name, ""),
                       "has_key": bool(key), "key_hint": ("…" + key[-4:]) if key else "",
                       "ready": provider_ready(c, name),
                       "cooldown": max(0, int(_cooldown.get(name, 0) - time.time()))}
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
                raise ApiError(L("המפתח נראה לא תקין", "That key doesn't look valid"))
            c["keys"][prov] = k
        if prov == "custom" and not body.get("remove_key"):
            url = str(body.get("url") or c["custom"].get("url") or "").strip()
            if url and not re.match(r"^https?://[^\s'\"]+$", url):
                raise ApiError(L("כתובת לא תקינה", "Invalid URL"))
            c["custom"] = {"url": url, "model": str(body.get("model") or c["custom"].get("model") or "").strip()[:120]}
        elif "model" in body:
            m = str(body.get("model") or "").strip()[:120]
            if m:
                c["models"][prov] = m
            else:
                c["models"].pop(prov, None)
    write_json(AI_FILE, c)
    _insight.clear()
    _last_ok["name"] = None
    return ai_config_get()


def ai_test(body=None):
    c = ai_conf()
    prov = (body or {}).get("provider")
    msgs = [{"role": "user", "content": "Answer in one word in " + ("Hebrew" if lang() == "he" else "English") + ": are you working?"}]
    if prov in PROVIDERS:
        if not provider_ready(c, prov):
            raise ApiError(L("הספק הזה עוד לא מוגדר", "This provider is not set up yet"))
        r = _call_provider(c, prov, msgs, None, 300)
    else:
        r = ai_request(msgs, max_tokens=300)
    return {"ok": True, "provider": PROVIDERS[r["_provider"]]["name"],
            "reply": (r["choices"][0]["message"].get("content") or "").strip()}


# --------------------------------------------------------------------------- YouTube ads
# Ads come from the same servers as the videos, so DNS alone can't block them. Two ways around that:
#  * TVs: iSponsorBlockTV (its own user + Python environment) joins the TV's YouTube app, mutes ads and presses "Skip".
#  * Browsers: the block page service takes the ad list out of YouTube's pages. It needs the home certificate on the device,
#    so it is switched on per device under "Certificates".
YT_ENV, YT_DATA, YT_UNIT, YT_USER = "/opt/isponsorblocktv", "/var/lib/isponsorblocktv", "pihole-plus-youtube", "isponsorblock"
YT_VERSION = "2.11.0"
YT_GROUP, YT_COMMENT = "pihole-plus-youtube-browser", "pihole-plus: YouTube in the browser through the ad remover"
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_yt_job = {"kind": "", "running": False, "error": "", "msg": ""}
_yt_lock = threading.Lock()


def _yt_conf():
    return read_json(f"{YT_DATA}/config.json", {})


def _yt_save(c):
    path = f"{YT_DATA}/config.json"
    write_json(path, c, 0o640)
    shutil.chown(path, YT_USER, YT_USER)
    if c.get("devices"):
        osys.service("enable", YT_UNIT)
        osys.service("restart", YT_UNIT)
    else:
        osys.service("disable", YT_UNIT)


def _yt_id(screen_id):
    return hashlib.sha256(screen_id.encode()).hexdigest()[:12]  # the real id lets anyone control the TV: never sent out


def youtube_status():
    installed = os.path.exists(f"{YT_ENV}/bin/iSponsorBlockTV")
    active = installed and osys.active(YT_UNIT)
    web = load_state().get("youtube_web", [])
    return {"installed": installed, "active": active, "job": dict(_yt_job),
            "tvs": [{"id": _yt_id(d["screen_id"]), "name": d.get("name") or "YouTube"} for d in _yt_conf().get("devices", [])],
            "web": {"available": certs_on(), "macs": web}}


def _run_job(job, kind, fn):
    """Runs fn in the background; the screen follows it through job."""
    with _yt_lock:
        if job["running"]:
            raise ApiError(L("כבר רצה פעולה, חכה רגע", "Something is already running, wait a moment"))
        job.update(kind=kind, running=True, error="", msg="")
    ui = lang()

    def work():
        _tl.lang = ui
        try:
            job["msg"] = fn() or ""
        except ApiError as e:
            job["error"] = str(e)
        except Exception as e:
            log("job", kind, "failed:", repr(e))
            job["error"] = L("הפעולה נכשלה", "It failed") + ": " + str(e)[:160]
        finally:
            job["running"] = False
    threading.Thread(target=work, daemon=True).start()


def _yt_run(kind, fn):
    _run_job(_yt_job, kind, fn)
    return youtube_status()


def _yt_install():
    def sh(*cmd, timeout=600):
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if r.returncode:
            raise ApiError((r.stderr or r.stdout).strip()[-200:])
    python = osys.python_between((3, 11), (3, 14))
    if not python:
        raise ApiError(L("צריך בשרת Python בגרסה 3.11 עד 3.14", "The server needs Python 3.11 to 3.14"))
    if not osys.system_user(YT_USER, YT_DATA):
        raise ApiError(L("יצירת משתמש המערכת נכשלה", "Creating the system user failed"))
    sh("install", "-d", "-o", YT_USER, "-g", YT_USER, "-m", "750", YT_DATA)
    sh(python, "-m", "venv", "--clear", YT_ENV)
    sh(f"{YT_ENV}/bin/pip", "install", "-q", f"isponsorblocktv=={YT_VERSION}")
    if not _yt_conf():
        _yt_save({"devices": [], "skip_categories": ["sponsor"], "skip_count_tracking": False, "mute_ads": True, "skip_ads": True,
                  "minimum_skip_length": 1, "auto_play": True, "join_name": "Pi-hole Plus", "apikey": "", "channel_whitelist": [],
                  "use_proxy": False})
    af_log("הותקנה חסימת פרסומות יוטיוב לטלוויזיות", "YouTube ad skipping for TVs installed", kind="action")
    return L("הותקן ✓", "Installed ✓")


def _yt_find(*args):
    r = subprocess.run([f"{YT_ENV}/bin/python", "/opt/pihole-plus/backend/youtube_tv.py", *args], capture_output=True, text=True, timeout=90)
    line = next((x for x in r.stdout.splitlines() if x.startswith("RESULT ")), None)
    if line is None:
        log("youtube helper:", (r.stderr or r.stdout)[-400:])
        raise ApiError(L("החיפוש נכשל", "The search failed"))
    return json.loads(line[7:])


def _yt_add(found, name=""):
    c = _yt_conf()
    known = {d["screen_id"] for d in c.get("devices", [])}
    new = [d for d in found if d["screen_id"] not in known]
    for d in new:
        c.setdefault("devices", []).append({"screen_id": d["screen_id"], "name": (name or d["name"])[:40], "offset": 0})
    if new:
        _yt_save(c)
    return new


def youtube_scan(body):
    def work():
        new = _yt_add(_yt_find("scan"))
        return (L("נוספו: ", "Added: ") + ", ".join(d["name"] for d in new)) if new else \
            L("לא נמצאה טלוויזיה חדשה. פתח את יוטיוב בטלוויזיה ונסה שוב, או הוסף עם קוד.", "No new TV found. Open YouTube on the TV and try again, or add it with a code.")
    return _yt_run("scan", work)


def youtube_add(body):
    code = re.sub(r"\D", "", str(body.get("code") or ""))
    if len(code) != 12:
        raise ApiError(L("הקוד צריך להיות 12 ספרות", "The code has 12 digits"))
    name = str(body.get("name") or "").strip()[:40]

    def work():
        found = _yt_find("add", code)
        if not found:
            raise ApiError(L("הקוד לא התקבל. הוצא קוד חדש בטלוויזיה ונסה שוב.", "The code was not accepted. Get a new code on the TV and try again."))
        _yt_add(found, name)
        return L("הטלוויזיה חוברה ✓", "TV connected ✓")
    return _yt_run("add", work)


def youtube_remove(body):
    c = _yt_conf()
    c["devices"] = [d for d in c.get("devices", []) if _yt_id(d["screen_id"]) != body.get("id")]
    _yt_save(c)
    return youtube_status()


def _ensure_youtube_group():
    ip = lan_ip()
    if not ip:
        raise ApiError(L("לא נמצאה כתובת השרת ברשת", "The server's home address was not found"))
    gid = next((g["id"] for g in all_groups() if g["name"] == YT_GROUP), None)
    if gid is None:
        gid = ftl.call("POST", "/groups", {"name": YT_GROUP, "enabled": True, "comment": "Managed by Pi-hole Plus, do not add devices by hand: without the home certificate (TVs, apps) YouTube stops opening"})["groups"][0]["id"]
    # the home IPv6 address too (fd..., it stays the same); without it IPv6 devices get an unusable "::"
    v6 = sorted(a for a in own_ips() if a.lower().startswith("fd") and not a.lower().startswith("fd7a:115c:a1e0"))
    old = next((d["domain"] for d in ftl.call("GET", "/domains/deny/regex").get("domains", []) if d.get("comment") == YT_COMMENT), "")
    keep = next((a for a in v6 if old.endswith("reply=" + a)), v6[0] if v6 else "")
    want = rf"^(www|m)\.youtube\.com$;reply={ip}" + (f";reply={keep}" if keep else "")
    mine = [d for d in ftl.call("GET", "/domains/deny/regex").get("domains", []) if d.get("comment") == YT_COMMENT]
    for d in mine:
        if d["domain"] != want or d.get("groups") != [gid]:
            ftl.call("DELETE", "/domains/deny/regex/" + q(d["domain"]))
    if not any(d["domain"] == want and d.get("groups") == [gid] for d in mine):
        ftl.call("POST", "/domains/deny/regex", {"domain": want, "comment": YT_COMMENT, "groups": [gid], "enabled": True})
    return gid


def youtube_web_set(body):
    """Sends one device's www.youtube.com to the ad remover (by MAC, so a new IP doesn't matter)."""
    mac, on = str(body.get("mac") or "").lower(), bool(body.get("on"))
    if not MAC_RE.match(mac):
        raise ApiError(L("מזהה מכשיר לא תקין", "Invalid device id"))
    if on and not certs_on():
        raise ApiError(L("קודם הפעל את מסך התעודות", "Turn on the certificate component first"))
    st = load_state()
    if any(mac in (i.get("more") or {}) for i in [*st.get("blocked", {}).values(), *st.get("focus", {}).values()]):
        raise ApiError(L("המכשיר מנותק או במצב שיעורים. סיים את זה קודם.", "This device is cut off or in homework mode. End that first."))
    if on and "youtube" in st.get("apps", {}).get(mac, []):
        raise ApiError(L("יוטיוב חסום לגמרי במכשיר הזה. פתח אותו קודם במסך המכשירים, ב\"חסימת אפליקציות\".", "YouTube is blocked on this device. Open it first in Home devices, under Block apps."))
    if on and "youtube" in load_state().get("safe_search", {}).get(mac, []):
        raise ApiError(L("במכשיר הזה פועל יוטיוב מוגבל (חיפוש בטוח). כבה אותו קודם במסך המכשירים.",
                         "Restricted YouTube (safe search) is on for this device. Turn it off first in Home devices."))
    if on:
        d = next((d for d in devices()["devices"] if str(d.get("mac") or "").lower() == mac), {})
        if re.search(r"\blg\b|lge|webos|\btv\b|טלוויזיה|roku|chromecast|bravia|playstation|xbox|nintendo", f"{d.get('vendor') or ''} {d.get('name') or ''}".lower()):
            raise ApiError(L("בטלוויזיות וקונסולות זה ימנע מיוטיוב להיפתח. חבר אותן בחלק של הטלוויזיות, למעלה.",
                             "On TVs and consoles this would stop YouTube from opening. Connect them in the TV section above."))
    with state_lock:
        gid = _ensure_youtube_group()
        c = find_client(mac)
        groups = [g for g in (c["groups"] if c else [0]) if g != gid] + ([gid] if on else [])
        if c and not on and (c.get("comment") or "") in (YT_COMMENT, *OWN_COMMENTS) and groups == [0]:
            ftl.call("DELETE", "/clients/" + q(c["client"]))  # the entry was made only for this
        elif c:
            ftl.call("PUT", "/clients/" + q(c["client"]), {"groups": groups, "comment": c.get("comment") or ""})
        elif on:
            ftl.call("POST", "/clients", {"client": mac, "groups": groups, "comment": YT_COMMENT})
        st = load_state()
        st["youtube_web"] = [m for m in st.get("youtube_web", []) if m != mac] + ([mac] if on else [])
        save_state(st)
    return youtube_status()


def youtube_client(ip):
    """Asked by the proxy: may this address use the ad remover? Not while the device is cut off or in homework mode."""
    ip = str(ip or "").replace("::ffff:", "")
    st = load_state()
    if not IP_RE.match(ip) or not st.get("youtube_web"):
        return {"on": False}
    pairs = neigh_macs()
    mac = next((m for a, m in pairs if a == ip), "")
    ips = {a for a, m in pairs if m == mac} | {ip}
    busy = any(a in st.get("blocked", {}) or a in st.get("focus", {}) for a in ips)
    return {"on": mac in st["youtube_web"] and not busy}


# --------------------------------------------------------------------------- home certificate + block page
# blockpage/server.mjs (Node) takes ports 80/443 in front of Pi-hole's own web server. It shows the block page, hands out the
# home certificate and takes the ads out of YouTube's pages. Off until someone turns it on under "Certificates"; turning it
# off puts Pi-hole's port and blocking mode back as they were.
BP_CONF, BP_UNIT, BP_CA = f"{CONF_DIR}/blockpage.json", "pihole-plus-blockpage", f"{CONF_DIR}/ca"
CA_DAYS = 7300  # 20 years
CERTS_FILE = "/var/lib/pihole-plus/certs.json"  # mac -> what is known about the certificate on that device
DEFAULT_PORTS = "80o,443os,[::]:80o,[::]:443os"
_cert_job = {"kind": "", "running": False, "error": "", "msg": ""}
_certs_lock = threading.Lock()


def certs_on():
    return os.path.exists(BP_CONF)


def _ftl_conf(key, value=None):
    cmd = ["pihole-FTL", "--config", key] + ([value] if value is not None else [])
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if value is not None and r.returncode:
        raise ApiError(f"{key}: " + (r.stderr or r.stdout).strip()[-200:])
    return r.stdout.strip()


def _cert_info(path):
    r = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-subject", "-enddate", "-fingerprint", "-sha256", "-nameopt", "multiline"],
                       capture_output=True, text=True, timeout=10)
    name = re.search(r"commonName\s*=\s*(.+)", r.stdout)
    end = re.search(r"notAfter=(.+)", r.stdout)
    fp = re.search(r"Fingerprint=([0-9A-F:]+)", r.stdout)
    if not (name and end and fp):
        return None
    return {"name": name.group(1).strip(), "fingerprint": ":".join(fp.group(1).split(":")[:8]),
            "until": int(datetime.strptime(end.group(1).strip(), "%b %d %H:%M:%S %Y %Z").timestamp())}


def certs_status():
    out = {"on": certs_on(), "active": False, "job": dict(_cert_job), "url": "", "roots": [], "lang": "auto", "warn": "", "devices": {},
           "youtube": load_state().get("youtube_web", [])}
    if not out["on"]:
        return out
    conf = read_json(BP_CONF, {})
    ca = conf.get("dir") or BP_CA
    out["active"] = osys.active(BP_UNIT)
    out["url"] = f"http://{lan_ip() or 'pi.hole'}/ca"
    hosts = dns_hosts() or []
    out["name_url"] = f"http://{CA_DNS}" if any(CA_DNS in h.split()[1:] for h in hosts) else ""
    out["tailscale"] = any(CA_DNS in h.split()[1:] and re.match(r"100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.", h) for h in hosts)
    out["lang"] = conf.get("lang") or "auto"
    for f, label in (("ca-cert.pem", ""), ("apple-root.pem", "iPhone / iPad")):
        info = _cert_info(f"{ca}/{f}") if os.path.exists(f"{ca}/{f}") else None
        if info:
            out["roots"].append(dict(info, **{"for": label}))
    if not _cert_job["running"]:
        if not out["active"]:
            out["warn"] = L("השירות של מסך החסימה לא פועל.", "The block page service is not running.")
        elif _ftl_conf("dns.blocking.mode").upper() not in ("IP", "IP_NODATA_AAAA"):
            out["warn"] = L("מצב החסימה ב-Pi-hole שונה, לכן מסך החסימה לא מופיע. הפעלה מחדש תתקן את זה.",
                            "Pi-hole's blocking mode was changed, so the block page doesn't show. Restarting it here fixes that.")
    out["devices"] = read_json(CERTS_FILE, {})
    out["page"] = blockpage_info()
    return out


def neigh_macs():
    """[(address, mac)] of devices the server has talked to on the home network."""
    out = subprocess.run(["ip", "neigh", "show"], capture_output=True, text=True, timeout=5).stdout
    return [(x.split()[0], x.split("lladdr ")[1].split()[0].lower()) for x in out.splitlines() if "lladdr " in x]


def cert_seen(body):
    """Reported by the block page service: a device downloaded the certificate, or its browser was tested for trusting it."""
    ip = str(body.get("ip") or "")
    mac = next((m for a, m in neigh_macs() if a == ip), "") if IP_RE.match(ip) else ""
    if not mac:
        return {"ok": False}
    with _certs_lock:
        known = read_json(CERTS_FILE, {})
        d = known.pop(mac, {})
        if body.get("os") in ("iPhone", "iPad", "Android", "Windows", "Mac", "Linux"):
            d["os"] = body["os"]
        if body.get("event") == "download":
            d["downloaded"] = int(time.time())
        else:
            d.update(ok=bool(body.get("ok")), blocked=bool(body.get("blocked")), checked=int(time.time()))
        known[mac] = d
        write_json(CERTS_FILE, dict(list(known.items())[-200:]), 0o600)  # the most recent 200
    return {"ok": True}


def _wait_http(url, seconds=40):
    for _ in range(seconds):
        try:
            with urllib.request.urlopen(url, timeout=4):
                return True
        except urllib.error.HTTPError:
            return True  # it answers; 401/403 is fine
        except Exception:
            time.sleep(1)
    return False


def _port_owners(port):
    """Programs other than Pi-hole and this component that hold a port (Tailscale keeps to its own address)."""
    ours = {"pihole-FTL"} | ({"node", "MainThread"} if osys.active(BP_UNIT) else set())
    if osys.CONTAINER and re.search(rf"(^|[,:]){port}[a-z]*(,|$)", _ftl_conf("webserver.port")):
        ours.add("?")  # a container may not look into FTL's process, and it is FTL's own port
    return osys.port_owners(port) - ours


def _refresh_ftl_base():
    global FTL
    FTL = ftl_base()


def _ftl_web(port, mode):
    """Move Pi-hole's web server and set how blocked names are answered, then wait until it is back."""
    # stop first: a running FTL reloads itself when its settings change, and a restart in the middle of that hangs for a minute
    # (in a container FTL can't be stopped without ending the container; there it reloads itself)
    if not osys.CONTAINER:
        osys.service("stop", "pihole-FTL")
    try:
        _ftl_conf("webserver.port", port)
        _ftl_conf("dns.blocking.mode", mode)
    finally:
        if osys.CONTAINER:
            time.sleep(4)
        else:
            osys.service("start", "pihole-FTL")
    _refresh_ftl_base()
    if not _wait_http(FTL + "/auth"):
        raise ApiError(L("ממשק Pi-hole לא עלה", "Pi-hole's web interface did not come up"))


def _certs_stop():
    """Pi-hole gets its ports and blocking mode back. Also used by the uninstaller."""
    saved = read_json(BP_CONF, {}).get("saved") or {}
    osys.service("disable", BP_UNIT)
    _ftl_web(saved.get("port") or DEFAULT_PORTS, saved.get("mode") or "NULL")
    try:
        ensure_ca_dns(False)
    except Exception:
        pass
    if os.path.exists(BP_CONF):
        os.remove(BP_CONF)
    _services_cache["list"] = None


def _make_ca(folder):
    os.makedirs(folder, mode=0o700, exist_ok=True)
    key, crt = f"{folder}/ca-key.pem", f"{folder}/ca-cert.pem"
    if os.path.exists(key) and os.path.exists(crt):
        return  # devices already trust this one
    # made here, never shipped: every install has its own key. The name tells two homes apart and says nothing about this one.
    name = "Pi-hole Plus Home " + secrets.token_hex(2).upper()
    r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", str(CA_DAYS), "-keyout", key, "-out", crt,
                        "-subj", "/CN=" + name, "-addext", "basicConstraints=critical,CA:TRUE",
                        "-addext", "keyUsage=critical,keyCertSign,cRLSign"], capture_output=True, text=True, timeout=60)
    if r.returncode:
        raise ApiError(L("יצירת התעודה נכשלה: ", "Creating the certificate failed: ") + r.stderr.strip()[-200:])
    os.chmod(key, 0o600)


def _node_major():
    try:
        return int(re.match(r"v(\d+)", subprocess.run(["node", "--version"], capture_output=True, text=True, timeout=10).stdout).group(1))
    except Exception:
        return 0


def _certs_start():
    # everything that can say "no" comes first, before anything is changed
    if _node_major() < 18:
        osys.install("node")
        if _node_major() < 18:
            raise ApiError(L("צריך Node.js 18 ומעלה, והגרסה במאגר של המערכת ישנה יותר. התקן אותו ונסה שוב.",
                             "Node.js 18 or newer is needed and this system's packages are older. Install it and try again."))
    if not re.search(r"OpenSSL ([3-9]|\d\d)\.", subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout):
        raise ApiError(L("צריך OpenSSL 3 ומעלה בשרת", "The server needs OpenSSL 3 or newer"))
    if osys.bridged():
        raise ApiError(L("ה-container רץ ברשת הפנימית של Docker ולא רואה את הבית. צריך להריץ אותו עם network_mode: host.",
                         "The container runs on Docker's own network and can't see the home. Run it with network_mode: host."))
    if not lan_ip():
        raise ApiError(L("לא נמצאה כתובת השרת ברשת", "The server's home address was not found"))
    busy = _port_owners(80) | _port_owners(443)
    if busy:
        raise ApiError(L("תוכנה אחרת משתמשת בפורטים 80/443: ", "Another program uses ports 80/443: ") + ", ".join(sorted(busy)))
    if re.sub(r"[\s\[\]\"]", "", _ftl_conf("webserver.acl")):
        raise ApiError(L("ב-Pi-hole מוגדרת רשימת כתובות מורשות לממשק (webserver.acl), והיא לא תעבוד מאחורי הרכיב הזה. לא הפעלתי.",
                         "Pi-hole limits which addresses may open its interface (webserver.acl). That can't work behind this component, so it was not turned on."))
    old = read_json(BP_CONF, {})
    conf = dict(old)
    port, mode = _ftl_conf("webserver.port"), _ftl_conf("dns.blocking.mode")
    conf.setdefault("saved", {"port": port, "mode": mode})
    conf.setdefault("lang", lang())
    conf.setdefault("dir", BP_CA)
    new_port = port
    if {"80", "443"} & set(re.findall(r"(?:^|[,:])(\d+)[a-z]*(?=,|$)", port.replace(" ", ""))):
        import socket
        for n in range(8880, 8900):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", n)) != 0:
                    conf["admin_port"], new_port = n, f"127.0.0.1:{n}o"
                    break
        else:
            raise ApiError(L("לא נמצא פורט פנוי", "No free port was found"))
    else:
        conf["admin_port"] = int(re.search(r":(\d+)/", ftl_base()).group(1))
    _make_ca(conf["dir"])
    write_json(BP_CONF, conf, 0o600)
    try:
        if new_port != port or mode.upper() not in ("IP", "IP_NODATA_AAAA"):
            _ftl_web(new_port, mode if mode.upper() in ("IP", "IP_NODATA_AAAA") else "IP")
        osys.service("enable", BP_UNIT)
        osys.service("restart", BP_UNIT)
        # Pi-hole's interface through the new front door, and https with the home certificate
        good = _wait_http("http://127.0.0.1/admin/login", 25) and subprocess.run(
            ["curl", "-sf", "-m", "10", "--cacert", f"{conf['dir']}/ca-cert.pem", "-o", "/dev/null", f"https://{lan_ip()}/ca-ok.gif"]).returncode == 0
        if not good:
            why = osys.logs(BP_UNIT)
            log("block page did not start:", why)
            raise ApiError(L("מסך החסימה לא עלה, והכול הוחזר למצב הקודם", "The block page did not start; everything was put back"))
    except Exception:
        if not old:
            _certs_stop()
        raise
    _services_cache["list"] = None
    try:
        ensure_ca_dns()
    except Exception as e:
        log("ca name:", e)
    af_log("מסך החסימה ותעודת הבית הופעלו", "The block page and home certificate were turned on", kind="action")
    fw = subprocess.run(["ufw", "status"], capture_output=True, text=True).stdout if shutil.which("ufw") else ""
    if "Status: active" in fw and not re.search(r"^(443|Anywhere\s+ALLOW)", fw, re.M):
        return L("פועל ✓ אבל חומת האש (ufw) לא פותחת את פורט 443, לכן אתרים חסומים ייטענו לאט. כדי לפתוח: sudo ufw allow 443/tcp",
                 "On ✓ But the firewall (ufw) doesn't open port 443, so blocked sites will hang. To open it: sudo ufw allow 443/tcp")
    if shutil.which("firewall-cmd") and subprocess.run(["firewall-cmd", "--state"], capture_output=True).returncode == 0 \
            and subprocess.run(["firewall-cmd", "--query-service=https"], capture_output=True).returncode \
            and subprocess.run(["firewall-cmd", "--query-port=443/tcp"], capture_output=True).returncode:
        return L("פועל ✓ אבל חומת האש (firewalld) לא פותחת את פורט 443, לכן אתרים חסומים ייטענו לאט. כדי לפתוח: sudo firewall-cmd --permanent --add-service=https && sudo firewall-cmd --reload",
                 "On ✓ But the firewall (firewalld) doesn't open port 443, so blocked sites will hang. To open it: sudo firewall-cmd --permanent --add-service=https && sudo firewall-cmd --reload")
    return L("פועל ✓ עכשיו התקן את התעודה במכשירים.", "On ✓ Now install the certificate on your devices.")


def _certs_off():
    for mac in list(load_state().get("youtube_web", [])):
        youtube_web_set({"mac": mac, "on": False})
    _certs_stop()
    af_log("מסך החסימה ותעודת הבית כובו", "The block page and home certificate were turned off", kind="action")
    return L("כובה. Pi-hole חזר להגדרות הקודמות.", "Off. Pi-hole is back to its previous settings.")


def certs_job(kind):
    if kind == "stop" and not certs_on():
        return certs_status()
    _run_job(_cert_job, kind, _certs_start if kind == "start" else _certs_off)
    return certs_status()


def certs_renew(body=None):
    """Restarts the 20 years of the home certificate. Same key and name, so devices that installed it earlier keep working."""
    if not certs_on():
        raise ApiError(L("לא זמין", "Not available"))
    ca = read_json(BP_CONF, {}).get("dir") or BP_CA
    ext = f"{ca}/renew.cnf"
    made = []
    with _certs_lock:
        try:
            with open(ext, "w") as f:
                f.write("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
            # (certificate, signed by, signer's key); the cross-signed one is the home certificate signed by the other root
            for crt, by, key in (("ca-cert.pem", None, "ca-key.pem"), ("apple-root.pem", None, "apple-root.key"), ("ca-cross.pem", "apple-root.pem", "apple-root.key")):
                path = f"{ca}/{crt}"
                if not os.path.exists(path):
                    continue
                signer = f"{ca}/{by}.new" if by else path + ".new"
                # a new serial number: browsers reject two different certificates with the same one
                cmd = ["openssl", "x509", "-in", f"{ca}/ca-cert.pem.new" if by else path, "-days", str(CA_DAYS - (10 if by else 0)), "-sha256", "-set_serial", "0x4" + secrets.token_hex(15),
                       "-clrext", "-extfile", ext, "-out", path + ".new"]
                cmd += ["-CA", signer, "-CAkey", f"{ca}/{key}"] if by else ["-signkey", f"{ca}/{key}"]
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                made.append(path)
                if r.returncode or subprocess.run(["openssl", "verify", "-CAfile", signer, path + ".new"], capture_output=True).returncode:
                    log("certificate renewal failed:", crt, r.stderr[-300:])
                    raise ApiError(L("ההארכה נכשלה, התעודה הקודמת נשארה", "Extending failed, the previous certificate was kept"))
            for path in made:  # only now that all of them are good
                os.chmod(path + ".new", 0o644)
                os.replace(path + ".new", path)
        finally:
            for f in [ext] + [m + ".new" for m in made]:
                if os.path.exists(f):
                    os.remove(f)
    osys.service("restart", BP_UNIT)
    af_log("תוקף תעודת הבית הוארך ל-20 שנה", "The home certificate was extended to 20 years", kind="action")
    return certs_status()


def certs_lang(body):
    if not certs_on() or body.get("lang") not in ("he", "en", "auto"):
        raise ApiError(L("לא זמין", "Not available"))
    c = read_json(BP_CONF, {})
    c["lang"] = body["lang"]
    write_json(BP_CONF, c, 0o600)
    osys.service("restart", BP_UNIT)
    return certs_status()


# --------------------------------------------------------------------------- a block page of one's own
# The HTML is kept as it was uploaded; server.mjs fills in the site's name when it serves it. An upload is first a draft,
# so it can be looked at before anyone sees it.
PAGE_FILE = f"{CONF_DIR}/blockpage.html"
PAGE_META = f"{CONF_DIR}/blockpage-page.json"  # {"live": {...}, "draft": {...}, "ask": true}
PAGE_MAX = 3 * 1024 * 1024


def _page_file(which):
    return PAGE_FILE if which == "live" else PAGE_FILE.replace(".html", "-draft.html")


def blockpage_info():
    m = read_json(PAGE_META, {})
    return dict({w: m.get(w) if os.path.exists(_page_file(w)) else None for w in ("live", "draft")}, ask=m.get("ask", True))


def _page_missing(text):
    """Files the page expects next to it. Only the HTML is kept, so they would not load."""
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    refs = re.findall(r"""<(?:img|script|source|video|audio|iframe|embed)\b[^>]*?\ssrc\s*=\s*["']?([^"'\s>]+)""", text, re.I)
    refs += re.findall(r"""<link\b[^>]*?\shref\s*=\s*["']?([^"'\s>]+)""", text, re.I)
    refs += re.findall(r"""url\(\s*["']?([^"')\s]+)""", text, re.I)
    out = []
    for r in refs:
        if not re.match(r"(?:[a-z][a-z0-9+.-]*:|//|#|\{\{|/__pp/|\$|&)", r, re.I) and r not in out:
            out.append(r[:80])
    return out[:8]


def blockpage_upload(body):
    if not certs_on():
        raise ApiError(L("קודם הפעל את מסך החסימה", "Turn on the block page first"))
    text = body.get("html")
    if not isinstance(text, str) or "\0" in text or not re.search(r"<(!doctype|html|head|body|div|main|section|style|h1|p)\b", text, re.I):
        raise ApiError(L("זה לא קובץ HTML", "This is not an HTML file"))
    size = len(text.encode("utf-8", "replace"))
    if size > PAGE_MAX:
        raise ApiError(L("הקובץ גדול מ-3MB. הקטן את התמונות שבתוכו.", "The file is larger than 3 MB. Make the pictures in it smaller."))
    name = re.sub(r"[\x00-\x1f<>/\\\\]", "", str(body.get("name") or "")).strip()[:80] or "page.html"
    with open(_page_file("draft") + ".tmp", "w", encoding="utf-8", errors="replace", newline="") as f:
        f.write(text)
    os.replace(_page_file("draft") + ".tmp", _page_file("draft"))
    m = read_json(PAGE_META, {})
    m["draft"] = {"name": name, "size": size, "at": int(time.time()), "missing": _page_missing(text),
                  "has_domain": bool(re.search(r"\{\{\s*domain\s*\}\}|data-pp\s*=\s*[\"']?domain", text)),
                  "has_ask": bool(re.search(r"data-pp\s*=\s*[\"']?request|/__pp/request", text))}
    write_json(PAGE_META, m, 0o600)
    return certs_status()


def blockpage_set(body):
    """do: use (the draft becomes the block page), drop (forget the draft), default (back to the built-in page), ask (on/off)"""
    do, m = body.get("do"), read_json(PAGE_META, {})
    if do == "use":
        if not m.get("draft") or not os.path.exists(_page_file("draft")):
            raise ApiError(L("לא הועלה דף", "No page was uploaded"))
        os.replace(_page_file("draft"), _page_file("live"))
        m["live"] = m.pop("draft")
        af_log(f"דף חסימה חדש: {m['live']['name']}", f"New block page: {m['live']['name']}", kind="action")
    elif do in ("drop", "default"):
        which = "draft" if do == "drop" else "live"
        m.pop(which, None)
        if os.path.exists(_page_file(which)):
            os.remove(_page_file(which))
    elif do == "ask":
        m["ask"] = bool(body.get("on"))
    else:
        raise ApiError(L("לא זמין", "Not available"))
    write_json(PAGE_META, m, 0o600)
    return certs_status()


# --------------------------------------------------------------------------- what is really blocked, for which devices
# In Pi-hole a list protects only the groups it is assigned to. A device moved to its own group (a TV, a child's tablet)
# silently loses everything else; this shows it and closes it.
FILTERS = {
    "ads": {"he": "פרסומות ומעקב", "en": "Ads and trackers", "list": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            "probe": ["doubleclick.net", "googleads.g.doubleclick.net", "pagead2.googlesyndication.com", "app-measurement.com", "ib.adnxs.com", "cdn.taboola.com"],
            "rules": [r"(^|\.)(doubleclick\.net|googlesyndication\.com|googleadservices\.com|app-measurement\.com|samba\.tv|adnxs\.com|adsrvr\.org|taboola\.com|outbrain\.com)$"]},
    "extra": {"he": "פרסומות ומעקב שהרשימות הרגילות מפספסות", "en": "Ads and trackers that ordinary lists miss", "list": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
              "he_sub": "רשתות פרסום באפליקציות, חלונות קופצים, אתרי התחזות ודיווחי שימוש של מכשירים",
              "en_sub": "Ad networks in apps, pop-ups, fake sites and usage reports sent by devices",
              "probe": ["ssb-global.smartadserver.com", "ep1.adtrafficquality.google", "rtb.ads.vungle.com", "tags.creativecdn.com", "srv.scalibur.io", "noti-asia.adsmoloco.com", "bidding.fyber.com", "ads.kway.co.il"],
              "own": True, "rules": []},
    "tv": {"he": "פרסומות של יצרניות הטלוויזיות", "en": "Ads by TV makers", "list": "",
           "probe": ["us.ad.lgsmartad.com", "us.info.lgsmartad.com", "lgads.tv", "config.samsungads.com", "ads.samsung.com", "samsungacr.com"],
           "rules": [r"(^|\.)lgsmartad\.com$", r"(^|\.)rdx2\.(nextlgsdp|lgtvsdp)\.com$",
                     r"(^|\.)(lgads\.tv|samsungads\.com|ads\.samsung\.com|samsungacr\.com|ads\.roku\.com|smartclip\.net|alphonso\.tv)$"]},
    "adult": {"he": "אתרי מבוגרים", "en": "Adult sites", "list": "https://blocklistproject.github.io/Lists/porn.txt",
              "probe": ["pornhub.com", "de.pornhub.com", "xvideos.com", "xnxx.com", "www.xhamster.com", "m.chaturbate.com", "stripchat.com", "onlyfans.com"],
              "rules": [r"(^|\.)(pornhub[a-z]*|xvideos[0-9]*|xnxx[0-9]*|xhamster[a-z0-9]*|xhaccess|redtube|youporn|tube8|spankbang|eporner|chaturbate|stripchat|bongacams[0-9]*|livejasmin|cam4|camsoda|onlyfans|fansly|brazzers|hqporner|beeg|txxx|tnaflix|drtuber|porntrex|missav[0-9]*|nhentai|hanime|rule34|erome|fapello|coomer|kemono|simpcity|thothub|sxyprn|faphouse|motherless|thisvid|ixxx|noodlemagazine|adultfriendfinder)\.[a-z]{2,}(\.[a-z]{2})?$",
                        r"\.(xxx|porn|sex|adult)$"]},
    "gambling": {"he": "הימורים", "en": "Gambling", "list": "https://blocklistproject.github.io/Lists/gambling.txt",
                 "probe": ["bet365.com", "888casino.com", "pokerstars.com", "williamhill.com", "betfair.com", "1xbet.com", "stake.com"],
                 "rules": [r"(^|\.)(bet365|888casino|888poker|888sport|pokerstars|williamhill|betfair|1xbet|stake|unibet|bwin|betway|ladbrokes|paddypower|draftkings|fanduel|partypoker|casumo|leovegas)\.[a-z]{2,}(\.[a-z]{2})?$"]},
    "bypass": {"he": "עקיפת החסימה (DNS מוצפן)", "en": "Getting around the blocking (encrypted DNS)", "list": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/doh.txt",
               "he_sub": "אפליקציות ודפדפנים ששואלים שרת DNS אחר במקום את Pi-hole",
               "en_sub": "Apps and browsers that ask another DNS server instead of Pi-hole",
               "he_note": "טלפון שהוגדר בו DNS פרטי של ספק אחר יישאר בלי אינטרנט עד שההגדרה תבוטל.",
               "en_note": "A phone set to another company's private DNS has no internet until that setting is turned off.",
               "probe": ["dns.google", "cloudflare-dns.com", "chrome.cloudflare-dns.com", "dns.quad9.net", "doh.opendns.com", "dns.nextdns.io", "dns.adguard-dns.com"],
               "own": True, "rules": []},
}
FILTER_COMMENT = "Pi-hole Plus: "
_filters_lock = threading.Lock()


def _client_groups(device, clients):
    """The groups Pi-hole uses for a device: its own entry first (address, then MAC), then the smallest subnet, then Default."""
    import ipaddress
    mac = (device.get("mac") or "").lower()
    by = {str(c.get("client") or "").lower().replace("-", ":"): c.get("groups") or [] for c in clients}
    for k in [a.lower() for a in device["ips"]] + [mac]:
        if k and k in by:
            return by[k]
    best = None
    for c in clients:
        try:
            net = ipaddress.ip_network(str(c.get("client")), strict=False)
            if any(":" in a and net.version == 6 or "." in a and net.version == 4 for a in device["ips"]) \
                    and any(ipaddress.ip_address(a) in net for a in device["ips"]) and (best is None or net.prefixlen > best[0]):
                best = (net.prefixlen, c.get("groups") or [])
        except ValueError:
            continue
    return best[1] if best else [0]


def _probe(domain):
    """(allow, deny) as sets of groups for one address; -1 marks a list that is not assigned to any group."""
    res = ftl.call("GET", f"/search/{q(domain)}?partial=false&N=100&debug=false").get("search", {})
    allow, deny, lists = set(), set(), []
    for r in res.get("domains", []):
        if r.get("enabled") and not (r.get("comment") or "").startswith("pihole-plus"):  # not the temporary cut-offs
            (allow if r.get("type") == "allow" else deny).update(r.get("groups") or [])
    for g in res.get("gravity", []):
        if g.get("enabled"):
            (allow if g.get("type") == "allow" else deny).update(g.get("groups") or [])
            if g.get("type") != "allow":
                lists.append(g)
    return allow, deny, lists


def filters_status(body=None):
    groups = {g["id"]: g for g in all_groups()}
    clients = ftl.call("GET", "/clients").get("clients", [])
    internal = {i for i, g in groups.items() if g["name"].startswith("pihole-plus")}
    profiles = {(0,): {"groups": [0], "devices": []}}
    for d in devices()["devices"]:
        gs = tuple(sorted(x for x in _client_groups(d, clients) if x not in internal and groups.get(x, {}).get("enabled")))
        profiles.setdefault(gs, {"groups": list(gs), "devices": []})["devices"].append(d["name"] or d["vendor"] or d["ip"])
    found = {c: [_probe(p) for p in f["probe"]] for c, f in FILTERS.items()}
    ours = load_state().get("filters", {})
    out = []
    for gs, p in profiles.items():
        mine = set(gs)
        target = 0 if 0 in mine else (min(mine) if mine else None)  # where a fix goes
        cats = []
        for c, f in FILTERS.items():
            hit = [bool(deny & mine) and not allow & mine for allow, deny, _ in found[c]]
            cats.append({"id": c, "label": L(f["he"], f["en"]), "sub": L(f.get("he_sub", ""), f.get("en_sub", "")), "note": L(f.get("he_note", ""), f.get("en_note", "")),
                         "blocked": sum(hit), "total": len(hit), "undo": f"{c}:{target}" in ours,
                         "exception": any(allow & mine for allow, _, _ in found[c])})
        out.append({"target": target, "names": [groups[g]["name"] for g in gs], "default": gs == (0,), "devices": p["devices"], "cats": cats})
    out.sort(key=lambda x: (not x["default"], -len(x["devices"])))
    ho = _dns_handout.get("result")
    return {"profiles": out, "updating": _gravity_running(), "others": (ho or {}).get("others", [])[:3]}


def _gravity_running():
    return subprocess.run(["pgrep", "-f", "gravity.sh"], capture_output=True).returncode == 0


def _set_groups(kind, item, groups):
    """Writes the groups of a list or a rule; everything else about it stays."""
    if kind == "list":
        ftl.call("PUT", f"/lists/{q(item['address'])}?type=block", {"type": "block", "comment": item.get("comment"), "enabled": item["enabled"], "groups": sorted(groups)})
    else:
        ftl.call("PUT", f"/domains/deny/regex/{q(item['domain'])}", {"type": "deny", "kind": "regex", "comment": item.get("comment"), "enabled": item["enabled"], "groups": sorted(groups)})


def filters_set(body):
    """Blocks a category for one group, or takes back exactly what was added here."""
    cat, on = str(body.get("cat") or ""), bool(body.get("on"))
    f = FILTERS.get(cat)
    group = next((g for g in all_groups() if g["id"] == body.get("group")), None)
    if not f or not group:
        raise ApiError(L("הקבוצה לא נמצאה", "Group not found"))
    gid, key = group["id"], f"{cat}:{group['id']}"
    with _filters_lock:
        rules = {d["domain"]: d for d in ftl.call("GET", "/domains/deny/regex").get("domains", [])}
        lists = {l["address"]: l for l in ftl.call("GET", "/lists").get("lists", []) if l.get("type") == "block"}
        done = load_state().get("filters", {}).get(key) or {"lists": [], "rules": []}
        gravity = False
        if on:
            for dom in f["rules"]:
                d = rules.get(dom)
                if d is None:
                    ftl.call("POST", "/domains/deny/regex", {"domain": dom, "comment": FILTER_COMMENT + f["en"], "groups": [gid], "enabled": True})
                elif gid not in d["groups"]:
                    _set_groups("rule", d, set(d["groups"]) | {gid})
                else:
                    continue
                done["rules"].append(dom)
            # lists this Pi-hole already has for the subject, or the well-known one
            # (one that covers at least half of the addresses: an ad list that happens to name one such site is not it)
            hits = [a for p in f["probe"] for a in {g["address"] for g in _probe(p)[2]}] if f["list"] and not f.get("own") else []
            have = {a for a in hits if a in lists and hits.count(a) * 2 >= len(f["probe"])}
            if f["list"] and not have and f["list"] not in lists:
                ftl.call("POST", "/lists?type=block", {"address": f["list"], "type": "block", "comment": FILTER_COMMENT + f["en"], "groups": [gid], "enabled": True})
                done["lists"].append(f["list"])
                gravity = True
            elif f["list"] and not have and gid not in lists[f["list"]]["groups"]:
                have = {f["list"]}
            for a in have:
                if gid not in lists[a]["groups"]:
                    _set_groups("list", lists[a], set(lists[a]["groups"]) | {gid})
                    done["lists"].append(a)
        else:
            for kind, names, items, path in (("rule", done["rules"], rules, "/domains/deny/regex/{}"), ("list", done["lists"], lists, "/lists/{}?type=block")):
                for n in names:
                    it = items.get(n)
                    if not it:
                        continue
                    left = set(it["groups"]) - {gid}
                    if not left and (it.get("comment") or "").startswith(FILTER_COMMENT):
                        ftl.call("DELETE", path.format(q(n)))
                    else:
                        _set_groups(kind, it, left)
        with state_lock:
            st = load_state()
            all_ = st.setdefault("filters", {})
            if on and (done["lists"] or done["rules"]):
                all_[key] = done
            else:
                all_.pop(key, None)
            save_state(st)
    if gravity:
        bg(["pihole", "-g"])
    af_log(f"{f['he']}: {'נחסמו' if on else 'החסימה בוטלה'} בקבוצה {group['name']}", f"{f['en']}: {'blocked' if on else 'no longer blocked'} for the group {group['name']}", kind="action")
    time.sleep(1.5)  # Pi-hole reloads its rules
    return filters_status()


# --------------------------------------------------------------------------- sites whose ads are left alone
# "Don't block ads on this site." DNS can't see which page asked for an address, and the ad networks a site uses also serve
# thousands of others, so allowing them outright would bring the ads back everywhere. Instead: the site's own addresses are
# always allowed, and the networks it uses open only for the device that is visiting it, while it is visiting: a browser on
# the site asks for its address again whenever the last answer expires, so silence for a little longer means it has left.
SITE_GROUP = "pihole-plus-sites"
SITE_COMMENT = "Pi-hole Plus: site exception"
SITE_LEARN = 12         # seconds after a request to the site in which other blocked requests are taken to belong to it
SITE_BATCH = 4          # seconds to gather what a site also uses before it is added, in one change
SITE_MAX = 200
GOOGLE_ADS = ("doubleclick.net", "googlesyndication.com", "googleadservices.com", "adtrafficquality.google", "googletagservices.com",
              "2mdn.net", "adservice.google.com", "google-analytics.com", "googletagmanager.com", "imasdk.googleapis.com")
NEVER_OPEN = {"phishing", "scam", "ransomware", "malware", "crypto", "porn", "gambling", "drugs"}
_sites_lock = threading.RLock()
_site_open = {}  # address of a device -> {"until", "window", "name", "site"}


def site_of(host):
    """news.mako.co.il -> mako.co.il"""
    p = host.split(".")
    n = 3 if len(p) > 2 and len(p[-1]) == 2 and p[-2] in ("co", "com", "org", "net", "gov", "ac", "muni", "k12", "edu", "or", "ne", "go") else 2
    return ".".join(p[-n:])


def _site_rx(d):
    return r"(\.|^)" + re.escape(d) + "$"


def _under(host, domains):
    p = host.split(".")
    return next((d for d in (".".join(p[i:]) for i in range(len(p) - 1)) if d in domains), None)


def _site_candidate(host):
    """What to open for a blocked address a site uses: the whole network if all of it is blocked, else only the address.
    "" = not blocked, or never to be opened (dangerous, adult or gambling)."""
    host = host.lower().rstrip(".")
    if not DOMAIN_RE.match(host) or "." not in host:
        return ""

    def blocked(d):
        res = ftl.call("GET", f"/search/{q(d)}?partial=false&N=100&debug=false").get("search", {})
        lists = [g for g in res.get("gravity", []) if g.get("enabled") and g.get("type") != "allow"]
        rules = [r for r in res.get("domains", []) if r.get("enabled") and r.get("type") == "deny" and not (r.get("comment") or "").startswith("pihole-plus")]
        why = [f"{g.get('address') or ''} {g.get('comment') or ''}" for g in lists] + [r.get("comment") or "" for r in rules]
        return bool(lists or rules), any(categorize(w)["key"] in NEVER_OPEN for w in why) \
            or any(re.search(rx, d) for c in ("adult", "gambling") for rx in FILTERS[c]["rules"])
    hit, no = blocked(host)
    if not hit or no:
        return ""
    top = site_of(host)
    if top != host:
        hit, no = blocked(top)
        if hit and not no:
            return top
    return host


def _site_scan(site):
    """Addresses named in the site's front page and two of its inner pages."""
    hosts, inner = set(), []

    def page(url):
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36",
                                                   "Accept": "text/html,*/*;q=0.5", "Accept-Language": "he,en;q=0.7"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.read(3_000_000).decode("utf-8", "ignore"), r.geturl()
    for start in (f"https://www.{site}/", f"https://{site}/"):
        try:
            text, url = page(start)
        except Exception:
            continue
        hosts |= set(re.findall(r"//([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)", text.replace("\\/", "/")))
        links = {urllib.parse.urljoin(url, h) for h in re.findall(r'href=["\']([^"\'#]+)', text)}
        inner = sorted((u for u in links if u.startswith("http") and site_of(urllib.parse.urlsplit(u).hostname or "") == site
                        and not re.search(r"\.(css|js|png|jpe?g|svg|ico|xml|json|woff2?)(\?|$)", u)), key=len, reverse=True)[:2]
        break
    for u in inner:
        try:
            hosts |= set(re.findall(r"//([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)", page(u)[0].replace("\\/", "/")))
        except Exception:
            pass
    return {h.lower() for h in hosts}


def _sites():
    return load_state().get("sites", {})


def _site_group(create=True):
    gid = next((g["id"] for g in all_groups() if g["name"] == SITE_GROUP), None)
    if gid is None and create:
        gid = ftl.call("POST", "/groups", {"name": SITE_GROUP, "enabled": True, "comment": "Managed by Pi-hole Plus: devices visiting a site whose ads are left alone"})["groups"][0]["id"]
    return gid


def _sites_apply():
    """Makes Pi-hole's allow rules match the saved sites."""
    with _sites_lock:
        sites = _sites()
        gid = _site_group(create=bool(sites))
        normal = sorted(normal_group_ids())
        want = {}
        for site, s in sites.items():
            want[_site_rx(site)] = set(normal)
            for n in s["networks"]:
                want.setdefault(_site_rx(n), set()).update(normal + [gid] if s["mode"] == "always" else [gid])
        have = {d["domain"]: d for d in ftl.call("GET", "/domains/allow/regex").get("domains", [])}
        new = {}
        for rx, gs in want.items():
            d = have.get(rx)
            if d is None:
                new.setdefault(tuple(sorted(gs)), []).append(rx)
            elif (d.get("comment") or "") == SITE_COMMENT and set(d["groups"]) != gs:
                ftl.call("PUT", "/domains/allow/regex/" + q(rx), {"comment": SITE_COMMENT, "groups": sorted(gs), "enabled": True})
        for gs, rxs in new.items():
            ftl.call("POST", "/domains/allow/regex", {"domain": rxs, "comment": SITE_COMMENT, "groups": list(gs), "enabled": True})
        for rx, d in have.items():
            if (d.get("comment") or "") == SITE_COMMENT and rx not in want:
                ftl.call("DELETE", "/domains/allow/regex/" + q(rx))
        if not sites and gid is not None:
            _site_close_all(gid)
            ftl.call("DELETE", "/groups/" + q(SITE_GROUP))


def _site_learn(site, hosts):
    """Adds the blocked ones among these addresses to the site. Returns what was added."""
    s = _sites().get(site)
    if not s:
        return []
    known = set(s["networks"]) | {site}
    add = []
    for h in sorted(set(hosts)):
        if len(known) > SITE_MAX:
            break
        if _under(h, known) or _under(h, s.get("ignored", [])):
            continue
        c = _site_candidate(h)
        if c and c not in known and c not in s.get("ignored", []):
            known.add(c)
            add.append(c)
    if add:
        with state_lock:
            st = load_state()
            if site in st.get("sites", {}):
                st["sites"][site]["networks"] = sorted(set(st["sites"][site]["networks"]) | set(add))
                save_state(st)
        _sites_apply()
    return add


def _site_window(host):
    """Seconds without a request after which the device is no longer on the site: the life of the answer it got, and a bit."""
    out = subprocess.run(["dig", "+noall", "+answer", "+time=2", "+tries=1", "@127.0.0.1", host], capture_output=True, text=True, timeout=6).stdout
    ttl = [int(x) for x in re.findall(r"^\S+\s+(\d+)\s+IN", out, re.M)]
    return min(330, max(60, (min(ttl) if ttl else 60) + 45))


def _site_open_for(ip, window, site):
    """Puts a visiting device in the group that may reach the ad networks, on top of the groups it has. Returns its addresses."""
    with state_lock:
        st = load_state()
        dev = next((d for d in devices()["devices"] if ip in d["ips"]), None) or {"ips": [ip], "mac": ""}
        clients = ftl.call("GET", "/clients").get("clients", [])
        gid = _site_group()
        blocked = next((g["id"] for g in all_groups() if g["name"] == BLOCK_GROUP), None)
        groups = _client_groups(dict(dev, ips=[ip]), clients)
        if blocked in groups:
            return dev["ips"]
        if gid not in groups:
            own = next((c for c in clients if str(c["client"]).lower() == ip.lower()), None)
            mac = (dev.get("mac") or "").lower()
            if not own and MAC_RE.match(mac):  # one entry for all the device's addresses
                own = next((c for c in clients if str(c["client"]).lower() == mac), None)
            if own:
                ftl.call("PUT", "/clients/" + q(own["client"]), {"groups": sorted(set(own["groups"]) | {gid}), "comment": own.get("comment") or ""})
            else:
                subnet = any("/" in str(c["client"]) for c in clients)  # these beat an entry by MAC
                ftl.call("POST", "/clients", {"client": mac if MAC_RE.match(mac) and not subnet else ip, "groups": sorted(set(groups) | {gid}), "comment": SITE_COMMENT})
        for a in set(dev["ips"]) | {ip}:
            _site_open[a] = {"until": time.time() + window, "window": window, "name": dev.get("name") or dev.get("vendor") or ip, "site": site}
        if site in st.get("sites", {}):
            st["sites"][site]["visited"] = int(time.time())
            save_state(st)
    return dev["ips"]


def _site_close_all(gid, keep=()):
    """Takes devices whose visit ended out of the group; entries made only for a visit are deleted."""
    with state_lock:
        for c in ftl.call("GET", "/clients").get("clients", []):
            if gid not in (c.get("groups") or []) or str(c["client"]).lower() in keep:
                continue
            if (c.get("comment") or "") == SITE_COMMENT:
                ftl.call("DELETE", "/clients/" + q(c["client"]))
            else:
                ftl.call("PUT", "/clients/" + q(c["client"]), {"groups": [g for g in c["groups"] if g != gid] or [0], "comment": c.get("comment") or ""})


_visits = {}  # device -> (site, when it last asked for it)
_same = {}    # a device asks from several addresses (IPv4 and IPv6): address -> the one it is known by here
_visit_lock = threading.Lock()


def _site_visit(ip, host, site, mode, when):
    """A device asked for an address of an excepted site."""
    with _visit_lock:
        me = _same.get(ip, ip)
        if when > _visits.get(me, ("", 0))[1]:
            _visits[me] = (site, when)
        if mode != "visit":
            return
        o = _site_open.get(ip)
        if not o:
            for a in _site_open_for(ip, 90, site):  # open first, then find out for how long
                _same[a] = me
            o, window = _site_open.get(ip), _site_window(host)
            for a in [a for a in _site_open if o and _same.get(a, a) == me]:
                _site_open[a]["window"] = window
        for a in [a for a in _site_open if o and _same.get(a, a) == me]:
            _site_open[a].update(until=when + _site_open[a]["window"], site=site)


def sites_watch():
    """Follows Pi-hole's own log, which has each request within a few milliseconds: a page asks for its ads half a second
    after it opens, too soon for the loop below. Without the log (it can be switched off) the loop does it alone."""
    f, ino, rest, checked, sites = None, None, "", 0, {}
    while True:
        try:
            if time.time() - checked > 2:
                checked = time.time()
                sites = _sites()
                path = "/var/log/pihole/pihole.log"
                st = os.stat(path) if sites and os.path.exists(path) else None
                if f and (not st or st.st_ino != ino or st.st_size < f.tell()):  # rotated or emptied
                    f.close()
                    f = None
                if st and not f:
                    f, ino, rest = open(path, errors="ignore"), st.st_ino, ""
                    f.seek(0, 2)
            text = f.read() if f else ""
            if not text:
                time.sleep(0.03 if f else 2)
                continue
            *lines, rest = (rest + text).split("\n")
            for ln in lines:
                m = re.search(r"query\[[^\]]+\] (\S+) from (\S+)", ln)
                site = m and _under(m.group(1).lower(), sites)
                if site and m.group(2) not in ("127.0.0.1", "::1") and m.group(2) not in own_ips():
                    _site_visit(m.group(2), m.group(1), site, sites[site]["mode"], time.time())
        except Exception as e:
            log("site exceptions watch:", e)
            time.sleep(5)


def sites_loop():
    cursor, swept, recent, pending = time.time(), 0, {}, {}
    while True:
        pause = 0.25
        try:
            sites = _sites()
            now = time.time()
            if not sites:
                cursor = now
                time.sleep(3)
                continue
            rows = ftl.call("GET", f"/queries?from={cursor - 1:.3f}&length=1000").get("queries", [])
            pause = min(5, max(0.25, (time.time() - now) * 15))  # at most a few percent of a slow machine
            fresh = sorted((r for r in rows if r["time"] > cursor), key=lambda r: r["time"])
            for r in fresh:
                cursor = max(cursor, r["time"])
                ip, d = (r.get("client") or {}).get("ip") or "", (r.get("domain") or "").lower()
                if ip in ("127.0.0.1", "::1", "") or ip in own_ips():
                    continue
                site = _under(d, sites)
                if site:
                    _site_visit(ip, d, site, sites[site]["mode"], r["time"])
                elif r.get("status") in BLOCKED_STATUSES:
                    v = _visits.get(_same.get(ip, ip))
                    key = (_same.get(ip, ip), d)
                    # what the device also asks for when it is not on the site (an app in the background) is not the site's
                    if v and r["time"] - v[1] <= SITE_LEARN and now - recent.get(key, 0) > 1800:
                        p = pending.setdefault(v[0], [now, set()])
                        p[1].add(d)
                    elif not v or r["time"] - v[1] > 120:
                        recent[key] = now
            # a page asks for many blocked addresses at once: each change reloads every list in Pi-hole and holds its
            # answers meanwhile, so what a site also uses goes in together, a few seconds after the first of it
            for site in [s for s, p in pending.items() if now - p[0] >= SITE_BATCH]:
                added = _site_learn(site, pending.pop(site)[1])
                if added:
                    log("site exception", site, "also uses", ", ".join(added))
            left =[a for a, o in _site_open.items() if o["until"] <= now]
            if left or now - swept > 60:
                swept = now
                with _visit_lock:
                    for a in [a for a, o in _site_open.items() if o["until"] <= now]:  # again: a visit may have come in between
                        _site_open.pop(a)
                    for k in [k for k, t in recent.items() if now - t > 1800]:
                        recent.pop(k)
                    gid = _site_group(create=False)
                    if gid is not None:
                        by_mac = {str(d.get("mac") or "").lower() for d in devices()["devices"] if any(a in _site_open for a in d["ips"])}
                        _site_close_all(gid, keep={a.lower() for a in _site_open} | by_mac)
        except Exception as e:
            log("site exceptions loop:", e)
            pause = 10
        time.sleep(pause)


def sites_status(body=None):
    now = time.time()
    return {"sites": [{"domain": d, "mode": s["mode"], "networks": s["networks"], "added": s.get("added", 0), "visited": s.get("visited", 0),
                       "open": sorted({o["name"] for o in _site_open.values() if o["site"] == d and o["until"] > now})}
                      for d, s in sorted(_sites().items())]}


def site_add(body):
    raw = str(body.get("site") or "").strip().lower()
    host = urllib.parse.urlsplit(raw if "://" in raw else "http://" + raw).hostname or ""
    if not DOMAIN_RE.match(host) or "." not in host or re.fullmatch(r"[0-9.]+", host):
        raise ApiError(L("כתוב כתובת של אתר, למשל mako.co.il", "Type a site's address, for example mako.co.il"))
    site, mode = site_of(host), "always" if body.get("mode") == "always" else "visit"
    with state_lock:
        st = load_state()
        s = st.setdefault("sites", {}).setdefault(site, {"networks": [], "ignored": [], "added": int(time.time())})
        s["mode"] = mode
        save_state(st)
    _sites_apply()
    hosts = _site_scan(site)
    # (a site that refuses the server: start with Google's, most sites have them; the rest is learned on the first visit)
    _site_learn(site, hosts | set(GOOGLE_ADS) if not hosts or any(_under(h, GOOGLE_ADS) for h in hosts) else hosts)
    af_log(f"הפרסומות באתר {site} לא נחסמות", f"Ads on {site} are no longer blocked", kind="action")
    return dict(sites_status(), added=site, reached=bool(hosts))


def site_remove(body):
    """Forgets a site, or one network of it (which is then not learned again)."""
    site, net = str(body.get("domain") or ""), str(body.get("network") or "")
    with state_lock:
        st = load_state()
        s = st.get("sites", {}).get(site)
        if not s:
            raise ApiError(L("האתר לא נמצא", "Site not found"))
        if net:
            s["networks"] = [n for n in s["networks"] if n != net]
            s["ignored"] = sorted(set(s.get("ignored", [])) | {net})
        else:
            st["sites"].pop(site)
            for a in [a for a, o in _site_open.items() if o["site"] == site]:
                _site_open.pop(a)
        save_state(st)
    _sites_apply()
    if not net:
        af_log(f"הפרסומות באתר {site} נחסמות שוב", f"Ads on {site} are blocked again", kind="action")
    return sites_status()


# --------------------------------------------------------------------------- "why is this blocked", in plain words for the block page
# What a category means for someone who reached a blocked page: (what the address is, why it is blocked)
WHY = {
    "phishing": (("לפי רשימות האבטחה, האתר מתחזה לאתר אחר כדי לגנוב סיסמאות או פרטי תשלום.", "According to security lists, this site pretends to be another one to steal passwords or payment details."),
                 ("החסימה מונעת הזנת פרטים בטעות. גם מרשת אחרת לא כדאי להזין בו סיסמה או כרטיס אשראי.", "The block keeps anyone from entering details by mistake. Don't enter a password or card number there from another network either.")),
    "scam": (("לפי רשימות האבטחה, האתר קשור להונאות, למשל חנויות מזויפות או הבטחות לכסף.", "According to security lists, this site is tied to scams, such as fake shops or promises of money."),
             ("החסימה מגינה מפני תשלום או מסירת פרטים לנוכלים.", "The block protects against paying or giving details to scammers.")),
    "ransomware": (("לפי רשימות האבטחה, הכתובת משמשת תוכנות כופר, שנועלות קבצים ודורשות תשלום.", "According to security lists, this address is used by ransomware, which locks files and demands payment."),
                   ("החסימה מונעת מהתוכנה להגיע למחשב או לתקשר עם מי שמפעיל אותה.", "The block keeps it from reaching the computer or talking to whoever runs it.")),
    "malware": (("לפי רשימות האבטחה, הכתובת קשורה לתוכנות זדוניות.", "According to security lists, this address is tied to malicious software."),
                ("החסימה מונעת הורדה של קובץ מזיק, או תקשורת של תוכנה כזאת עם מי שמפעיל אותה.", "The block prevents downloading a harmful file, or such software talking to whoever runs it.")),
    "crypto": (("לפי רשימות החסימה, האתר כורה מטבעות דיגיטליים דרך הדפדפן של מי שנכנס אליו.", "According to the blocklists, this site mines cryptocurrency through its visitors' browsers."),
               ("כרייה כזאת מאטה את המכשיר ומרוקנת את הסוללה, בלי לבקש רשות.", "Such mining slows the device down and drains its battery without asking.")),
    "porn": (("אתר עם תוכן למבוגרים.", "A site with adult content."),
             ("ברשת הזאת אתרים למבוגרים חסומים.", "Adult sites are blocked on this network.")),
    "gambling": (("אתר הימורים.", "A gambling site."), ("ברשת הזאת אתרי הימורים חסומים.", "Gambling sites are blocked on this network.")),
    "drugs": (("לפי רשימות החסימה, אתר שקשור לסמים.", "According to the blocklists, a site related to drugs."), ("ברשת הזאת אתרים כאלה חסומים.", "Such sites are blocked on this network.")),
    "piracy": (("לפי רשימות החסימה, אתר שמפיץ סרטים, תוכנות או מוזיקה בלי רישיון.", "According to the blocklists, a site that shares films, software or music without a licence."),
               ("ברשת הזאת אתרים כאלה חסומים. לעיתים קרובות יש בהם גם פרסומות מטעות וקבצים מזיקים.", "Such sites are blocked on this network. They often carry misleading ads and harmful files too.")),
    "smarttv": (("כתובת שטלוויזיות חכמות פונות אליה ברקע, כדי לטעון פרסומות או לדווח על השימוש.", "An address smart TVs contact in the background to load ads or report how they are used."),
                ("החסימה מונעת מהטלוויזיה להציג פרסומות ולשלוח נתוני צפייה. הערוצים והאפליקציות אמורים לעבוד כרגיל.", "The block stops the TV from showing ads and sending viewing data. Channels and apps should work as usual.")),
    "telemetry": (("כתובת שתוכנות ומכשירים שולחים אליה נתוני שימוש ברקע.", "An address that software and devices send usage data to in the background."),
                  ("החסימה שומרת על הפרטיות. בדרך כלל התוכנות ממשיכות לעבוד כרגיל.", "The block protects privacy. The software usually keeps working as before.")),
    "ads": (("לפי רשימות החסימה, זו כתובת של פרסומות או של מעקב אחרי גלישה.", "According to the blocklists, this address serves ads or tracks browsing."),
            ("ברשת הזאת חסומות כתובות של פרסומות ומעקב. כך יש פחות פרסומות באתרים ובאפליקציות, ונאסף פחות מידע על הגלישה.", "This network blocks ad and tracking addresses. That means fewer ads on sites and in apps, and less information collected about browsing.")),
    "doh": (("שירות DNS מוצפן: מכשיר שמשתמש בו עוקף את הסינון של הרשת.", "An encrypted DNS service: a device that uses it goes around this network's filter."),
            ("החסימה שומרת שהסינון יחול על כל המכשירים ברשת.", "The block keeps the filter working for every device on the network.")),
    "iplog": (("שירות שחושף את כתובת ה-IP של מי שלוחץ על קישור.", "A service that reveals the IP address of whoever clicks a link."),
              ("החסימה מונעת חשיפה של הכתובת שלך בלחיצה על קישור תמים למראה.", "The block keeps your address from being revealed by clicking an innocent-looking link.")),
    "general": (("הכתובת מופיעה ברשימת חסימה ציבורית.", "The address is on a public blocklist."),
                ("מי שעורך את הרשימה סימן אותה ככתובת לא רצויה. הרשימה לא מציינת סיבה מדויקת.", "Whoever edits the list marked it as unwanted. The list does not give an exact reason.")),
    "custom": (("", ""), ("מי שמנהל את הרשת בחר לחסום את הכתובת הזאת.", "Whoever manages this network chose to block this address.")),
}
# Well-known addresses: (endings, category, what it is). Only what is certain; the longest ending wins.
KNOWN_SITES = [
    (("taboola.com", "taboolasyndication.com"), "ads", "Taboola, חברת פרסום. היא מציגה את תיבות הכתבות הממומנות שמופיעות מתחת לכתבות באתרי חדשות.", "Taboola, an advertising company. It shows the boxes of sponsored stories under articles on news sites."),
    (("outbrain.com", "outbrainimg.com"), "ads", "Outbrain, חברת פרסום. היא מציגה המלצות לתוכן ממומן מתחת לכתבות באתרי חדשות.", "Outbrain, an advertising company. It shows sponsored content recommendations under articles on news sites."),
    (("doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com", "2mdn.net", "googletagservices.com"), "ads", "מערכת הפרסום של Google. דרכה נטענות פרסומות בהרבה מאוד אתרים, ונמדד מי לחץ עליהן.", "Google's advertising system. It loads ads on a great many sites and measures who clicked them."),
    (("google-analytics.com", "analytics.google.com", "googleanalytics.com"), "ads", "Google Analytics, שירות שמדווח לבעלי אתרים מי נכנס ומה עשו באתר.", "Google Analytics, a service that tells site owners who visited and what they did there."),
    (("googletagmanager.com",), "ads", "Google Tag Manager, כלי שאתרים טוענים דרכו קוד של מדידה ופרסום.", "Google Tag Manager, a tool sites use to load measurement and advertising code."),
    (("app-measurement.com",), "ads", "שירות המדידה של Google לאפליקציות. אפליקציות מדווחות דרכו איך משתמשים בהן.", "Google's measurement service for apps. Apps report through it how they are used."),
    (("crashlytics.com",), "telemetry", "Crashlytics של Google. אפליקציות שולחות אליו דיווחים על קריסות.", "Google's Crashlytics. Apps send it crash reports."),
    (("adnxs.com",), "ads", "Xandr של Microsoft, מערכת למכירת שטחי פרסום באתרים.", "Microsoft's Xandr, a system for selling ad space on sites."),
    (("adsrvr.org",), "ads", "The Trade Desk, מערכת לקניית פרסומות ולהתאמתן לגולשים.", "The Trade Desk, a system for buying ads and matching them to people."),
    (("criteo.com", "criteo.net"), "ads", "Criteo, חברת פרסום. היא מציגה שוב מוצרים שכבר ראית בחנויות באינטרנט.", "Criteo, an advertising company. It shows you again products you viewed in online shops."),
    (("pubmatic.com", "rubiconproject.com", "openx.net", "casalemedia.com", "smartadserver.com", "teads.tv", "indexww.com", "3lift.com", "sharethrough.com", "bidswitch.net"), "ads", "מערכת למסחר בשטחי פרסום. אתרים מוכרים דרכה מקום לפרסומות בזמן שהדף נטען.", "An ad-space exchange. Sites sell room for ads through it while the page loads."),
    (("amazon-adsystem.com",), "ads", "מערכת הפרסום של Amazon.", "Amazon's advertising system."),
    (("scorecardresearch.com",), "ads", "Comscore, חברה שמודדת קהל וגלישה באתרים.", "Comscore, a company that measures audiences and browsing."),
    (("hotjar.com", "hotjar.io"), "ads", "Hotjar, שירות שמקליט לבעלי אתרים איך גולשים זזים ולוחצים בדף.", "Hotjar, a service that records for site owners how visitors move and click on a page."),
    (("mouseflow.com", "luckyorange.com", "fullstory.com", "clarity.ms"), "ads", "שירות שמקליט לבעלי אתרים איך גולשים זזים ולוחצים בדף.", "A service that records for site owners how visitors move and click on a page."),
    (("mixpanel.com", "amplitude.com", "segment.io", "segment.com", "branch.io", "adjust.com", "appsflyer.com", "kochava.com"), "ads", "שירות שאפליקציות ואתרים מדווחים אליו על השימוש ועל הפרסומת שהביאה את המשתמש.", "A service apps and sites report to about their use and which ad brought the user."),
    (("adcolony.com", "applovin.com", "unityads.unity3d.com", "vungle.com", "ironsrc.com", "supersonicads.com", "inmobi.com", "chartboost.com", "mopub.com"), "ads", "רשת פרסום לאפליקציות ולמשחקים. ממנה נטענות הפרסומות בתוך משחקים בטלפון.", "An ad network for apps and games. The ads inside phone games load from it."),
    (("an.facebook.com", "pixel.facebook.com"), "ads", "מערכת הפרסום והמעקב של Facebook. האתר והאפליקציה של Facebook עצמם לא נחסמים בגלל זה.", "Facebook's advertising and tracking system. This does not block the Facebook site or app themselves."),
    (("ads.tiktok.com", "ads-api.tiktok.com", "analytics.tiktok.com", "business-api.tiktok.com"), "ads", "מערכת הפרסום והמדידה של TikTok. האפליקציה עצמה לא נחסמת בגלל זה.", "TikTok's advertising and measurement system. This does not block the app itself."),
    (("static.ads-twitter.com", "ads-api.twitter.com", "analytics.twitter.com"), "ads", "מערכת הפרסום והמדידה של X (טוויטר).", "The advertising and measurement system of X (Twitter)."),
    (("ads.linkedin.com", "ads.pinterest.com", "analytics.pinterest.com", "trk.pinterest.com", "ads.youtube.com", "ads.yahoo.com", "analytics.yahoo.com"), "ads", "כתובת של פרסום ומדידה. האתר עצמו לא נחסם בגלל זה.", "An advertising and measurement address. This does not block the site itself."),
    (("mc.yandex.ru", "metrika.yandex.ru", "appmetrica.yandex.ru", "adfox.yandex.ru"), "ads", "מערכת הפרסום והמדידה של Yandex.", "Yandex's advertising and measurement system."),
    (("sentry-cdn.com", "getsentry.com", "bugsnag.com"), "telemetry", "שירות שאתרים ואפליקציות שולחים אליו דיווחי תקלות.", "A service sites and apps send error reports to."),
    (("samsungads.com", "samsungacr.com"), "smarttv", "מערכת הפרסום של Samsung, שפועלת גם בטלוויזיות שלה.", "Samsung's advertising system, also used in its TVs."),
    (("lgsmartad.com", "ad.lgsmartad.com"), "smarttv", "מערכת הפרסום של LG. ממנה נטענות הפרסומות במסך הבית של הטלוויזיה.", "LG's advertising system. The ads on the TV's home screen load from it."),
    (("lgtvsdp.com",), "smarttv", "השירות שטלוויזיות LG מדווחות אליו ומקבלות ממנו תוכן.", "The service LG TVs report to and get content from."),
    (("samba.tv",), "smarttv", "Samba TV, חברה שמזהה מה צופים בו בטלוויזיה ומוכרת את המידע למפרסמים.", "Samba TV, a company that identifies what is watched on TVs and sells the information to advertisers."),
    (("metrics.icloud.com", "metrics.mzstatic.com", "iadsdk.apple.com", "api-adservices.apple.com"), "ads", "כתובת של פרסום ומדידה של Apple. המכשיר והחנות ממשיכים לעבוד.", "An Apple advertising and measurement address. The device and the store keep working."),
    (("cloudflare-dns.com", "doh.opendns.com", "dns.nextdns.io", "doh.cleanbrowsing.org", "dns.google", "dns.quad9.net", "dns.adguard.com", "dns.adguard-dns.com"), "doh", "שירות DNS מוצפן. מכשיר שמשתמש בו עוקף את הסינון של הרשת.", "An encrypted DNS service. A device that uses it goes around this network's filter."),
    (("grabify.link", "iplogger.org", "iplogger.com"), "iplog", "שירות של קישורים שחושפים את כתובת ה-IP של מי שלוחץ עליהם.", "A service of links that reveal the IP address of whoever clicks them."),
    (("temu.com",), "custom", "Temu, חנות אונליין.", "Temu, an online shop."),
    (("pinduoduo.com", "yangkeduo.com"), "custom", "Pinduoduo, חנות אונליין מסין.", "Pinduoduo, a Chinese online shop."),
]
AD_NAME_RE = re.compile(r"(^|[.-])(ads?\d*|adserver|adservices?|adtech|analytics|metrics?\d*|smetrics|track|tracker|tracking|trk|telemetry|pixel|stats?|logser|logservice\d*)([.-]|$)")
LIST_NAMES = {"StevenBlack": "StevenBlack", "hagezi": "HaGeZi", "blocklistproject": "The Block List Project", "perflyst": "Perflyst", "Perflyst": "Perflyst",
              "hosts.oisd.nl": "OISD", "big.oisd.nl": "OISD", "small.oisd.nl": "OISD", "nsfw.oisd.nl": "OISD", "adguardteam.github.io": "AdGuard", "AdguardTeam": "AdGuard", "v.firebog.net": "Firebog"}
FOCUS_LABELS = {"social": ("רשתות חברתיות", "social networks"), "video": ("סרטונים", "video"), "games": ("משחקים", "games")}


def _known_site(d):
    hit = [(len(s), k) for k in KNOWN_SITES for s in k[0] if d == s or d.endswith("." + s)]
    return max(hit, key=lambda x: x[0])[1] if hit else None


def _join(words):
    words = list(words)
    if len(words) < 2:
        return "".join(words)
    last = words[-1]
    return ", ".join(words[:-1]) + (L(" ו" + ("" if re.match(r"[א-ת]", last) else "-"), " and ")) + last


def _why_device(ip):
    """(addresses, groups) of the device that asked; groups None when the device is not known."""
    if not IP_RE.match(ip) or ip in ("127.0.0.1", "::1"):
        return {ip}, None
    pairs = neigh_macs()
    mac = next((m for a, m in pairs if a == ip), "")
    ips = {a for a, m in pairs if mac and m == mac} | {ip}
    return ips, set(_client_groups({"ips": [ip], "mac": mac}, ftl.call("GET", "/clients").get("clients", [])))


def block_why(body):
    """For the block page: what the address is, why it is blocked on the device that asked, and who decided. No names of devices or
    addresses of the home: anyone on the network can read it."""
    d = clean_domain(body.get("domain"))
    ip = str(body.get("ip") or "").replace("::ffff:", "")
    try:
        ips, groups = _why_device(ip)
    except Exception:
        ips, groups = {ip}, None
    out = []

    def add(kind, he, en):
        title = {"what": ("מה זה", "What it is"), "why": ("למה זה חסום", "Why it is blocked"), "by": ("לפי מה זה נחסם", "What the block is based on"), "note": ("טוב לדעת", "Good to know")}[kind]
        if he:
            out.append({"kind": kind, "title": L(*title), "text": L(he, en)})

    def done(key, he, en):
        return {"ok": True, "domain": d, "category": key, "label": L(he, en), "items": out}
    st = load_state()
    # 1. the whole device is cut off, or in homework mode
    waiting = st.get("quarantine", {})
    if waiting and any(m in waiting for a, m in neigh_macs() if a in ips):
        add("why", "המכשיר הזה חדש ברשת, והאינטרנט בו סגור עד שמי שמנהל את הרשת יאשר אותו.", "This device is new on the network, and its internet is off until whoever manages the network approves it.")
        return done("cut", "המכשיר ממתין לאישור", "This device waits for approval")
    cut = next((st["blocked"][a] for a in ips if a in st.get("blocked", {})), None)
    if cut:
        sch = next((s for s in st.get("schedules", []) if s.get("id") == cut.get("schedule")), None) if cut.get("schedule") else None
        till = sch["end"] if sch else time.strftime("%H:%M", time.localtime(cut["until"])) if cut.get("until") else ""
        add("why", (f"עכשיו זמן שינה, והאינטרנט במכשיר הזה כבוי עד {till}." if sch else "האינטרנט במכשיר הזה נותק" + (f" עד {till}." if till else " עד שמי שמנהל את הרשת יחזיר אותו.")),
            (f"It is bedtime, and the internet on this device is off until {till}." if sch else "The internet on this device was cut off" + (f" until {till}." if till else " until whoever manages the network turns it back on.")))
        add("note", "החסימה היא של כל האינטרנט במכשיר, ולא בגלל האתר הזה.", "The whole internet is off on this device. It is not because of this site.")
        return done("cut", "האינטרנט במכשיר מנותק", "Internet is off on this device")
    foc = next((st["focus"][a] for a in ips if a in st.get("focus", {})), None)
    if foc and any(re.search(p, d) for c in foc.get("cats", []) for p in FOCUS_CATEGORIES.get(c, [])):
        till, names = time.strftime("%H:%M", time.localtime(foc.get("until") or 0)), [FOCUS_LABELS[c] for c in foc["cats"] if c in FOCUS_LABELS]
        add("why", f"במכשיר הזה פעיל מצב שיעורים עד {till}. בזמן הזה סגורים: {', '.join(n[0] for n in names)}.", f"Homework mode is on for this device until {till}. Closed meanwhile: {', '.join(n[1] for n in names)}.")
        add("note", "האתר ייפתח לבד בסוף מצב השיעורים.", "The site opens by itself when homework mode ends.")
        return done("focus", "מצב שיעורים", "Homework mode")

    app = _app_of(d)
    if app and st.get("apps"):
        keys = {m for a, m in neigh_macs() if a in ips} | ips
        if any(app in st["apps"].get(k, []) for k in keys):
            add("why", f"{APPS[app][0]}: חסום במכשיר הזה לפי החלטה של מי שמנהל את הרשת.", f"{APPS[app][1]}: blocked on this device by whoever manages the network.")
            add("note", "במכשירים אחרים בבית זה יכול להיות פתוח.", "It may be open on other devices at home.")
            return done("app", "אפליקציה חסומה במכשיר הזה", "App blocked on this device")

    # 2. the lists and rules that apply to this device
    def found(name):
        res = ftl.call("GET", f"/search/{q(name)}?partial=false&N=100&debug=false").get("search", {})
        ls = [g for g in res.get("gravity", []) if g.get("enabled") and g.get("type") != "allow"]
        rs = [r for r in res.get("domains", []) if r.get("enabled") and r.get("type") == "deny" and not (r.get("comment") or "").startswith("pihole-plus")]
        if groups is not None:  # a rule for the TVs is not the reason on a computer
            mine = [[x for x in xs if groups & set(x.get("groups") or [])] for xs in (ls, rs)]
            if mine[0] or mine[1]:
                return mine
        return [ls, rs]
    lists, rules = found(d)
    via = ""
    if not lists and not rules:  # blocked through the address it points to, or by the DNS provider
        try:
            for x in ftl.call("GET", "/queries?" + urllib.parse.urlencode({"domain": d, "length": 30})).get("queries", []):
                if x.get("cname") and "CNAME" in (x.get("status") or ""):
                    via = clean_domain(x["cname"])
                    lists, rules = found(via)
                    break
                if (x.get("status") or "").startswith("EXTERNAL_BLOCKED"):
                    add("why", "ספק ה-DNS שהרשת משתמשת בו חוסם את הכתובת הזאת, בדרך כלל בגלל חשש אבטחה.", "The DNS provider this network uses blocks this address, usually over a security concern.")
                    return done("upstream", "חסימה של ספק ה-DNS", "Blocked by the DNS provider")
        except Exception:
            pass
    # 3. in words
    known = _known_site(d) or (via and _known_site(via)) or None
    order = [c[0] for c in CATEGORY_RULES]
    keys = [categorize((g.get("address") or "") + " " + (g.get("comment") or ""))["key"] for g in lists] + \
           [k for k in (categorize(r.get("comment") or "")["key"] for r in rules if r.get("kind") == "regex") if k in ("porn", "gambling")]
    key = min(keys, key=lambda k: order.index(k) if k in order else 99) if keys else "custom"
    guess = False
    if known and known[1] != "custom" and key not in ("phishing", "ransomware"):
        key = known[1]
    elif key == "custom" and AD_NAME_RE.search(d):
        key, guess = "ads", True
    what, why = WHY[key]
    if via:
        add("what", f"האתר הזה נטען דרך {via}, וזו הכתובת שחסומה. {known[2] if known else what[0]}", f"This site loads through {via}, and that is the blocked address. {known[3] if known else what[1]}")
    elif known:
        add("what", known[2], known[3])
    elif guess:
        add("what", "לפי השם שלה, זו כנראה כתובת של פרסומות או מדידה ולא אתר רגיל.", "Judging by its name, this is probably an ad or measurement address, not an ordinary site.")
    else:
        add("what", *what)
    add("why", *why)
    names = []
    for g in lists:
        n = list_name(g.get("address") or "").split("/")
        n = LIST_NAMES.get(n[0], n[0])
        if n and n not in names:
            names.append(n)
    note = next((c for c in ((r.get("comment") or "").strip() for r in rules if r.get("kind") == "exact") if " " in c and not c.startswith("Added")), "")
    more = len(names) - 3
    shown = names[:3] + ([L(f"עוד {more}", f"{more} more")] if more > 0 else [])
    if names:
        one = len(names) == 1
        add("by", (f"הכתובת מופיעה ברשימת חסימה ציבורית: {_join(shown)}." if one else f"הכתובת מופיעה ב-{len(names)} רשימות חסימה ציבוריות: {_join(shown)}.")
            + (" בנוסף, מי שמנהל את הרשת הוסיף חוק שחוסם אותה." if rules else ""),
            (f"The address is on a public blocklist: {_join(shown)}." if one else f"The address is on {len(names)} public blocklists: {_join(shown)}.")
            + (" Whoever manages the network also added a rule that blocks it." if rules else ""))
    elif rules:
        add("by", "יש חוק שנוסף במיוחד ברשת הזאת. זה לא מגיע מרשימת חסימה ציבורית." + (f" ההערה שנרשמה: {note}" if note else ""),
            "A rule added specially on this network. It does not come from a public blocklist." + (f" The note says: {note}" if note else ""))
    cat = next((c for c in CATEGORY_RULES if c[0] == key), None)
    return done(key, *((cat[2], cat[3]) if cat else {"doh": ("עקיפת הסינון", "Bypassing the filter"), "custom": ("חוק שנקבע ברשת הזאת", "A rule set on this network"), "iplog": ("קישורים שחושפים כתובת IP", "Links that reveal an IP address")}.get(key, ("רשימת חסימה כללית", "General blocklist"))))


pp_attack.app = sys.modules[__name__]

READ_ONLY = {
    "attack_state": pp_attack.state,
    "sites": sites_status,
    "vt_status": vt_status,
    "filters": filters_status,
    "ping": lambda b: {"ok": True, "version": VERSION},
    "health": lambda b: health(),
    "devices": lambda b: devices(),
    "check_domain": lambda b: check_domain(b.get("domain", "")),
    "block_why": block_why,
    "ai_config": lambda b: ai_config_get(),
    "ai_insight": lambda b: ai_insight(False),
    "update_log": lambda b: update_log_tail(),
    "events": lambda b: {"events": events(int(b.get("limit") or 30))},
    "schedules": lambda b: schedules(),
    "net_status": lambda b: net_status(),
    "wa_status": wa_status,
    "https_status": lambda b: https_status(),
    "security": lambda b: security_score(),
    "autofix": lambda b: autofix_state(),
    "backups": lambda b: backups(),
    "weekly": lambda b: weekly(),
    "notify": lambda b: notify_get(),
    "temp_allow": lambda b: temp_allow_list(),
    "device_detail": lambda b: device_detail(b.get("ip")),
    "ratelimit": lambda b: ratelimit_status(),
    "unblock_requests": lambda b: unblock_requests(),
    "ha_summary": lambda b: ha_summary(),
    "plus_update": lambda b: plus_update_check(False),
    "youtube": lambda b: youtube_status(),
    "security_state": security_state,
    "apps": apps_get,
    "certs": lambda b: certs_status(),
    "youtube_client": lambda b: youtube_client(b.get("ip")),
    "diag": lambda b: diag(),
    "maint": lambda b: maint(),
}
MUTATING = {
    "attack_start": pp_attack.start,
    "attack_stop": pp_attack.stop,
    "attack_fix": pp_attack.fix,
    "attack_undo": pp_attack.undo,
    "filters_set": filters_set,
    "site_add": site_add,
    "vt_key": vt_key,
    "vt_scan": vt_scan,
    "vt_result": vt_result,
    "site_remove": site_remove,
    "ai_chat": lambda b: ai_chat(b.get("messages") or []),
    "ai_insight_refresh": lambda b: ai_insight(True),
    "ai_config_set": ai_config_set,
    "ai_test": ai_test,
    "action": lambda b: execute_action(b),
    "set_name": lambda b: set_device_name(b.get("mac"), b.get("name")),
    "autofix_run": lambda b: autofix_fix_one(b["id"]) if b.get("id") else autofix_run(fix=True),
    "autofix_set": autofix_set,
    "schedule_set": schedule_set,
    "schedule_delete": schedule_delete,
    "power": lambda b: power(b.get("what")),
    "focus_start": lambda b: focus_start(b.get("ip", ""), b.get("minutes"), b.get("cats"), b.get("name") or ""),
    "safe_set": safe_set,
    "focus_stop": lambda b: focus_stop(b.get("ip", "")),
    "wa_reg_begin": wa_reg_begin,
    "wa_reg_finish": wa_reg_finish,
    "wa_delete": wa_delete,
    "wa_enable": wa_enable,
    "youtube_install": lambda b: _yt_run("install", _yt_install),
    "youtube_scan": youtube_scan,
    "youtube_add": youtube_add,
    "youtube_remove": youtube_remove,
    "youtube_web_set": youtube_web_set,
    "certs_start": lambda b: certs_job("start"),
    "certs_stop": lambda b: certs_job("stop"),
    "certs_lang": certs_lang,
    "blockpage_upload": blockpage_upload,
    "blockpage_set": blockpage_set,
    "certs_renew": certs_renew,
    "cert_seen": cert_seen,
    "https_setup": https_setup,
    "client_diag": client_diag,
    "backup_now": lambda b: backup_now("manual"),
    "backup_restore": backup_restore,
    "backup_set": backup_set,
    "auto_update_set": auto_update_set,
    "approve_devices_set": quarantine_set,
    "device_approve": device_approve,
    "apps_set": apps_set,
    "pause_start": pause_start,
    "pause_stop": pause_stop,
    "schedule_extra": schedule_extra,
    "notify_set": notify_set,
    "notify_test": notify_test,
    "temp_allow_add": lambda b: temp_allow(b.get("domain"), b.get("minutes")),
    "plus_update_check": lambda b: plus_update_check(True),
    "unblock_request": lambda b: unblock_request(b),
    "unblock_request_done": lambda b: unblock_request_done(b),
    "plus_update_run": lambda b: plus_update_run(),
    "temp_allow_end": lambda b: (temp_allow_end(clean_domain(b.get("domain"))), temp_allow_list())[1],
}


# Slow requests that came through Pi-hole's Lua page: the page gets a job number at once and the browser asks again (see api.lp).
_jobs = {}
_jobs_lock = threading.Lock()
JOB_WAIT = 0.12  # seconds the Lua page may be held


def answer(ep, fn, body, language):
    """Runs one endpoint and returns the JSON object to send."""
    _tl.lang = language
    try:
        return fn(body)
    except ApiError as e:
        if ep.startswith("wa_") or ep.startswith("https_"):
            log("request", ep, "failed:", e)
        if str(e) == "NEED_KEY":
            return {"need_key": True, "error": L("צריך להגדיר ספק AI בהגדרות Pi-hole Plus", "Set up an AI provider in Pi-hole Plus settings")}
        return {"error": str(e)}
    except Exception as e:
        log("error in", ep, repr(e))
        return {"error": L("שגיאה פנימית: ", "Internal error: ") + str(e)}


def job_start(ep, fn, body, language):
    job = {"done": threading.Event(), "t": time.time(), "result": None}

    def work():
        job["result"] = answer(ep, fn, body, language)
        job["t"] = time.time()
        job["done"].set()
    threading.Thread(target=work, daemon=True).start()
    if job["done"].wait(JOB_WAIT):
        return job["result"]
    jid = secrets.token_hex(12)
    with _jobs_lock:
        for k in [k for k, j in _jobs.items() if j["done"].is_set() and time.time() - j["t"] > 300]:
            del _jobs[k]
        _jobs[jid] = job
    return {"pp_job": jid}


def job_result(body):
    jid = str(body.get("id") or "")
    with _jobs_lock:
        job = _jobs.get(jid)
        if job and job["done"].is_set():
            del _jobs[jid]
    if not job:
        return {"error": L("הפעולה נקטעה, נסה שוב", "The request was interrupted, try again")}
    return job["result"] if job["done"].is_set() else {"pp_job": jid}


MAX_BODY = 8 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    timeout = 60  # a connection that sends nothing is closed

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
        if not token or not hmac.compare_digest((self.headers.get("X-Plus-Token") or "").encode(), token.encode()):
            return self._send(403, {"error": "forbidden"})
        size = self.headers.get("Content-Length") or "0"
        if not size.isdigit() or int(size) > MAX_BODY:
            return self._send(413, {"error": "too large"})
        ep = self.path.strip("/").split("?")[0]
        if ep in ("wa_login_begin", "wa_login_finish"):
            n = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(n) or b"{}") if n else {}
                _tl.lang = "en" if self.headers.get("X-Lang") == "en" else "he"
                _tl.client = re.sub(r"[^0-9a-fA-F:.]", "", self.headers.get("X-Client-IP") or "")
                return self._send(200, (wa_login_begin if ep == "wa_login_begin" else wa_login_finish)(body))
            except ApiError as e:
                return self._send(200, {"error": str(e)})
            except Exception as e:
                log("webauthn error", repr(e))
                return self._send(200, {"error": L("אימות נכשל", "Verification failed")})
        n = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}") if n else {}
            if not isinstance(body, dict):
                body = {}
        except Exception:
            body = {}
        method = self.headers.get("X-Orig-Method", "POST")
        _tl.lang = "en" if self.headers.get("X-Lang") == "en" else "he"
        if self.headers.get("X-Client-IP"):
            try:
                login_seen(re.sub(r"[^0-9a-fA-F:.]", "", self.headers["X-Client-IP"]), (self.headers.get("X-Client-UA") or "")[:300])
            except Exception as e:
                log("login watch:", e)
        if ep == "job":
            return self._send(200, job_result(body))
        fn = READ_ONLY.get(ep)
        if fn is None:
            fn = MUTATING.get(ep)
            if fn is None:
                return self._send(404, {"error": "unknown endpoint"})
            if method != "POST":
                return self._send(405, {"error": "POST required"})
        if ep.startswith("wa_") or ep.startswith("https_"):
            log("request", ep, "rp=" + str(body.get("rp", "")), "origin=" + str(body.get("origin", "")))
        self._send(200, (job_start if self.headers.get("X-Async") == "1" else answer)(ep, fn, body, _tl.lang))


def ftl_restart_api():
    try:
        ftl.call("POST", "/action/restartdns")
    except Exception as e:
        log("restart through the API:", e)
        return False
    time.sleep(2)
    return _wait_http(FTL + "/auth")


def web_files_loop():
    """systemd re-applies the web files by itself; elsewhere this does it after a Pi-hole update."""
    while True:
        time.sleep(20)
        if osys.web_files_changed():
            subprocess.run([APPLY], capture_output=True, timeout=60)


def main():
    global FTL
    FTL = ftl_base()
    log("Pi-hole API at", FTL)
    os.makedirs(CONF_DIR, exist_ok=True)
    if not os.path.exists(CONFIG_FILE):
        write_json(CONFIG_FILE, {"autofix": True, "services": [], "help": "Extra services for the health page, "
                                 "e.g. {\"unit\": \"my-app\", \"label\": \"My app\"}"}, 0o644)
    osys.ftl_restart = ftl_restart_api
    if osys.CONTAINER:
        threading.Thread(target=osys.container_loop, daemon=True).start()
    if osys.INIT != "systemd":
        threading.Thread(target=web_files_loop, daemon=True).start()
    threading.Thread(target=unblock_loop, daemon=True).start()
    threading.Thread(target=updates_loop, daemon=True).start()
    threading.Thread(target=autofix_loop, daemon=True).start()
    threading.Thread(target=schedule_loop, daemon=True).start()
    threading.Thread(target=netmon_loop, daemon=True).start()
    threading.Thread(target=focus_loop, daemon=True).start()
    threading.Thread(target=safe_loop, daemon=True).start()
    threading.Thread(target=ratelimit_loop, daemon=True).start()
    threading.Thread(target=plus_update_loop, daemon=True).start()
    threading.Thread(target=https_renew_loop, daemon=True).start()
    threading.Thread(target=ca_dns_loop, daemon=True).start()
    threading.Thread(target=backup_loop, daemon=True).start()
    threading.Thread(target=auto_update_loop, daemon=True).start()
    threading.Thread(target=dns_handout_loop, daemon=True).start()
    threading.Thread(target=notify_loop, daemon=True).start()
    threading.Thread(target=temp_allow_loop, daemon=True).start()
    threading.Thread(target=sites_loop, daemon=True).start()
    threading.Thread(target=sites_watch, daemon=True).start()
    if os.path.exists(CONFIG_FILE):
        os.chmod(CONFIG_FILE, 0o600)  # readable by everyone on the computer before 1.21
    refresh_updates(False)
    srv = ThreadingHTTPServer(("127.0.0.1", 8095), Handler)
    log("pihole-plus", VERSION, "listening on 127.0.0.1:8095")
    srv.serve_forever()


if __name__ == "__main__":
    if "--certs-off" in sys.argv:  # used by uninstall.sh
        if certs_on():
            _certs_stop()
    else:
        main()
