"""Everything in Pi-hole Plus that depends on the operating system.

Pi-hole runs on Debian, Ubuntu, Raspberry Pi OS, Fedora, CentOS Stream, Alpine and in its own Docker container.
INIT is "systemd", "openrc" or "container"; PKG is "apt", "dnf", "yum", "apk" or None (a container is updated as an image).
"""
import glob
import json
import os
import re
import shutil
import subprocess
import threading
import time


def _run(cmd, timeout=90, **kw):
    """Like subprocess.run, but a missing program or a timeout is just a failure."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
    except (OSError, subprocess.SubprocessError) as e:
        return subprocess.CompletedProcess(cmd, 127, "", str(e))


CONTAINER = os.environ.get("PIHOLE_PLUS_CONTAINER") == "1"
INIT = "container" if CONTAINER else "systemd" if os.path.isdir("/run/systemd/system") else "openrc" if shutil.which("rc-service") else "systemd"
PKG = None if CONTAINER else next((p for p in ("apt-get", "dnf", "yum", "apk") if shutil.which(p)), None)
PKG = "apt" if PKG == "apt-get" else PKG


def os_name():
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            m = re.search(r'^PRETTY_NAME="?([^"\n]+)', f.read(), re.M)
        return m.group(1) if m else "Linux"
    except OSError:
        return "Linux"


def platform():
    return {"os": os_name(), "init": INIT, "pkg": PKG, "container": CONTAINER, "power": not CONTAINER}


# ------------------------------------------------------------------ addresses
VIRTUAL = re.compile(r"^(lo|docker|br-|veth|virbr|tailscale|wg|tun|podman|cni|flannel)")


def addresses():
    """[(interface, address)] of this machine, without loopback and link-local ones."""
    out = []
    for line in _run(["ip", "-o", "addr"], 10).stdout.splitlines():
        m = re.match(r"\d+:\s+(\S+?)(?:@\S+)?\s+inet6?\s+([0-9a-fA-F:.]+)", line)
        if m and m.group(1) != "lo" and not m.group(2).lower().startswith(("fe80", "169.254.", "127.")):
            out.append((m.group(1), m.group(2)))
    return out


def own_ips():
    ips = {a for _, a in addresses()}
    for k in ("FTLCONF_dns_reply_host_IPv4", "FTLCONF_dns_reply_host_IPv6"):  # how a container is told its home address
        if CONTAINER and os.environ.get(k):
            ips.add(os.environ[k])
    return ips


def lan_ip():
    real = [a for i, a in addresses() if "." in a and not VIRTUAL.match(i) and not a.startswith(("100.", "172.17."))]
    return real[0] if real else ""


def bridged():
    """True in a container on Docker's own network, where the home network and its devices can't be seen."""
    real = {i for i, _ in addresses() if not VIRTUAL.match(i)}
    return CONTAINER and all("veth" in _run(["ip", "-d", "link", "show", i], 5).stdout for i in real)


def port_owners(port):
    """Names of the programs listening on a TCP port; addresses that only this machine or a VPN can reach don't count."""
    inodes = {}
    for fam in ("tcp", "tcp6"):
        try:
            with open("/proc/net/" + fam) as f:
                rows = f.read().splitlines()[1:]
        except OSError:
            continue
        for r in rows:
            c = r.split()
            addr, p = c[1].split(":")
            if c[3] != "0A" or int(p, 16) != port:
                continue
            raw = bytes.fromhex(addr)
            b = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
            if len(b) == 16 and b[:12] == bytes(10) + b"\xff\xff":
                b = b[12:]
            if (len(b) == 4 and (b[0] == 127 or (b[0] == 100 and 64 <= b[1] < 128))) or b == bytes(15) + b"\x01" or b.startswith(b"\xfd\x7a\x11\x5c\xa1\xe0"):
                continue
            inodes[c[9]] = "?"
    if not inodes:
        return set()
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            for fd in os.listdir(f"/proc/{pid}/fd"):
                m = re.match(r"socket:\[(\d+)\]", os.readlink(f"/proc/{pid}/fd/{fd}"))
                if m and m.group(1) in inodes:
                    with open(f"/proc/{pid}/comm") as f:
                        inodes[m.group(1)] = f.read().strip()
        except OSError:
            continue
    return set(inodes.values())


def process_running(*names):
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{pid}/comm") as f:
                if f.read().strip() in names:
                    return True
        except OSError:
            continue
    return False


# ------------------------------------------------------------------ services
# In a container there is no service manager: the two optional parts run as children of the backend.
CHILDREN = {
    "pihole-plus-blockpage": {"cmd": ["node", "/opt/pihole-plus/blockpage/server.mjs"], "user": None},
    "pihole-plus-youtube": {"cmd": ["/opt/isponsorblocktv/bin/iSponsorBlockTV", "--data", "/var/lib/isponsorblocktv", "start"], "user": "isponsorblock"},
}
CHILD_FILE = "/etc/pihole-plus/container-services.json"
_child = {}  # unit -> Popen
_child_lock = threading.RLock()
ftl_restart = None  # set by the backend: restarts FTL through its API


def _child_enabled():
    try:
        with open(CHILD_FILE) as f:
            return set(json.load(f))
    except (OSError, ValueError):
        return set()


def _child_enable(unit, on):
    units = _child_enabled()
    (units.add if on else units.discard)(unit)
    with open(CHILD_FILE, "w") as f:
        json.dump(sorted(units), f)


def _child_start(unit):
    with _child_lock:
        if unit in _child and _child[unit].poll() is None:
            return True
        spec = CHILDREN[unit]
        if not shutil.which(spec["cmd"][0]):
            return False
        with open(f"/var/log/{unit}.log", "ab") as out:
            _child[unit] = subprocess.Popen(spec["cmd"], stdout=out, stderr=out, stdin=subprocess.DEVNULL, **({"user": spec["user"], "group": spec["user"]} if spec["user"] else {}))
    time.sleep(0.5)
    return _child[unit].poll() is None


def _child_stop(unit):
    with _child_lock:
        p = _child.pop(unit, None)
    if p and p.poll() is None:
        p.terminate()
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
    return True


def container_loop():
    """Keeps the enabled parts of a container running."""
    while True:
        for unit in _child_enabled():
            if unit in CHILDREN:
                try:
                    _child_start(unit)
                except Exception as e:
                    print("could not start", unit, e, flush=True)
        time.sleep(10)


def active(unit):
    if INIT == "systemd":
        return _run(["systemctl", "is-active", "--quiet", unit]).returncode == 0
    if INIT == "openrc":
        return _run(["rc-service", unit, "status"], 20).returncode == 0
    if unit in CHILDREN:
        with _child_lock:
            return unit in _child and _child[unit].poll() is None
    return unit == "pihole-plus" or (unit == "pihole-FTL" and process_running("pihole-FTL"))


def states(units):
    """["active" / "inactive" / "failed" ...] for the health page."""
    if INIT == "systemd":
        out = _run(["systemctl", "is-active", *[u + ".service" for u in units]]).stdout.split()
        return out + ["unknown"] * (len(units) - len(out))
    return ["active" if active(u) else "inactive" for u in units]


def enabled(unit):
    if INIT == "systemd":
        return _run(["systemctl", "is-enabled", "--quiet", unit]).returncode == 0
    if INIT == "openrc":
        return any(l.split("|")[0].strip() == unit for l in _run(["rc-update", "show"]).stdout.splitlines())
    return unit in ("pihole-FTL", "pihole-plus") or unit in _child_enabled()


def service(action, unit, timeout=90):
    """action: start, stop, restart, enable (at boot), disable (also stops). Returns True when it worked."""
    if INIT == "systemd":
        return _run(["systemctl", *(["disable", "--now"] if action == "disable" else [action]), unit], timeout).returncode == 0
    if INIT == "openrc":
        if action == "enable":
            return _run(["rc-update", "add", unit, "default"], timeout).returncode == 0
        if action == "disable":
            _run(["rc-service", unit, "stop"], timeout)
            return _run(["rc-update", "del", unit, "default"], timeout).returncode == 0
        return _run(["rc-service", unit, action], timeout).returncode == 0
    if unit == "pihole-FTL":
        return bool(action == "restart" and ftl_restart and ftl_restart())
    if unit not in CHILDREN:
        return False
    if action in ("enable", "disable"):
        _child_enable(unit, action == "enable")
    if action in ("stop", "restart", "disable"):
        _child_stop(unit)
    return _child_start(unit) if action in ("start", "restart") else True


def installed_services():
    """Services that are set to start, or run now."""
    if INIT == "systemd":
        run = {l.split()[0][:-8] for l in _run(["systemctl", "list-units", "--type=service", "--state=active", "--no-legend", "--no-pager", "--plain"]).stdout.splitlines()
               if l.split() and l.split()[0].endswith(".service")}
        files = _run(["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"]).stdout
        return {l.split()[0][:-8] for l in files.splitlines() if len(l.split()) > 1 and l.split()[0].endswith(".service")
                and (l.split()[1] in ("enabled", "enabled-runtime", "alias") or l.split()[0][:-8] in run)}
    if INIT == "openrc":
        return {l.split("|")[0].strip() for l in _run(["rc-update", "show"]).stdout.splitlines() if "|" in l}
    return {"pihole-FTL", "pihole-plus"} | _child_enabled()


def failed_services():
    """None when this system can't tell."""
    if INIT == "systemd":
        out = _run(["systemctl", "--failed", "--plain", "--no-legend", "--no-pager"], 10)
        if out.returncode:
            return None
        names = [l.split()[0] for l in out.stdout.splitlines() if l.split()]
        return [n[:-8] if n.endswith(".service") else n for n in names]
    if INIT == "openrc":
        return [l.split()[0] for l in _run(["rc-status", "--crashed"], 10).stdout.splitlines() if l.split()]
    return None


def logs(unit, lines=5):
    if INIT == "systemd":
        return _run(["journalctl", "-u", unit, "-n", str(lines), "-o", "cat", "--no-pager"], 20).stdout
    try:
        with open(f"/var/log/{unit}.log", encoding="utf-8", errors="replace") as f:
            return "\n".join(f.read().splitlines()[-lines:])
    except OSError:
        return ""


# ------------------------------------------------------------------ a job that outlives this service
def detach(name, script, log):
    """Runs a bash script in 2 seconds, apart from this service (the script may restart it). Returns an error text, or ""."""
    if INIT == "systemd":
        _run(["systemctl", "reset-failed", name + ".service", name + ".timer"])
        r = _run(["systemd-run", "--unit=" + name, "--on-active=2", "--timer-property=AccuracySec=100ms", "--collect", "--property=Type=oneshot",
                  "bash", "-c", f"{{ {script}; }} >>{log} 2>&1"])
        return (r.stderr or "failed").strip()[:200] if r.returncode else ""
    with open(log, "ab") as out:
        p = subprocess.Popen(["bash", "-c", "sleep 2; " + script], stdout=out, stderr=out, stdin=subprocess.DEVNULL, start_new_session=True, cwd="/")
    threading.Thread(target=p.wait, daemon=True).start()
    with open(f"/run/{name}.pid", "w") as f:
        f.write(str(p.pid))
    return ""


def detached_running(name):
    if INIT == "systemd":
        return _run(["systemctl", "is-active", "--quiet", name + ".service", name + ".timer"]).returncode == 0
    try:
        with open(f"/run/{name}.pid") as f:
            pid = f.read().strip()
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return b"bash" in f.read()
    except OSError:
        return False


def power(what):
    if INIT == "systemd":
        _run(["systemctl", "reboot" if what == "reboot" else "poweroff"])
    elif INIT == "openrc":
        _run(["reboot" if what == "reboot" else "poweroff"])


# ------------------------------------------------------------------ packages
NAMES = {"venv": {"apt": "python3-venv", "dnf": "python3", "yum": "python3", "apk": "python3"},
         "node": {"apt": "nodejs", "dnf": "nodejs", "yum": "nodejs", "apk": "nodejs"}}


def install(what, timeout=900):
    """Installs one of NAMES. Returns True when the package manager says it worked."""
    if not PKG:
        return False
    pkg = NAMES[what][PKG]
    if PKG == "apt":
        return _run(["apt-get", "install", "-y", "-qq", "--no-install-recommends", pkg], timeout, env=dict(os.environ, DEBIAN_FRONTEND="noninteractive")).returncode == 0
    if PKG == "apk":
        return _run(["apk", "add", "-q", pkg], timeout).returncode == 0
    if what == "node" and _run(["node", "--version"]).returncode and "nodejs" in _run([PKG, "-q", "module", "list", "nodejs"], 120).stdout:
        for v in ("24", "22", "20", "18"):  # CentOS 9 offers an old Node.js unless a newer stream is chosen
            if _run([PKG, "-y", "-q", "module", "enable", "nodejs:" + v], 120).returncode == 0:
                break
    return _run([PKG, "-y", "-q", "install", pkg], timeout).returncode == 0


def python_between(low, high):
    """A Python whose version is in the range, for programs whose ready-made packages cover only some versions.
    Installs one next to the system's own when needed. Returns its path, or ""."""
    def fits(exe):
        m = re.match(r"(\d+) (\d+)", _run([exe, "-c", "import sys, venv, ensurepip; print(*sys.version_info[:2])"], 20).stdout)
        return bool(m) and low <= (int(m.group(1)), int(m.group(2))) <= high
    names = ["python3"] + [f"python3.{n}" for n in range(high[1], low[1] - 1, -1)]
    for exe in names:
        if shutil.which(exe) and fits(exe):
            return shutil.which(exe)
    if PKG == "apt" and low <= tuple(int(x) for x in _run(["python3", "-c", "import sys; print(*sys.version_info[:2])"]).stdout.split() or [0, 0]) <= high:
        return shutil.which("python3") if install("venv") and fits("python3") else ""  # Debian ships venv apart
    if PKG in ("dnf", "yum"):
        for exe in names[1:]:
            if _run([PKG, "-y", "-q", "install", exe], 600).returncode == 0 and fits(exe):
                return shutil.which(exe)
    return ""


def upgradable(refresh=False):
    """Names of packages with an update; None when there is no package manager to ask."""
    if PKG == "apt":
        if refresh:
            _run(["apt-get", "update", "-qq"], 600)
        return [l.split("/")[0] for l in _run(["apt", "list", "--upgradable"], 120).stdout.splitlines() if "/" in l and "upgradable" in l]
    if PKG in ("dnf", "yum"):
        out = _run([PKG, "-q", *(["--refresh"] if refresh and PKG == "dnf" else []), "check-update"], 600).stdout
        names = []
        for l in out.split("\nObsoleting")[0].splitlines():
            m = re.match(r"^(\S+)\.(?:x86_64|aarch64|noarch|i686|armv7hl|ppc64le|s390x|riscv64)\s+\S+\s+\S+", l)
            if m:
                names.append(m.group(1))
        return names
    if PKG == "apk":
        if refresh:
            _run(["apk", "update", "-q"], 600)
        return [re.sub(r"-\d[^ ]*-r\d+$", "", l.split()[0]) for l in _run(["apk", "list", "-u"], 120).stdout.splitlines() if "upgradable" in l and l.split()]
    return None


def upgrade_commands():
    if PKG == "apt":
        wait = ["-o", "DPkg::Lock::Timeout=600"]  # another package job may be running
        return [["dpkg", "--configure", "-a"], ["apt-get", *wait, "update"],
                ["apt-get", "-y", *wait, "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "full-upgrade"],
                ["apt-get", "-y", *wait, "autoremove"]]
    if PKG in ("dnf", "yum"):
        return [[PKG, "-y", "upgrade"]]
    if PKG == "apk":
        return [["apk", "update"], ["apk", "upgrade"]]
    return []


def clean_cache():
    cmd = {"apt": ["apt-get", "clean"], "dnf": ["dnf", "clean", "packages"], "yum": ["yum", "clean", "packages"]}.get(PKG)
    if cmd:
        _run(cmd, 120)
    if INIT == "systemd":
        _run(["journalctl", "--vacuum-size=200M"], 120)


def packages_busy():
    """A package manager is working right now (automatic updates, a terminal)."""
    if PKG == "apt":
        return _run(["fuser", "/var/lib/dpkg/lock-frontend"], 5).returncode == 0
    return bool(PKG) and process_running("dnf", "dnf5", "yum", "rpm", "apk", "dnf-automatic")


def packages_broken():
    return _run(["dpkg", "--audit"], 20).stdout.strip() if PKG == "apt" else ""


def _version(v):
    return [int(x) for x in re.findall(r"\d+", v)]


def reboot_reasons():
    """What waits for a restart, as short texts that stay the same until it is done ("kernel 6.8.0-163-generic")."""
    if CONTAINER:
        return []
    out = []
    if PKG == "apt":
        if os.path.exists("/var/run/reboot-required"):
            try:
                with open("/var/run/reboot-required.pkgs") as f:
                    out = sorted({l.strip() for l in f if l.strip()})
            except OSError:
                pass
            return out or ["system update"]
        if os.path.isdir("/usr/share/update-notifier"):
            return []  # this system writes the file above when it is needed
    # Debian and Mint often have nothing that writes it, others have no such file: a newer kernel than the one that runs
    running = os.uname().release
    try:
        have = [d for d in os.listdir("/lib/modules") if os.path.isdir(f"/lib/modules/{d}/kernel")]
    except OSError:
        have = []
    if PKG in ("apt", "apk"):  # generic / lts / virt, and the Raspberry Pi's v8 / 2712, are separate lines
        have = [d for d in have if d.split("-")[-1] == running.split("-")[-1]]
    if PKG == "apt":
        have = [d for d in have if os.path.exists(f"/boot/vmlinuz-{d}")]
    if have and _version(max(have, key=_version)) > _version(running):
        out.append("kernel " + max(have, key=_version))
    if PKG == "apt":  # parts every program holds on to, replaced since the computer started
        try:
            with open("/proc/stat") as f:
                boot = next(int(l.split()[1]) for l in f if l.startswith("btime"))
        except (OSError, StopIteration):
            return out
        for name in ("libc6", "systemd", "dbus"):
            for path in glob.glob(f"/var/lib/dpkg/info/{name}.list") + glob.glob(f"/var/lib/dpkg/info/{name}:*.list"):
                if os.path.getmtime(path) > boot:
                    out.append(f"{name} {int(os.path.getmtime(path))}")
                    break
    return out


def reboot_required():
    return bool(reboot_reasons())


def clock_synced():
    """True / False, or None when this system can't tell."""
    if CONTAINER:
        return None  # the host keeps the clock
    r = _run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], 5)
    if r.returncode == 0:
        return r.stdout.strip() in ("yes", "")
    r = _run(["chronyc", "-n", "tracking"], 5)
    if r.returncode == 0 and "Leap status" in r.stdout:
        return "Not synchronised" not in r.stdout
    return None


def resync_clock():
    for u in ("systemd-timesyncd", "chrony", "chronyd", "ntp", "ntpd"):
        service("restart", u, 30)


def system_user(name, home):
    if _run(["id", name]).returncode == 0:
        return True
    if shutil.which("useradd"):
        shell = next((s for s in ("/usr/sbin/nologin", "/sbin/nologin") if os.path.exists(s)), "/bin/false")
        return _run(["useradd", "--system", "--user-group", "--home-dir", home, "--shell", shell, name]).returncode == 0
    _run(["addgroup", "-S", name])
    return _run(["adduser", "-S", "-D", "-H", "-h", home, "-s", "/sbin/nologin", "-G", name, name]).returncode == 0


def web_files_changed(header="/var/www/html/admin/scripts/lua/header.lp"):
    """Without systemd's path unit the backend looks by itself whether a Pi-hole update replaced the web files."""
    try:
        with open(header, encoding="utf-8", errors="replace") as f:
            return "PIHOLE-PLUS START" not in f.read()
    except OSError:
        return False
