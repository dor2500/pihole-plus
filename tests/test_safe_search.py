"""Safe search, homework mode and the YouTube ad remover on one device, against a small stand-in for Pi-hole's API.

    python tests/test_safe_search.py
"""
import os
import re
import sys
import tempfile
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "backend"))
import pihole_plus as pp

d = tempfile.mkdtemp()
pp.STATE_FILE = d + "/state.json"
pp.CONFIG_FILE = d + "/config.json"
MAC, IP = "02:00:00:00:00:01", "192.168.1.50"
ADDR = {"forcesafesearch.google.com": ["203.0.113.1", "2001:db8::1"], "strict.bing.com": ["203.0.113.2", "203.0.113.3"],
        "safe.duckduckgo.com": ["203.0.113.4"], "restrictmoderate.youtube.com": ["203.0.113.5"]}


class FTL:
    def __init__(self):
        self.groups, self.rules, self.clients, self.allowed = [{"id": 0, "name": "Default"}], [], [], []

    def call(self, method, path, body=None):
        path = urllib.parse.unquote(path.split("?")[0])
        kind, _, name = path[1:].partition("/")
        if kind == "network":
            return {"devices": [{"hwaddr": MAC, "ips": [{"ip": IP, "lastSeen": pp.time.time()}], "lastQuery": pp.time.time()}]}
        if kind == "search":
            return {"search": {"domains": [{"type": "allow", "enabled": True, "groups": [0]}] if name in self.allowed else []}}
        rows, key = {"groups": (self.groups, "name"), "clients": (self.clients, "client"), "domains": (self.rules, "domain")}[kind]
        name = name.replace("deny/regex", "", 1).lstrip("/") if kind == "domains" else name
        if method == "POST":
            row = dict(body, id=max([r.get("id", 0) for r in rows] + [0]) + 1)
            rows.append(row)
            return {kind: [row]}
        if method == "PUT":
            next(r for r in rows if r[key] == name).update(body)
        if method == "DELETE":
            rows.remove(next(r for r in rows if r[key] == name))
        return {kind: [dict(r) for r in rows]}


pp.af_log = lambda *a, **k: None
pp._public_ips = lambda host: ADDR[host]
pp.lan_ip, pp.certs_on, pp.own_ips, pp.youtube_status = lambda: "192.168.1.2", lambda: True, lambda: set(), lambda: {}
bad = 0


def check(name, got, want):
    global bad
    bad += got != want
    print("ok  " if got == want else "FAIL", name, "" if got == want else f"got {got}, want {want}")


def refused(f, *a):
    try:
        f(*a)
        return False
    except pp.ApiError:
        return True


def groups(client):
    names = {g["id"]: g["name"].replace("pihole-plus-", "") for g in pp.ftl.groups}
    c = next((c for c in pp.ftl.clients if c["client"] == client), None)
    return sorted(names.get(g, str(g)) for g in c["groups"]) if c else None


def safe(*kinds):
    return pp.safe_set({"ip": IP, "kinds": list(kinds)})


pp.ftl = FTL()
safe("search")
check("a new entry by MAC", (groups(MAC), len(pp.ftl.rules)), (["Default", "safe-search"], 3))
check("the device shows it", pp.devices()["devices"][0]["safe"], ["search"])
rule = lambda host: next((r["domain"] for r in pp.ftl.rules if re.search(r["domain"].split(";")[0], host)), "")
check("Google in other countries, both address types", rule("www.google.co.il").split(";")[1:], ["reply=2001:db8::1", "reply=203.0.113.1"])
check("other Google sites are left alone", (rule("mail.google.com"), rule("www.google.com.example.org")), ("", ""))
check("no exceptions, no warning", safe("search")["warn"], "")
pp.ftl.allowed = ["youtubei.googleapis.com"]
check("a home rule that wins is pointed out", "youtubei.googleapis.com" in safe("search", "youtube")["warn"], True)
check("YouTube added", (groups(MAC), len(pp.ftl.rules)), (["Default", "safe-search", "safe-youtube"], 6))
check("YouTube ad remover is refused meanwhile", refused(pp.youtube_web_set, {"mac": MAC, "on": True}), True)

before = [r["id"] for r in pp.ftl.rules]
ADDR["strict.bing.com"] = ["203.0.113.2", "203.0.113.9"]
pp._safe_ensure(["search", "youtube"])
check("same address still valid: nothing rewritten", [r["id"] for r in pp.ftl.rules], before)
ADDR["strict.bing.com"] = ["203.0.113.8"]
pp._safe_ensure(["search"])
check("Bing moved: rule follows", rule("www.bing.com"), r"^www\.bing\.com$;reply=203.0.113.8")
ADDR["strict.bing.com"] = []
pp._safe_ensure(["search"])
check("no answer: last address stays", rule("www.bing.com"), r"^www\.bing\.com$;reply=203.0.113.8")

pp.focus_start(IP, 30, ["games"])
check("homework keeps safe search", groups(IP), ["Default", "focus-games", "safe-search", "safe-youtube"])
check("no change while in homework mode", refused(safe), True)
pp.focus_stop(IP)
pp.focus_start(IP, 30, ["video"])
check("homework without video really closes YouTube", groups(IP), ["Default", "focus-video", "safe-search"])
pp.focus_start(IP, 60, ["games"])
check("homework changed in the middle", groups(IP), ["Default", "focus-games", "safe-search", "safe-youtube"])
pp.focus_stop(IP)
check("after homework", (groups(IP), groups(MAC)), (None, ["Default", "safe-search", "safe-youtube"]))
safe()
check("off leaves nothing behind", (pp.ftl.clients, pp.devices()["devices"][0]["safe"]), ([], []))

pp.youtube_web_set({"mac": MAC, "on": True})
check("restricted YouTube refused with the ad remover", refused(safe, "youtube"), True)
safe("search")
pp.youtube_web_set({"mac": MAC, "on": False})
check("ad remover off keeps safe search", groups(MAC), ["Default", "safe-search"])
safe()
pp.ftl.groups.append({"id": 77, "name": "Kids"})
pp.ftl.clients[:] = [{"client": IP, "groups": [77], "comment": "mine"}]
safe("search")
check("a device with its own group keeps it", (groups(IP), groups(MAC)), (["Kids", "safe-search"], ["Kids", "safe-search"]))
safe()
check("and gets it back as it was", pp.ftl.clients, [{"client": IP, "groups": [77], "comment": "mine"}])
print("all passed" if not bad else f"{bad} failed")
sys.exit(bool(bad))
