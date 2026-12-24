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
V6 = "2001:db8::50"
near = [(IP, MAC), (V6, MAC)]
pp.neigh_macs = lambda: near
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

# a device that asks over IPv6 too: Pi-hole finds those requests by the MAC
pp.ftl.clients[:] = [{"client": MAC, "groups": [77], "comment": "mine"}]
start = [dict(c) for c in pp.ftl.clients]
pp.block_device(IP, 30, "Tablet")
check("cut off on every address", (groups(IP), groups(MAC)), (["no-internet"], ["no-internet"]))
check("no YouTube change meanwhile", refused(pp.youtube_web_set, {"mac": MAC, "on": True}), True)
pp.unblock_device(IP)
check("everything back as it was", pp.ftl.clients, start)
pp.focus_start(IP, 30, ["games"])
check("homework on every address", (groups(IP), groups(MAC)), (["Kids", "focus-games"], ["Kids", "focus-games"]))
pp.block_device(IP, 30, "Tablet")
pp.unblock_device(IP)
check("cut off during homework: homework doesn't stay for good", pp.ftl.clients, start)
near.append(("192.168.1.51", MAC))
pp.block_device(IP, 30)
check("a computer with two addresses is cut off on both", (groups(IP), groups(MAC)), (["no-internet"], ["no-internet"]))
pp.unblock_device(IP)
near += [("192.168.1.52", MAC), ("192.168.1.53", MAC)]
pp.block_device(IP, 30)
check("behind an extender only this address", (groups(IP), groups(MAC)), (["no-internet"], ["Kids"]))
pp.unblock_device(IP)
del near[2:]

pp.ftl.clients.clear()
apps = lambda *a: pp.apps_set({"ip": IP, "apps": list(a)})
apps("tiktok", "roblox")
check("apps blocked by MAC", groups(MAC), ["Default", "app-roblox", "app-tiktok"])
hit = lambda host: pp._app_of(host)
check("which addresses are the app's", [hit(h) for h in ("www.tiktok.com", "v16.tiktokcdn.com", "netflix.com", "x.com", "xbox.com", "fox.com", "nottiktok.com")], ["tiktok", "tiktok", "netflix", "x", "xbox", None, None])
rule = next(r["domain"] for r in pp.ftl.rules if r.get("comment") == "pihole-plus: app tiktok")
check("the rule says the same", [bool(re.search(rule, h)) for h in ("www.tiktok.com", "tiktok.com", "nottiktok.com", "tiktok.com.example.org")], [True, True, False, False])
safe("search")
check("together with safe search", groups(MAC), ["Default", "app-roblox", "app-tiktok", "safe-search"])
apps("youtube")
check("blocked YouTube and restricted YouTube don't mix", (refused(safe, "youtube"), refused(pp.youtube_web_set, {"mac": MAC, "on": True})), (True, True))
pp._why_device = lambda ip: ({ip}, None)
check("the block page says it's an app block", (pp.block_why({"domain": "www.youtube.com", "ip": IP})["category"], pp.block_why({"domain": "www.youtube.com", "ip": V6})["category"]), ("app", "app"))
safe()
apps()
check("off leaves nothing behind", (pp.ftl.clients, pp.load_state()["apps"]), ([], {}))

pp.pause_start({"ips": [IP], "minutes": 60})
dv = pp.devices()["devices"][0]
check("family time", (dv["paused"], dv["picked"], dv["blocked"], groups(MAC)), (True, True, True, ["no-internet"]))
pp.pause_stop()
check("family time over", (pp.ftl.clients, pp.devices()["devices"][0]["picked"]), ([], True))

pp.schedule_active = lambda s: True
pp.schedule_set({"ip": IP, "name": "Tablet", "start": "21:00", "end": "07:00"})
check("bedtime", pp.devices()["devices"][0]["by_schedule"], True)
pp.schedule_extra({"ip": IP, "minutes": 30})
pp.schedule_tick()
check("30 more minutes", pp.devices()["devices"][0]["blocked"], False)
st = pp.load_state(); st["schedules"][0]["skip_until"] = 1; pp.save_state(st)
pp.schedule_tick()
check("then bedtime goes on", pp.devices()["devices"][0]["by_schedule"], True)
check("more time only during bedtime", refused(pp.schedule_extra, {"ip": "192.168.1.99"}), True)
print("all passed" if not bad else f"{bad} failed")
sys.exit(bool(bad))
