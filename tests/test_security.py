"""Approving new devices, noticing a new login, the token check and the home address in the API page.

    python tests/test_security.py
"""
import http.client
import json
import os
import re
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "backend"))
import pihole_plus as pp

d = tempfile.mkdtemp()
pp.STATE_FILE, pp.CONFIG_FILE, pp.TOKEN_FILE = d + "/state.json", d + "/config.json", d + "/token"
OLD, NEW, NEW2, OURS = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03", "02:00:00:00:00:04"
net, clients, said = {OLD: "192.168.1.10"}, [], []


class FTL:
    def call(self, method, path, body=None):
        path = pp.urllib.parse.unquote(path.split("?")[0])
        if path.startswith("/network"):
            return {"devices": [{"hwaddr": m, "macVendor": "Acme", "ips": [{"ip": ip, "lastSeen": time.time()}], "lastQuery": time.time()} for m, ip in net.items()]}
        if method == "POST":
            clients.append(dict(body))
        if method == "DELETE":
            clients[:] = [c for c in clients if c["client"] != path.split("/")[-1]]
        return {"clients": [dict(c) for c in clients], "groups": []}


pp.ftl, pp.ensure_block_group, pp.own_ips = FTL(), lambda: 9, lambda: {"192.168.1.2"}
pp.af_log = lambda he, en, ok=True, kind="": said.append((kind, en))
pp.neigh_macs = lambda: [(ip, m) for m, ip in net.items()]
bad = 0


def check(name, got, want):
    global bad
    bad += got != want
    print("ok  " if got == want else "FAIL", name, "" if got == want else f"got {got}, want {want}")


held = lambda: [c["client"] for c in clients]
pp.watch_new_devices()
net[NEW] = "192.168.1.11"
pp.watch_new_devices()
check("off: a new device is only reported", (held(), len(said)), ([], 1))
net[NEW2] = "192.168.1.12"
pp.quarantine_set({"on": True})
check("turning it on holds nobody who is already here", held(), [])
net["02:00:00:00:00:05"] = "192.168.1.13"
net[OURS] = "192.168.1.2"
pp.watch_new_devices()
check("a new device is held, the server itself isn't", held(), ["02:00:00:00:00:05"])
check("the message says so", "approval" in said[-2][1] or "approval" in said[-1][1], True)
dev = next(x for x in pp.devices()["devices"] if x["mac"] == "02:00:00:00:00:05")
check("the list shows it waiting", (dev["pending"], dev["blocked"]), (True, True))
net["02:00:00:00:00:05"] = "192.168.1.99"
pp.watch_new_devices()
check("a new address doesn't free it", held(), ["02:00:00:00:00:05"])
pp.device_approve({"mac": "02:00:00:00:00:05"})
pp.watch_new_devices()
check("approved, and stays approved", held(), [])
net["02:00:00:00:00:06"] = "192.168.1.14"
pp.watch_new_devices()
pp.quarantine_set({"on": False})
check("turning it off lets everyone in", (held(), pp.load_state()["quarantine"]), ([], {}))

said.clear()
WIN, IPH = "Mozilla/5.0 (Windows NT 10.0) Chrome/130 Safari/537", "Mozilla/5.0 (iPhone) Version/18 Safari/604"
pp.login_seen("192.168.1.10", WIN)
check("the first one is you", said, [])
pp.login_seen("192.168.1.11", IPH)
check("another device is reported", (len(said), "Safari, iPhone" in said[0][1]), (1, True))
net[NEW] = "192.168.1.55"
pp.login_seen("192.168.1.55", IPH)
pp.login_seen("127.0.0.1", WIN)
check("once, also after its address changed", len(said), 1)
json.dump({"notify": {"kinds": ["device"]}}, open(pp.CONFIG_FILE, "w"))
check("old notification choices get the new kind", pp.notify_cfg()["kinds"], ["device", "login"])
pp.notify_set({"kinds": ["device"]})
check("and it can be turned off", pp.notify_cfg()["kinds"], ["device"])

clients.clear()
st = pp.load_state(); st["quarantine"] = {NEW: {"t": 1}}; pp.save_state(st)
why = lambda ip: pp.block_why({"domain": "ads.example.com", "ip": ip}).get("category")
check("the block page tells a waiting device why", why(net[NEW]), "cut")
check("and explains an ordinary block to the others", (why(net[OLD]) != "cut", why("192.168.1.250") != "cut", bool(why(net[OLD]))), (True, True, True))

FEED = """<feed><entry><link href="https://github.com/x/y/releases/tag/v2.0.0"/><content type="html">&lt;ul&gt;&lt;li&gt;One &amp;amp; two&lt;/li&gt;&lt;li&gt;Three&lt;/li&gt;&lt;/ul&gt;</content></entry>
<entry><link href="https://github.com/x/y/releases/tag/v1.0.0"/><content type="html">&lt;ul&gt;&lt;li&gt;Old&lt;/li&gt;&lt;/ul&gt;</content></entry></feed>"""
check("release notes from the feed", (pp._feed_notes(FEED, "v2.0.0"), pp._feed_notes(FEED, "v3.0.0")), ("- One & two\n- Three", ""))

open(pp.TOKEN_FILE, "w").write("abc123")
srv = ThreadingHTTPServer(("127.0.0.1", 0), pp.Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()


def ask(token, size=None):
    c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
    c.putrequest("POST", "/nothing")
    for k, v in (("X-Plus-Token", token), ("Content-Length", size or "2")):
        c.putheader(k, v)
    c.endheaders()
    if not size:
        c.send(b"{}")
    return c.getresponse().status


check("wrong, missing and right token", (ask("abc124"), ask(""), ask("abc123")), (403, 403, 404))
check("a huge or broken length is refused", (ask("abc123", "99999999999"), ask("abc123", "-5")), (413, 413))

lp = open(os.path.join(ROOT, "web", "api.lp"), encoding="utf-8").read()
keep = re.search(r'User-Agent"\].*?gsub\("\[\^(.*?)\]"', lp)[1].replace("%w", "a-zA-Z0-9")
check("a browser name can't end the command's quotes", re.sub(f"[^{keep}]", "", "x' ; $(id) `id` \"\\\n|&"), "x ; (id) id ")
print("all passed" if not bad else f"{bad} failed")
sys.exit(bool(bad))
