"""The nightly update step by step, with nothing really installed or restarted.

    python tests/test_auto_update.py
"""
import json
import os
import sys
import tempfile
import time
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "backend"))
import pp_system as osys, pihole_plus as pp
d = tempfile.mkdtemp(); pp.STATE_FILE = d + "/state.json"; pp.CONFIG_FILE = d + "/config.json"
osys.PKG = "apt"; osys.CONTAINER = False
R = {"sys": True, "why": ["kernel 9"], "avail": False, "running": False}; ev = []
pp._system_update = lambda ph: (ev.append("system"), pp._update_job.update(running=False))[0] or R["sys"]
pp.subprocess = type("S", (), {"run": staticmethod(lambda *a, **k: None)})
osys.packages_busy = lambda: False; osys.packages_broken = lambda: ""; osys.reboot_reasons = lambda: R["why"]
osys.power = lambda w: ev.append("POWER " + w); pp.maint = lambda: {"busy": False}
pp.af_log = lambda he, en, ok=True, kind="": ev.append(en[:32]); pp.log = lambda *a: None
pp.plus_update_check = lambda f=False: {"available": R["avail"]}; pp.plus_update_state = lambda: {"running": R["running"]}
pp.plus_update_run = lambda: ev.append("plus"); pp.time = type("T", (), {"time": staticmethod(time.time), "sleep": staticmethod(lambda s: None)})
ok = bad = 0
def t(name, now, want):
    global ok, bad
    ev.clear(); pp.auto_update_tick(datetime(2026, 1, *now))
    good = ev == want; ok += good; bad += not good; print("ok  " if good else "FAIL", name, "" if good else ev)
def seen(hours):
    st = pp.load_state(); st["plus_update_seen"] = {"v": "9.0.0", "t": time.time() - hours * 3600}; pp.save_state(st)
pp.plus_update_seen = seen
def step(): return (pp.load_state().get("auto_update") or {}).get("step")
RB = "The server restarts to finish up"; NF = "The nightly update did not finis"
t("off by default", (1, 4, 35), [])
pp.auto_update_set({"on": True})
t("before the minute", (1, 4, 10), []); t("other hour", (1, 5, 31), [])
t("runs and restarts", (1, 4, 30), ["system", RB, "POWER reboot"])
t("once a night", (1, 4, 31), [])
t("same reason: no second restart", (2, 4, 30), ["system"])
R["why"] = []; t("nothing needed", (3, 4, 30), ["system"])
R.update(why=["kernel 10"], sys=False); t("failed: no restart", (4, 4, 30), ["system", NF])
R["sys"] = True; pp.auto_update_set({"reboot": False}); t("restart switched off", (5, 4, 30), ["system"])
pp.auto_update_set({"reboot": True, "hour": 2}); t("new hour", (6, 2, 45), ["system", RB, "POWER reboot"])
R.update(avail=True, why=["kernel 11"]); pp._plus_upd["latest"] = "9.0.0"
R["why"] = []; pp.plus_update_seen(0)
t("a new version waits a day", (6, 3, 0), []); t("still waiting", (7, 2, 30), ["system"]); pp.plus_update_seen(24)
R["why"] = ["kernel 11"]; pp._auto_update_note(day="")
t("plus update starts", (7, 2, 30), ["system", "plus"]); R["running"] = True; t("waits for it", (7, 2, 31), [])
R["running"] = False; pp.VERSION = "9.0.0"; t("new version carries on", (7, 2, 32), [RB, "POWER reboot"])
pp.VERSION = "1.0"; R["why"] = ["kernel 12"]; t("plus again", (8, 2, 30), ["system", "plus"]); t("plus failed: no restart", (8, 2, 31), [NF]); assert step() is None
pp._auto_update_note(step="system", day="2026-01-09"); t("service died midway", (9, 2, 31), [NF])
pp._auto_update_note(step="system", day="2025-12-01"); t("old backup restored", (10, 1, 0), []); assert step() is None
for bad_h in (24, "x", None):
    try: pp.auto_update_set({"hour": bad_h}); print("FAIL hour", bad_h); bad += 1
    except pp.ApiError: ok += 1
print(ok, "ok", bad, "failed", json.dumps(pp.auto_update_state()))
sys.exit(bool(bad))
