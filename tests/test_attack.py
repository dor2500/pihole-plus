"""Attack mode parsing, Samba/firewall helpers, and the fix/undo/re-attack cycle.

    python tests/test_attack.py
"""
import os
import stat
import struct
import sys
import tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "backend"))
import pihole_plus as pp
import pp_attack as atk

d = tempfile.mkdtemp()
atk.FILE = os.path.join(d, "attack.json")
bad = 0


def check(name, got, want):
    global bad
    bad += got != want
    print("ok  " if got == want else "FAIL", name, "" if got == want else f"got {got}, want {want}")


check("pp_attack wired to pihole_plus", (atk.app is pp, "attack_state" in pp.READ_ONLY, "attack_fix" in pp.MUTATING), (True, True, True))

ufw_out = """Status: active

To                         Action      From
--                         ------      ----
139                        ALLOW       192.168.1.0/24
5353/udp                   ALLOW       Anywhere
41641/udp                  ALLOW       Anywhere
4000/tcp                   ALLOW       Anywhere
32400/tcp                  ALLOW       Anywhere
8080/tcp (v6)              ALLOW       Anywhere (v6)
"""
check("wide_parse ignores LAN and VPN ports", atk.wide_parse(ufw_out), ["32400/tcp", "4000/tcp", "8080/tcp"])
check("wide_parse detects allow-all", "*" in atk.wide_parse("Anywhere ALLOW Anywhere\n"), True)

smb_sample = """[AllFolder]
   path = /media/AllFolder
   read only = No

[Plex-Media]
   guest ok = Yes
   read only = No
"""
smb_fixed = atk.smb_read_only(smb_sample, "Plex-Media", ["dorp"])
check("smb_read_only locks only the target share",
      ("read only = yes" in smb_fixed and "write list = dorp" in smb_fixed and smb_fixed.count("#pihole-plus#") == 1),
      True)

# Build a minimal valid DNS reply packet for example.com -> 93.184.216.34
qname = b"\x07example\x03com\x00"
pkt = (struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + qname + struct.pack(">HH", 1, 1)
       + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([93, 184, 216, 34]))
check("dns_parse extracts rcode and IPv4", atk.dns_parse(pkt, 0x1234), (0, ["93.184.216.34"]))
check("dns_parse rejects wrong qid", atk.dns_parse(pkt, 0x9999), (None, []))

# Test fix + undo + re-attack verification (uses real _chmod on POSIX, simulated mode on Windows)
secret = os.path.join(d, "secret.key")
open(secret, "w").write("secret")
sim_mode = {"m": 0o644}
if hasattr(os, "fchmod"):
    os.chmod(secret, 0o644)
orig_insider = atk.ATTACKS["insider"]
orig_chmod_fix = atk.FIXES["chmod"]
orig_af_log = pp.af_log
logged = []
pp.af_log = lambda he, en, ok=True, kind="": logged.append((he, en))


def cur_other_bits():
    return (stat.S_IMODE(os.stat(secret).st_mode) if hasattr(os, "fchmod") else sim_mode["m"]) & 0o7


if not hasattr(os, "fchmod"):
    def _sim_fix(arg):
        old = sim_mode["m"]
        sim_mode["m"] = old & ~arg[1]
        return {"path": arg[0], "mode": old}

    def _sim_undo(u):
        sim_mode["m"] = u["mode"]

    atk.FIXES["chmod"] = (_sim_fix, _sim_undo)


def fake_insider():
    atk.say("insider", "try", "בודק הרשאות", "Checking permissions")
    if cur_other_bits():
        atk.found("insider", "read-" + secret, "high",
                  ("קובץ קריא לכולם", "World-readable file"),
                  ("סיבה", "Why"),
                  ("תיקון", "Fix"),
                  ["chmod", [secret, 0o7]])
    else:
        atk.say("insider", "safe", "מוגן", "Protected")


try:
    atk.ATTACKS["insider"] = fake_insider
    atk._attack(["insider"])
    st1 = atk.state()
    check("finding created and marked fixable", (len(st1["findings"]), st1["findings"][0]["fixable"]), (1, True))

    res = atk.fix({"id": "read-" + secret})
    check("fix verified and closed world access",
          (res["verified"], res["findings"], len(res["fixes"]), cur_other_bits()),
          (True, [], 1, 0))
    check("af_log recorded the fix", len(logged), 1)

    res2 = atk.undo({"id": res["fixes"][0]["id"]})
    check("undo restored mode and re-attack found it again",
          (len(res2["findings"]), len(res2["fixes"]), cur_other_bits()),
          (1, 0, 4))
finally:
    atk.ATTACKS["insider"] = orig_insider
    atk.FIXES["chmod"] = orig_chmod_fix
    pp.af_log = orig_af_log

print("all passed" if not bad else f"{bad} failed")
sys.exit(bool(bad))
