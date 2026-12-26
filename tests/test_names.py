"""Every name the Python code uses must exist. Python itself only finds out when the line runs.

    python tests/test_names.py
"""
import builtins
import dis
import importlib
import os
import sys
import types

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "backend"))
bad = 0


def walk(code):
    yield code
    for c in code.co_consts:
        if isinstance(c, types.CodeType):
            yield from walk(c)


for name in ("pihole_plus", "pp_system", "pp_attack"):
    mod = importlib.import_module(name)
    codes = list(walk(compile(open(mod.__file__, encoding="utf-8").read(), mod.__file__, "exec")))
    known = set(vars(mod)) | set(dir(builtins)) | {i.argval for c in codes for i in dis.get_instructions(c) if i.opname == "STORE_GLOBAL"}
    for c in codes:
        for i in dis.get_instructions(c):
            if i.opname == "LOAD_GLOBAL" and i.argval not in known:
                bad += 1
                print("FAIL", name, c.co_name, "uses an unknown name:", i.argval)
print("all passed" if not bad else f"{bad} failed")
sys.exit(bool(bad))
