#!/usr/bin/env python3
"""Takes the README screenshots from the demo server with headless Chrome.

    python demo/demo_server.py &          # serves fake data on :8799
    python demo/screenshots.py [--chrome PATH]
"""
import argparse
import html
import os
import shutil
import subprocess
import tempfile
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "docs", "screenshots")
BASE = os.environ.get("DEMO_URL", "http://127.0.0.1:8799/admin/")
ASK_HE = "למה הטלוויזיה מנסה לגשת ל-ads.example-tv.com?"
ASK_EN = "Why does the TV keep calling ads.example-tv.com?"

SHOTS = [
    # name, query, width, height, scale
    ("dashboard-he", {"lang": "he"}, 1440, 1240, 1),
    ("ai-he", {"lang": "he", "open": "ai", "ask": ASK_HE}, 1440, 900, 1),
    ("devices-he", {"lang": "he", "open": "devices"}, 1440, 900, 1),
    ("health-he", {"lang": "he", "open": "health"}, 1440, 900, 1),
    ("check-he", {"lang": "he", "open": "check", "domain": "ads.example-tv.com"}, 1440, 900, 1),
    ("dashboard-en-light", {"lang": "en", "theme": "light"}, 1440, 1240, 1),
    ("ai-en", {"lang": "en", "open": "ai", "ask": ASK_EN}, 1440, 900, 1),
    ("health-en", {"lang": "en", "open": "health"}, 1440, 900, 1),
    ("devices-en", {"lang": "en", "open": "devices"}, 1440, 900, 1),
    ("check-en", {"lang": "en", "open": "check", "domain": "ads.example-tv.com"}, 1440, 900, 1),
    ("settings-en", {"lang": "en", "open": "settings"}, 1440, 900, 1),
    ("certs-en", {"lang": "en", "open": "certs"}, 1440, 1100, 1),
    ("certs-he", {"lang": "he", "open": "certs"}, 1440, 1100, 1),
    ("palette-en", {"lang": "en", "open": "palette", "ask": "block"}, 1440, 900, 1),
    ("power-en", {"lang": "en", "open": "power"}, 1440, 900, 1),
    # closer, for the site
    ("site-devices-he", {"lang": "he", "open": "devices"}, 940, 780, 2),
    ("site-devices-en", {"lang": "en", "open": "devices"}, 940, 780, 2),
    ("site-check-he", {"lang": "he", "open": "check", "domain": "ads.example-tv.com"}, 940, 780, 2),
    ("site-check-en", {"lang": "en", "open": "check", "domain": "ads.example-tv.com"}, 940, 780, 2),
    ("site-health-he", {"lang": "he", "open": "health", "show": ".pp-auto-upd"}, 940, 780, 2),
    ("site-health-en", {"lang": "en", "open": "health", "show": ".pp-auto-upd"}, 940, 780, 2),
]
# headless Chrome cannot lay out below ~500px, so a phone is a 390px frame in a wider page, cut out afterwards (needs Pillow)
PHONE = [("mobile-dashboard-he", {"lang": "he"}), ("mobile-ai-he", {"lang": "he", "open": "ai", "ask": ASK_HE}), ("mobile-devices-he", {"lang": "he", "open": "devices"}),
         ("mobile-health-he", {"lang": "he", "open": "health"}), ("mobile-dashboard-en", {"lang": "en"}), ("mobile-ai-en", {"lang": "en", "open": "ai", "ask": ASK_EN}),
         ("mobile-devices-en", {"lang": "en", "open": "devices"}), ("mobile-health-en", {"lang": "en", "open": "health"})]


def find_chrome(given):
    for c in [given, os.environ.get("CHROME"), r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "google-chrome", "chromium", "chromium-browser"]:
        if c and (os.path.isfile(c) or shutil.which(c)):
            return c
    raise SystemExit("Chrome not found, pass --chrome")


def shoot(chrome, url, out, w, h, scale):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as prof:
        subprocess.run([chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
                        f"--user-data-dir={prof}", f"--window-size={w},{h}", f"--force-device-scale-factor={scale}",
                        "--virtual-time-budget=9000", "--run-all-compositor-stages-before-draw",
                        f"--screenshot={out}", url], check=True, capture_output=True, timeout=120)


def phone(chrome, name, q):
    from PIL import Image
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        png = os.path.join(tmp, "p.png")
        shoot(chrome, BASE.replace("/admin/", "/phone") + "?" + urllib.parse.urlencode(q), png, 600, 844, 2)
        Image.open(png).convert("RGB").crop((0, 0, 780, 1688)).save(os.path.join(OUT, name + ".jpg"), quality=86)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--chrome")
    ap.add_argument("--only")
    a = ap.parse_args()
    chrome = find_chrome(a.chrome)
    os.makedirs(OUT, exist_ok=True)
    for name, q in PHONE:
        if not a.only or a.only in name:
            phone(chrome, name, q)
            print("saved", name)
    for name, q, w, h, scale in SHOTS:
        if a.only and a.only not in name:
            continue
        url = BASE + "?" + urllib.parse.urlencode(q)
        out = os.path.abspath(os.path.join(OUT, name + ".png"))
        shoot(chrome, url, out, w, h, scale)
        print("saved", os.path.relpath(out, os.path.join(HERE, "..")))


if __name__ == "__main__":
    main()
