#!/usr/bin/env python3
"""Pi-hole Plus demo server: serves a recorded, anonymized Pi-hole v6 web interface with fake data,
so the UI can be previewed and screenshotted without a real Pi-hole.

    python demo/demo_server.py  [--port 8799] [--data demo/data]

demo/data must contain capture.json (recorded pages + API answers) and admin/ (Pi-hole's static web files).
URL parameters on page requests: lang=he|en, theme=dark|light, open=ai|check|devices|youtube|certs|health|settings, ask=<question>
"""
import argparse
import html as htmllib
import json
import os
import re
import sys
import threading
import time
import urllib.parse
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
WEB = os.path.join(HERE, "..", "web")
class Lang(threading.local):
    """The language of the page that this request belongs to, so Hebrew and English windows can be open together."""
    v = "he"

    def __getitem__(self, _):
        return self.v

    def __setitem__(self, _, value):
        self.v = value


LANG = Lang()
CERTS = {}  # state of the certificates screen while the demo runs


def load(data_dir):
    cap = json.load(open(os.path.join(data_dir, "capture.json"), encoding="utf8"))
    blob = json.dumps(cap, ensure_ascii=False)
    # map every LAN address that is still present to a fake one
    seen = {}

    def ip(m):
        s = m.group(0)
        if s not in seen:
            seen[s] = f"192.168.1.{100 + len(seen)}"
        return seen[s]
    blob = re.sub(r"\b(?:10|172|192)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", ip, blob)
    cap = json.loads(blob)
    api = cap["api"]
    for g, name in zip(api.get("groups", {}).get("groups", []), ["Default", "Kids", "TV devices", "Guests"]):
        g["name"] = name
        g["comment"] = ""
    for d in api.get("domains", {}).get("domains", []):
        d["unicode"] = d["domain"]
    api["info/messages"] = {"messages": [], "took": 0.001}
    api["info/messages/count"] = {"count": 0, "took": 0.001}
    for s in api.get("info/sensors", {}).get("sensors", {}).get("list", []):
        s["name"] = "coretemp"
        for i, t in enumerate(s.get("temps", [])):
            t["name"] = f"Core {i}"
    return cap


DEVICES = [
    ("Living room TV", "LG Electronics", 14, 0, 412000), ("Mom's iPhone", "Apple, Inc.", 21, 0, 51000),
    ("Dad's laptop", "Intel Corporate", 33, 0, 38000), ("Kids tablet", "Samsung Electronics", 45, 1, 21000),
    ("PlayStation", "Sony Interactive Entertainment", 52, 0, 9000), ("Robot vacuum", "Beijing Roborock", 61, 0, 7600),
    ("Kitchen speaker", "Google, Inc.", 70, 0, 15400), ("Printer", "HP Inc.", 88, 0, 900),
    ("", "Espressif Inc.", 93, 0, 3100), ("Office PC", "ASUSTek Computer", 104, 0, 64000),
]
DEVICES_HE = ["טלוויזיה בסלון", "האייפון של אמא", "המחשב של אבא", "הטאבלט של הילדים", "פלייסטיישן",
              "שואב רובוטי", "רמקול במטבח", "מדפסת", "", "מחשב בעבודה"]


SAFE = {}
APPS, PAUSE = {"192.168.1.45": ["tiktok", "roblox"]}, {"ips": [], "pick": ["192.168.1.52"], "until": 0}
APP_NAMES = [("tiktok", "טיקטוק", "TikTok"), ("instagram", "אינסטגרם", "Instagram"), ("facebook", "פייסבוק ומסנג'ר", "Facebook and Messenger"), ("snapchat", "סנאפצ'ט", "Snapchat"),
             ("whatsapp", "וואטסאפ", "WhatsApp"), ("discord", "דיסקורד", "Discord"), ("x", "X (טוויטר)", "X (Twitter)"), ("youtube", "יוטיוב", "YouTube"), ("netflix", "נטפליקס", "Netflix"), ("twitch", "טוויץ'", "Twitch"),
             ("roblox", "רובלוקס", "Roblox"), ("fortnite", "פורטנייט ו-Epic", "Fortnite and Epic"), ("minecraft", "מיינקראפט", "Minecraft"), ("supercell", "בראול סטארס וקלאש", "Brawl Stars and Clash"),
             ("steam", "סטים", "Steam"), ("playstation", "פלייסטיישן", "PlayStation"), ("xbox", "אקסבוקס", "Xbox"), ("aichat", "צ'אט AI", "AI chat")]
APPROVE = {"on": True}
SESSIONS = [{"id": 1, "current_session": True, "valid": True, "cli": False, "login_at": -1200, "remote_addr": "192.168.1.33", "user_agent": "Windows Chrome"},
            {"id": 2, "current_session": False, "valid": True, "cli": False, "login_at": -7200, "remote_addr": "127.0.0.1", "x_forwarded_for": "192.168.1.21", "user_agent": "iPhone Safari"},
            {"id": 3, "current_session": False, "valid": True, "cli": False, "login_at": -90000, "remote_addr": "192.168.1.104", "user_agent": "Linux Firefox"}]
AUTO_UPDATE = {"on": True, "hour": 4, "reboot": True}


def plus_api(ep, body):
    he = LANG["v"] == "he"
    now = int(time.time())
    if ep == "ping":
        return {"ok": True, "version": "demo"}
    if ep == "health":
        svc = [("Pi-hole (DNS)", "active"), ("Pi-hole Plus", "active"), ("Unbound DNS", "active"),
               ("Plex", "active"), ("שיתוף קבצים (Samba)" if he else "File sharing (Samba)", "active"),
               ("Tailscale VPN", "active"), ("SSH", "active"), ("Fail2Ban", "active"), ("Docker", "active")]
        return {"hostname": "pihole", "cpu": {"load": [0.42, 0.5, 0.47], "cores": 4, "pct": 11},
                "ram": {"total": 8 * 2**30, "used": int(3.1 * 2**30), "pct": 39},
                "swap": {"total": 2**31, "used": 2**27}, "disk": {"total": 250 * 10**9, "used": 31 * 10**9, "pct": 13},
                "temp": 41.0, "uptime": 21 * 86400 + 5 * 3600, "services": [{"unit": l, "label": l, "state": s} for l, s in svc],
                "updates": {"count": 3, "checked": now - 3600, "packages": ["curl", "openssl", "tzdata"],
                            "job": {"running": False, "started": 0, "finished": 0, "ok": None}},
                "pihole": {"update": False, "components": [{"name": "Pi-hole", "local": "v6.7", "remote": "v6.7", "update": False},
                                                          {"name": "Web", "local": "v6.6.2", "remote": "v6.6.2", "update": False},
                                                          {"name": "FTL", "local": "v6.9.1", "remote": "v6.9.1", "update": False}]},
                "plus_version": "1.20.0",
                "reboot_required": False, "fail2ban_banned": 2,
                "auto_update": dict(AUTO_UPDATE, available=True, minute=30, last=now - 9 * 3600, ok=True, running=False),
                "autofix": {"enabled": True, "last_run": now - 240, "checks": [
                    {"id": "dns", "level": "ok", "ok": True, "label": "פענוח DNS עובד" if he else "DNS resolution works"},
                    {"id": "gravity", "level": "ok", "ok": True, "label": "רשימות החסימה עדכניות (לפני יומיים)" if he else "Blocklists are fresh (2 days old)"},
                    {"id": "services", "level": "ok", "ok": True, "label": "כל השירותים פעילים" if he else "All services are running"},
                    {"id": "disk", "level": "ok", "ok": True, "label": "מקום פנוי בדיסק: 87%" if he else "Free disk space: 87%"},
                    {"id": "failed_units", "level": "ok", "ok": True, "label": "אין רכיבי מערכת שנכשלו" if he else "No failed system units"},
                    {"id": "time", "level": "ok", "ok": True, "label": "שעון המערכת מסונכרן" if he else "System clock is synchronized"},
                    {"id": "plus", "level": "ok", "ok": True, "label": "Pi-hole Plus מותקן ושלם (שורד עדכונים)" if he else "Pi-hole Plus is installed and intact (survives updates)"},
                    {"id": "memory", "level": "warn", "ok": False, "fixable": False, "label": "ה-Swap כמעט מלא (92%): השרת עלול להיות איטי" if he else "Swap is almost full (92%): the server may be slow"}],
                    "log": [{"t": now - 3 * 86400, "ok": True, "msg": "Plex הופעל מחדש אחרי שנעצר" if he else "Restarted Plex after it stopped"},
                            {"t": now - 6 * 86400, "ok": True, "msg": "רשימות החסימה היו בנות 11 ימים ועודכנו" if he else "Blocklists were 11 days old and were updated"}]}}
    if ep == "notify":
        kinds = [("device", "מכשיר חדש ברשת", "New device on the network"), ("internet", "אינטרנט", "Internet"), ("repair", "תיקון אוטומטי", "Self-repair"),
                 ("update", "עדכונים", "Updates"), ("power", "שרת", "Server"), ("schedule", "זמן שינה", "Bedtime"), ("daily", "סיכום יומי", "Daily summary")]
        return {"enabled": True, "server": "https://ntfy.sh", "topic": "pihole-plus-3f9c1a7be2d04c55", "url": "https://ntfy.sh/pihole-plus-3f9c1a7be2d04c55",
                "kinds": ["device", "internet", "repair", "update", "daily"], "lang": LANG["v"], "daily_at": "21:00",
                "all_kinds": [{"id": k, "label": h if he else e} for k, h, e in kinds]}
    if ep == "temp_allow":
        return {"items": [{"domain": "googleads.g.doubleclick.net", "until": now + 420, "left": 420}]}
    if ep == "weekly":
        import datetime as _dt
        tot = [24100, 26800, 31200, 29400, 35100, 41800, 30984]
        blk = [520, 610, 702, 640, 815, 990, 581]
        days = [{"date": (_dt.date.today() - _dt.timedelta(days=6 - i)).isoformat(), "total": tot[i], "blocked": blk[i]} for i in range(7)]
        names = ["סלון" if he else "Living-room TV", "הטאבלט של הילדים" if he else "Kids tablet", "האייפון של אמא" if he else "Mom's iPhone", "פלייסטיישן" if he else "PlayStation"]
        return {"days": days, "total": sum(tot), "blocked": sum(blk), "pct": round(sum(blk) / sum(tot) * 100, 1), "busiest_hour": 21,
                "top_blocked": [{"domain": d, "count": c} for d, c in [("ads.example-tv.com", 1840), ("telemetry.example-tv.com", 960), ("app-measurement.com", 512), ("doubleclick.net", 388), ("ads.example-games.com", 207)]],
                "top_clients": [{"ip": f"192.168.1.{10 + i}", "name": n, "count": c} for i, (n, c) in enumerate(zip(names, [61200, 38400, 21900, 17300]))]}
    if ep == "device_detail":
        hours = [40, 22, 10, 6, 5, 8, 30, 120, 210, 160, 140, 150, 180, 170, 160, 190, 260, 320, 380, 420, 460, 390, 240, 110]
        return {"ip": "192.168.1.14", "total": sum(hours), "blocked": 214, "pct": round(214 / sum(hours) * 100, 1), "hours": hours, "capped": False,
                "top": [{"domain": d, "count": c} for d, c in [("api.example-tv.com", 820), ("netflix.com", 610), ("youtube.com", 455), ("i.ytimg.com", 390), ("time.google.com", 120), ("ntp.example.org", 96)]],
                "top_blocked": [{"domain": "ads.example-tv.com", "count": 214}]}
    if ep == "backups":
        return {"dir": "/var/backups/pihole-plus", "auto": True, "backups": [
            {"name": f"b{i}.tar.gz", "size": 412000 + i * 900, "time": now - i * 86400 - 3000, "reason": r}
            for i, r in enumerate(["daily", "pre-update", "daily", "daily"])]}
    if ep == "devices":
        out = []
        for i, (name, vendor, last_ip, blocked, q) in enumerate(DEVICES):
            ip = f"192.168.1.{last_ip}"
            paused = ip in PAUSE["ips"]
            blocked = blocked or paused
            out.append({"ip": f"192.168.1.{last_ip}", "ips": [f"192.168.1.{last_ip}"], "name": DEVICES_HE[i] if he else name,
                        "mac": "02:00:00:00:00:%02x" % (i + 1), "vendor": vendor, "last": now - (i * 400 if i < 6 else 7200),
                        "queries": q, "blocked": bool(blocked), "until": PAUSE["until"] if paused else now + 1800 if blocked else 0,
                        "by_schedule": bool(blocked) and not paused, "paused": paused, "picked": ip in PAUSE["pick"], "apps": [{"id": a, "name": h if he else e} for a, h, e in APP_NAMES if a in APPS.get(ip, [])],
                        "first": now - 3600 if i == 8 else now - 90 * 86400,
                        "focus": {"until": now + 2700, "cats": ["social", "video", "games"]} if i == 4 else None,
                        "safe": SAFE.get(f"192.168.1.{last_ip}", ["search", "youtube"] if i == 3 else [])})
        out.sort(key=lambda x: (not x["blocked"], -x["last"]))
        return {"devices": out}
    if ep == "check_domain":
        d = (body.get("domain") or "").lower().replace("https://", "").replace("http://", "").split("/")[0]
        if re.search(r"ad|track|doubleclick|metric|telemetry|analytics", d):
            return {"domain": d, "verdict": "blocked", "rules": [],
                    "categories": [{"key": "ads", "label": "פרסומות ומעקב" if he else "Ads & tracking"}],
                    "summary": (f"{d} חסום. קטגוריה: פרסומות ומעקב. הסיבה: הוא מופיע ברשימת החסימה: StevenBlack/hosts." if he
                                else f"{d} is blocked. Category: Ads & tracking. Reason: it is listed in the blocklist: StevenBlack/hosts."),
                    "lists": [{"address": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "comment": "", "type": "block", "enabled": True, "id": 1}]}
        return {"domain": d, "verdict": "clean", "lists": [], "rules": [], "categories": [],
                "summary": (f"{d} לא חסום ע\"י Pi-hole. אם הוא לא נפתח, הבעיה כנראה באתר, בחיבור או בדפדפן." if he
                            else f"{d} is NOT blocked by Pi-hole. If it doesn't open, the problem is likely the site, the connection or the browser.")}
    if ep in ("ai_config", "ai_config_set"):
        names = {"llm7": "LLM7 (ללא מפתח)", "pollinations": "Pollinations (ללא מפתח, איטי)", "gemini": "Google Gemini", "groq": "Groq",
                 "cerebras": "Cerebras", "mistral": "Mistral", "openrouter": "OpenRouter", "github": "GitHub Models",
                 "sambanova": "SambaNova", "cohere": "Cohere", "huggingface": "Hugging Face", "nvidia": "NVIDIA NIM",
                 "custom": "שרת מותאם (OpenAI-compatible)"}
        order = ["gemini", "groq", "cerebras", "mistral", "openrouter", "github", "sambanova", "cohere", "huggingface", "nvidia", "custom", "llm7", "pollinations"]
        provs = {k: {"name": v, "signup": "https://example.com", "keyless": k in ("llm7", "pollinations"), "default_model": "default",
                     "model": "", "has_key": k in ("gemini", "groq"), "key_hint": "…a1b2" if k in ("gemini", "groq") else "",
                     "ready": k in ("gemini", "groq", "llm7", "pollinations")} for k, v in names.items()}
        return {"mode": "auto", "providers": provs, "order": order, "chain": ["gemini", "groq", "llm7", "pollinations"],
                "custom": {"url": "", "model": ""}, "last": "gemini"}
    if ep in ("ai_insight", "ai_insight_refresh"):
        return {"at": now, "text": (
            "🟢 השרת יציב: עומס נמוך, 41°C ו-21 ימי פעילות רצופים.\n"
            "🛡️ נחסמו היום 581 בקשות (1.9%), רובן פרסומות ומעקב מהטלוויזיה בסלון.\n"
            "📱 הטאבלט של הילדים מנותק כרגע ויחזור לאינטרנט בעוד 30 דקות.\n"
            "💡 יש 3 עדכוני מערכת ממתינים: כדאי להתקין אותם הלילה.") if he else (
            "🟢 Server is healthy: low load, 41°C, 21 days of uptime.\n"
            "🛡️ 581 requests blocked today (1.9%), mostly ads and tracking from the living-room TV.\n"
            "📱 The kids tablet is cut off right now and comes back online in 30 minutes.\n"
            "💡 3 system updates are pending; worth installing tonight.")}
    if ep == "ai_chat":
        time.sleep(0.6)
        if he:
            reply = ("בדקתי את **ads.example-tv.com**:\n- הוא חסום ברשימה **StevenBlack** (פרסומות ומעקב).\n"
                     "- ב-24 השעות האחרונות הטלוויזיה בסלון ניסתה לגשת אליו 214 פעמים.\n\n"
                     "זה דומיין של פרסומות, אז לא כדאי לפתוח אותו. אם אפליקציה בטלוויזיה לא נטענת, אפשר להשהות חסימה ל-5 דקות כדי לבדוק:")
            reason = "בדיקה זמנית אם החסימה היא מה שעוצר את האפליקציה"
        else:
            reply = ("I checked **ads.example-tv.com**:\n- It is blocked by the **StevenBlack** list (ads & tracking).\n"
                     "- The living-room TV tried to reach it 214 times in the last 24 hours.\n\n"
                     "It's an ad domain, so I don't recommend allowing it. If a TV app won't load, pause blocking for 5 minutes to test:")
            reason = "A temporary test to see if blocking is what stops the app"
        return {"reply": reply, "provider": "Google Gemini", "tools": ["check_domain", "recent_queries"],
                "actions": [{"id": "a1", "action": "pause_blocking", "minutes": 5, "reason": reason}]}
    if ep == "net_status":
        import math
        samples = [{"t": now - (59 - i) * 60, "ping": round(9 + 3 * math.sin(i / 5) + (6 if i in (17, 41) else 0), 1), "dns": 14, "up": True} for i in range(60)]
        return {"now": samples[-1], "samples": samples, "uptime_pct": 100, "down_since": 0, "avg_ping": 9.6}
    if ep == "security":
        items = [("Blocking is on", "החסימה פעילה", 20, True, ""), ("Blocklists are fresh", "רשימות החסימה עדכניות", 10, True, ""),
                 ("DNSSEC is on", "DNSSEC פעיל", 10, False, "Enable DNSSEC in DNS settings" if not he else "הפעל DNSSEC בהגדרות DNS"),
                 ("The system is up to date", "המערכת מעודכנת", 15, False, "Install the 3 pending updates" if not he else "התקן 3 עדכונים ממתינים"),
                 ("Fail2Ban guards against break-ins", "Fail2Ban מגן מניסיונות פריצה", 10, True, ""), ("Firewall is active", "חומת אש פעילה", 5, True, ""),
                 ("SSH root login blocked", "התחברות root חסומה ב-SSH", 10, True, ""), ("No open problems", "אין תקלות פתוחות", 5, True, ""),
                 ("Enough blocklists", "יש רשימות חסימה מספיקות", 10, True, ""), ("No reboot pending", "אין הפעלה מחדש ממתינה", 5, True, "")]
        out = [{"pts": p, "got": p if ok else 0, "ok": ok, "label": h if he else e, "tip": tip} for e, h, p, ok, tip in items]
        return {"score": round(sum(i["got"] for i in out) / sum(i["pts"] for i in out) * 100), "items": out}
    if ep in ("sites", "site_add", "site_remove"):
        sites = CERTS.setdefault("sites", {"mako.co.il": ["ads.kway.co.il", "doubleclick.net", "googlesyndication.com", "permutive.com", "taboola.com", "valuad.cloud"]})
        if ep == "site_add":
            sites[body["site"]] = ["doubleclick.net"]
        elif ep == "site_remove":
            if body.get("network"):
                sites[body["domain"]].remove(body["network"])
            else:
                sites.pop(body["domain"])
        return {"added": body.get("site"), "reached": True, "sites": [{"domain": d, "mode": "visit", "networks": n, "added": now, "visited": now,
                "open": (["מחשב נייד"] if he else ["Laptop"]) if d == "mako.co.il" else []} for d, n in sites.items()]}
    if ep.startswith("filters"):
        on = CERTS.setdefault("filters", set())
        if ep == "filters_set":
            (on.add if body["on"] else on.discard)((body["group"], body["cat"]))
        names = [("ads", "פרסומות ומעקב", "Ads and trackers", 6), ("tv", "פרסומות של יצרניות הטלוויזיות", "Ads by TV makers", 6),
                 ("adult", "אתרי מבוגרים", "Adult sites", 8), ("gambling", "הימורים", "Gambling", 7)]
        def cats(g, base):
            return [{"id": i, "label": h if he else e, "total": n, "blocked": n if (g, i) in on else b, "undo": (g, i) in on, "exception": False}
                    for (i, h, e, n), b in zip(names, base)]
        return {"updating": False, "others": ["1.1.1.1"], "profiles": [
            {"target": 0, "names": ["Default"], "default": True, "devices": ["הטלפון של נועה", "מחשב נייד", "מדפסת"] if he else ["Noa's phone", "Laptop", "Printer"], "cats": cats(0, [6, 4, 8, 0])},
            {"target": 3, "names": ["טלוויזיות" if he else "TVs"], "default": False, "devices": ["טלוויזיה בסלון" if he else "Living room TV"], "cats": cats(3, [6, 6, 0, 0])}]}
    if ep.startswith("vt_"):
        return {"ready": True, "domain": "example.com", "id": "demo", "verdict": "clean", "flagged": [], "flagged_n": 0, "total": 95, "link": "",
                "blocked": ["example.com"], "why": ["פרסומות ומעקב" if he else "Ads and trackers"], "blocking_on": True}
    if ep.startswith("youtube"):
        return {"installed": True, "active": True, "job": {"kind": "", "running": False, "error": "", "msg": ""},
                "tvs": [{"id": "a1", "name": "טלוויזיה בסלון" if he else "Living room TV"}], "web": {"available": True, "macs": ["02:00:00:00:00:03"]}}
    if ep.startswith("certs") or ep in ("youtube_web_set", "blockpage_upload", "blockpage_set"):
        page = CERTS.setdefault("page", {"live": None, "draft": None, "ask": True})
        if ep == "blockpage_upload":
            CERTS["draft"] = body["html"]
            page["draft"] = {"name": body["name"], "size": len(body["html"].encode()), "at": int(time.time()), "missing": [], "has_domain": True, "has_ask": True}
        if ep == "blockpage_set" and body["do"] == "use":
            CERTS["live"], page["live"], page["draft"] = CERTS["draft"], page["draft"], None
        if ep == "blockpage_set" and body["do"] in ("drop", "default"):
            page["draft" if body["do"] == "drop" else "live"] = None
        off = CERTS.setdefault("off", False)
        if ep in ("certs_stop", "certs_start"):
            CERTS["off"] = off = ep == "certs_stop"
        macs = CERTS.setdefault("yt", ["02:00:00:00:00:03"])
        if ep == "youtube_web_set":
            macs[:] = [m for m in macs if m != body["mac"]] + ([body["mac"]] if body["on"] else [])
            return {"web": {"available": True, "macs": macs}}
        return {"on": not off, "active": not off, "job": {"kind": "", "running": False, "error": "", "msg": ""}, "url": "http://192.168.1.10/ca",
                "roots": [{"name": "Pi-hole Plus Home 7C2A", "fingerprint": "4B:1E:90:C7:22:5D:A8:3F", "until": now + 7290 * 86400, "for": ""}],
                "lang": "auto", "warn": "", "page": page, "youtube": macs, "devices": {
                    "02:00:00:00:00:03": {"os": "Windows", "ok": True, "blocked": True, "checked": now - 1800},
                    "02:00:00:00:00:02": {"os": "iPhone", "downloaded": now - 600, "ok": False, "blocked": False, "checked": now - 500}}}
    if ep == "wa_enable":
        return {"ok": True, "enabled": True}
    if ep == "wa_status":
        return {"available": True, "keys": [{"id": "k1", "name": "iPhone", "rp": "localhost", "created": now - 5 * 86400, "last_used": now - 3600}],
                "https": {"tailscale": True, "logged_in": True, "cert_ready": True, "dns_name": "pihole.tail1234.ts.net", "configured": ""}}
    if ep in ("focus_start", "focus_stop"):
        return {"status": "ok"}
    if ep == "events":
        return {"events": [
            {"t": now - 900, "ok": True, "kind": "schedule", "msg": "זמן שינה: האינטרנט של הטאבלט של הילדים נותק (21:30–07:00)" if he else "Bedtime: internet cut for Kids tablet (21:30–07:00)"},
            {"t": now - 3 * 86400, "ok": True, "kind": "repair", "msg": "Plex נעצר והופעל מחדש" if he else "Plex had stopped and was restarted"},
            {"t": now - 6 * 86400, "ok": True, "kind": "repair", "msg": "רשימות החסימה היו בנות 11 ימים והעדכון שלהן התחיל" if he else "Blocklists were 11 days old; update started"}]}
    if ep in ("schedules", "schedule_set", "schedule_delete"):
        return {"schedules": [{"id": "s1", "ip": "192.168.1.45", "name": "Kids tablet", "start": "21:30", "end": "07:00",
                               "days": [6, 0, 1, 2, 3], "enabled": True, "active": True}]}
    if ep in ("unblock_requests", "unblock_request_done"):
        now = int(time.time())
        return {"requests": [] if ep == "unblock_request_done" else [
            {"domain": "www.roblox.com", "ip": "192.168.1.45", "name": "Kids tablet", "note": "צריך בשביל שיעורי בית" if he else "Need it for homework", "t": now - 240, "count": 2},
            {"domain": "tiktok.com", "ip": "192.168.1.52", "name": "Galaxy S24", "note": "", "t": now - 3600, "count": 1}]}
    if ep == "plus_update":
        return {"current": "1.20.0", "latest": "1.20.0", "available": False, "running": False, "checked": int(time.time()) - 600,
                "notes": [], "error": None}
    if ep == "ratelimit":
        now = int(time.time())
        return {"limit": {"count": 3000, "interval": 60}, "relaxed": None, "clients": [{
            "ip": "192.168.1.108", "name": "Living room TV" if LANG["v"] == "en" else "טלוויזיה בסלון", "mac": "b0:37:95:00:00:01",
            "vendor": "LG Electronics", "start": now - 5400, "end": now - 5040, "active": False, "dropped": 8246, "peak_rpm": 1003,
            "top": [{"domain": "1.1.168.192.in-addr.arpa", "count": 143, "blocked": False}, {"domain": "2.1.168.192.in-addr.arpa", "count": 91, "blocked": False},
                    {"domain": "3.1.168.192.in-addr.arpa", "count": 77, "blocked": False}, {"domain": "il.ad.lgsmartad.com", "count": 22, "blocked": True}],
            "types": [{"type": "PTR", "count": 3290}], "pattern": "ptr_sweep"}]}
    if ep == "diag":
        return {"local_ms": 0.4, "avg_ms": 48.2, "upstreams": [{"addr": "1.1.1.1", "name": "one.one.one.one", "count": 7015, "avg_ms": 57, "probe_ms": 9.8},
                {"addr": "1.0.0.1", "name": "one.one.one.one", "count": 2952, "avg_ms": 31, "probe_ms": 10.2}, {"addr": "8.8.8.8", "name": "dns.google", "count": 1279, "avg_ms": None, "probe_ms": 14.1},
                {"addr": "8.8.4.4", "name": "dns.google", "count": 1599, "avg_ms": 65, "probe_ms": 14.6}],
                "ftl": {"rss": 316000000, "cpu": 0.4, "uptime": 290000, "qpm": 112}, "sys": {"cpu": 12, "ram": 23, "swap": 0, "temp": 47}}
    if ep == "maint":
        return {"updates": 27, "packages": [], "reboot_required": True, "reboot_pkgs": ["libc6", "linux-image-6.8.0-90-generic", "libstdc++6", "tailscale", "systemd"],
                "dpkg_broken": False, "dpkg_audit": "", "busy": False, "uptime": 677000}
    if ep in ("security_state", "approve_devices_set"):
        APPROVE.update({k: v for k, v in body.items() if k in APPROVE})
        return {"approve_devices": APPROVE["on"], "waiting": 0, "logins": [
            {"name": "המחשב של אבא" if he else "Dad's laptop", "ip": "192.168.1.33", "browser": "Chrome, Windows", "last": now - 60},
            {"name": "האייפון של אמא" if he else "Mom's iPhone", "ip": "192.168.1.21", "browser": "Safari, iPhone", "last": now - 7200},
            {"name": "", "ip": "192.168.1.104", "browser": "Firefox, Linux", "last": now - 5 * 86400}]}
    if ep == "apps":
        on = APPS.get(body.get("ip"), [])
        return {"apps": [{"id": a, "name": h if he else e, "on": a in on, "seen": now - 4000 if a in ("youtube", "whatsapp", "roblox", "tiktok") else 0} for a, h, e in APP_NAMES]}
    if ep == "apps_set":
        APPS[body.get("ip")] = body.get("apps", [])
        return {"status": "ok", "warn": ""}
    if ep == "pause_start":
        PAUSE.update(ips=body.get("ips", []), pick=body.get("ips", []), until=now + 60 * body.get("minutes", 60))
        return {"status": "ok", "cut": len(PAUSE["ips"]), "failed": []}
    if ep == "pause_stop":
        PAUSE["ips"] = []
        return {"status": "ok"}
    if ep == "schedule_extra":
        return {"status": "ok"}
    if ep == "safe_set":
        SAFE[body.get("ip")] = body.get("kinds", [])
        return {"status": "ok"}
    if ep == "auto_update_set":
        AUTO_UPDATE.update({k: v for k, v in body.items() if k in AUTO_UPDATE})
        return AUTO_UPDATE
    if ep in ("action", "set_name", "autofix_run", "autofix_set", "power"):
        return {"status": "ok"}
    if ep == "ai_test":
        return {"ok": True, "provider": "Google Gemini", "reply": "כן" if he else "Yes"}
    if ep == "update_log":
        return {"job": {"running": False, "finished": 0}, "lines": []}
    if ep.startswith("attack_"):
        atk = CERTS.setdefault("attack", {"fixed": set()})
        if ep == "attack_fix" and body.get("id") == "dnssec":
            atk["fixed"].add("dnssec")
        elif ep == "attack_undo" and body.get("id") == "f1":
            atk["fixed"].discard("dnssec")
        fixed = "dnssec" in atk["fixed"]
        agents = [
            ("scout", "fa-binoculars", "הסייר" if he else "The scout", "מחפש דלתות פתוחות בשרת" if he else "Looks for open doors on the server", 0),
            ("login", "fa-key", "פורץ הסיסמאות" if he else "The password breaker", "מנחש סיסמאות ומנסה להיכנס בלי סיסמה" if he else "Guesses passwords and tries to get in without one", 0),
            ("web", "fa-globe", "תוקף האתר" if he else "The web attacker", "תוקף את ממשק הניהול ואת מסך החסימה" if he else "Attacks the interface and the block page", 0),
            ("dns", "fa-route", "זייפן ה-DNS" if he else "The DNS forger", "מנסה להעביר תשובות מזויפות ולעקוף את החסימה" if he else "Tries forged answers and ways around the blocking", 0 if fixed else 1),
            ("files", "fa-folder-open", "גנב הקבצים" if he else "The file thief", "מתחבר לתיקיות המשותפות בלי סיסמה" if he else "Connects to shared folders without a password", 0),
            ("insider", "fa-user-secret", "הפולש מבפנים" if he else "The insider", "מתחזה למשתמש חלש בשרת ומחפש סודות" if he else "Acts as a powerless user on the server and looks for secrets", 0),
        ]
        findings = [] if fixed else [{
            "id": "dnssec", "agent": "dns", "sev": "medium", "fixable": True,
            "title": "תשובת DNS מזויפת התקבלה" if he else "A forged DNS answer was accepted",
            "why": "Pi-hole לא בודק חתימות, אז תשובה מזויפת יכולה להעביר אותך לאתר מתחזה." if he else "Pi-hole doesn't check signatures, so a forged answer could lead you to a fake site.",
            "todo": "DNSSEC יופעל. אתרים מעטים שהחתימה שלהם שבורה יפסיקו להיפתח." if he else "DNSSEC will be turned on. The few sites with a broken signature will stop opening.",
        }]
        return {
            "running": False, "busy": False, "started": now - 45, "finished": now - 30, "stopped": False, "target": "192.168.1.10",
            "agents": [{"id": a, "icon": ic, "name": n, "what": w, "hits": h, "state": "done"} for a, ic, n, w, h in agents],
            "log": [
                {"t": now - 45, "agent": "scout", "kind": "try", "text": "סורק את כל 65,535 הפורטים של 192.168.1.10" if he else "Scanning all 65,535 ports of 192.168.1.10"},
                {"t": now - 42, "agent": "scout", "kind": "safe", "text": "חומת האש לא פותחת כלום לכל העולם" if he else "The firewall opens nothing to the whole world"},
                {"t": now - 39, "agent": "login", "kind": "safe", "text": "אף סיסמה נפוצה לא עבדה" if he else "No common password worked"},
                {"t": now - 36, "agent": "web", "kind": "safe", "text": "המנוע סגור לרשת ודחה מפתחות מזויפים" if he else "The engine is closed to the network and refused forged keys"},
                {"t": now - 33, "agent": "dns", "kind": "safe" if fixed else "hit", "text": ("Pi-hole דחה את הזיוף" if fixed else "תשובת DNS מזויפת התקבלה") if he else ("Pi-hole refused the forgery" if fixed else "A forged DNS answer was accepted")},
            ],
            "findings": findings,
            "fixes": [{"id": "f1", "t": now - 10, "title": "תשובת DNS מזויפת התקבלה" if he else "A forged DNS answer was accepted"}] if fixed else [],
            "verified": fixed,
        }
    return {"error": "unknown endpoint"}


class Handler(SimpleHTTPRequestHandler):
    cap = None
    data_dir = None

    def log_message(self, *a):
        pass

    def send_json(self, obj):
        raw = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def page_lang(self):
        ref = urllib.parse.parse_qs(urllib.parse.urlparse(self.headers.get("Referer") or "").query)
        LANG["v"] = ref.get("lang", ["he"])[0]

    def send_page(self, name, qs):
        html = self.cap["pages"][name]
        lang = qs.get("lang", ["he"])[0]
        LANG["v"] = lang
        seed = ("<script>try{localStorage.setItem('pp_lang',%s);localStorage.setItem('pp_theme',%s);sessionStorage.clear();}catch(e){}</script>"
                % (json.dumps(lang), json.dumps(qs.get("theme", ["dark"])[0])))
        after = "<style>.pp-sheet,.pp-overlay,.pp-toast{transition:none!important;animation:none!important}</style>"
        if qs.get("show"):  # scrolls this element of the opened window to the middle
            after += "<script>setInterval(function(){var e=document.querySelector(%s);if(e)e.scrollIntoView({block:'center'});},300)</script>" % json.dumps(qs["show"][0])
        if qs.get("open"):
            after += "<script>addEventListener('load',()=>setTimeout(()=>{location.hash='';var P=window.PiholePlus;var t=%s;" \
                     "var f={ai:P.openAI,check:()=>P.openCheck(%s),devices:P.openDevices,health:P.openHealth,attack:P.openAttack,settings:P.openSettings,youtube:P.openYouTube,filters:P.openFilters,sites:P.openSites,certs:P.openCerts,palette:()=>{P.openPalette();var i=document.querySelector('.pp-palette input');if(i&&q){i.value=q;i.dispatchEvent(new Event('input'));}},power:P.openPower,bell:P.openBell}[t];f&&f();" \
                     "var q=%s;if(q&&t==='ai')setTimeout(()=>{var a=document.querySelector('.pp-chat textarea');a.value=q;" \
                     "a.form.requestSubmit();},400);},300));</script>" % (
                         json.dumps(qs["open"][0]), json.dumps(qs.get("domain", ["ads.example-tv.com"])[0]), json.dumps(qs.get("ask", [""])[0]))
        html = html.replace("<head>", "<head>" + seed, 1).replace("</body>", after + "</body>", 1)
        raw = html.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_DELETE(self):
        SESSIONS[:] = [s for s in SESSIONS if not self.path.endswith("/session/%d" % s["id"])]
        self.send_response(204)
        self.end_headers()

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        if u.path != "/admin/plus/api":
            return self.send_error(404)
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        self.page_lang()
        self.send_json(plus_api(urllib.parse.parse_qs(u.query).get("ep", [""])[0], body))

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(u.query)
        p = u.path
        if p == "/phone":  # the interface in a phone-sized frame, for the screenshots
            raw = f'<!DOCTYPE html><body style="margin:0"><iframe src="/admin/?{htmllib.escape(u.query)}" style="border:0;width:390px;height:844px"></iframe>'.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            return self.wfile.write(raw)
        if p in ("/", "/admin", "/admin/", "/admin/index"):
            return self.send_page("index", qs)
        pages = {"/admin/queries": "queries", "/admin/groups/lists": "lists", "/admin/network": "network",
                 "/admin/settings/system": "settings-system", "/admin/login": "login"}
        if p in pages:
            return self.send_page(pages[p], qs)
        if p == "/__pp/preview" and CERTS.get("draft" if "draft" in qs else "live"):  # the real server also connects the buttons
            lang = qs.get("lang", ["he"])[0]
            raw = CERTS["draft" if "draft" in qs else "live"].replace("{{domain}}", "example.com").replace("{{lang}}", lang).replace("{{dir}}", "rtl" if lang == "he" else "ltr").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            return self.wfile.write(raw)
        if p in ("/__pp/pi.png", "/__pp/reason"):
            p = "/admin/img/logo.svg"
        if p == "/admin/plus/api":
            self.page_lang()
            body = json.loads(qs.get("d", ["{}"])[0] or "{}")
            return self.send_json(plus_api(qs.get("ep", [""])[0], body))
        if p == "/api/auth/sessions":
            return self.send_json({"sessions": [dict(s, login_at=int(time.time()) + s["login_at"]) for s in SESSIONS]})
        if p.startswith("/api/"):
            key = p[5:].rstrip("/")
            if "blocked=true" in u.query and key + "@blocked" in self.cap["api"]:
                key += "@blocked"
            return self.send_json(self.cap["api"].get(key, {"took": 0.001}))
        if p.startswith("/admin/plus/") and not p.startswith("/admin/plus/fonts/"):
            local = os.path.join(WEB, p[len("/admin/plus/"):])
        else:
            local = os.path.join(self.data_dir, "admin", p[len("/admin/"):]) if p.startswith("/admin/") else None
        if local and os.path.isfile(local):
            ctype = self.guess_type(local)
            data = open(local, "rb").read()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return
        self.send_error(404)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8799)
    ap.add_argument("--data", default=os.path.join(HERE, "data"))
    a = ap.parse_args()
    Handler.data_dir = a.data
    Handler.cap = load(a.data)
    print(f"demo on http://127.0.0.1:{a.port}/admin/", flush=True)
    ThreadingHTTPServer.request_queue_size = 128  # several browsers at once
    ThreadingHTTPServer(("127.0.0.1", a.port), Handler).serve_forever()


if __name__ == "__main__":
    sys.exit(main())
