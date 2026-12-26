#!/usr/bin/env python3
"""Builds the project's site into docs/ (Hebrew at the root, English under en/). GitHub Pages serves that folder.

    python site/build.py        (needs Pillow, for the pictures)

Everything the pages use is in docs/: no outside fonts, scripts or counters.
"""
import json
import os
import re

from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.path.join(HERE, "..", "docs")
REPO = "https://github.com/dor2500/pihole-plus"
URL = "https://dor2500.github.io/pihole-plus/"
INSTALL = "curl -fsSL https://raw.githubusercontent.com/dor2500/pihole-plus/main/install.sh | sudo bash"
VERSION = re.search(r'^VERSION = "(.+)"', open(os.path.join(HERE, "..", "backend", "pihole_plus.py"), encoding="utf-8").read(), re.M)[1]


def picture(src, width):
    """docs/screenshots/x.png -> docs/img/x.webp; returns (file name, width, height)."""
    os.makedirs(os.path.join(DOCS, "img"), exist_ok=True)
    im = Image.open(os.path.join(DOCS, "screenshots", src)).convert("RGB")
    im.thumbnail((width, 4000), Image.LANCZOS)
    out = os.path.splitext(src)[0] + ".webp"
    im.save(os.path.join(DOCS, "img", out), quality=84, method=6)
    return out, *im.size


def page(lang):
    he = lang == "he"
    T = lambda h, e: h if he else e
    root = "" if he else "../"

    def shot(name, alt, width=1440, ext="png", cls=""):
        f, w, h = picture(f"{name}-{lang}.{ext}", width)
        return f'<img class="{cls}" src="{root}img/{f}" width="{w}" height="{h}" alt="{alt}" loading="lazy">'

    # what each device in the picture asks for: (address, result, why)
    rooms = {
        "tablet": (T("הטאבלט של הילדים", "The kids' tablet"), [
            ("www.google.com", "safe", T("נפתח בחיפוש בטוח", "Opens with safe search")),
            ("www.roblox.com", "no", T("מצב שיעורים, עד 17:00", "Homework mode, until 17:00")),
            ("he.wikipedia.org" if he else "en.wikipedia.org", "ok", T("נפתח", "Opens"))]),
        "tv": (T("הטלוויזיה בסלון", "The living-room TV"), [
            ("www.netflix.com", "ok", T("נפתח", "Opens")),
            ("ads.example-tv.com", "no", T("פרסומות של יצרן הטלוויזיה", "Ads by the TV maker")),
            ("log.example-tv.com", "no", T("מדווח מה רואים בבית", "Reports what you watch"))]),
        "phone": (T("הטלפון של אמא", "Mom's phone"), [
            ("news.example.com", "ok", T("נפתח", "Opens")),
            ("ads.example.net", "no", T("רשת פרסום", "An ad network")),
            ("bank-login.example", "no", T("אתר מתחזה", "A fake site"))]),
        "laptop": (T("המחשב של אבא", "Dad's computer"), [
            ("mail.example.com", "ok", T("נפתח", "Opens")),
            ("track.example.net", "no", T("מעקב בין אתרים", "Follows you between sites")),
            ("shop.example.com", "ok", T("נפתח לשעה, לבקשתך", "Opened for an hour, as you asked"))]),
    }

    def items(rows):
        return "<dl>" + "".join(f"<div><dt>{a}</dt><dd>{b}</dd></div>" for a, b in rows) + "</dl>"

    def band(id_, cls, title, lead, rows, img):
        return f'<section class="band {cls}" id="{id_}"><div class="wrap duo"><div><h2>{title}</h2><p class="lead">{lead}</p>{items(rows)}</div><figure>{img}</figure></div></section>'

    kids = band("kids", "blush", T("כללים לכל מכשיר, לא לכל הבית", "Rules for one device, not the whole home"),
        T("בוחרים את הטאבלט של הילדים, והמחשב שלך ממשיך כרגיל. שום דבר לא מותקן על המכשיר עצמו.", "Pick the kids' tablet, and your own computer carries on as usual. Nothing is installed on the device itself."), [
        (T("חיפוש בטוח", "Safe search"), T("Google, Bing ו-DuckDuckGo מסננים תוצאות למבוגרים, ואפשר להגביל גם את יוטיוב. אי אפשר לכבות את זה מהמכשיר.", "Google, Bing and DuckDuckGo filter adult results, and YouTube can be restricted too. It can't be switched off on the device.")),
        (T("זמן שינה", "Bedtime"), T("האינטרנט של המכשיר נכבה בשעה שקבעת וחוזר בבוקר.", "The device goes offline at the hour you set and comes back in the morning.")),
        (T("מצב שיעורים", "Homework mode"), T("רשתות חברתיות, וידאו ומשחקים נסגרים לחצי שעה עד שעתיים. כל השאר עובד.", "Social media, video and games close for 30 minutes to two hours. Everything else works.")),
        (T("מה הוא עושה?", "What's it doing?"), T("לאן המכשיר פנה ביממה האחרונה, מה נחסם ומתי הוא היה פעיל.", "Where a device went in the last 24 hours, what was blocked and when it was active.")),
        ], shot("site-devices", T("מסך המכשירים בבית עם כפתורי ניתוק, מצב שיעורים וחיפוש בטוח", "The home devices screen, with cut-off, homework and safe search buttons")))
    why = band("why", "", T("אתר לא נפתח? תקבל סיבה", "A site won't open? You get the reason"),
        T("כותבים כתובת, ו-Pi-hole Plus בודק מה באמת קורה לה עכשיו, לכל מכשיר.", "Type an address, and Pi-hole Plus checks what really happens to it right now, for each device."), [
        (T("למה זה חסום", "Why it's blocked"), T("הקטגוריה והרשימה או הכלל שהחליטו, במילים פשוטות.", "The category, and the list or rule that decided, in plain words.")),
        (T("פתיחה לזמן קצר", "Open it for a while"), T("עשר דקות או שעה, ואז הכול חוזר לבד למה שהיה.", "Ten minutes or an hour, then everything goes back by itself.")),
        (T("בקשה ממסך החסימה", "Ask from the block page"), T("מי שנחסם כותב לך למה הוא צריך את האתר, ואתה מאשר בלחיצה.", "Whoever is blocked writes why they need the site, and you approve with one click.")),
        (T("שאלה לעוזר ה-AI", "Ask the AI assistant"), T("”מה חריג היום?“ הוא בודק את הנתונים שלך לפני שהוא עונה, ומשנה משהו רק אחרי שאישרת.", "“Anything unusual today?” It checks your data before it answers, and changes something only after you confirm.")),
        ], shot("site-check", T("תוצאה של בדיקת אתר חסום עם הסיבה", "The result of checking a blocked site, with the reason")))
    server = band("server", "wine", T("השרת דואג לעצמו", "The server looks after itself"),
        T("כל עשר דקות הוא בודק שהכול עובד, ומתקן את מה שבטוח לתקן לבד.", "Every ten minutes it checks that everything works, and fixes what is safe to fix by itself."), [
        (T("עדכון אוטומטי בלילה", "Automatic nightly update"), T("גיבוי, ואז המערכת, Pi-hole ו-Pi-hole Plus. הפעלה מחדש רק כשעדכון דורש. כבוי עד שתפעיל.", "A backup, then the system, Pi-hole and Pi-hole Plus. A restart only when an update needs it. Off until you turn it on.")),
        (T("גיבוי כל יום", "A backup every day"), T("14 הגיבויים האחרונים נשמרים, והשחזור בלחיצה אחת.", "The last 14 are kept, and restoring takes one click.")),
        (T("התראות לטלפון", "Phone notifications"), T("מכשיר חדש ברשת, אינטרנט שנפל או תיקון שבוצע, דרך האפליקציה החינמית ntfy.", "A new device, a dropped connection or a repair, through the free ntfy app.")),
        (T("חסימת אפליקציות וזמן משפחה", "Block apps, and family time"), T("סוגרים טיקטוק, רובלוקס או יוטיוב במכשיר אחד בלבד, או מכבים את האינטרנט בכמה מכשירים יחד לשעה. הוא חוזר לבד.", "Close TikTok, Roblox or YouTube on one device only, or turn the internet off on several devices together for an hour. It comes back by itself.")),
        (T("מי נכנס, ומי חדש ברשת", "Who logged in, and who is new"), T("התראה כשהממשק נפתח ממכשיר חדש, וניתוק בלחיצה. אפשר גם לחסום כל מכשיר חדש ברשת עד שתאשר אותו.", "A notification when the interface is opened from a new device, and one click to log it out. You can also keep every new device offline until you approve it.")),
        (T("מצב תקיפה", "Attack mode"), T("שישה סוכנים מנסים לפרוץ לשרת שלך בצורה בטוחה, מראים יומן חי ונותנים כפתור תיקון עם אפשרות ביטול.", "Six attackers run safe break-in attempts against your server, show a live log and offer one-click fixes with undo.")),
        (T("כניסה עם טביעת אצבע", "Fingerprint login"), T("נכנסים מהטלפון עם טביעת אצבע או זיהוי פנים במקום סיסמה.", "Log in from your phone with a fingerprint or Face ID instead of the password.")),
        ], shot("site-health", T("מסך בריאות השרת", "The server health screen")))
    ads = band("ads", "", T("גם הפרסומות ש-Pi-hole לבדו לא תופס", "The ads Pi-hole alone doesn't catch"),
        T("חלק מהפרסומות מגיעות מאותה כתובת כמו התוכן. בשביל אלה יש כלים נפרדים, שמפעילים רק אם רוצים.", "Some ads come from the same address as the content. Those need separate tools, which you turn on only if you want them."), [
        (T("יוטיוב בטלוויזיה", "YouTube on the TV"), T("השרת משתיק פרסומות, לוחץ על ”דלג“ ומדלג על קטעי חסות. פרסומת שאי אפשר לדלג עליה תרוץ בלי קול.", "The server mutes ads, presses Skip and jumps over sponsor segments. An ad that can't be skipped plays without sound.")),
        (T("יוטיוב בדפדפן", "YouTube in the browser"), T("בלי תוסף, רק במכשירים שבחרת ושהתקנת בהם את תעודת הבית.", "No extension, only on devices you choose and where you installed the home certificate.")),
        (T("בדיקת חסימה", "Blocking check"), T("מראה ממה כל קבוצת מכשירים באמת מוגנת, וסוגר פער בלחיצה.", "Shows what each group of devices is really protected from, and closes a gap with one click.")),
        (T("תמיכה באתר", "Support a site"), T("אפשר להשאיר פרסומות באתר שחשוב לך, רק בזמן שמישהו גולש בו.", "Leave the ads on for a site you care about, only while someone is on it.")),
        ], shot("blockpage", T("מסך החסימה של Pi-hole Plus", "Pi-hole Plus's block page")))

    phones = "".join(f"<figure>{shot('mobile-' + n, a, 520, 'jpg')}<figcaption>{a}</figcaption></figure>" for n, a in [
        ("dashboard", T("לוח הבקרה", "Dashboard")), ("devices", T("מכשירים", "Devices")), ("ai", T("עוזר AI", "AI assistant")), ("health", T("בריאות השרת", "Server health"))])

    leaves = [
        (T("עדכונים", "Updates"), "GitHub", T("בדיקה אם יש גרסה חדשה", "A check for a new version"), T("תמיד, כל 6 שעות", "Always, every 6 hours")),
        (T("עוזר AI ותובנות", "AI assistant and insights"), T("ספק ה-AI שבחרת, או שירות ציבורי חינמי אם לא בחרת", "The AI provider you chose, or a free public service if you didn't"), T("השאלה, שמות אתרים ומכשירים, כתובות ומספרים", "Your question, names of sites and devices, addresses and numbers"), T("כשאתה שואל. עם ספק משלך, גם התובנות בלוח הבקרה", "When you ask. With your own provider, also the dashboard insights")),
        (T("בדיקת אתר", "Site check"), "VirusTotal", T("שם האתר, והתוצאה שם ציבורית", "The site's name, and the result there is public"), T("כשאתה לוחץ, עם מפתח משלך", "When you click, with your own key")),
        (T("התראות לטלפון", "Phone notifications"), "ntfy.sh", T("נוסח ההתראה, כולל שמות מכשירים", "The text of the notification, device names included"), T("רק אם הפעלת", "Only if you turned it on")),
    ]
    heads = [T("מה", "What"), T("לאן", "Where to"), T("מה נשלח", "What is sent"), T("מתי", "When")]
    table = "<table><thead><tr>" + "".join(f"<th scope=col>{h}</th>" for h in heads) + "</tr></thead><tbody>" + "".join(
        "<tr>" + "".join(f'<td data-l="{heads[i]}">{c}</td>' for i, c in enumerate(r)) + "</tr>" for r in leaves) + "</tbody></table>"

    limits = [
        (T("פרסומות בתוך פייסבוק ואינסטגרם", "Ads inside Facebook and Instagram"), T("הן מגיעות מאותה כתובת כמו הפוסטים, ולכן חסימה ברמת הרשת לא יכולה להפריד ביניהם.", "They come from the same address as the posts, so blocking at the network level can't tell them apart.")),
        (T("אפליקציית יוטיוב בטלפון", "The YouTube app on a phone"), T("הניקוי עובד בדפדפן ובטלוויזיות, לא באפליקציה.", "The cleaning works in the browser and on TVs, not in the app.")),
        (T("מכשיר שעוקף את ה-DNS של הבית", "A device that goes around the home's DNS"), T("VPN, גלישה סלולרית או ”DNS מאובטח“ בדפדפן עוקפים את Pi-hole. ציון האבטחה מזהה נתב שמחלק DNS נוסף.", "A VPN, mobile data or “secure DNS” in the browser bypass Pi-hole. The security score spots a router that hands out another DNS.")),
        (T("Pi-hole גרסה 5", "Pi-hole version 5"), T("צריך Pi-hole 6.", "Pi-hole 6 is required.")),
    ]

    chips = "".join(f'<button type="button" data-room="{k}" aria-pressed="{"true" if k == "tablet" else "false"}">{v[0]}</button>' for k, v in rooms.items())
    rows = lambda k: "".join(f'<li class="{r}"><bdi dir="ltr">{d}</bdi><span>{w}</span></li>' for d, r, w in rooms[k][1])
    other = f'<a href="{"en/" if he else "../"}" lang="{"en" if he else "he"}" hreflang="{"en" if he else "he"}">{"English" if he else "עברית"}</a>'
    title = T("Pi-hole Plus: ממשק בעברית ל-Pi-hole", "Pi-hole Plus: a friendlier Pi-hole")
    desc = T("תוספת חינמית ל-Pi-hole 6: ממשק בעברית ובאנגלית, כללים לכל מכשיר, הסבר למה אתר חסום, עוזר AI ושרת שמתקן ומעדכן את עצמו.",
             "A free add-on for Pi-hole 6: a Hebrew and English interface, rules per device, the reason a site is blocked, an AI assistant, and a server that repairs and updates itself.")
    room_data = json.dumps({k: rows(k) for k in rooms}, ensure_ascii=False).replace("</", "<\\/")
    house = open(os.path.join(HERE, "house.svg"), encoding="utf-8").read()
    return f"""<!DOCTYPE html>
<html lang="{lang}" dir="{T('rtl', 'ltr')}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<meta name="description" content="{desc}">
<meta name="theme-color" content="#b80f3c">
<link rel="canonical" href="{URL}{'' if he else 'en/'}">
<link rel="alternate" hreflang="he" href="{URL}"><link rel="alternate" hreflang="en" href="{URL}en/">
<meta property="og:type" content="website"><meta property="og:title" content="{title}"><meta property="og:description" content="{desc}">
<meta property="og:url" content="{URL}{'' if he else 'en/'}"><meta property="og:image" content="{URL}screenshots/dashboard-{T('he', 'en-light')}.png">
<link rel="icon" href="{root}icon.svg" type="image/svg+xml">
<link rel="preload" href="{root}fonts/karantina-700-{T('hebrew', 'latin')}.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="{root}site.css">
</head>
<body>
<a class="skip" href="#main">{T('דלג לתוכן', 'Skip to content')}</a>
<header class="top"><div class="wrap">
  <a class="logo" href="#top" dir="ltr">Pi-hole Plus</a>
  <nav aria-label="{T('ראשי', 'Main')}"><a href="#kids">{T('לילדים', 'For kids')}</a><a href="#why">{T('למה חסום', 'Why blocked')}</a><a href="#server">{T('השרת', 'The server')}</a><a href="#privacy">{T('פרטיות', 'Privacy')}</a><a href="#install">{T('התקנה', 'Install')}</a></nav>
  <span class="links">{other}<a href="{REPO}">GitHub</a></span>
</div></header>
<main id="main">
<section class="hero" id="top"><div class="wrap">
  <div class="say">
    <h1>{T('Pi-hole בעברית, שמסביר את עצמו', 'A Pi-hole that explains itself')}</h1>
    <p>{T('Pi-hole חוסם פרסומות ומעקב לכל הבית. Pi-hole Plus מתלבש על ההתקנה שכבר יש לך ומוסיף ממשק נוח, כללים לכל מכשיר ושרת שמתקן את עצמו.', 'Pi-hole blocks ads and tracking for the whole home. Pi-hole Plus sits on top of the one you already have and adds a friendlier interface, rules for each device and a server that repairs itself.')}</p>
    <p class="go"><a class="btn" href="#install">{T('התקן', 'Install')}</a><span>{T(f'חינם, קוד פתוח. גרסה {VERSION}', f'Free and open source. Version {VERSION}')}</span></p>
  </div>
  <div class="scene">
    {house}
    <div class="ask">
      <div class="rooms" role="group" aria-label="{T('בחר מכשיר', 'Pick a device')}">{chips}</div>
      <ul id="answers" aria-live="polite">{rows('tablet')}</ul>
      <p class="note">{T('דוגמה. בחר מכשיר כדי לראות מה הוא ביקש.', 'An example. Pick a device to see what it asked for.')}</p>
    </div>
  </div>
</div></section>
{kids}
{why}
{server}
{ads}
<section class="band berry" id="phone"><div class="wrap"><h2>{T('הכול גם מהטלפון', 'All of it on your phone too')}</h2><p class="lead">{T('אותו ממשק, בלי אפליקציה. מחוץ לבית אפשר להיכנס דרך Tailscale.', 'The same interface, no app needed. Away from home, connect through Tailscale.')}</p><div class="phones">{phones}</div></div></section>
<section class="band" id="install"><div class="wrap">
  <h2>{T('התקנה', 'Install')}</h2>
  <p class="lead">{T('צריך Pi-hole 6 שכבר עובד, על Debian, Ubuntu, Raspberry Pi OS, Fedora, CentOS Stream או Alpine.', 'You need a working Pi-hole 6 on Debian, Ubuntu, Raspberry Pi OS, Fedora, CentOS Stream or Alpine.')}</p>
  <ol class="steps">
    <li><h3>{T('הרץ את הפקודה בשרת', 'Run this on the server')}</h3><div class="cmd"><pre dir="ltr"><code id="cmd">{INSTALL}</code></pre><button type="button" id="copy">{T('העתק', 'Copy')}</button></div></li>
    <li><h3>{T('היכנס כרגיל', 'Log in as usual')}</h3><p>{T('פתח את', 'Open')} <bdi dir="ltr"><code>http://pi.hole/admin/</code></bdi> {T('עם הסיסמה שיש לך. הממשק נפתח בעברית, ומחליפים שפה בסרגל העליון.', 'with the password you already have. The interface starts in Hebrew; press EN in the top bar for English.')}</p></li>
    <li><h3>{T('בחר מה להפעיל', 'Choose what to turn on')}</h3><p>{T('עדכון לילי, התראות, מסך חסימה ויוטיוב כבויים עד שתפעיל אותם.', 'The nightly update, notifications, block page and YouTube are off until you turn them on.')}</p></li>
  </ol>
  <p class="more">{T('רץ אצלך ב-Docker?', 'Running Pi-hole in Docker?')} <a href="{REPO}{T('/blob/main/README.he.md#docker', '#docker')}">{T('הוראות ל-Docker', 'Docker instructions')}</a>. {T('להסרה מלאה:', 'To remove it completely:')} <bdi dir="ltr"><code>sudo /opt/pihole-plus/uninstall.sh</code></bdi></p>
</div></section>
<section class="band blush" id="privacy"><div class="wrap">
  <h2>{T('מה יוצא מהבית, ומתי', 'What leaves your home, and when')}</h2>
  <p class="lead">{T('הנתונים, ההגדרות והמפתחות נשמרים בשרת שלך. אין לפרויקט שרת משלו שאוסף מידע. אלה הפניות החוצה:', 'Your data, settings and keys stay on your server. The project has no server of its own that collects anything. These are the times it contacts others:')}</p>
  {table}
  <p class="more">{T('תכונות שמפעילים לבד פונות גם לשירות שלהן, למשל YouTube. הדף הזה עצמו לא טוען כלום מאתרים אחרים.', 'Features you turn on also contact their own service, such as YouTube. This page itself loads nothing from other sites.')} <a href="{REPO}/blob/main/PRIVACY.md">{T('מדיניות הפרטיות המלאה', 'The full privacy policy')}</a></p>
</div></section>
<section class="band" id="limits"><div class="wrap">
  <h2>{T('מה הוא לא עושה', "What it doesn't do")}</h2>{items(limits).replace('<dl>', '<dl class="cols">')}
</div></section>
</main>
<footer class="wine"><div class="wrap">
  <p>{T('פרויקט עצמאי ברישיון MIT, לא קשור ל-Pi-hole LLC. Pi-hole הוא סימן מסחרי רשום של Pi-hole LLC. הנתונים בצילומי המסך מומצאים.', 'An independent project under the MIT license, not affiliated with Pi-hole LLC. Pi-hole is a registered trademark of Pi-hole LLC. The data in the screenshots is made up.')}</p>
  <p class="foot"><a href="{REPO}">{T('קוד המקור', 'Source code')}</a><a href="{REPO}/releases">{T('מה חדש', "What's new")}</a><a href="{REPO}/issues">{T('דיווח על תקלה', 'Report a problem')}</a><a href="{REPO}/blob/main/TERMS.md">{T('תנאי שימוש', 'Terms')}</a><a href="{REPO}/blob/main/PRIVACY.md">{T('פרטיות', 'Privacy')}</a></p>
</div></footer>
<script type="application/json" id="rooms">{room_data}</script>
<script>
{{
const rooms = JSON.parse(document.getElementById('rooms').textContent), scene = document.querySelector('.scene');
const pick = (k) => {{
  document.getElementById('answers').innerHTML = rooms[k];
  scene.querySelectorAll('.rooms button').forEach((b) => b.setAttribute('aria-pressed', b.dataset.room === k));
  scene.querySelectorAll('svg [data-room]').forEach((g) => g.classList.toggle('lit', g.dataset.room === k));
  const n = (rooms[k].match(/class="no"/g) || []).length;
  scene.querySelectorAll('.tag').forEach((t, i) => {{ t.classList.remove('fall'); t.getBoundingClientRect(); t.classList.toggle('fall', i < n); }});
}};
scene.addEventListener('click', (e) => {{ const r = e.target.closest('[data-room]'); if (r) pick(r.dataset.room); }});
pick('tablet');
const copy = document.getElementById('copy');
copy.addEventListener('click', async () => {{
  const code = document.getElementById('cmd');
  try {{ await navigator.clipboard.writeText(code.textContent); copy.textContent = {json.dumps(T('הועתק', 'Copied'), ensure_ascii=False)}; }}
  catch {{ getSelection().selectAllChildren(code); copy.textContent = {json.dumps(T('סומן. לחץ Ctrl+C', 'Selected. Press Ctrl+C'), ensure_ascii=False)}; }}
  setTimeout(() => {{ copy.textContent = {json.dumps(T('העתק', 'Copy'), ensure_ascii=False)}; }}, 2500);
}});
}}
</script>
</body>
</html>
"""


def main():
    os.makedirs(os.path.join(DOCS, "en"), exist_ok=True)
    for lang, out in (("he", "index.html"), ("en", "en/index.html")):
        with open(os.path.join(DOCS, out), "w", encoding="utf-8", newline="\n") as f:
            head, body = page(lang).split("<body>")
            body, script = body.split('<script type="application/json"')
            body = re.sub(r">[^<]+", lambda m: re.sub(r"Pi-hole( Plus)?", r'<bdi class="nb">\g<0></bdi>', m[0]), body)  # never split over two lines
            f.write(head + "<body>" + body + '<script type="application/json"' + script)
        print("built", out)
    open(os.path.join(DOCS, ".nojekyll"), "w").close()


if __name__ == "__main__":
    main()
