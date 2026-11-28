<div dir="rtl">

# Pi-hole Plus

**ממשק בעברית, עיצוב מודרני ועוזר AI ל-Pi-hole v6.**

Pi-hole Plus מתלבש על ממשק הניהול הרגיל של Pi-hole ומוסיף לו:

- 🇮🇱 **תרגום מלא לעברית** עם כיוון מימין לשמאל (אפשר לחזור לאנגלית בלחיצה).
- 🎨 **עיצוב חדש**: מצב כהה ובהיר, גופן Heebo, כרטיסים מעוגלים וכרטיסי סטטיסטיקה צבעוניים. עובד גם בטלפון.
- 🤖 **עוזר AI** שעונה על שאלות על הרשת עם נתונים אמיתיים מהשרת: "למה האתר הזה לא עובד?", "איזה מכשיר הכי פעיל?", "יש משהו חשוד?". הוא יכול להציע פעולות (לפתוח אתר, לנתק מכשיר, להשהות חסימה), והן מתבצעות **רק אחרי שאתה מאשר**.
- 🔍 **"למה האתר חסום?"**: מראה בדיוק באיזו רשימה או חוק אתר נחסם, עם כפתור לפתוח או לחסום.
- 📱 **מכשירים בבית**: כל המכשירים ברשת לפי יצרן ופעילות. אפשר לתת להם שמות ולנתק אינטרנט למכשיר ל-30 דקות, לשעה או עד שתחבר מחדש (מתחבר אוטומטית בסוף הזמן).
- ❤️ **בריאות השרת**: מעבד, זיכרון, דיסק, טמפרטורה, מצב השירותים, ועדכוני מערכת בלחיצה.
- 📊 **לוח בקרה משופר**: חיפוש אתר מהיר, השהיית חסימה ל-5/30/60 דקות ותובנות AI יומיות.
- 🔁 **שורד עדכונים**: אחרי עדכון של Pi-hole, התוספת מוחזרת אוטומטית.

## התקנה

דרישות: Pi-hole **v6** (על Debian, Ubuntu, Raspberry Pi OS או דומה), systemd, python3 ו-curl.

```bash
curl -fsSL https://raw.githubusercontent.com/dor2500/pihole-plus/main/install.sh | sudo bash
```

או מתוך עותק מקומי:

```bash
git clone https://github.com/dor2500/pihole-plus.git
cd pihole-plus && sudo ./install.sh
```

בסיום פותחים את `http://<כתובת-השרת>/admin/` ומתחברים כרגיל עם סיסמת Pi-hole.

אפשרויות התקנה:
- `--keep-theme`: לא להחליף את ערכת הבסיס של Pi-hole ל-`default-dark` ולפריסה ברוחב מלא.
- `--no-fonts`: לא להוריד את הגופן Heebo (ישמש גופן המערכת).

**עדכון:** מריצים שוב את פקודת ההתקנה. ההגדרות ומפתחות ה-AI נשמרים.

**הסרה:**
```bash
sudo /opt/pihole-plus/uninstall.sh          # משאיר הגדרות ב-/etc/pihole-plus
sudo /opt/pihole-plus/uninstall.sh --purge  # מוחק גם הגדרות ומפתחות
```
ההסרה מחברת מחדש מכשירים שנותקו ומחזירה את ממשק Pi-hole המקורי.

## עוזר ה-AI: ספקים

העוזר עובד **מיד אחרי ההתקנה, בלי מפתח ובלי הרשמה**, דרך ספקים חינמיים ללא מפתח. הם איטיים ומוגבלים יותר, ולכן מומלץ להוסיף מפתח חינמי אחד לפחות ב"הגדרות Pi-hole Plus".

| ספק | מפתח | הערות |
|---|---|---|
| LLM7 | לא צריך | מגבלת שימוש חינמית לדקה |
| Pollinations | לא צריך | תשובה אחת ל-45 שניות |
| Google Gemini | חינמי | מומלץ: מהיר ואיכותי בעברית |
| Groq | חינמי | מהיר מאוד |
| Cerebras | חינמי | |
| Mistral | חינמי | |
| OpenRouter | חינמי | מודלים עם `:free` |
| GitHub Models | חינמי | טוקן של GitHub |
| SambaNova, Cohere, Hugging Face, NVIDIA | חינמי/ניסיון | |
| שרת מותאם | אופציונלי | כל שרת תואם OpenAI (למשל Ollama או LM Studio ברשת) |

במצב **אוטומטי** (ברירת המחדל) העוזר מנסה קודם את הספקים שהוספת להם מפתח, ואם אחד נכשל או הגיע למגבלה הוא עובר לבא בתור. לכל ספק אפשר לקבוע מודל משלו.

## אבטחה ופרטיות

- כל הכלים החדשים זמינים **רק למי שמחובר ל-Pi-hole**. הדפדפן פונה לדף `/admin/plus/api` ש-Pi-hole מגיש רק אחרי התחברות, עם בדיקת CSRF. הדף מעביר את הבקשה לשירות מקומי שמאזין רק ל-`127.0.0.1:8095`, עם טוקן משותף.
- מפתחות ה-AI נשמרים רק בשרת (`/etc/pihole-plus/ai.json`, הרשאות 600) ולא נשלחים לדפדפן.
- כששואלים את העוזר, נתוני הרשת הרלוונטיים (שמות אתרים, שמות וכתובות של מכשירים, סטטיסטיקה) נשלחים לספק ה-AI שנבחר. בחלק מהמסלולים החינמיים הספק רשאי להשתמש בהם לשיפור המודלים. מי שלא רוצה בכך יכול להשתמש ב"שרת מותאם" מקומי.
- שום פעולה לא מתבצעת בלי לחיצה על "אשר ובצע".

## ניתוק אינטרנט למכשיר: איך זה עובד

המכשיר משויך לקבוצת Pi-hole בשם `pihole-plus-no-internet` שחוסמת כל דומיין, ובסיום מוחזר לקבוצות שהיו לו קודם. זה עובד רק על מכשירים שמשתמשים ב-Pi-hole כ-DNS. מכשיר עם DNS מוצפן משלו (DNS מאובטח בדפדפן, Private Relay של Apple, DNS קבוע באפליקציה) יכול לעקוף את החסימה.

## קבצים והגדרות

| נתיב | תוכן |
|---|---|
| `/opt/pihole-plus` | קבצי התוכנה |
| `/etc/pihole-plus/ai.json` | ספקי AI, מפתחות ומודלים |
| `/etc/pihole-plus/state.json` | מכשירים מנותקים ושמות מכשירים |
| `/etc/pihole-plus/config.json` | שירותים נוספים לדף בריאות השרת, למשל `{"services": [{"unit": "my-app", "label": "האפליקציה שלי"}]}` |
| `/var/www/html/admin/plus` | קבצי הממשק (מוחזרים אוטומטית אחרי עדכון) |

שירותים: `pihole-plus` (השרת המקומי), `pihole-plus-apply.path` ו-`pihole-plus-apply.timer` (החזרת הממשק אחרי עדכונים).
יומן: `journalctl -u pihole-plus -f`

## פתרון בעיות

- **הממשק נראה כמו Pi-hole רגיל:** `sudo /opt/pihole-plus/apply.sh` ואז רענון קשיח בדפדפן (Ctrl+F5).
- **"שירות Pi-hole Plus לא זמין":** `sudo systemctl restart pihole-plus`, ובדיקה ב-`journalctl -u pihole-plus`.
- **העוזר עונה "הגעת למגבלת השימוש":** הוסף מפתח חינמי (Gemini או Groq) בהגדרות.

## רישיון

MIT. זה פרויקט עצמאי שאינו קשור ל-Pi-hole LLC. Pi-hole הוא סימן מסחרי של Pi-hole LLC.

</div>

---

## English

**Pi-hole Plus** adds a full Hebrew (RTL) translation, a modern dark/light theme and new tools to the **Pi-hole v6** web interface: an AI assistant that answers questions using live data from your Pi-hole and proposes actions you confirm, a "why is this site blocked?" checker, per-device internet cut-off with timers, a server health page with one-click updates, and a better dashboard. It re-applies itself automatically after Pi-hole updates.

```bash
curl -fsSL https://raw.githubusercontent.com/dor2500/pihole-plus/main/install.sh | sudo bash
```

The AI assistant works out of the box through keyless providers (LLM7, Pollinations). Add a free key (Gemini, Groq, Cerebras, Mistral, OpenRouter, GitHub Models, …) or any OpenAI-compatible endpoint in *Pi-hole Plus settings* for better answers; in *auto* mode it falls back from one provider to the next. Use the EN button in the top bar for the English interface.

Uninstall with `sudo /opt/pihole-plus/uninstall.sh [--purge]`. MIT licensed; not affiliated with Pi-hole LLC.
