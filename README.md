# Pi-hole Plus

**A modern look, an AI assistant and self-repair for the Pi-hole v6 web interface, with a full Hebrew (RTL) translation.**

[Website](https://dor2500.github.io/pihole-plus/en/) · [עברית](README.he.md) · [Install](#install) · [Features](#features) · [AI providers](#ai-assistant-providers) · [Security](#security--privacy)

![Dashboard (Hebrew, dark)](docs/screenshots/dashboard-he.png)

Pi-hole Plus sits on top of the stock Pi-hole admin interface. Nothing about how Pi-hole blocks changes. You log in the same way, and it adds a new theme, new tools and an AI assistant that works with your real Pi-hole data. It re-applies itself automatically after Pi-hole updates.

## Features

- 🎨 **Modern theme**: dark and light modes, the Heebo font, rounded cards, gradient stat tiles and a phone-friendly layout.
- 🌐 **Hebrew or English**: a full right-to-left Hebrew translation of the Pi-hole interface, switchable with one click in the top bar.
- 🤖 **AI assistant**: ask *"why doesn't this site load?"*, *"which device is the most active?"* or *"anything suspicious today?"*. It looks up live data from your Pi-hole (queries, lists, devices, server health) before answering. It sticks to your network and server, and politely declines unrelated questions. It can **propose** actions such as allowing a site, cutting a device off or pausing blocking, and nothing happens until you press *Confirm*.
- 🩺 **Diagnostics & self-repair**: every 10 minutes it checks DNS resolution, services, blocklist age, disk space, memory, the clock, failed system units and Pi-hole's own diagnosis messages, and **fixes what it safely can**: it restarts a stopped DNS server or service, updates stale blocklists, frees disk space and re-syncs the clock. Every repair is logged. You can also run it on demand, or turn auto-repair off.
- 🔍 **Why is it blocked?**: tells you whether a site is **really** blocked right now. It asks Pi-hole the way a device does and reads what happened to each device. If it is blocked, it gives the **category** (ads & tracking, malware, phishing, adult, gambling, smart-TV tracking…) and the exact reason (which list or rule). It also tells you when a site is blocked only for some devices, or not at all. One click to allow or block.
- 🛡️ **Blocking check**: in Pi-hole a list protects only the groups it is assigned to, so a TV or a child's tablet in its own group can quietly lose protection. This screen checks what each group of devices is really protected from (ads, ads that ordinary lists miss, ads by TV makers, adult sites, gambling, and encrypted DNS that gets around Pi-hole) and closes a gap with one click. Undo removes only what it added.
- 🦠 **VirusTotal check**: send a site to VirusTotal, where dozens of security engines check it. If none of them warns about it and it is blocked at home, you are asked whether to exempt it; a site that engines warn about is not offered. Needs your own free VirusTotal key (kept only on the server). The site's name is sent to VirusTotal and the result there is public; addresses of the home network are never sent.
- 🤝 **Sites with ads**: want to support a site, or it breaks without its ads? Type its address and nothing on it is blocked: neither the site nor the ad networks it uses, which are found on its pages and while you use it. DNS can't tell which page an ad is for, so the networks open only for the device that is on the site, about a second after it gets there, and close about a minute after it leaves (up to five on some sites); every other device keeps blocking them. The first page may therefore still miss some ads. Malware, scam, adult and gambling addresses never open this way.
- 🔐 **Face ID / fingerprint login**: log in from your phone with a passkey instead of the password. The phone verifies you, the server checks the signature, and no password is stored. Needs HTTPS with a real certificate; settings walk you through enabling it for free with Tailscale. Pi-hole answers the secure name with the server's home address, so phones at home use it over the LAN. Opening the plain IP address jumps straight to the fingerprint prompt when the device can reach it. You can switch it off completely in the settings.
- 📺 **YouTube without ads on TVs**: the server connects to the YouTube app on smart TVs and consoles, mutes ads, presses *Skip* as soon as it can and jumps over sponsor segments. Installed with one tap from the menu; TVs are found on the network or added with a code. Ads that can't be skipped still play, without sound. Uses [iSponsorBlockTV](https://github.com/dmunozv04/iSponsorBlockTV) (GPL-3.0), which is downloaded from PyPI and needs Python 3.11+.
- 📜 **Certificates, block page and YouTube in the browser** (off until you turn it on): the server makes its own home certificate, and a device that installs it sees a clear block page on secure (https) sites too, with a plain explanation (what the address is, why it is blocked on this device, and which list or rule decided) and an *ask for access* button that reaches you. You can replace that page with **your own HTML design**: upload a file, see a preview, and turn it on (a ready design, "Black hole", and an example page are included; the site's name, the reason and the buttons are filled in for you). The same screen removes YouTube ads in the browser, per device, without an extension. `http://<server>/ca` (or the short `http://ca.pi.hole`, which also works over Tailscale) explains the installation on each kind of device and checks that it worked. On Windows it offers one line to paste into Win+R: a script that installs the certificate, finds an outside DNS (a second DNS such as 1.1.1.1, the router handing out another DNS, "secure DNS" in Chrome, Edge or Firefox), fixes it, and tests the result. The screen also shows which devices trust the certificate. It puts Pi-hole's interface behind a small Node.js service on ports 80/443 and sets the blocking mode to IP; turning it off restores both. Every install makes its own certificate, key and name on its own server; nothing is shared between homes or shipped with the project, and connections from the internet are dropped (`"allow_internet": true` in `/etc/pihole-plus/blockpage.json` allows them). Good to know: whoever holds the certificate's key (kept on the server and in its backups) can impersonate sites on devices that installed it; while YouTube cleaning is on, the server sees that device's YouTube pages and login, and stores nothing; it doesn't work in the YouTube app.
- 📲 **Phone notifications**: free push messages through the ntfy app (no account): a new device joined, the internet dropped or came back, a self-repair ran, an update finished, plus an optional daily summary at a time you pick. Off until you turn it on; the topic name is random.
- ⏱️ **Allow for a while**: open a blocked site for 10 minutes or an hour (from *Why is it blocked?* or a device's details). It goes back to exactly how it was by itself, including your own block rules.
- 📅 **This week on your network**: a dashboard card with requests and blocks for each of the last 7 days, the busiest hour, the most blocked sites and the most active devices.
- 🔎 **What's this device doing?**: in Home devices, one tap shows what a device talked to in the last 24 hours, what got blocked and when it was active, with a button to block any of those sites.
- 🧭 **DNS bypass check**: the security score asks the router which DNS servers it hands out; if it gives devices anything besides Pi-hole (for example 1.1.1.1), you're told that devices can skip blocking.
- 💾 **Automatic backups**: every day, and before every update, a backup of Pi-hole (Teleporter: lists, groups, clients, settings) and of all Pi-hole Plus settings and fingerprints. The last 14 are kept in `/var/backups/pihole-plus`; restore with one tap.
- 🛡️ **Survives updates**: a path watcher, a 30-minute timer, an apt hook and the self-repair check all put Pi-hole Plus back after a Pi-hole or system update, including the HTTPS certificate and the home DNS name. *Update now* also updates Pi-hole itself, then re-applies and checks everything.
- 🌙 **Automatic nightly update** (off until you turn it on, under *Server health*): once a night, at the hour you pick, it backs up and then updates the system packages, Pi-hole and Pi-hole Plus, and checks that everything works. It restarts the server only when an update needs it (a new kernel, for example), never after an update that failed, and not twice for the same reason; the restart can be switched off. New Pi-hole Plus versions are installed from this repository's releases without asking, at least a day after they came out. If the server was off at that hour, it waits for the next night. Not in Docker, where the image is updated.
- 🌐 **Internet status**: live ping and DNS speed with a graph, last-hour uptime, and a notification when the internet drops and comes back.
- 🛡️ **Security score**: 0–100 for your network and server (blocking, lists, DNSSEC, updates, Fail2Ban, SSH, firewall…) with concrete tips.
- 🎯 **Attack mode**: 6 attackers run real, non-destructive break-in attempts against your server itself (ports and open firewall rules, weak passwords and API leaks, web path traversal/XSS, DNS forgery/bypass, open Samba shares, and world-readable/writable files), show a live log, and let you fix findings in one click — verified by re-running the attacker, with undo.
- 📡 **Live activity**: the latest requests on the network as they happen, with blocked ones highlighted.
- 🧒 **Safe search, per device**: pick a child's device, and Google, Bing and DuckDuckGo always filter adult results on it; YouTube can be set to restricted mode too. Nothing is installed on the device and it can't be switched off there. Other search engines, a VPN or mobile data are not covered.
- 📚 **Homework mode**: block only social media, video and/or games on one device for 30 min to 2 hours; everything else keeps working.
- 🚫 **Block apps, per device**: TikTok, Instagram, YouTube, Roblox, Fortnite, AI chat and more, 18 in all, on one device until you open them again. It shows which ones the device used today, and the block page explains the block. It works through DNS, so not on a VPN or mobile data.
- 👨‍👩‍👧 **Family time**: turn the internet off on several devices at once for 30 minutes to 2 hours. Your choice of devices is remembered, and it all comes back by itself.
- ⏳ **A little longer**: 15, 30 or 60 more minutes during bedtime, and then bedtime goes on by itself.
- 🆕 **New device alerts**: a notification when an unknown device joins the network, and a "New" badge on it.
- 🚪 **Approve new devices** (off until you turn it on, in the settings): a device that was never on the network gets no internet until you approve it. Like every cut-off here it works through DNS, within a minute or two. A phone whose private Wi-Fi address rotates counts as new after each change.
- 🔑 **Who's logged in**: see every open login to the interface and log out one or all of the others. The first time the interface is opened from a new device or browser, you get a notification.
- 📱 **Home devices**: every device on the network, with its maker and last activity. You can name devices and cut a device's internet for 30 minutes, an hour or until you say so; it reconnects automatically when the time is up.
- 🌙 **Bedtime schedules**: cut a device's internet automatically every night (e.g. 21:30–07:00, Sunday to Thursday). It reconnects in the morning, and reconnecting it by hand skips just that night.
- ⏻ **Power menu**: restart DNS, update blocklists, run the self-repair, **restart or shut down the server**. Each needs a confirmation, and the page reloads by itself once the server is back.
- 🔔 **Notifications**: a bell with every self-repair, bedtime and power event, plus a pop-up when something gets fixed.
- ⌨️ **Quick search (Ctrl+K)**: jump to any tool or page, run an action, check a site or ask the AI from one box.
- ❤️ **Server health**: CPU, memory, disk, temperature, running services and one-click system updates.
- 📊 **Better dashboard**: a quick site check, pause buttons (5/30/60 minutes) and daily AI insights about your network. Until you add a provider of your own, insights are written only when you click, because they send a summary of the day to a public AI service.

| AI assistant | Diagnostics & self-repair | Why is it blocked? |
|---|---|---|
| ![AI assistant](docs/screenshots/ai-en.png) | ![Server health](docs/screenshots/health-en.png) | ![Domain check](docs/screenshots/check-he.png) |

| Home devices, bedtime & homework mode | Why is it blocked? (category + reason) | Settings: AI & biometric login |
|---|---|---|
| ![Devices](docs/screenshots/devices-en.png) | ![Domain check](docs/screenshots/check-en.png) | ![Settings](docs/screenshots/settings-en.png) |

| Certificates & block page | Power menu | Quick search (Ctrl+K) |
|---|---|---|
| ![Certificates](docs/screenshots/certs-en.png) | ![Power menu](docs/screenshots/power-en.png) | ![Command palette](docs/screenshots/palette-en.png) |

| "Black hole" block page, English | Hebrew |
|---|---|
| ![Block page, English](docs/screenshots/blockpage-en.png) | ![Block page, Hebrew](docs/screenshots/blockpage-he.png) |

| Light theme, English | Hebrew, dark |
|---|---|
| ![Dashboard, light](docs/screenshots/dashboard-en-light.png) | ![Devices, Hebrew](docs/screenshots/devices-he.png) |

On a phone:

| Dashboard | AI chat | Devices | Health |
|---|---|---|---|
| ![](docs/screenshots/mobile-dashboard-he.jpg) | ![](docs/screenshots/mobile-ai-he.jpg) | ![](docs/screenshots/mobile-devices-he.jpg) | ![](docs/screenshots/mobile-health-en.jpg) |

*All screenshots use made-up demo data.*

## Install

Requirements: **Pi-hole v6** on any system it supports: Debian, Ubuntu, Raspberry Pi OS, Fedora, CentOS Stream, Alpine, or Docker (below). Missing packages such as python3 (3.8+) are installed for you. The certificates screen also needs OpenSSL 3 and Node.js 18+, installed when the system's packages are new enough (Debian 12, Ubuntu 24.04 or later).

```bash
curl -fsSL https://raw.githubusercontent.com/dor2500/pihole-plus/main/install.sh | sudo bash
```

Or from a clone:

```bash
git clone https://github.com/dor2500/pihole-plus.git
cd pihole-plus && sudo ./install.sh
```

Then open `http://<your-pi-hole>/admin/` and log in as usual. The interface starts in Hebrew; press **EN** in the top bar for English.

Installer options:

| Option | Effect |
|---|---|
| `--keep-theme` | Don't switch Pi-hole's base theme to `default-dark` and full-width layout |
| `--no-fonts` | Don't download the Heebo web font (the system font is used) |

**Update:** Pi-hole Plus checks GitHub Releases every 6 hours. When a new release is out, the dashboard and *Server health* show it with its notes, and **Update** installs it in one click (your settings are backed up first). You can also run the install command again. Settings and AI keys are kept.

**Uninstall:**

```bash
sudo /opt/pihole-plus/uninstall.sh          # keeps settings in /etc/pihole-plus
sudo /opt/pihole-plus/uninstall.sh --purge  # also deletes settings and AI keys
```

Uninstalling reconnects any device that was cut off and restores the stock Pi-hole interface.

### Docker

Pi-hole Plus is built into Pi-hole's official image, because anything installed inside a running container is lost with the next update:

```bash
curl -fsSLO https://raw.githubusercontent.com/dor2500/pihole-plus/main/docker-compose.yml
docker compose up -d --build
docker exec -it pihole pihole setpassword        # choose a password
docker compose build --pull --no-cache && docker compose up -d   # update Pi-hole and Pi-hole Plus
```

Already running Pi-hole in Docker? Keep your own compose file, replace `image: pihole/pihole…` with `build: https://github.com/dor2500/pihole-plus.git`, and add a volume for `/etc/pihole-plus`. The container needs `network_mode: host` for device names, cutting a device off, the certificates screen and the block page. Restarting the machine and system updates are done on the host.

## AI assistant providers

The assistant **works right after install, with no key and no sign-up**: you just ask. Without a key it uses free keyless services (Pollinations, LLM7). To stay within their small free allowance, it gathers the data your question needs first and answers in **a single request**. If both services are busy, it waits for the first free slot (up to about a minute) instead of failing. Adding a free key (Gemini or Groq) in *Pi-hole Plus settings* gives faster, smarter answers that can look up anything on their own. If that provider is overloaded, the assistant tries its lighter model and then falls back to the keyless services.

| Provider | Key | Notes |
|---|---|---|
| Pollinations | not needed | one reply every ~45 seconds per home |
| LLM7 | not needed | small free token allowance |
| Google Gemini | free | recommended: fast and good in Hebrew; uses the `gemini-flash-latest` alias |
| Groq | free | very fast |
| Cerebras | free | |
| Mistral | free tier | |
| OpenRouter | free | `:free` models |
| GitHub Models | free | a GitHub token |
| SambaNova, Cohere, Hugging Face, NVIDIA NIM | free / trial | |
| Custom server | optional | any OpenAI-compatible endpoint, e.g. Ollama or LM Studio on your network |

In **auto** mode (the default) it tries the providers you added a key for first. If one fails or hits its limit, it moves on to the next one and skips a rate-limited provider for a minute. You can set the model for each provider.

## Security & privacy

- **Login required:** all new tools are only available to logged-in Pi-hole users. The browser calls `/admin/plus/api`, a Lua page that Pi-hole serves only after login and that checks the CSRF token. That page forwards the request with a shared token to a local service listening on `127.0.0.1:8095` only.
- **Keys stay on the server:** AI keys are stored only in `/etc/pihole-plus/ai.json` (mode 600) and are never sent to the browser.
- **What the AI provider sees:** when you ask the assistant something, the relevant network data (domain names, device names and addresses, statistics) is sent to the AI provider you chose. Some free tiers may use prompts to improve their models. If that's not OK for you, use a local *custom server*.
- **Biometric login:** standard WebAuthn passkeys. The private key never leaves the phone. The server keeps only the public key (`/etc/pihole-plus/passkeys.json`), checks every signature and sign counter, and only then opens a normal Pi-hole session. The login check runs through a hook on Pi-hole's own login page and only answers to a valid signature.
- **The part the network can reach is boxed in:** the block page service may open ports 80 and 443 and read Pi-hole's files, and has none of root's other powers. The backend listens on the server itself only.
- **Confirmation for changes:** the assistant can't change anything by itself. Every change needs a click on *Confirm*. Automatic self-repair only does safe maintenance: restarting services, updating lists, cleaning caches and syncing the clock. The server restarts by itself only if you turned on the nightly update.

## How cutting a device off works

The device is moved into a Pi-hole group, `pihole-plus-no-internet`, whose only rule blocks every domain. When you reconnect it, its original groups are restored. This only works for devices that use Pi-hole for DNS: a device with its own encrypted DNS (browser *Secure DNS*, Apple *Private Relay*, hard-coded DNS) can get around it.

## Files

| Path | What |
|---|---|
| `/opt/pihole-plus` | program files |
| `/etc/pihole-plus/ai.json` | AI providers, keys and models |
| `/etc/pihole-plus/state.json` | cut-off devices, device names, repair log |
| `/etc/pihole-plus/config.json` | `autofix` on/off, extra services for the health page, e.g. `{"services": [{"unit": "my-app", "label": "My app"}]}` |
| `/var/www/html/admin/plus` | web files (re-applied automatically after Pi-hole updates) |

Services: `pihole-plus` (the local backend), plus `pihole-plus-apply.path` and `pihole-plus-apply.timer` (re-apply after updates). On Alpine it is one OpenRC service that does all of this. Logs: `journalctl -u pihole-plus -f`, `/var/log/pihole-plus.log` on Alpine, `docker logs pihole` in Docker

## Troubleshooting

- **It looks like plain Pi-hole:** run `sudo /opt/pihole-plus/apply.sh`, then hard-refresh the browser (Ctrl+F5).
- **"Pi-hole Plus service unavailable":** run `sudo systemctl restart pihole-plus` and check `journalctl -u pihole-plus` (Alpine: `sudo rc-service pihole-plus restart`; Docker: `docker restart pihole`).
- **The assistant says the free limit was reached:** add a free key (Gemini or Groq) in the settings.

## Development

The `demo/` folder has a demo server that serves a recorded, anonymized Pi-hole interface with fake data, so you can work on the UI and take the screenshots above without a real Pi-hole:

```bash
python demo/demo_server.py          # http://127.0.0.1:8799/admin/?lang=en&open=ai
python demo/screenshots.py          # screenshots with headless Chrome
python site/build.py                # the website, from site/ into docs/
python tests/test_safe_search.py    # safe search, homework mode and YouTube rules
python tests/test_security.py       # new devices, logins, token
python tests/test_names.py          # every name in the code exists
python tests/test_auto_update.py    # the nightly update, step by step
```

The demo data (`demo/data/`) is not in the repository because it contains Pi-hole's own web files. Record your own from a Pi-hole with an anonymizing capture script.

## License

MIT. This is an independent project, not affiliated with Pi-hole LLC; Pi-hole is a registered trademark of Pi-hole LLC.

## תנאי שימוש ופרטיות | Terms and Privacy

[תנאי שימוש | Terms of Use](TERMS.md) · [מדיניות פרטיות | Privacy Policy](PRIVACY.md)
