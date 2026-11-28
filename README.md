# Pi-hole Plus

**A modern look, an AI assistant and self-repair for the Pi-hole v6 web interface, with a full Hebrew (RTL) translation.**

[עברית](README.he.md) · [Install](#install) · [Features](#features) · [AI providers](#ai-assistant-providers) · [Security](#security--privacy)

![Dashboard (Hebrew, dark)](docs/screenshots/dashboard-he.png)

Pi-hole Plus sits on top of the stock Pi-hole admin interface. Nothing about how Pi-hole blocks changes. You log in the same way, and it adds a new theme, new tools and an AI assistant that works with your real Pi-hole data. It re-applies itself automatically after Pi-hole updates.

## Features

- 🎨 **Modern theme**: dark and light modes, the Heebo font, rounded cards, gradient stat tiles and a phone-friendly layout.
- 🌐 **Hebrew or English**: a full right-to-left Hebrew translation of the Pi-hole interface, switchable with one click in the top bar.
- 🤖 **AI assistant**: ask *"why doesn't this site load?"*, *"which device is the most active?"* or *"anything suspicious today?"*. It looks up live data from your Pi-hole (queries, lists, devices, server health) before answering. It can **propose** actions such as allowing a site, cutting a device off or pausing blocking, and nothing happens until you press *Confirm*.
- 🩺 **Diagnostics & self-repair**: every 10 minutes it checks DNS resolution, services, blocklist age, disk space, memory, the clock, failed system units and Pi-hole's own diagnosis messages, and **fixes what it safely can**: it restarts a stopped DNS server or service, updates stale blocklists, frees disk space and re-syncs the clock. Every repair is logged. You can also run it on demand, or turn auto-repair off.
- 🔍 **Why is it blocked?**: type a site and see exactly which list or rule blocks it, with one-click allow or block.
- 📱 **Home devices**: every device on the network, with its maker and last activity. You can name devices and cut a device's internet for 30 minutes, an hour or until you say so; it reconnects automatically when the time is up.
- ❤️ **Server health**: CPU, memory, disk, temperature, running services and one-click system updates.
- 📊 **Better dashboard**: a quick site check, pause buttons (5/30/60 minutes) and daily AI insights about your network.

| AI assistant | Diagnostics & self-repair | Why is it blocked? |
|---|---|---|
| ![AI assistant](docs/screenshots/ai-en.png) | ![Server health](docs/screenshots/health-en.png) | ![Domain check](docs/screenshots/check-he.png) |

| Light theme, English | Home devices |
|---|---|
| ![Dashboard, light](docs/screenshots/dashboard-en-light.png) | ![Devices](docs/screenshots/devices-he.png) |

On a phone:

| Dashboard | AI chat | Devices | Health |
|---|---|---|---|
| ![](docs/screenshots/mobile-dashboard-he.jpg) | ![](docs/screenshots/mobile-ai-he.jpg) | ![](docs/screenshots/mobile-devices-he.jpg) | ![](docs/screenshots/mobile-health-en.jpg) |

*All screenshots use made-up demo data.*

## Install

Requirements: **Pi-hole v6** on Debian, Ubuntu, Raspberry Pi OS or similar, with systemd, python3 (3.8+) and curl.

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

**Update:** run the install command again. Settings and AI keys are kept.

**Uninstall:**

```bash
sudo /opt/pihole-plus/uninstall.sh          # keeps settings in /etc/pihole-plus
sudo /opt/pihole-plus/uninstall.sh --purge  # also deletes settings and AI keys
```

Uninstalling reconnects any device that was cut off and restores the stock Pi-hole interface.

## AI assistant providers

The assistant **works right after install, with no key and no sign-up**, through keyless providers. Those are slower and rate-limited, so adding at least one free key in *Pi-hole Plus settings* is recommended.

| Provider | Key | Notes |
|---|---|---|
| LLM7 | not needed | free per-minute allowance |
| Pollinations | not needed | one reply every 45 seconds |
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
- **Confirmation for changes:** the assistant can't change anything by itself. Every change needs a click on *Confirm*. Automatic self-repair only does safe maintenance: restarting services, updating lists, cleaning caches and syncing the clock. It never reboots on its own.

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

Services: `pihole-plus` (the local backend), plus `pihole-plus-apply.path` and `pihole-plus-apply.timer` (re-apply after updates). Logs: `journalctl -u pihole-plus -f`

## Troubleshooting

- **It looks like plain Pi-hole:** run `sudo /opt/pihole-plus/apply.sh`, then hard-refresh the browser (Ctrl+F5).
- **"Pi-hole Plus service unavailable":** run `sudo systemctl restart pihole-plus` and check `journalctl -u pihole-plus`.
- **The assistant says the free limit was reached:** add a free key (Gemini or Groq) in the settings.

## Development

The `demo/` folder has a demo server that serves a recorded, anonymized Pi-hole interface with fake data, so you can work on the UI and take the screenshots above without a real Pi-hole:

```bash
python demo/demo_server.py          # http://127.0.0.1:8799/admin/?lang=en&open=ai
python demo/screenshots.py          # desktop screenshots with headless Chrome
```

The demo data (`demo/data/`) is not in the repository because it contains Pi-hole's own web files. Record your own from a Pi-hole with an anonymizing capture script.

## License

MIT. This is an independent project, not affiliated with Pi-hole LLC; Pi-hole is a registered trademark of Pi-hole LLC.
