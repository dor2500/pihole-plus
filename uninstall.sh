#!/usr/bin/env bash
# Removes Pi-hole Plus and restores the stock Pi-hole web interface.
#   sudo /opt/pihole-plus/uninstall.sh [--purge]    (--purge also deletes settings and AI keys)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
PURGE=0; [ "${1:-}" = "--purge" ] && PURGE=1

# reconnect devices that were cut off, while the backend still runs
if [ -d /run/systemd/system ]; then INIT=systemd; else INIT=openrc; fi
running() { if [ "$INIT" = systemd ]; then systemctl is-active --quiet "$1"; else rc-service "$1" status >/dev/null 2>&1; fi; }
if [ -s /etc/pihole-plus/state.json ] && running pihole-plus; then
  TOKEN=$(cat /etc/pihole-plus/token)
  for ip in $(python3 -c 'import json;print(" ".join(json.load(open("/etc/pihole-plus/state.json")).get("blocked",{})))'); do
    echo "reconnecting $ip"
    curl -s -X POST -H "X-Plus-Token: $TOKEN" -H "Content-Type: application/json" \
      -d "{\"action\":\"unblock_device\",\"ip\":\"$ip\"}" http://127.0.0.1:8095/action >/dev/null || true
  done
  # safe search: the devices' own entries go back to how they were
  python3 - <<'PY' || true
import json, urllib.request
tok = open("/etc/pihole-plus/token").read().strip()
def call(ep, body):
    r = urllib.request.Request("http://127.0.0.1:8095/" + ep, json.dumps(body).encode(), {"X-Plus-Token": tok, "X-Orig-Method": "POST", "Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=30))
state = json.load(open("/etc/pihole-plus/state.json"))
for ip in state.get("focus", {}):
    call("focus_stop", {"ip": ip})
if state.get("safe_search") or state.get("apps"):
    for d in call("devices", {})["devices"]:
        if d.get("safe"):
            call("safe_set", {"ip": d["ip"], "kinds": []})
        if d.get("apps"):
            call("apps_set", {"ip": d["ip"], "apps": []})
if json.load(open("/etc/pihole-plus/state.json")).get("quarantine"):
    call("approve_devices_set", {"on": False})  # new devices that still wait for approval
PY
  # sites whose ads are left alone: take their rules and the temporary group out of Pi-hole
  for site in $(python3 -c 'import json;print(" ".join(json.load(open("/etc/pihole-plus/state.json")).get("sites",{})))'); do
    curl -s -X POST -H "X-Plus-Token: $TOKEN" -H "X-Orig-Method: POST" -H "Content-Type: application/json" \
      -d "{\"domain\":\"$site\"}" http://127.0.0.1:8095/site_remove >/dev/null || true
  done
  # devices whose YouTube goes through the ad remover: send them back to YouTube itself
  for mac in $(python3 -c 'import json;print(" ".join(json.load(open("/etc/pihole-plus/state.json")).get("youtube_web",[])))'); do
    curl -s -X POST -H "X-Plus-Token: $TOKEN" -H "X-Orig-Method: POST" -H "Content-Type: application/json" \
      -d "{\"mac\":\"$mac\",\"on\":false}" http://127.0.0.1:8095/youtube_web_set >/dev/null || true
  done
fi

# give ports 80/443 back to Pi-hole
python3 /opt/pihole-plus/backend/pihole_plus.py --certs-off || echo "could not restore Pi-hole's web port: run  sudo pihole-FTL --config webserver.port '80o,443os,[::]:80o,[::]:443os'" >&2
if [ "$INIT" = systemd ]; then
systemctl disable --now pihole-plus-youtube.service pihole-plus.service pihole-plus-apply.path pihole-plus-apply.timer 2>/dev/null || true
rm -f /etc/systemd/system/pihole-plus-blockpage.service /etc/systemd/system/pihole-plus-youtube.service /etc/systemd/system/pihole-plus.service /etc/systemd/system/pihole-plus-apply.service \
      /etc/systemd/system/pihole-plus-apply.path /etc/systemd/system/pihole-plus-apply.timer
systemctl daemon-reload
else
  for f in pihole-plus-youtube pihole-plus-blockpage pihole-plus; do
    rc-service "$f" stop >/dev/null 2>&1 || true
    rc-update del "$f" default >/dev/null 2>&1 || true
    rm -f "/etc/init.d/$f"
  done
fi
rm -rf /opt/isponsorblocktv /var/lib/isponsorblocktv; userdel isponsorblock 2>/dev/null || deluser isponsorblock 2>/dev/null || true
rm -f /etc/apt/apt.conf.d/99pihole-plus

HDR=/var/www/html/admin/scripts/lua/header.lp
[ -f "$HDR" ] && sed -i '/<!-- PIHOLE-PLUS START -->/,/<!-- PIHOLE-PLUS END -->/d' "$HDR"
rm -rf /var/www/html/admin/plus /var/lib/pihole-plus /opt/pihole-plus
if [ "$PURGE" = 1 ]; then rm -rf /etc/pihole-plus; echo "remove the home certificate from devices that installed it"; else echo "settings kept in /etc/pihole-plus (use --purge to delete)"; fi
echo "Pi-hole Plus removed. The Pi-hole group 'pihole-plus-no-internet' is left in place (it is empty); delete it under Groups if you like."
