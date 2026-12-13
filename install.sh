#!/usr/bin/env bash
# Pi-hole Plus installer — Hebrew UI, modern theme and AI tools for the Pi-hole v6 web interface.
# Works on every system Pi-hole supports: Debian, Ubuntu, Raspberry Pi OS, Fedora, CentOS Stream and Alpine.
# (Pi-hole in Docker: see the README, the interface is built into the image.)
#
#   curl -fsSL https://raw.githubusercontent.com/dor2500/pihole-plus/main/install.sh | sudo bash
#
# Options:  --keep-theme   don't switch Pi-hole to the "default-dark" base theme
#           --no-fonts     don't download the Heebo web font
# Running it again updates an existing install. Settings in /etc/pihole-plus are kept.
set -euo pipefail

REPO="dor2500/pihole-plus"
BRANCH="main"
DEST=/opt/pihole-plus
KEEP_THEME=0
FONTS=1
for a in "$@"; do
  case "$a" in
    --keep-theme) KEEP_THEME=1 ;;
    --no-fonts) FONTS=0 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
  esac
done

c_ok=$'\e[32m'; c_err=$'\e[31m'; c_dim=$'\e[2m'; c_off=$'\e[0m'
say() { echo "${c_ok}==>${c_off} $*"; }
die() { echo "${c_err}error:${c_off} $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
if [ -f /usr/bin/start.sh ] && [ -f /usr/bin/bash_functions.sh ]; then
  die "this is Pi-hole's Docker container, where an install is lost with the next update. See 'Docker' in https://github.com/$REPO#readme"
fi
command -v pihole-FTL >/dev/null && [ -f /etc/pihole/pihole.toml ] || die "Pi-hole v6 was not found on this machine"
[ -f /var/www/html/admin/scripts/lua/header.lp ] || die "Pi-hole web interface not found in /var/www/html/admin"
if [ -d /run/systemd/system ]; then INIT=systemd
elif command -v rc-service >/dev/null; then INIT=openrc
else die "systemd or OpenRC is required"; fi
# pkg <Debian name> <Fedora name> <Alpine name>: installs a package with whatever this system uses
pkg() {
  if command -v apt-get >/dev/null; then DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$1" >/dev/null 2>&1 \
    || { apt-get update -qq >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$1" >/dev/null 2>&1; }
  elif command -v dnf >/dev/null; then dnf install -y -q "$2" >/dev/null 2>&1
  elif command -v yum >/dev/null; then yum install -y -q "$2" >/dev/null 2>&1
  elif command -v apk >/dev/null; then apk add -q "$3" >/dev/null 2>&1
  else return 1; fi
}
command -v python3 >/dev/null || { say "installing python3"; pkg python3 python3 python3 || true; }
command -v python3 >/dev/null || die "python3 is required, and installing it failed"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || die "python3 3.8 or newer is required"
command -v curl >/dev/null || pkg curl curl curl || die "curl is required"
command -v openssl >/dev/null || pkg openssl openssl openssl || true  # only for "Certificates"
command -v tar >/dev/null || pkg tar tar tar || die "tar is required"
# optional: needed only for Face ID / fingerprint login (passkey signature checks)
python3 -c 'import cryptography' 2>/dev/null || pkg python3-cryptography python3-cryptography py3-cryptography \
  || echo "${c_dim}  note: python3-cryptography not installed; biometric login will be unavailable${c_off}"

# ---- get the source: the folder this script is in, or a fresh download
SRC_DIR=""
SELF="${BASH_SOURCE[0]:-}"
if [ -n "$SELF" ] && [ -f "$(dirname "$SELF")/backend/pihole_plus.py" ]; then
  SRC_DIR="$(cd "$(dirname "$SELF")" && pwd)"
else
  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  say "downloading $REPO ($BRANCH)"
  curl -fsSL "https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH" | tar xz -C "$TMP"
  SRC_DIR=$(find "$TMP" -maxdepth 1 -mindepth 1 -type d | head -1)
fi
[ -f "$SRC_DIR/backend/pihole_plus.py" ] || die "source files not found"

# ---- copy files (keep downloaded fonts across updates)
say "installing to $DEST"
mkdir -p "$DEST"
[ -d "$DEST/web/fonts" ] && cp -a "$DEST/web/fonts" /tmp/pihole-plus-fonts.$$ || true
rm -rf "$DEST/backend" "$DEST/web" "$DEST/systemd" "$DEST/openrc" "$DEST/blockpage"
cp -a "$SRC_DIR/backend" "$SRC_DIR/web" "$SRC_DIR/systemd" "$SRC_DIR/openrc" "$SRC_DIR/blockpage" "$DEST/"
cp -a "$SRC_DIR/apply.sh" "$SRC_DIR/uninstall.sh" "$SRC_DIR/install.sh" "$DEST/"
[ -d /tmp/pihole-plus-fonts.$$ ] && { mkdir -p "$DEST/web/fonts"; cp -a /tmp/pihole-plus-fonts.$$/. "$DEST/web/fonts/"; rm -rf /tmp/pihole-plus-fonts.$$; }
chown -R root:root "$DEST"
chmod 755 "$DEST/apply.sh" "$DEST/uninstall.sh" "$DEST/install.sh"

if [ "$FONTS" = 1 ] && [ ! -s "$DEST/web/fonts/heebo-hebrew.woff2" ]; then
  say "downloading the Heebo font"
  mkdir -p "$DEST/web/fonts"
  for f in hebrew latin; do
    curl -fsSL -o "$DEST/web/fonts/heebo-$f.woff2" \
      "https://cdn.jsdelivr.net/npm/@fontsource-variable/heebo@5.2.5/files/heebo-$f-wght-normal.woff2" \
      || echo "${c_dim}  font download failed, the system font will be used${c_off}"
  done
fi

# ---- services
say "installing services"
if [ "$INIT" = systemd ]; then
  cp "$DEST"/systemd/*.service "$DEST"/systemd/*.path "$DEST"/systemd/*.timer /etc/systemd/system/
  systemctl daemon-reload
  "$DEST/apply.sh"
  systemctl enable --now pihole-plus.service pihole-plus-apply.path pihole-plus-apply.timer >/dev/null
  systemctl restart pihole-plus.service
  systemctl try-restart pihole-plus-blockpage.service  # only if it was turned on under "Certificates"
else
  for f in pihole-plus pihole-plus-blockpage pihole-plus-youtube; do install -m 755 "$DEST/openrc/$f" "/etc/init.d/$f"; done
  "$DEST/apply.sh"
  rc-update add pihole-plus default >/dev/null
  rc-service pihole-plus restart >/dev/null
  rc-service -q pihole-plus-blockpage status >/dev/null 2>&1 && rc-service pihole-plus-blockpage restart >/dev/null
fi
# OS upgrades run from a terminal re-apply too (Pi-hole updates are caught by the path unit, or by the service itself)
[ -d /etc/apt/apt.conf.d ] && cat > /etc/apt/apt.conf.d/99pihole-plus <<'APT'
// Pi-hole Plus: re-apply the web interface after package changes
DPkg::Post-Invoke { "[ -x /opt/pihole-plus/apply.sh ] && /opt/pihole-plus/apply.sh >/dev/null 2>&1 || true"; };
APT

if [ "$KEEP_THEME" = 0 ]; then
  say "setting Pi-hole base theme to default-dark, full-width layout (use --keep-theme to skip)"
  pihole-FTL --config webserver.interface.theme default-dark >/dev/null
  pihole-FTL --config webserver.interface.boxed false >/dev/null
fi

sleep 1
if [ "$INIT" = systemd ]; then
  systemctl is-active --quiet pihole-plus.service || die "the pihole-plus service did not start: journalctl -u pihole-plus"
else
  rc-service pihole-plus status >/dev/null 2>&1 || die "the pihole-plus service did not start: see /var/log/pihole-plus.log"
fi
IP=$(ip -o -4 addr show scope global 2>/dev/null | awk '$2 !~ /^(docker|br-|veth|virbr|tailscale|wg|tun)/ {sub(/\/.*/, "", $4); print $4; exit}')
echo
say "done! open http://${IP:-pi.hole}/admin/ and log in as usual."
echo "    The AI assistant works right away with keyless providers; add a free key in"
echo "    'Pi-hole Plus settings' for better answers. Uninstall: sudo $DEST/uninstall.sh"
