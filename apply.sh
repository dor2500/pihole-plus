#!/usr/bin/env bash
# Applies the Pi-hole Plus web files to the Pi-hole interface. Safe to run any number of times;
# a systemd path unit and timer run it again after Pi-hole updates replace the web files.
set -euo pipefail
SRC=/opt/pihole-plus
WEB=/var/www/html/admin
HDR=$WEB/scripts/lua/header.lp
[ -f "$HDR" ] || exit 0
id pihole >/dev/null 2>&1 || { echo "user 'pihole' not found" >&2; exit 1; }

mkdir -p /etc/pihole-plus /var/lib/pihole-plus/tmp
chown root:pihole /etc/pihole-plus && chmod 750 /etc/pihole-plus
chown pihole:pihole /var/lib/pihole-plus/tmp && chmod 700 /var/lib/pihole-plus/tmp
if [ ! -s /etc/pihole-plus/token ]; then head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/pihole-plus/token; fi
chown root:pihole /etc/pihole-plus/token && chmod 640 /etc/pihole-plus/token

# web files -> /admin/plus/
if ! diff -rq "$SRC/web" "$WEB/plus" >/dev/null 2>&1; then
  rm -rf "$WEB/plus"
  cp -a "$SRC/web" "$WEB/plus"
  chown -R root:root "$WEB/plus"
  chmod -R a+rX "$WEB/plus"
fi

# header injection; only rewritten when it differs, so the path watcher doesn't loop
VER=$(cat "$SRC"/web/*.js "$SRC"/web/*.css | md5sum | cut -c1-8)
BLOCK="<!-- PIHOLE-PLUS START -->
<? local _pp = io.open('/var/www/html/admin/plus/wa_hook.lp') if _pp then _pp:close() mg.include('/var/www/html/admin/plus/wa_hook.lp', 'a') end ?>
<link rel=\"stylesheet\" href=\"<?=webhome?>plus/plus.css?v=$VER\">
<script src=\"<?=webhome?>plus/i18n-he.js?v=$VER\"></script>
<script defer src=\"<?=webhome?>plus/plus.js?v=$VER\"></script>
<!-- PIHOLE-PLUS END -->"
CUR=$(sed -n '/<!-- PIHOLE-PLUS START -->/,/<!-- PIHOLE-PLUS END -->/p' "$HDR")
if [ "$CUR" != "$BLOCK" ]; then
  sed -i '/<!-- PIHOLE-PLUS START -->/,/<!-- PIHOLE-PLUS END -->/d' "$HDR"
  printf '%s\n' "$BLOCK" >> "$HDR"
  echo "pihole-plus: web interface patched ($VER)"
fi
