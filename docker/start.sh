#!/bin/bash
# Starts Pi-hole Plus next to Pi-hole in the same container, then hands over to Pi-hole's own start script.
# /etc/pihole-plus is a volume: settings, statistics and backups are all kept there.
mkdir -p /etc/pihole-plus/data /etc/pihole-plus/backups /var/backups
chmod 700 /etc/pihole-plus/backups
[ -L /var/lib/pihole-plus ] || { rm -rf /var/lib/pihole-plus; ln -s /etc/pihole-plus/data /var/lib/pihole-plus; }
[ -L /var/backups/pihole-plus ] || { rm -rf /var/backups/pihole-plus; ln -s /etc/pihole-plus/backups /var/backups/pihole-plus; }
(
  # Pi-hole's start script may still change the pihole user's id, and creates the password the backend logs in with
  for _ in $(seq 1 120); do [ -s /etc/pihole/cli_pw ] && pidof pihole-FTL >/dev/null && break; sleep 1; done
  /opt/pihole-plus/apply.sh
  while :; do
    python3 -u /opt/pihole-plus/backend/pihole_plus.py
    sleep 3
  done
) &
exec start.sh "$@"
