#!/bin/sh
# 30-day retention of the Wazuh manager's rotated logs (ADR-003).
# Installation: /usr/local/sbin/wazuh-retencion-logs.sh (root:root, 0750).
# Rotation layout: /var/ossec/logs/{alerts,archives}/YYYY/Mon/<file>.gz and .sum
# (https://documentation.wazuh.com/current/user-manual/manager/event-logging.html).
# -mindepth 3 guarantees that the active files at the root (alerts.json, alerts.log...) are never touched.
set -eu
DIAS=30
for d in /var/ossec/logs/alerts /var/ossec/logs/archives; do
  [ -d "$d" ] || continue
  find "$d" -mindepth 3 -type f \( -name '*.gz' -o -name '*.sum' \) -mtime +"$DIAS" -print -delete
  find "$d" -mindepth 1 -type d -empty -delete
done
