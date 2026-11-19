#!/bin/sh
# Retención de 30 días de los logs rotados del Wazuh manager (ADR-003).
# Instalación: /usr/local/sbin/wazuh-retencion-logs.sh (root:root, 0750).
# Estructura de rotación: /var/ossec/logs/{alerts,archives}/AAAA/Mes/<archivo>.gz y .sum
# (https://documentation.wazuh.com/current/user-manual/manager/event-logging.html).
# -mindepth 3 garantiza que nunca se tocan los archivos activos de la raíz (alerts.json, alerts.log...).
set -eu
DIAS=30
for d in /var/ossec/logs/alerts /var/ossec/logs/archives; do
  [ -d "$d" ] || continue
  find "$d" -mindepth 3 -type f \( -name '*.gz' -o -name '*.sum' \) -mtime +"$DIAS" -print -delete
  find "$d" -mindepth 1 -type d -empty -delete
done
