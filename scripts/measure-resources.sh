#!/bin/sh
# measure-resources.sh — Resource measurement of a host to size the SIEM (ADR-001).
# Read-only: it installs nothing, does not need sudo and does not change the configuration.
#
# Usage:
#   nohup ./measure-resources.sh <systemd_service> [output.csv] >/dev/null 2>&1 &
#   echo $! > ~/measure-resources.pid
# Stop:
#   kill "$(cat ~/measure-resources.pid)" && rm ~/measure-resources.pid
#
# Every ~5 min (60 s of vmstat + 240 s of sleep) it appends a row to the CSV with:
#   ram_avail_MB    "available" column of free -m
#   swap_used_MB    swap used
#   cpu_idle_pct    % idle CPU, average of the last minute (vmstat)
#   load1           load average of the last minute
#   svc_rss_MB      resident memory of the service's main process
#   svc_cpu_pct     ps pcpu: average SINCE THE PROCESS STARTED, not instantaneous
# Limitation: nohup does not survive a host reboot.

SVC="${1:?Usage: $0 <systemd_service> [output.csv]}"
OUT="${2:-$HOME/measure-resources.csv}"

[ -s "$OUT" ] || echo "date,ram_avail_MB,swap_used_MB,cpu_idle_pct,load1,svc_rss_MB,svc_cpu_pct" > "$OUT"
while true; do
  ts=$(date -Is)
  mem=$(free -m | awk '/^Mem:/{print $7}')
  swp=$(free -m | awk '/^Swap:/{print $3}')
  idle=$(vmstat 60 2 | tail -1 | awk '{print $15}')
  load=$(cut -d' ' -f1 /proc/loadavg)
  pid=$(systemctl show -p MainPID --value "$SVC")
  if [ -n "$pid" ] && [ "$pid" != "0" ]; then
    svc=$(ps -o rss=,pcpu= -p "$pid" | awk '{printf "%d,%s", $1/1024, $2}')
  else
    svc=","
  fi
  echo "$ts,$mem,$swp,$idle,$load,$svc" >> "$OUT"
  sleep 240
done
