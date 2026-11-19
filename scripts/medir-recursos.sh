#!/bin/sh
# medir-recursos.sh — Medición de recursos de un host para dimensionar el SIEM (ADR-001).
# Solo lectura: no instala nada, no necesita sudo y no cambia la configuración.
#
# Uso:
#   nohup ./medir-recursos.sh <servicio_systemd> [salida.csv] >/dev/null 2>&1 &
#   echo $! > ~/medir-recursos.pid
# Parar:
#   kill "$(cat ~/medir-recursos.pid)" && rm ~/medir-recursos.pid
#
# Cada ~5 min (60 s de vmstat + 240 s de pausa) añade una fila al CSV con:
#   ram_disp_MB     columna "available" de free -m
#   swap_usado_MB   swap usado
#   cpu_idle_pct    % de CPU ociosa, media del último minuto (vmstat)
#   load1           carga del último minuto
#   svc_rss_MB      memoria residente del proceso principal del servicio
#   svc_cpu_pct     ps pcpu: media DESDE QUE ARRANCÓ el proceso, no instantánea
# Limitación: nohup no sobrevive a un reinicio del host.

SVC="${1:?Uso: $0 <servicio_systemd> [salida.csv]}"
OUT="${2:-$HOME/medir-recursos.csv}"

[ -s "$OUT" ] || echo "fecha,ram_disp_MB,swap_usado_MB,cpu_idle_pct,load1,svc_rss_MB,svc_cpu_pct" > "$OUT"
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
