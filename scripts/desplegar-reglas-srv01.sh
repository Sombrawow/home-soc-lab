#!/usr/bin/env bash
# Despliega uno o varios archivos de reglas en el manager de Wazuh (SRV-01, producción).
#   - Comprobación de producción antes y después.
#   - Copia del archivo anterior si ya existía (.pre-<fecha>).
#   - Validación con wazuh-analysisd -t ANTES de reiniciar; si falla, restaura sin reiniciar.
#   - Un reinicio de wazuh-manager; si no arranca, restaura y reinicia.
#
# Uso (en SRV-01, con los XML en el mismo directorio que el script):
#   sudo bash desplegar-reglas-srv01.sh tuning_windows.xml [otra_regla.xml ...]
#   sudo bash desplegar-reglas-srv01.sh --revertir tuning_windows.xml [...]
#
# --revertir: si hay copia .pre-* la restaura; si no la hay (archivo nuevo), lo borra.
#
# Fuente: https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/verifying-configuration.html
set -euo pipefail

RULES=/var/ossec/etc/rules
SRC="$(cd "$(dirname "$0")" && pwd)"
STAMP=$(date -u +%Y%m%dT%H%MZ)

[ "$(id -u)" -eq 0 ] || { echo "Ejecutar con sudo."; exit 1; }

produccion() {
  systemctl is-active valheim.service && [ "$(systemctl show -p MainPID --value valheim.service)" != "0" ] \
    && ss -lun | grep -qE ':2456\b' && echo PRODUCCION_OK || echo PRODUCCION_FALLO
}

reiniciar() {
  systemctl restart wazuh-manager; sleep 5
  systemctl is-active --quiet wazuh-manager
}

MODO=aplicar
if [ "${1:-}" = "--revertir" ]; then MODO=revertir; shift; fi
[ $# -ge 1 ] || { echo "Indica al menos un archivo XML."; exit 1; }

echo "== Producción (antes)"; produccion
systemctl is-active wazuh-manager

if [ "$MODO" = revertir ]; then
  for f in "$@"; do
    b=$(basename "$f")
    ult=$(ls -1t "$RULES/$b".pre-* 2>/dev/null | head -1 || true)
    if [ -n "$ult" ]; then cat "$ult" > "$RULES/$b"; echo "Restaurado $b desde $ult"
    else rm -f "$RULES/$b"; echo "Borrado $b (no había versión anterior)"; fi
  done
  /var/ossec/bin/wazuh-analysisd -t
  reiniciar && systemctl is-active wazuh-manager
  echo "== Producción (después)"; produccion
  exit 0
fi

NUEVOS=(); COPIAS=()
restaurar() {
  for b in "${NUEVOS[@]}"; do rm -f "$RULES/$b"; done
  for par in "${COPIAS[@]}"; do cat "${par#*|}" > "$RULES/${par%%|*}"; done
}

for f in "$@"; do
  b=$(basename "$f")
  [ -f "$SRC/$b" ] || { echo "Falta $b junto al script. Abortado sin cambios."; exit 1; }
  python3 -c "import sys,xml.dom.minidom as m; m.parseString('<r>'+open(sys.argv[1]).read()+'</r>')" "$SRC/$b" \
    || { echo "$b no es XML bien formado. Abortado sin cambios."; exit 1; }
done

for f in "$@"; do
  b=$(basename "$f")
  if [ -e "$RULES/$b" ]; then
    cp -p "$RULES/$b" "$RULES/$b.pre-$STAMP"; COPIAS+=("$b|$RULES/$b.pre-$STAMP")
    cat "$SRC/$b" > "$RULES/$b"
  else
    install -m 660 -o wazuh -g wazuh "$SRC/$b" "$RULES/$b"; NUEVOS+=("$b")
  fi
  echo "Instalado $b"
done

echo "== Validación (wazuh-analysisd -t)"
if ! /var/ossec/bin/wazuh-analysisd -t; then
  echo "Validación fallida: restaurando sin reiniciar."; restaurar; exit 1
fi

echo "== Reinicio de wazuh-manager"
if ! reiniciar; then
  echo "wazuh-manager no arrancó: restaurando."; restaurar; reiniciar || true
  systemctl is-active wazuh-manager || true; exit 1
fi
systemctl is-active wazuh-manager filebeat

echo "== Producción (después)"; produccion
echo "Hecho ($STAMP)."
