#!/usr/bin/env bash
# F5 · Despliegue en el manager de Wazuh (SRV-01, producción).
#   1) Etiqueta criticidad=alta del propio manager (<labels> en ossec.conf).
#   2) Etiquetas criticidad de los agentes en agent.conf del grupo default.
#   3) Reglas de prueba de F5 (f5_reglas_prueba.xml, junto a este script).
#   4) Validación con wazuh-analysisd -t y verify-agent-conf; un reinicio de wazuh-manager.
# No toca Valheim ni ningún otro servicio. Si algo falla, restaura las copias.
#
# Uso (en SRV-01, con el XML en el mismo directorio):
#   sudo bash f5-srv01-desplegar.sh            # aplicar
#   sudo bash f5-srv01-desplegar.sh --revertir # deshacer (restaura las copias .pre-f5)
#
# Fuentes (consultadas el 2026-12-02):
#   https://documentation.wazuh.com/current/user-manual/agent/agent-management/labels.html
#   https://documentation.wazuh.com/current/user-manual/reference/centralized-configuration.html
#   https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/verifying-configuration.html
set -euo pipefail

OSSEC=/var/ossec
CONF=$OSSEC/etc/ossec.conf
AGDIR=$OSSEC/etc/shared/default
AGCONF=$AGDIR/agent.conf
RULES=$OSSEC/etc/rules/f5_reglas_prueba.xml
TAG=pre-f5
SRC="$(cd "$(dirname "$0")" && pwd)"

[ "$(id -u)" -eq 0 ] || { echo "Ejecutar con sudo."; exit 1; }

produccion() {
  systemctl is-active valheim.service && [ "$(systemctl show -p MainPID --value valheim.service)" != "0" ] \
    && ss -lun | grep -qE ':2456\b' && echo PRODUCCION_OK || echo PRODUCCION_FALLO
}

restaurar_archivos() {
  cat "$CONF.$TAG" > "$CONF"
  cat "$AGCONF.$TAG" > "$AGCONF"
  rm -f "$RULES" "$AGDIR/.agent.conf.tmp"
}

if [ "${1:-}" = "--revertir" ]; then
  echo "== Producción (antes)"; produccion
  [ -e "$CONF.$TAG" ] && [ -e "$AGCONF.$TAG" ] || { echo "No hay copias .$TAG: nada que revertir."; exit 1; }
  restaurar_archivos
  systemctl restart wazuh-manager
  sleep 5; systemctl is-active wazuh-manager
  echo "== Producción (después)"; produccion
  echo "Revertido. Copias .$TAG conservadas."
  exit 0
fi

echo "== Producción (antes)"; produccion
systemctl is-active wazuh-manager
[ -e "$CONF.$TAG" ] && { echo "Ya existe $CONF.$TAG: ¿se aplicó antes? Abortado sin cambios."; exit 1; }
[ -f "$SRC/f5_reglas_prueba.xml" ] || { echo "Falta f5_reglas_prueba.xml junto al script."; exit 1; }
grep -q '<labels>' "$CONF" && { echo "ossec.conf ya tiene <labels>: revisar a mano. Abortado sin cambios."; exit 1; }

echo "== Copias de seguridad"
cp -p "$CONF" "$CONF.$TAG"
cp -p "$AGCONF" "$AGCONF.$TAG"
ls -l "$CONF.$TAG" "$AGCONF.$TAG"

echo "== 1) Etiqueta del manager (tras la primera <ossec_config>)"
awk 'BEGIN{d=0} {print} !d && /<ossec_config>/ {print "  <labels>\n    <label key=\"criticidad\">alta</label>\n  </labels>"; d=1}' \
  "$CONF.$TAG" > "$CONF.new"
cat "$CONF.new" > "$CONF"; rm -f "$CONF.new"     # cat conserva dueño y permisos
diff "$CONF.$TAG" "$CONF" || true

echo "== 2) agent.conf (archivo temporal con punto, validado antes de activarlo)"
cp -p "$AGCONF" "$AGDIR/.agent.conf.tmp"
cat >> "$AGDIR/.agent.conf.tmp" <<'EOF'

<!-- SOC-LAB F5: criticidad del activo (ADR de clasificación de F5) -->
<agent_config name="^SIEM-VM$">
  <labels>
    <label key="criticidad">alta</label>
  </labels>
</agent_config>

<agent_config name="^LAPTOP$">
  <labels>
    <label key="criticidad">media</label>
  </labels>
</agent_config>

<agent_config name="^PC-02$">
  <labels>
    <label key="criticidad">baja</label>
  </labels>
</agent_config>
EOF
if ! $OSSEC/bin/verify-agent-conf -f "$AGDIR/.agent.conf.tmp"; then
  echo "verify-agent-conf falló: restaurando."; restaurar_archivos; exit 1
fi

echo "== 3) Reglas de prueba"
install -m 660 -o wazuh -g wazuh "$SRC/f5_reglas_prueba.xml" "$RULES"

echo "== 4) Validación del manager (wazuh-analysisd -t)"
if ! $OSSEC/bin/wazuh-analysisd -t; then
  echo "wazuh-analysisd -t falló: restaurando sin reiniciar."; restaurar_archivos; exit 1
fi

mv "$AGDIR/.agent.conf.tmp" "$AGCONF"

echo "== 5) Reinicio de wazuh-manager"
systemctl restart wazuh-manager
sleep 5
if ! systemctl is-active --quiet wazuh-manager; then
  echo "wazuh-manager no arrancó: revirtiendo."; restaurar_archivos
  systemctl restart wazuh-manager; sleep 5; systemctl is-active wazuh-manager || true
  exit 1
fi
systemctl is-active wazuh-manager filebeat

echo "== Producción (después)"; produccion
echo "Hecho. Copias: $CONF.$TAG y $AGCONF.$TAG"
