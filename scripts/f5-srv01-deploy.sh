#!/usr/bin/env bash
# F5 · Deployment on the Wazuh manager (SRV-01, production).
#   1) criticidad=alta label for the manager itself (<labels> in ossec.conf).
#   2) criticidad labels for the agents in the default group's agent.conf.
#   3) F5 test rules (f5_test_rules.xml, next to this script).
#   4) Validation with wazuh-analysisd -t and verify-agent-conf; one restart of wazuh-manager.
# It does not touch Valheim or any other service. If anything fails, it restores the backups.
# The label key and values are Spanish and are kept as deployed: criticidad = criticality,
# alta/media/baja = high/medium/low (ADR-007).
#
# Usage (on SRV-01, with the XML in the same directory):
#   sudo bash f5-srv01-deploy.sh            # apply
#   sudo bash f5-srv01-deploy.sh --revert   # undo (restores the .pre-f5 backups)
#
# Note: this script was run on 2026-12-02, when the test rules file was called
# f5_reglas_prueba.xml. It has been updated to the new file name; to replace the deployed file,
# use deploy-rules-srv01.sh --retire f5_reglas_prueba.xml f5_test_rules.xml.
# Until then, --revert here deletes only f5_test_rules.xml and leaves f5_reglas_prueba.xml in place.
# The production marker printed is PRODUCTION_OK / PRODUCTION_FAIL (PRODUCCION_OK / PRODUCCION_FALLO before 2026-12-08).
#
# Sources (consulted on 2026-12-02):
#   https://documentation.wazuh.com/current/user-manual/agent/agent-management/labels.html
#   https://documentation.wazuh.com/current/user-manual/reference/centralized-configuration.html
#   https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/verifying-configuration.html
set -euo pipefail

OSSEC=/var/ossec
CONF=$OSSEC/etc/ossec.conf
AGDIR=$OSSEC/etc/shared/default
AGCONF=$AGDIR/agent.conf
RULES=$OSSEC/etc/rules/f5_test_rules.xml
TAG=pre-f5
SRC="$(cd "$(dirname "$0")" && pwd)"

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }

production() {
  systemctl is-active valheim.service && [ "$(systemctl show -p MainPID --value valheim.service)" != "0" ] \
    && ss -lun | grep -qE ':2456\b' && echo PRODUCTION_OK || echo PRODUCTION_FAIL
}

restore_files() {
  cat "$CONF.$TAG" > "$CONF"
  cat "$AGCONF.$TAG" > "$AGCONF"
  rm -f "$RULES" "$AGDIR/.agent.conf.tmp"
}

if [ "${1:-}" = "--revert" ]; then
  echo "== Production (before)"; production
  [ -e "$CONF.$TAG" ] && [ -e "$AGCONF.$TAG" ] || { echo "No .$TAG backups: nothing to revert."; exit 1; }
  restore_files
  systemctl restart wazuh-manager
  sleep 5; systemctl is-active wazuh-manager
  echo "== Production (after)"; production
  echo "Reverted. .$TAG backups kept."
  exit 0
fi

echo "== Production (before)"; production
systemctl is-active wazuh-manager
[ -e "$CONF.$TAG" ] && { echo "$CONF.$TAG already exists: was it applied before? Aborted without changes."; exit 1; }
[ -f "$SRC/f5_test_rules.xml" ] || { echo "f5_test_rules.xml is missing next to the script."; exit 1; }
grep -q '<labels>' "$CONF" && { echo "ossec.conf already has <labels>: review it by hand. Aborted without changes."; exit 1; }

echo "== Backups"
cp -p "$CONF" "$CONF.$TAG"
cp -p "$AGCONF" "$AGCONF.$TAG"
ls -l "$CONF.$TAG" "$AGCONF.$TAG"

echo "== 1) Manager label (after the first <ossec_config>)"
awk 'BEGIN{d=0} {print} !d && /<ossec_config>/ {print "  <labels>\n    <label key=\"criticidad\">alta</label>\n  </labels>"; d=1}' \
  "$CONF.$TAG" > "$CONF.new"
cat "$CONF.new" > "$CONF"; rm -f "$CONF.new"     # cat keeps owner and permissions
diff "$CONF.$TAG" "$CONF" || true

echo "== 2) agent.conf (temporary dot file, validated before activating it)"
cp -p "$AGCONF" "$AGDIR/.agent.conf.tmp"
cat >> "$AGDIR/.agent.conf.tmp" <<'EOF'

<!-- SOC-LAB F5: asset criticality (F5 classification ADR) -->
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
  echo "verify-agent-conf failed: restoring."; restore_files; exit 1
fi

echo "== 3) Test rules"
install -m 660 -o wazuh -g wazuh "$SRC/f5_test_rules.xml" "$RULES"

echo "== 4) Manager validation (wazuh-analysisd -t)"
if ! $OSSEC/bin/wazuh-analysisd -t; then
  echo "wazuh-analysisd -t failed: restoring without restarting."; restore_files; exit 1
fi

mv "$AGDIR/.agent.conf.tmp" "$AGCONF"

echo "== 5) Restart of wazuh-manager"
systemctl restart wazuh-manager
sleep 5
if ! systemctl is-active --quiet wazuh-manager; then
  echo "wazuh-manager did not start: reverting."; restore_files
  systemctl restart wazuh-manager; sleep 5; systemctl is-active wazuh-manager || true
  exit 1
fi
systemctl is-active wazuh-manager filebeat

echo "== Production (after)"; production
echo "Done. Backups: $CONF.$TAG and $AGCONF.$TAG"
