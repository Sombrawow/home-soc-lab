#!/usr/bin/env bash
# Deploys one or more rule files on the Wazuh manager (SRV-01, production).
#   - Production check before and after.
#   - Backup of the previous file if it already existed (.pre-<date>).
#   - Validation with wazuh-analysisd -t BEFORE restarting; if it fails, it restores without restarting.
#   - One restart of wazuh-manager; if it does not start, it restores and restarts.
#
# Usage (on SRV-01, with the XML files in the same directory as the script):
#   sudo bash deploy-rules-srv01.sh tuning_windows.xml [other_rule.xml ...]
#   sudo bash deploy-rules-srv01.sh --retire old_name.xml[,other_old.xml] new_name.xml [...]
#   sudo bash deploy-rules-srv01.sh --revert tuning_windows.xml [...]
#
# --retire: removes rule files that a renamed file replaces (e.g. after the 2026-12-08 translation),
#   so that the same rule IDs are not loaded twice. Each retired file is backed up as .pre-<date>
#   and restored if validation or the restart fails.
# --revert: if there is a .pre-* backup it restores it; if there is none (new file), it deletes it.
#   To undo a --retire deployment: --revert new_name.xml old_name.xml (deletes the new file and
#   restores the old one from its backup).
#
# The production marker printed is PRODUCTION_OK / PRODUCTION_FAIL (PRODUCCION_OK / PRODUCCION_FALLO before 2026-12-08).
# Source: https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/verifying-configuration.html
set -euo pipefail

RULES=/var/ossec/etc/rules
SRC="$(cd "$(dirname "$0")" && pwd)"
STAMP=$(date -u +%Y%m%dT%H%MZ)

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }

production() {
  systemctl is-active valheim.service && [ "$(systemctl show -p MainPID --value valheim.service)" != "0" ] \
    && ss -lun | grep -qE ':2456\b' && echo PRODUCTION_OK || echo PRODUCTION_FAIL
}

restart() {
  systemctl restart wazuh-manager; sleep 5
  systemctl is-active --quiet wazuh-manager
}

MODE=apply
RETIRE=()
if [ "${1:-}" = "--revert" ]; then MODE=revert; shift; fi
if [ "$MODE" = apply ] && [ "${1:-}" = "--retire" ]; then
  [ -n "${2:-}" ] || { echo "--retire needs a comma-separated list of files."; exit 1; }
  IFS=',' read -r -a RETIRE <<< "$2"; shift 2
fi
[ $# -ge 1 ] || { echo "Give at least one XML file."; exit 1; }

echo "== Production (before)"; production
systemctl is-active wazuh-manager

if [ "$MODE" = revert ]; then
  for f in "$@"; do
    b=$(basename "$f")
    last=$(ls -1t "$RULES/$b".pre-* 2>/dev/null | head -1 || true)
    if [ -n "$last" ]; then
      if [ -e "$RULES/$b" ]; then cat "$last" > "$RULES/$b"; else cp -p "$last" "$RULES/$b"; fi
      echo "Restored $b from $last"
    else rm -f "$RULES/$b"; echo "Deleted $b (there was no previous version)"; fi
  done
  /var/ossec/bin/wazuh-analysisd -t
  restart && systemctl is-active wazuh-manager
  echo "== Production (after)"; production
  exit 0
fi

NEW=(); BACKUPS=(); RETIRED=()
restore() {
  for b in "${NEW[@]}"; do rm -f "$RULES/$b"; done
  for pair in "${BACKUPS[@]}"; do cat "${pair#*|}" > "$RULES/${pair%%|*}"; done
  for pair in "${RETIRED[@]}"; do cp -p "${pair#*|}" "$RULES/${pair%%|*}"; done
}

for f in "$@"; do
  b=$(basename "$f")
  [ -f "$SRC/$b" ] || { echo "$b is missing next to the script. Aborted without changes."; exit 1; }
  python3 -c "import sys,xml.dom.minidom as m; m.parseString('<r>'+open(sys.argv[1]).read()+'</r>')" "$SRC/$b" \
    || { echo "$b is not well-formed XML. Aborted without changes."; exit 1; }
done
for old in "${RETIRE[@]}"; do
  o=$(basename "$old")
  for f in "$@"; do
    [ "$o" != "$(basename "$f")" ] || { echo "$o cannot be retired and deployed at once. Aborted without changes."; exit 1; }
  done
done

for old in "${RETIRE[@]}"; do
  o=$(basename "$old")
  if [ -e "$RULES/$o" ]; then
    cp -p "$RULES/$o" "$RULES/$o.pre-$STAMP"; RETIRED+=("$o|$RULES/$o.pre-$STAMP")
    rm -f "$RULES/$o"; echo "Retired $o (backup: $o.pre-$STAMP)"
  else
    echo "Retire: $o is not installed; nothing to do."
  fi
done

for f in "$@"; do
  b=$(basename "$f")
  if [ -e "$RULES/$b" ]; then
    cp -p "$RULES/$b" "$RULES/$b.pre-$STAMP"; BACKUPS+=("$b|$RULES/$b.pre-$STAMP")
    cat "$SRC/$b" > "$RULES/$b"
  else
    install -m 660 -o wazuh -g wazuh "$SRC/$b" "$RULES/$b"; NEW+=("$b")
  fi
  echo "Installed $b"
done

echo "== Validation (wazuh-analysisd -t)"
if ! /var/ossec/bin/wazuh-analysisd -t; then
  echo "Validation failed: restoring without restarting."; restore; exit 1
fi

echo "== Restart of wazuh-manager"
if ! restart; then
  echo "wazuh-manager did not start: restoring."; restore; restart || true
  systemctl is-active wazuh-manager || true; exit 1
fi
systemctl is-active wazuh-manager filebeat

echo "== Production (after)"; production
echo "Done ($STAMP)."
