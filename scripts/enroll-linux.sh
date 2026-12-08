#!/usr/bin/env bash
# enroll-linux.sh: installs the Wazuh agent on Debian/Ubuntu and enrolls it with the registration password.
#
# Usage (as root, running the file; do not paste its contents into the terminal, because `read -s` would
# swallow the following lines):
#   sudo bash scripts/enroll-linux.sh -m <MANAGER_IP> -n <ALIAS> [-g <group>] [-v 4.14.10-1]
# Example (documentation IP, RFC 5737):
#   sudo bash scripts/enroll-linux.sh -m 192.0.2.16 -n SIEM-VM
#
# Steps:
#   1. Checks: root, apt, that it is not the manager's host (there the manager itself acts as agent
#      000) and connectivity to the manager on 1514 and 1515.
#   2. Wazuh GPG key with its fingerprint verified and the 4.x repository enabled only during installation.
#   3. Installation of the pinned version, WITHOUT the password in the environment or on the command line.
#   4. Password read with `read -s` and written to /var/ossec/etc/authd.pass (640 root:wazuh).
#   5. Start, wait for enrollment (client.keys), delete authd.pass, disable the repository and
#      hold the package (`hold`) to avoid accidental updates.
#   It can be rerun: if the agent is already installed or enrolled, those steps are skipped.
#
# Sources (consulted on 2026-11-22):
#   https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-linux.html
#   https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/deployment-variables/deployment-variables-linux.html
#   https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/security-options/using-password-authentication.html
#   GPG key fingerprint: the same one recorded when the indexer was installed in F1. Checked on 2026-11-22
#   against https://keyserver.ubuntu.com (uid "Wazuh.com (Wazuh Signing Key)") and keys.openpgp.org.
#
# Rollback on the machine:
#   systemctl disable --now wazuh-agent && apt-get remove --purge -y wazuh-agent
#   rm -f /etc/apt/sources.list.d/wazuh.list && apt-get update
# On the manager, remove the agent: /var/ossec/bin/manage_agents -r <ID>   (unverified in 4.14)

set -euo pipefail

MANAGER=""; NAME=""; GROUP=""; VERSION="4.14.10-1"
WAZUH_FPR="0DCFCA5547B19D2A6099506096B3EE5F29111145"
KEYRING="/usr/share/keyrings/wazuh.gpg"
LIST="/etc/apt/sources.list.d/wazuh.list"
OSSEC="/var/ossec"

usage() { sed -n '2,9p' "$0"; exit 2; }
step() { printf '\n==> %s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

while getopts "m:n:g:v:h" o; do
  case "$o" in
    m) MANAGER="$OPTARG" ;; n) NAME="$OPTARG" ;; g) GROUP="$OPTARG" ;; v) VERSION="$OPTARG" ;; *) usage ;;
  esac
done
[ -n "$MANAGER" ] && [ -n "$NAME" ] || usage
[[ "$NAME" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || fail "Invalid agent name: use the inventory alias."

# 1. Preliminary checks ------------------------------------------------------------------------------
step "Preliminary checks"
[ "$(id -u)" -eq 0 ] || fail "It must be run as root (sudo)."
command -v apt-get >/dev/null || fail "This script is for systems with apt (Debian/Ubuntu)."
if dpkg-query -W -f='${Status}' wazuh-manager 2>/dev/null | grep -q "install ok installed"; then
  fail "This machine is the manager: it is already monitored as agent 000. A separate agent is not installed."
fi
for p in 1514 1515; do
  timeout 5 bash -c "exec 3<>/dev/tcp/$MANAGER/$p" 2>/dev/null || fail "The manager $MANAGER does not answer on TCP $p."
  echo "Manager reachable on TCP $p"
done

installed=no
dpkg-query -W -f='${Status}' wazuh-agent 2>/dev/null | grep -q "install ok installed" && installed=yes
enrolled=no
[ -s "$OSSEC/etc/client.keys" ] && enrolled=yes
echo "Agent installed: $installed; enrolled: $enrolled"

# 2 and 3. Repository and installation ---------------------------------------------------------------
if [ "$installed" = no ]; then
  step "Wazuh GPG key and repository"
  if [ ! -s "$KEYRING" ]; then
    curl -fsS https://packages.wazuh.com/key/GPG-KEY-WAZUH \
      | gpg --no-default-keyring --keyring "gnupg-ring:$KEYRING" --import
    chmod 644 "$KEYRING"
  fi
  fpr=$(gpg --no-default-keyring --keyring "$KEYRING" --with-colons --fingerprint 2>/dev/null \
        | awk -F: '/^fpr:/{print $10; exit}')
  [ "$fpr" = "$WAZUH_FPR" ] || fail "The GPG key fingerprint ($fpr) does not match the expected one."
  echo "GPG fingerprint correct: $fpr"
  echo "deb [signed-by=$KEYRING] https://packages.wazuh.com/4.x/apt/ stable main" > "$LIST"
  apt-get update -qq

  step "Installing wazuh-agent=$VERSION"
  # The deployment variables write the configuration; the password is NOT passed here.
  env WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$NAME" ${GROUP:+WAZUH_AGENT_GROUP="$GROUP"} \
    apt-get install -y "wazuh-agent=$VERSION"
  systemctl daemon-reload
  systemctl is-active --quiet wazuh-agent && systemctl stop wazuh-agent
else
  echo "Agent already installed: skipping installation."
fi

# 4. Registration password ---------------------------------------------------------------------------
if [ "$enrolled" = no ]; then
  step "Registration password (not shown)"
  systemctl is-active --quiet wazuh-agent && systemctl stop wazuh-agent
  IFS= read -rsp "Agent registration password (the one in the password manager): " pass </dev/tty; echo
  pass="$(printf '%s' "$pass" | tr -d '[:space:]')"
  [ -n "$pass" ] || fail "Empty password."
  echo "Length received: ${#pass} characters"
  ( umask 077; printf '%s' "$pass" > "$OSSEC/etc/authd.pass" )
  unset pass
  chown root:wazuh "$OSSEC/etc/authd.pass"; chmod 640 "$OSSEC/etc/authd.pass"
else
  echo "Agent already enrolled (client.keys has content): the password is not requested."
fi

# 5. Start and enrollment ----------------------------------------------------------------------------
step "Starting the agent and waiting for enrollment"
systemctl enable --now wazuh-agent
ok=no
for _ in $(seq 1 12); do
  sleep 5
  if [ -s "$OSSEC/etc/client.keys" ]; then ok=yes; break; fi
done
grep -E "Valid key received|Connected to the server|ERROR" "$OSSEC/logs/ossec.log" | tail -n 6 || true

step "Repository disabled and package held"
[ -f "$LIST" ] && sed -i "s/^deb /#deb /" "$LIST"
echo "wazuh-agent hold" | dpkg --set-selections
apt-mark showhold | grep -x wazuh-agent || true

if [ "$ok" = yes ]; then
  rm -f "$OSSEC/etc/authd.pass"
  printf '\nEnrollment successful: client.keys created and authd.pass deleted.\n'
  echo "Check in the API that agent '$NAME' shows as Active."
else
  echo "WARNING: client.keys was not created within 60 s. authd.pass is kept for a retry; check $OSSEC/logs/ossec.log." >&2
  exit 1
fi
