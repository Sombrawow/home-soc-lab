#!/usr/bin/env bash
# enroll-linux.sh: instala el agente Wazuh en Debian/Ubuntu y lo enrola con la contraseña de registro.
#
# Uso (como root, ejecutando el archivo; no pegues su contenido en la terminal, porque `read -s` se
# comería las líneas siguientes):
#   sudo bash scripts/enroll-linux.sh -m <IP_MANAGER> -n <ALIAS> [-g <grupo>] [-v 4.14.10-1]
# Ejemplo (IP de documentación, RFC 5737):
#   sudo bash scripts/enroll-linux.sh -m 192.0.2.16 -n SIEM-VM
#
# Pasos:
#   1. Comprobaciones: root, apt, que no sea el host del manager (ahí el propio manager hace de agente
#      000) y conectividad con el manager en 1514 y 1515.
#   2. Clave GPG de Wazuh con su huella verificada y repositorio 4.x activado solo durante la instalación.
#   3. Instalación de la versión fijada, SIN la contraseña en el entorno ni en la línea de comandos.
#   4. Contraseña leída con `read -s` y escrita en /var/ossec/etc/authd.pass (640 root:wazuh).
#   5. Arranque, espera al enrolado (client.keys), borrado de authd.pass, repositorio desactivado y
#      paquete retenido (`hold`) para evitar actualizaciones accidentales.
#   Se puede relanzar: si el agente ya está instalado o enrolado, se saltan esos pasos.
#
# Fuentes (consultadas el 2026-11-22):
#   https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-linux.html
#   https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/deployment-variables/deployment-variables-linux.html
#   https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/security-options/using-password-authentication.html
#   Huella de la clave GPG: la misma que se registró al instalar el indexer en F1. Contrastada el 2026-11-22
#   con https://keyserver.ubuntu.com (uid "Wazuh.com (Wazuh Signing Key)") y con keys.openpgp.org.
#
# Reversión en el equipo:
#   systemctl disable --now wazuh-agent && apt-get remove --purge -y wazuh-agent
#   rm -f /etc/apt/sources.list.d/wazuh.list && apt-get update
# En el manager, dar de baja el agente: /var/ossec/bin/manage_agents -r <ID>   (sin verificar en 4.14)

set -euo pipefail

MANAGER=""; NAME=""; GROUP=""; VERSION="4.14.10-1"
WAZUH_FPR="0DCFCA5547B19D2A6099506096B3EE5F29111145"
KEYRING="/usr/share/keyrings/wazuh.gpg"
LIST="/etc/apt/sources.list.d/wazuh.list"
OSSEC="/var/ossec"

uso() { sed -n '2,9p' "$0"; exit 2; }
paso() { printf '\n==> %s\n' "$*"; }
fallo() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

while getopts "m:n:g:v:h" o; do
  case "$o" in
    m) MANAGER="$OPTARG" ;; n) NAME="$OPTARG" ;; g) GROUP="$OPTARG" ;; v) VERSION="$OPTARG" ;; *) uso ;;
  esac
done
[ -n "$MANAGER" ] && [ -n "$NAME" ] || uso
[[ "$NAME" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || fallo "Nombre de agente no válido: usa el alias del inventario."

# 1. Comprobaciones previas ---------------------------------------------------------------------------
paso "Comprobaciones previas"
[ "$(id -u)" -eq 0 ] || fallo "Hay que ejecutarlo como root (sudo)."
command -v apt-get >/dev/null || fallo "Este script es para sistemas con apt (Debian/Ubuntu)."
if dpkg-query -W -f='${Status}' wazuh-manager 2>/dev/null | grep -q "install ok installed"; then
  fallo "Este equipo es el manager: ya se monitoriza como agente 000. No se instala un agente aparte."
fi
for p in 1514 1515; do
  timeout 5 bash -c "exec 3<>/dev/tcp/$MANAGER/$p" 2>/dev/null || fallo "El manager $MANAGER no responde en TCP $p."
  echo "Manager accesible en TCP $p"
done

instalado=no
dpkg-query -W -f='${Status}' wazuh-agent 2>/dev/null | grep -q "install ok installed" && instalado=si
enrolado=no
[ -s "$OSSEC/etc/client.keys" ] && enrolado=si
echo "Agente instalado: $instalado; enrolado: $enrolado"

# 2 y 3. Repositorio e instalación --------------------------------------------------------------------
if [ "$instalado" = no ]; then
  paso "Clave GPG y repositorio de Wazuh"
  if [ ! -s "$KEYRING" ]; then
    curl -fsS https://packages.wazuh.com/key/GPG-KEY-WAZUH \
      | gpg --no-default-keyring --keyring "gnupg-ring:$KEYRING" --import
    chmod 644 "$KEYRING"
  fi
  fpr=$(gpg --no-default-keyring --keyring "$KEYRING" --with-colons --fingerprint 2>/dev/null \
        | awk -F: '/^fpr:/{print $10; exit}')
  [ "$fpr" = "$WAZUH_FPR" ] || fallo "La huella de la clave GPG ($fpr) no coincide con la esperada."
  echo "Huella GPG correcta: $fpr"
  echo "deb [signed-by=$KEYRING] https://packages.wazuh.com/4.x/apt/ stable main" > "$LIST"
  apt-get update -qq

  paso "Instalando wazuh-agent=$VERSION"
  # Las variables de despliegue escriben la configuración; la contraseña NO se pasa aquí.
  env WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$NAME" ${GROUP:+WAZUH_AGENT_GROUP="$GROUP"} \
    apt-get install -y "wazuh-agent=$VERSION"
  systemctl daemon-reload
  systemctl is-active --quiet wazuh-agent && systemctl stop wazuh-agent
else
  echo "Agente ya instalado: se salta la instalación."
fi

# 4. Contraseña de registro ---------------------------------------------------------------------------
if [ "$enrolado" = no ]; then
  paso "Contraseña de registro (no se muestra)"
  systemctl is-active --quiet wazuh-agent && systemctl stop wazuh-agent
  IFS= read -rsp "Contraseña de registro de agentes (la del gestor de contraseñas): " pass </dev/tty; echo
  pass="$(printf '%s' "$pass" | tr -d '[:space:]')"
  [ -n "$pass" ] || fallo "Contraseña vacía."
  echo "Longitud recibida: ${#pass} caracteres"
  ( umask 077; printf '%s' "$pass" > "$OSSEC/etc/authd.pass" )
  unset pass
  chown root:wazuh "$OSSEC/etc/authd.pass"; chmod 640 "$OSSEC/etc/authd.pass"
else
  echo "Agente ya enrolado (client.keys con contenido): no se pide la contraseña."
fi

# 5. Arranque y enrolado -------------------------------------------------------------------------------
paso "Arrancando el agente y esperando el enrolado"
systemctl enable --now wazuh-agent
ok=no
for _ in $(seq 1 12); do
  sleep 5
  if [ -s "$OSSEC/etc/client.keys" ]; then ok=si; break; fi
done
grep -E "Valid key received|Connected to the server|ERROR" "$OSSEC/logs/ossec.log" | tail -n 6 || true

paso "Repositorio desactivado y paquete retenido"
[ -f "$LIST" ] && sed -i "s/^deb /#deb /" "$LIST"
echo "wazuh-agent hold" | dpkg --set-selections
apt-mark showhold | grep -x wazuh-agent || true

if [ "$ok" = si ]; then
  rm -f "$OSSEC/etc/authd.pass"
  printf '\nEnrolado correcto: client.keys creado y authd.pass borrado.\n'
  echo "Comprueba en la API que el agente '$NAME' aparece como Active."
else
  echo "AVISO: no se ha creado client.keys en 60 s. authd.pass se conserva para reintentar; revisa $OSSEC/logs/ossec.log." >&2
  exit 1
fi
