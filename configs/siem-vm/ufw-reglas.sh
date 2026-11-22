#!/bin/sh
# Firewall de SIEM-VM (direcciones de ejemplo, ver configs/README.md). Política por defecto: deny incoming.
# Las reglas se añaden antes de activar UFW para no cortar la sesión SSH (manual de ufw de Ubuntu 24.04:
# https://manpages.ubuntu.com/manpages/noble/man8/ufw.8.html, sección REMOTE MANAGEMENT).

ufw allow proto tcp from 192.0.2.0/24 to any port 22 comment ssh-lan
# Dashboard por HTTPS, solo desde LAPTOP (consola). Antes estaba abierto a toda la LAN; se restringió
# el 2026-11-22 por mínimo privilegio: el dashboard solo se administra desde la consola y en la LAN
# hay equipos de terceros. Reversión: ufw allow ... from 192.0.2.0/24 ... port 443 y ufw delete de esta regla.
ufw allow proto tcp from 192.0.2.32 to any port 443 comment dashboard-solo-laptop
# Indexer: solo Filebeat (y el manager) desde SRV-01. El dashboard lo consulta desde la propia VM.
ufw allow proto tcp from 192.0.2.16 to any port 9200 comment indexer-desde-SRV-01
ufw --force enable
