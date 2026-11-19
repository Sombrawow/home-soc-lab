#!/bin/sh
# Reglas de UFW añadidas en SRV-01 para el Wazuh manager (direcciones de ejemplo, ver configs/README.md).
# Puertos según https://documentation.wazuh.com/current/getting-started/architecture.html
# Se añaden al final: las reglas DENY previas de wg0 (peers sin acceso al servidor) siguen aplicándose antes.

# 1514/tcp: conexión de agentes; 1515/tcp: enrolamiento. Solo desde la LAN...
ufw allow proto tcp from 192.0.2.0/24 to any port 1514,1515 comment wazuh-agentes-lan
# ...y por WireGuard solo desde LAPTOP (mínimo privilegio).
ufw allow in on wg0 proto tcp from 198.51.100.2 to any port 1514,1515 comment wazuh-agentes-laptop-wg0
# 55000/tcp: API del manager, solo desde SIEM-VM (la usa el dashboard).
ufw allow proto tcp from 192.0.2.251 to any port 55000 comment wazuh-api-desde-siem-vm
