#!/bin/sh
# UFW rules added on SRV-01 for the Wazuh manager (example addresses, see configs/README.md).
# Ports according to https://documentation.wazuh.com/current/getting-started/architecture.html
# They are added at the end: the earlier wg0 DENY rules (peers without access to the server) still apply first.
# The rule comments are kept as deployed (Spanish).

# 1514/tcp: agent connection; 1515/tcp: enrollment. Only from the LAN...
ufw allow proto tcp from 192.0.2.0/24 to any port 1514,1515 comment wazuh-agentes-lan
# ...and over WireGuard only from LAPTOP (least privilege).
ufw allow in on wg0 proto tcp from 198.51.100.2 to any port 1514,1515 comment wazuh-agentes-laptop-wg0
# 55000/tcp: the manager's API, only from SIEM-VM (the dashboard uses it).
ufw allow proto tcp from 192.0.2.251 to any port 55000 comment wazuh-api-desde-siem-vm
