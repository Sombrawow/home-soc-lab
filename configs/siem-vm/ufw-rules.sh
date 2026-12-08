#!/bin/sh
# SIEM-VM firewall (example addresses, see configs/README.md). Default policy: deny incoming.
# The rules are added before enabling UFW so as not to cut the SSH session (Ubuntu 24.04 ufw manual:
# https://manpages.ubuntu.com/manpages/noble/man8/ufw.8.html, REMOTE MANAGEMENT section).
# The rule comments are kept as deployed (Spanish).

ufw allow proto tcp from 192.0.2.0/24 to any port 22 comment ssh-lan
# Dashboard over HTTPS, only from LAPTOP (console). It used to be open to the whole LAN; it was restricted
# on 2026-11-22 for least privilege: the dashboard is only administered from the console and there are
# third-party machines on the LAN. Rollback: ufw allow ... from 192.0.2.0/24 ... port 443 and ufw delete of this rule.
ufw allow proto tcp from 192.0.2.32 to any port 443 comment dashboard-solo-laptop
# Indexer: only Filebeat (and the manager) from SRV-01. The dashboard queries it from the VM itself.
ufw allow proto tcp from 192.0.2.16 to any port 9200 comment indexer-desde-SRV-01
ufw --force enable
