# Configuration (sanitized)

Copies of the configuration applied in the lab, without secrets (passwords, keystores or private keys) and with example addresses.

## Example ranges

Real addresses are replaced with documentation ranges from [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737):

| Real element | In this repository |
|---|---|
| Home LAN (/24) | `192.0.2.0/24` |
| SRV-01 on the LAN | `192.0.2.16` |
| SIEM-VM on the LAN | `192.0.2.251` |
| WireGuard tunnel network (`wg0`) | `198.51.100.0/24` |
| LAPTOP on `wg0` | `198.51.100.2` |

## Contents

| Path | Host | What it is |
|---|---|---|
| [`srv-01/systemd/wazuh-manager.service.d/10-limites-soc.conf`](srv-01/systemd/wazuh-manager.service.d/10-limites-soc.conf) | SRV-01 | CPU, I/O and memory limits for the manager (lower priority than the production service) |
| [`srv-01/systemd/filebeat.service.d/10-limites-soc.conf`](srv-01/systemd/filebeat.service.d/10-limites-soc.conf) | SRV-01 | Filebeat limits |
| [`srv-01/ufw-rules-wazuh.sh`](srv-01/ufw-rules-wazuh.sh) | SRV-01 | UFW rules added for Wazuh |
| [`srv-01/retention/`](srv-01/retention/) | SRV-01 | Script, service and timer for 30-day retention of the manager's logs ([ADR-003](../docs/adr/003-retention-and-disk-alert.md)) |
| [`siem-vm/wazuh-indexer/ism-wazuh-alerts-90d.json`](siem-vm/wazuh-indexer/ism-wazuh-alerts-90d.json) | SIEM-VM | 90-day ISM retention policy for `wazuh-alerts-*` (ADR-003) |
| [`siem-vm/wazuh-indexer/jvm-heap.options`](siem-vm/wazuh-indexer/jvm-heap.options) | SIEM-VM | Indexer heap ([ADR-002](../docs/adr/002-laptop-vm-resources.md)) |
| [`siem-vm/wazuh-indexer/opensearch-changes.yml`](siem-vm/wazuh-indexer/opensearch-changes.yml) | SIEM-VM | Values changed from the default configuration |
| [`siem-vm/systemd/wazuh-indexer.service.d/wazuh-indexer.conf`](siem-vm/systemd/wazuh-indexer.service.d/wazuh-indexer.conf) | SIEM-VM | `LimitMEMLOCK` for memory locking |
| [`siem-vm/ufw-rules.sh`](siem-vm/ufw-rules.sh) | SIEM-VM | The VM's firewall |

Deployed version: Wazuh 4.14.10 (indexer, dashboard and manager).

**Values kept from the deployment:** the repository was translated into English on 2026-12-08, but whatever is installed on a host keeps its original (Spanish) value so that these copies still match the hosts: the systemd drop-ins `10-limites-soc.conf` ("SOC limits"), the retention units `wazuh-retencion-logs.*` ("log retention") and their `Description=`, the UFW rule comments and the ISM policy description. Only the `#` comments were translated.
