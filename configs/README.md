# Configuraciones (saneadas)

Copias de las configuraciones aplicadas en el laboratorio, sin secretos (contraseñas, keystores ni claves privadas) y con direcciones de ejemplo.

## Rangos de ejemplo

Las direcciones reales se sustituyen por rangos de documentación de la [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737):

| Elemento real | En este repositorio |
|---|---|
| LAN de casa (/24) | `192.0.2.0/24` |
| SRV-01 en la LAN | `192.0.2.16` |
| SIEM-VM en la LAN | `192.0.2.251` |
| Red del túnel WireGuard (`wg0`) | `198.51.100.0/24` |
| LAPTOP en `wg0` | `198.51.100.2` |

## Contenido

| Ruta | Host | Qué es |
|---|---|---|
| [`srv-01/systemd/wazuh-manager.service.d/10-limites-soc.conf`](srv-01/systemd/wazuh-manager.service.d/10-limites-soc.conf) | SRV-01 | Límites de CPU, E/S y memoria del manager (prioridad inferior a la del servicio de producción) |
| [`srv-01/systemd/filebeat.service.d/10-limites-soc.conf`](srv-01/systemd/filebeat.service.d/10-limites-soc.conf) | SRV-01 | Límites de Filebeat |
| [`srv-01/ufw-reglas-wazuh.sh`](srv-01/ufw-reglas-wazuh.sh) | SRV-01 | Reglas de UFW añadidas para Wazuh |
| [`srv-01/retencion/`](srv-01/retencion/) | SRV-01 | Script, service y timer de retención de 30 días de los logs del manager ([ADR-003](../docs/adr/003-retencion-y-alerta-disco.md)) |
| [`siem-vm/wazuh-indexer/ism-wazuh-alerts-90d.json`](siem-vm/wazuh-indexer/ism-wazuh-alerts-90d.json) | SIEM-VM | Política ISM de retención de 90 días para `wazuh-alerts-*` (ADR-003) |
| [`siem-vm/wazuh-indexer/jvm-heap.options`](siem-vm/wazuh-indexer/jvm-heap.options) | SIEM-VM | Heap del indexer ([ADR-002](../docs/adr/002-recursos-vm-portatil.md)) |
| [`siem-vm/wazuh-indexer/opensearch-cambios.yml`](siem-vm/wazuh-indexer/opensearch-cambios.yml) | SIEM-VM | Valores cambiados respecto a la configuración por defecto |
| [`siem-vm/systemd/wazuh-indexer.service.d/wazuh-indexer.conf`](siem-vm/systemd/wazuh-indexer.service.d/wazuh-indexer.conf) | SIEM-VM | `LimitMEMLOCK` para el bloqueo de memoria |
| [`siem-vm/ufw-reglas.sh`](siem-vm/ufw-reglas.sh) | SIEM-VM | Firewall de la VM |

Versión desplegada: Wazuh 4.14.10 (indexer, dashboard y manager).
