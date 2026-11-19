# ADR-003: Retención de datos y alerta de disco

- **Estado:** aceptado
- **Fecha:** 2026-11-19
- **Decide:** Javier G. La propuesta es de Claude; Javier G. la recibió el 2026-11-19 y siguió adelante sin objeciones.

## Contexto

CLAUDE.md (§Producción) exige, para componentes del SIEM en SRV-01, una retención fija y una alerta de disco al 80 %. Tras instalar el manager ([ADR-001](001-ubicacion-siem.md)):

- Según la documentación de Wazuh, el servidor **no borra sus logs**: *"By default, the Wazuh server retains logs and does not delete them automatically"* (https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/how-it-works.html). El manager comprime y archiva cada día `alerts.json` en `/var/ossec/logs/alerts/AAAA/Mes/` (https://documentation.wazuh.com/current/user-manual/manager/event-logging.html).
- El manager ya ejecuta `df -P` cada 360 s (bloque `localfile` de serie en `ossec.conf`), pero la regla de serie 531 solo salta con la partición al **100 %**. Comprobado en la instalación 4.14.10: en `/var/ossec/ruleset/rules/0015-ossec_rules.xml`, la regla 531 (nivel 7, `if_sid` 530) usa `<regex>100%</regex>` sobre `ossec: output: 'df -P': /dev/`. Además, con `wazuh-logtest`, una línea al 38 % solo coincide con la 530, de nivel 0.
- En SRV-01, `/var/ossec` ocupa ~14 GB, de los que ~11 GB son la base de datos de vulnerabilidades (`queue/vd`), y los logs de alertas, 1,9 MB el primer día. `/` tiene 115 GB.
- El indexer está en SIEM-VM ([ADR-002](002-recursos-vm-portatil.md)), con ~62 GB libres. Wazuh estima ~8,2 GB para 90 días con 1 servidor y 3 estaciones (ADR-001).

## Opciones

| Elemento | Opciones | Evaluación |
|---|---|---|
| Logs del manager (SRV-01) | 30 días / 90 días / sin retención | Es el disco de producción, y los logs ya están en el indexer. 30 días es el ejemplo de CLAUDE.md y deja margen para reingerir a mano un hueco de indexación (ADR-001). **30 días.** |
| Índices de alertas (SIEM-VM) | 30 / 90 días | 90 días es el periodo con el que se dimensionó el disco en ADR-001 y cabe con holgura en la VM. Más historial para investigar. **90 días.** |
| Alerta de disco | Script externo / regla propia de Wazuh sobre `df -P` | La regla propia reutiliza la recogida que ya existe y convierte la alerta en una alerta más del SIEM, con su nivel de riesgo. **Regla propia.** |

## Decisión

1. **Logs del manager: 30 días.** Un timer de systemd diario (03:30, fuera de la ventana de backup de 04:45 UTC) ejecuta [`wazuh-retencion-logs.sh`](../../configs/srv-01/retencion/wazuh-retencion-logs.sh), que borra los `.gz` y `.sum` rotados de más de 30 días en `alerts/` y `archives/`. Nunca toca los archivos activos (`alerts.json`, `alerts.log`). Corre con la mínima prioridad de CPU y E/S.
   - Es un mecanismo propio: la documentación consultada no ofrece ninguno integrado para los logs del manager.
2. **Índices de alertas: 90 días.** Política ISM `wazuh-alert-retention-policy`, tomada del ejemplo oficial (https://documentation.wazuh.com/current/user-manual/wazuh-indexer-cluster/index-lifecycle-management.html). Tiene `ism_template` para `wazuh-alerts-*` y se aplicó al índice existente con `POST _plugins/_ism/add` (https://docs.opensearch.org/latest/im-plugin/ism/api/). Los índices `wazuh-states-*` (inventario) no se tocan. Política: [`ism-wazuh-alerts-90d.json`](../../configs/siem-vm/wazuh-indexer/ism-wazuh-alerts-90d.json).
3. **Alerta de disco: regla 100100, de nivel 10** (riesgo Media según la clasificación prevista para F5). Salta cuando una partición está entre el 80 % y el 99 %. Al 100 % ya salta la 531 de serie. Usa PCRE2 sobre la salida de `df -P` y tiene `ignore` de 2 h para no repetirse cada 6 minutos. Regla: [`local_rules-disco.xml`](../../detections/wazuh/local_rules-disco.xml). Sintaxis de reglas e IDs propios entre 100000 y 120000: https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html y https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/regex.html.

## Consecuencias

- **Disco de SRV-01:** el crecimiento queda acotado a la base de vulnerabilidades (~11 GB, que se actualiza pero no se acumula, *sin verificar*) y a 30 días de logs.
- **Huecos de indexación (ADR-001):** solo se pueden reingerir a mano los que tengan menos de 30 días.
- **Alerta de disco:** la ve el manager las 24 horas, pero para verla en el dashboard hay que tener la VM encendida. Las notificaciones fuera del panel llegan en F8.
- **No cubre el disco de la VM.** No tiene agente hasta F2. Cuando lo tenga, la misma regla la cubrirá, porque el agente Linux también trae `df -P` en su configuración por defecto (*sin verificar*).
- **Validación:** la regla se prueba con `wazuh-logtest` antes de reiniciar el manager, y el timer con una ejecución manual y su registro en el journal.
