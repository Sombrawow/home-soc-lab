# Playbook: reingesta de un hueco de indexación

**Cuándo usarlo:** el dashboard no muestra alertas de uno o varios días completos porque SIEM-VM (indexer) estuvo apagada mientras pasaba la medianoche UTC. El manager de SRV-01 siguió detectando, pero Filebeat solo reenvía el `alerts.json` del día en curso, no los días ya rotados ([ADR-001](../adr/001-ubicacion-siem.md)).

**Límite:** los `.gz` rotados se conservan 30 días en SRV-01 ([ADR-003](../adr/003-retencion-y-alerta-disco.md)). Pasado ese plazo, el hueco ya no se puede recuperar.

**Fuente:** procedimiento oficial "Restoring old logs" (https://documentation.wazuh.com/current/migration-guide/restoring/wazuh-central-components.html#restoring-old-logs). Script: [`scripts/wazuh-recovery.py`](../../scripts/wazuh-recovery.py), copia literal.

SRV-01 es producción: los pasos 3 a 5 requieren aprobación explícita y la comprobación de producción antes y después (CLAUDE.md §Producción).

## 1. Delimitar el hueco (en el indexer, solo lectura)

```bash
# En SIEM-VM. El indexer escucha en la IP de la LAN, no en localhost.
C="sudo curl -sk --cert /etc/wazuh-indexer/certs/admin.pem --key /etc/wazuh-indexer/certs/admin-key.pem"
$C "https://<IP-VM>:9200/_cat/indices/wazuh-alerts-*?h=index,docs.count&s=index"
```

Anotar los días que faltan, la última alerta antes del hueco y la primera después (consulta `_search` ordenada por `timestamp`).

## 2. Contar lo que hay en SRV-01 (solo lectura)

```bash
for d in <DÍAS>; do printf "%s " $d; sudo zcat /var/ossec/logs/alerts/<AAAA>/<Mes>/ossec-alerts-$d.json.gz | wc -l; done
sudo zcat /var/ossec/logs/alerts/<AAAA>/<Mes>/ossec-alerts-<DÍA-ANTERIOR>.json.gz | grep -oE '"timestamp":"[^"]+"' | tail -3
systemctl show filebeat -p PrivateTmp -p User
```

- Si el día anterior al hueco tiene las mismas líneas en el archivo que documentos en el indexer, está completo y el rango empieza a las 00:00:00 del primer día que falta. Si no, el rango empieza en el segundo siguiente a la última alerta indexada.
- Con `PrivateTmp=yes`, Filebeat tendría su propio `/tmp` y no vería `/tmp/recovery.json` (*sin verificar* en la documentación de systemd): habría que usar otra ruta. En SRV-01 es `no` (2026-11-30).

## 3. Generar el archivo de reingesta

```bash
sha256sum ~/wazuh-recovery.py          # debe coincidir con el del repositorio
sudo python3 ~/wazuh-recovery.py -min <AAAA-MM-DD>T00:00:00 -max <AAAA-MM-DD>T23:59:59 -o /tmp/recovery.json -log /tmp/recovery.log
sudo wc -l /tmp/recovery.json          # debe ser la suma de los recuentos del paso 2
```

## 4. Añadir la ruta a Filebeat y reiniciarlo

```bash
M=/usr/share/filebeat/module/wazuh/alerts/manifest.yml
sudo cp -a $M $M.pre-recovery
sudo sed -i 's#^      - /var/ossec/logs/alerts/alerts.json$#&\n      - /tmp/recovery.json#' $M
sudo diff $M.pre-recovery $M           # solo: >       - /tmp/recovery.json
sudo filebeat test config              # Config OK
sudo systemctl restart filebeat
```

Cada alerta acabó en el índice diario de su `timestamp`, no en el del día de la reingesta, y la política ISM de 90 días se aplicó a los índices nuevos. Está comprobado en la ejecución del 2026-11-30 ([evidencia](../../evidence/f2-reingesta-hueco.md): índices del 25 al 29 con los recuentos de los archivos y 0 documentos anteriores en el del 30). La nota de la documentación oficial ("will have a creation date of the day when the restoration is performed") se refiere a la fecha de creación del índice, no al índice de destino. Consecuencia probable: la política ISM (`min_index_age: 90d`, [política](../../configs/siem-vm/wazuh-indexer/ism-wazuh-alerts-90d.json)) cuenta la edad desde la creación, así que los índices recuperados vivirán 90 días desde la reingesta y no desde la fecha de sus datos (sin verificar en la documentación de OpenSearch).

## 5. Verificar y limpiar

- En el indexer, cada índice recuperado debe tener exactamente el recuento del paso 2. Los días vecinos no deben crecer (eso serían duplicados).
- Limpieza (obligatoria, para que Filebeat no vuelva a leer el archivo en una reingesta futura):

```bash
sudo cp -a $M.pre-recovery $M && sudo diff $M.pre-recovery $M && echo MANIFEST_ORIGINAL
sudo grep -c recovery $M               # debe dar 0
sudo systemctl restart filebeat && systemctl is-active filebeat
sudo rm -f /tmp/recovery.json /tmp/recovery.log $M.pre-recovery
```

No uses `sudo diff <(…) <(…)`: los descriptores `/dev/fd` de la sustitución de procesos son de tu shell y `diff`, lanzado con sudo, no los puede leer (fallo del 2026-11-30).

**Reversión, si la reingesta sale mal** (duplicados o fechas erróneas): hacer la limpieza y borrar en el indexer solo los índices de los días recuperados (`DELETE wazuh-alerts-4.x-<fecha>`), que no contenían nada antes de la reingesta.

## Registro de ejecuciones

| Fecha | Hueco | Alertas reingeridas | Resultado | Evidencia |
|---|---|---|---|---|
| 2026-11-30 | 25–29 nov 2026 (SIEM-VM apagada de forma brusca) | 32 583 | Los 5 recuentos coinciden; el 24 y el 30 no cambian; sin duplicados | [`evidence/f2-reingesta-hueco.md`](../../evidence/f2-reingesta-hueco.md) |
