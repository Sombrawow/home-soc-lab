# Evidencia: prueba de hueco de indexación y reingesta (2026-11-30)

Relacionado con [ADR-001](../docs/adr/001-ubicacion-siem.md) y el playbook [reingesta-hueco-indexacion](../docs/playbooks/reingesta-hueco-indexacion.md). Saneado: solo alias y recuentos, sin IP ni usuarios.

## Hueco detectado

SIEM-VM estuvo apagada de forma brusca (un script de LAPTOP paró Hyper-V) y volvió el 2026-11-30 a las 13:44 UTC.

`GET _cat/indices/wazuh-alerts-*` (13:50 UTC):

```
wazuh-alerts-4.x-2026.11.23 green 5862
wazuh-alerts-4.x-2026.11.24 green 4294
wazuh-alerts-4.x-2026.11.30 green 1828
```

- Última alerta del 24: `2026-11-24T23:59:00.746+0000`. Primera del 30: `2026-11-30T00:00:28.013+0000`.
- Del 25 al 29: **sin índice**. El día en curso se envió completo al volver la VM; los ya rotados, no.

## Alertas en SRV-01 (`zcat ossec-alerts-DD.json.gz | wc -l`)

```
24 4294
25 7045
26 4785
27 9231
28 5710
29 5812
```

El 24 tiene 4294 en el archivo y 4294 en el indexer: estaba completo. Rango a reingerir: del 2026-11-25T00:00:00 al 2026-11-29T23:59:59.

## Reingesta (Javier G., en SRV-01, 13:58–14:01 UTC)

Script ejecutado: SHA-256 `1eb6ba74…7db80d49`. Coincide con el `recovery.py` oficial salvo en la cabecera, el shebang y la sangría (7 espacios en lugar de 4, sin efecto en el comportamiento; `diff -w` sin diferencias). El repositorio guarda la versión oficial exacta con la cabecera (`1e8290c2…c816a04a`).

```
wazuh-reinjection: Extracted 7045 alerts from day 25-Nov-2026
wazuh-reinjection: Extracted 4785 alerts from day 26-Nov-2026
wazuh-reinjection: Extracted 9231 alerts from day 27-Nov-2026
wazuh-reinjection: Extracted 5710 alerts from day 28-Nov-2026
wazuh-reinjection: Extracted 5812 alerts from day 29-Nov-2026
32583 /tmp/recovery.json
6a7
>       - /tmp/recovery.json
Config OK
active
PRODUCCION_OK
```

## Verificación en el indexer (14:02 UTC)

```
wazuh-alerts-4.x-2026.11.24 4294
wazuh-alerts-4.x-2026.11.25 7045
wazuh-alerts-4.x-2026.11.26 4785
wazuh-alerts-4.x-2026.11.27 9231
wazuh-alerts-4.x-2026.11.28 5710
wazuh-alerts-4.x-2026.11.29 5812
wazuh-alerts-4.x-2026.11.30 1967
```

- Los cinco días recuperados coinciden con los archivos. El 24 no cambia, así que no hay duplicados.
- El índice del 30 tiene 0 documentos con `timestamp` anterior al 2026-11-30T00:00:00Z.
- `_plugins/_ism/explain` en el 25 y el 29: `policy_id: wazuh-alert-retention-policy` (90 días, ADR-003).
- Clúster `green`.
