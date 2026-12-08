# Evidencia: segundo hueco de indexación, rellenado solo (2026-12-08)

Relacionado con [ADR-001](../docs/adr/001-ubicacion-siem.md) (sección "Segundo hueco") y con la evidencia del primer hueco, [f2-reingesta-hueco.md](f2-reingesta-hueco.md). Saneado: solo alias y recuentos, sin IP ni usuarios.

## Hueco

SIEM-VM no indexó desde el 2026-12-06 a las 15:05 UTC hasta el 2026-12-08 a las 11:55 UTC, unas 45 h. El tramo cruza dos rotaciones diarias de `alerts.json` en el manager, a las 00:00 UTC del 7 y del 8. Las alertas de los días 6 y 7 estaban ya rotadas y comprimidas cuando volvió el indexer. No se aplicó el playbook de reingesta.

## Contraste por día UTC (2026-12-08)

Manager (SRV-01, zona horaria `Etc/UTC`, `zcat /var/ossec/logs/alerts/2026/Dec/ossec-alerts-DD.json.gz | wc -l`) frente al indexer (`GET wazuh-alerts-4.x-*/_count` con `range` sobre `timestamp` de `DDT00:00:00Z` a `DD+1T00:00:00Z`):

| Día (UTC) | Manager | Indexer |
|---|---|---|
| 2026-12-06 | 1736 | 1736 |
| 2026-12-07 | 2654 | 2654 |

Clúster en `green` en el momento de la consulta.

## Conclusión

- Coinciden exactamente: un hueco de unas 45 h se indexó completo sin reingesta.
- El hueco de noviembre (25-29 nov, varios días, [evidencia](f2-reingesta-hueco.md)) no se indexó solo.
- **Sin verificar:** por qué difieren los dos casos y dónde está el límite. No se ha contrastado con la documentación de Filebeat.

## Corte breve durante la rotación de contraseñas (2026-12-08)

Al rotar las contraseñas del indexer, Filebeat de SRV-01 no pudo autenticarse entre las 16:45 y las 17:24 UTC, unos 40 min. Al cargar la contraseña nueva, el histograma de `wazuh-alerts-4.x-*` cada 10 min desde las 16:30 UTC no tiene tramos vacíos:

| Tramo | Alertas |
|---|---|
| 16:30 | 3 |
| 16:40 | 50 |
| 16:50 | 44 |
| 17:00 | 9 |
| 17:10 | 26 |
| 17:20 | 80 |

Que no falte ninguna alerta no está comprobado: no se ha contrastado con el recuento del manager.
