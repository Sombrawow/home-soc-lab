# ADR-001: Ubicación de los componentes del SIEM

- **Estado:** aceptado
- **Revisado:** 2026-11-22 (prueba de hueco movida de F1 a F2, decisión de Javier G.); 2026-11-30 (resultado de la prueba de hueco y reingesta manual); 2026-12-08 (segundo hueco, que se rellenó solo)
- **Fecha:** 2026-11-19
- **Decide:** Javier G.

## Contexto

El laboratorio necesita un SIEM (Wazuh: manager, indexer y dashboard) y, más adelante, una cola de casos (DFIR-IRIS, F7). Hay dos hosts posibles:

| Host | Recursos medidos | Restricciones |
|---|---|---|
| **SRV-01** (Ubuntu 24.04, 24/7) | 15 GiB de RAM, 4 núcleos. SSD de 119 GB con 85 GB libres en `/`; HDD adicional de 1,8 TB | Es producción: ahora aloja un servidor de juego; el trading MT5 está desactivado de forma temporal. Su disponibilidad tiene prioridad sobre el SIEM. |
| **LAPTOP** (Windows 11 Pro, i7-12700H, 20 hilos) | 15,7 GiB de RAM, con 3,8 GiB libres en una medición puntual (navegador y aplicaciones abiertos; falta medir en uso típico). Dos SSD: 325 GB libres en C: y 754 GB en D: | Se apaga. También es la consola (navegador). CLAUDE.md limita la VM a 8 GB. |

### Inventario relevante para la decisión

- **SRV-01:**
  - DNS servido por **dnsmasq** en la LAN, en `wg0` y en localhost, con **stubby** (DNS sobre TLS) como resolvedor *upstream*; este último punto está *sin verificar* en su configuración.
  - Hay también un cliente de DNS dinámico.
  - Los logs de dnsmasq son la fuente DNS de F3.
- **PC-01 y PC-02:** Windows 11 Pro, de uso personal (juego y estudio), con consentimiento de su dueño. Puede que más adelante se añadan equipos con Windows 11 Home.
- **AND-01:** usa solo el DNS de SRV-01 y no sale por WireGuard. Su visibilidad será únicamente por DNS (F4).
- **LAPTOP:** Windows 11 Pro con WSL2 disponible; el rol Hyper-V no está activado y VirtualBox no está instalado.

### Medición en SRV-01

Se tomaron muestras cada ~5 min con un script de solo lectura; [`scripts/medir-recursos.sh`](../../scripts/medir-recursos.sh) es su versión parametrizada y saneada, con las mismas métricas (`free -m`, `vmstat 60 2`, `/proc/loadavg` y `ps`), con el servidor de juego en marcha (sin trading):

| Tramo | Duración | RAM disponible mínima | CPU ociosa mínima | Swap |
|---|---|---|---|---|
| 2026-11-18 15:37 → 18:37 UTC | 3,0 h (37 muestras) | 13 285 MB | 71 % | 0 |
| 2026-11-18 21:14 → 2026-11-19 09:29 UTC | 12,3 h continuas (148 muestras) | 13 404 MB | 86 % | 0 |

El muestreo cada 5 min no capta los picos breves. systemd registró un **pico de memoria de 2,3 GB** del servicio de juego, durante su reinicio diario programado por backup, frente a los 1,8 GB de RSS máximo del muestreo. Incluso sumando esa diferencia, la RAM libre mínima sigue por encima de 12 GB.

**Desviación del criterio original de F0:** el criterio pedía al menos 24 h con el trading en marcha. Aquí hay 12,3 h continuas (15,3 h en total) y MT5 está desactivado. Además, probablemente no hubo jugadores conectados. Javier G. aprobó una excepción el 2026-11-19 y la añadió al criterio de F0 del proyecto: se acepta esta medición y se repite al reactivar el trading. El margen observado (~13 GB libres frente a los ≥ 3 GB que pide la opción B) hace improbable que una medición más larga cambie la decisión. Aun así, **hay que repetir la medición al reactivar el trading** (ver Consecuencias).

### Requisitos oficiales consultados

Consultados el 2026-11-18 y 2026-11-19:

| Componente | Mínimo | Recomendado | Fuente |
|---|---|---|---|
| Wazuh server (manager) | 2 GB de RAM, 2 núcleos | 4 GB, 8 núcleos | https://documentation.wazuh.com/current/installation-guide/wazuh-server/index.html |
| Wazuh indexer | 4 GB de RAM, 2 núcleos | 16 GB, 8 núcleos | https://documentation.wazuh.com/current/installation-guide/wazuh-indexer/index.html |
| Wazuh dashboard | 4 GB de RAM, 2 núcleos | 8 GB, 4 núcleos | https://documentation.wazuh.com/current/installation-guide/wazuh-dashboard/index.html |
| All-in-one, 1–25 agentes | 4 vCPU, 8 GiB, 50 GB para 90 días | — | https://documentation.wazuh.com/current/quickstart.html |
| DFIR-IRIS | no lo precisa | 4 núcleos, 16 GB, 1 TB de SSD | https://docs.dfir-iris.org/latest/getting_started/ |

Disco estimado con 1 servidor y 3 estaciones de trabajo:
- **Indexer:** ~8,2 GB en 90 días. Es la estimación oficial por alertas por segundo (APS), sin contar Suricata ni DNS.
- **Manager:** ~0,2 GB de alertas más 11 GB de la base de datos de vulnerabilidades. Exige ≥ 20 GB libres en el volumen de `/var/ossec` para el primer arranque.

## Opciones

Reglas de CLAUDE.md, con los umbrales ajustados a los requisitos oficiales. El umbral orientativo de A en CLAUDE.md (≥ 150 GB) es más exigente de lo necesario: con las cifras oficiales, el all-in-one cabría en los 85 GB libres. Por eso A se evalúa con los números reales y no con ese umbral.

| Opción | Condición ajustada | Evaluación |
|---|---|---|
| **A.** Todo en SRV-01 | RAM: all-in-one de 8 GiB más margen para producción. Disco: 50 GB para 90 días (all-in-one) + 11 GB de la base de datos de vulnerabilidades, sin superar la alerta de disco del 80 % que exige CLAUDE.md | **RAM:** cabe (13,3 GB libres − 8 GiB = ~5 GB para el juego y para MT5, cuyo consumo no se ha medido). **Disco:** ~61 GB sobre los 25 GB ya usados dejan `/` en ~86 de 115 GB (~75 %). Con los 20 GB libres que pide el manager en el primer arranque, o con Suricata y DNS (no incluidos en la estimación), se supera el 80 %. **Descartada.** El motivo no es que no quepa, sino el margen de un host de producción: el indexer (JVM, el componente que más escribe) dejaría el disco de producción al borde del umbral de alerta y competiría en RAM y E/S con el servicio que manda. Usar el HDD exigiría cambiar el almacenamiento de producción. |
| **B.** Híbrido | ≥ 3 GB libres en el pico (≥ 5 GB con IRIS) | Cumple con amplio margen: el manager pide 2–4 GB frente a 13,3 GB libres, y 20 GB de disco frente a 85 GB. **Elegida.** |
| **C.** Todo en el portátil | Solo si no se cumple B | Sin cobertura 24/7. **Descartada.** |

Para la VM del portátil se valoraron estas plataformas:

| Plataforma | Evaluación |
|---|---|
| **Hyper-V** (switch externo en puente) | Windows 11 Pro lo incluye y hay un hipervisor de Windows cargado (`HypervisorPresent: True`). El dato `VirtualizationFirmwareEnabled: False` se interpreta como que ese hipervisor oculta VT-x (*sin verificar*; WSL2 funciona). Ofrece checkpoints nativos (*sin verificar* en la documentación de Microsoft), que sirven como el snapshot de la VM desechable que pide CLAUDE.md. Ubuntu 24.04 está en la lista de sistemas soportados (https://documentation.wazuh.com/current/installation-guide/wazuh-dashboard/index.html, Recommended operating systems). Hay que activar el rol y reiniciar. **Elegida.** |
| WSL2 en modo *mirrored* | Más ligero y sin reinicio. Pero las conexiones entrantes desde SRV-01 (Filebeat → indexer:9200) dependerían de la configuración de firewall de WSL/Hyper-V (*sin verificar*), y los snapshots requieren `wsl --export`. Descartada. |
| VirtualBox | No está instalado. Con el hipervisor de Windows activo funcionaría sobre su backend, con un rendimiento posiblemente menor (*sin verificar*). Descartada. |

## Decisión

**Opción B (híbrida)**, decidida por Javier G.:

- **SRV-01, 24/7:** Wazuh manager (análisis, reglas, active response, integraciones de notificación y API) y Filebeat.
- **LAPTOP:** VM Ubuntu Server 24.04 en Hyper-V, en puente con la LAN, con el Wazuh indexer y el Wazuh dashboard.
- **DFIR-IRIS (F7):** no se decide aquí. Su recomendación oficial (16 GB) supera lo que queda en SRV-01 junto al manager. Se decidirá en F7, tras la puerta de recursos, midiendo su consumo real.

**Huecos de indexación, decisión de Javier G.: se aceptan.** Mientras el portátil esté apagado, el manager sigue detectando, notificando y respondiendo, pero las alertas que no se indexen se pierden para el dashboard.

Lo anterior es una inferencia de la documentación, no una prueba:
- El manager comprime `alerts.json` a diario. Ver https://documentation.wazuh.com/current/user-manual/manager/event-logging.html.
- Filebeat cierra el *harvester* de un archivo borrado (`close_removed`, activo por defecto). Ver https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-log; es documentación 9.0+, mientras que Wazuh usa Filebeat-OSS 7.10.2, sin verificar si hay diferencias.

Esas alertas siguen en disco, comprimidas, en `/var/ossec/logs/alerts/` de SRV-01. **Se comprobará en F2** apagando el indexer más de 24 h, con un apagado ordenado de la VM que cruce la medianoche UTC. Al principio estaba prevista en F1; Javier G. decidió aplazarla a F2 el 2026-11-22 para no bloquear el cierre de F1 hasta que el portátil pase un día entero apagado.

Datos parciales de F1 (2026-11-22): con la VM apagada 1 h 23 min dentro del mismo día, las alertas del tramo apagado aparecieron en el indexer en menos de 30 s después de que volviera (no contrastado con el recuento de `alerts.json` del manager). No dice nada del caso crítico, la rotación diaria de `alerts.json` con el indexer apagado. Al apagar el portátil, Hyper-V parece guardar el estado de la VM y restaurarlo (inferido de la continuidad del journal; sin verificar el valor de AutomaticStopAction), así que apagar el portátil no equivale a apagar el indexer.

**Cuántos días aguanta la opción B sin perder indexación** (pregunta de F0): **no hay un límite fijo comprobado.** El 2026-11-30, un apagado de varios días dejó sin indexar los días ya rotados. El 2026-12-08, un hueco de unas 45 h se indexó solo (ver "Segundo hueco", abajo). La hipótesis inicial era que el límite lo marca la rotación diaria de `alerts.json`, pero el segundo hueco no la confirma como regla general (sin verificar). En F0 no se pudo consultar la configuración del módulo Wazuh de Filebeat (404 en GitHub). El 2026-11-30 se leyó en SRV-01: el `manifest.yml` del módulo solo vigila `/var/ossec/logs/alerts/alerts.json`.

Mitigaciones valoradas en F0:
- reingerir los `.gz` pendientes: **adoptada de forma manual el 2026-11-30**, ver abajo;
- una cola persistente en disco de Filebeat (no adoptada; sin verificar si existe y es estable en 7.10.2);
- el indexer 24/7 en otro host (no adoptada).

Si la prueba de F2 muestra que los huecos son frecuentes o grandes, se revisará esta decisión.

**Resultado de la prueba de hueco (2026-11-30; Javier G. la acepta como la prueba de F2).** No fue el apagado ordenado previsto. SIEM-VM cayó de golpe porque un script de LAPTOP paró Hyper-V, y estuvo apagada varios días (no se sabe desde cuándo exactamente). Volvió el 2026-11-30 a las 13:44 UTC.
- Índices `wazuh-alerts-4.x-*`: la última alerta del 24 es de las 23:59:00 UTC y no hay índices del 25 al 29. El 30 se indexó completo desde las 00:00:28, en cuanto volvió el indexer.
- Observación de este hueco: los días que el manager ya había rotado no se indexaron solos; el día en curso, sí. Se interpretó entonces como que Filebeat solo reenvía el `alerts.json` activo. El segundo hueco (abajo) no encaja con esa interpretación como regla general, así que el mecanismo queda **sin verificar**.
- Los huecos ocurren en la práctica (el portátil se usa para otras cosas, como exámenes). Se mantiene la opción B, y como mitigación se adopta la **reingesta manual con el procedimiento oficial** (`recovery.py` y una ruta extra en el módulo Wazuh de Filebeat: https://documentation.wazuh.com/current/migration-guide/restoring/wazuh-central-components.html#restoring-old-logs), dentro de los 30 días de retención de [ADR-003](003-retencion-y-alerta-disco.md). El procedimiento va en un playbook.

**Segundo hueco (2026-12-08): matiza la conclusión anterior.** El indexer estuvo sin indexar del 2026-12-06 a las 15:05 al 2026-12-08 a las 11:55 UTC (unas 45 h, cruzando dos rotaciones diarias, las de los días 6 y 7). Al volver, ese tramo se indexó solo, sin reingesta: el recuento del indexer por día UTC coincide exactamente con el archivo rotado del manager (06-dic: 1736 y 1736; 07-dic: 2654 y 2654; [evidencia](../../evidence/f2-hueco-diciembre.md)).
- Por tanto, "menos de un día" no es un límite fijo: un hueco de unas 45 h se recuperó solo y uno de varios días (25-29 nov) no.
- **Sin verificar:** por qué se comportaron distinto ni dónde está el límite. No está contrastado con la documentación de Filebeat, así que no se afirma ningún mecanismo.
- La decisión no cambia. Tras cada hueco se comparan los recuentos por día (indexer frente a `ossec-alerts-DD.json.gz`) y, si falta algo, se aplica el playbook de reingesta.

## Consecuencias

- **Cobertura:** la detección, las notificaciones y la respuesta funcionan 24/7. La búsqueda, el panel de riesgo (F5) y la cola de F7, si dependen del indexer, solo funcionan con el portátil encendido. Se declara en el informe como limitación.
- **Producción (CLAUDE.md §Producción):**
  - El manager corre en SRV-01 con límites de memoria y CPU y prioridad inferior a la del servicio de producción (systemd/cgroups); se definen en F1.
  - Retención fija y alerta de disco al 80 %.
  - Puertos del manager abiertos en UFW solo a la LAN y a `wg0`.
  - Instalación con aprobación expresa, plan de reversión, comprobación de producción antes, después y a las 24 h, y preferentemente en fin de semana.
- **Seguridad:** el manager está en el mismo host que vigila. Si SRV-01 se compromete, el atacante puede manipular la detección. Se declara en el informe.
- **VM del portátil:**
  - Hay que activar el rol Hyper-V, que exige reiniciar LAPTOP.
  - La VM no supera los 8 GB. Con 3,8 GB libres en la medición puntual, para arrancarla habrá que liberar memoria (sobre todo cerrando pestañas del navegador).
  - La memoria inicial y el heap del indexer se fijan en F1, tras la puerta de recursos.
- **Comprobación de producción:** ahora solo verifica el servidor de juego. Cuando se reactive MT5, hay que añadirle su propia comprobación.
- **Medición pendiente:**
  - Repetir la medición de SRV-01 (≥ 24 h, con jugadores y con MT5) cuando se reactive el trading.
  - Si la RAM libre en el pico baja de 3 GB más el límite asignado al manager, revisar este ADR.
