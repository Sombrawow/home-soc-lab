# ADR-007: Clasificación por riesgo y criticidad del activo (panel de F5)

- **Estado:** aceptado
- **Fecha:** 2026-12-02
- **Decide:** Javier G. Los tramos de riesgo y la etiqueta `criticidad` de SRV-01 los fija CLAUDE.md (F5). La criticidad del resto de equipos la propuso Claude y Javier G. la aceptó el 2026-12-02. Javier G. aprobó y ejecutó ese mismo día el cambio en producción (SRV-01).

## Contexto

F5 pide un panel propio dentro de Wazuh Dashboard que ordene las alertas por riesgo y las cruce con la importancia del equipo afectado. La misma alerta no pesa igual en el servidor de producción que en un PC de juego. Hacen falta dos ejes:

- **Riesgo de la alerta.** Wazuh ya asigna a cada regla un nivel de 0 a 15 (`rule.level`). Por defecto, el manager solo genera alertas a partir del nivel 3.
- **Criticidad del activo.** Wazuh no la trae de serie. La vía documentada para añadir datos propios del equipo a cada alerta son las **etiquetas de agente** (`<labels>`), que aparecen en la alerta como `agent.labels.<clave>` ([labels](https://documentation.wazuh.com/current/user-manual/agent/agent-management/labels.html), consultada el 2026-12-02). Se pueden definir en el `ossec.conf` de cada agente o de forma centralizada en `agent.conf` del manager ([centralized configuration](https://documentation.wazuh.com/current/user-manual/reference/centralized-configuration.html)).

## Opciones

- **Dónde guardar la criticidad del activo:**
  - *Etiqueta en el `ossec.conf` local de cada agente.* Descartada: hay que tocar cada equipo (en Windows, con privilegios de administrador), y quien controle el equipo la puede cambiar sin que el manager lo note.
  - *Etiqueta en `agent.conf` del manager.* Elegida para los agentes: se gestiona en un único sitio, prevalece sobre la configuración local y los agentes nuevos la reciben al enrolarse.
  - *Inventario de activos (CMDB) cruzado en el SIEM.* Descartada en el laboratorio: no hay CMDB, y con cuatro equipos no compensa montarla. Es la opción de referencia en una empresa (ver Consecuencias).
- **Cómo clasificar el riesgo en el panel:**
  - *Campo calculado (scripted field) en el patrón de índice.* Descartada: obliga a exportar y modificar el patrón `wazuh-alerts-*` de Wazuh, y al importar se sobrescribiría.
  - *Agregaciones* filters *con etiqueta en cada visualización.* Elegida: no toca el patrón de índice, y los tramos se definen una sola vez en el generador.
- **Cómo versionar el panel:**
  - *Exportar el ndjson desde la interfaz.* Descartada: el JSON anidado es difícil de revisar en un diff.
  - *Generarlo con un script.* Elegida: la fuente legible queda versionada, y el ndjson se reproduce y se compara con ella.

## Decisiones

1. **Riesgo según `rule.level`:**
   | Riesgo | `rule.level` |
   |---|---|
   | Baja | 3–6 |
   | Media | 7–10 |
   | Alta | 11–13 |
   | Crítica | 14–15 |

   El panel los implementa como agregaciones de tipo *filters* con etiqueta, definidas en un único sitio ([`scripts/generar-panel-riesgo.py`](../../scripts/generar-panel-riesgo.py)).
2. **Criticidad del activo en la etiqueta `criticidad`** (campo `agent.labels.criticidad`):
   | Equipo | Criticidad | Motivo |
   |---|---|---|
   | SRV-01 (manager, agente 000) | alta | Producción 24/7 y host del manager del SIEM (fijado en CLAUDE.md) |
   | SIEM-VM | alta | Aloja el indexer y el dashboard: si la comprometen, pueden cegar o manipular el SIEM |
   | LAPTOP | media | Consola de administración, con acceso al dashboard y a la VM |
   | PC-02 | baja | Equipo de juego y estudio, sin funciones del SIEM ni de producción |
3. **Dónde se define la etiqueta:**
   - Agentes: en `agent.conf` del grupo `default`, con un bloque `agent_config name="^ALIAS$"` por equipo. Así la criticidad se gestiona desde un único sitio y un equipo nuevo hereda la configuración al enrolarse con su alias ([ADR-005](005-agentes-y-enrolado.md), d. 3). La validación con `verify-agent-conf` va antes de activar el archivo, como indica la documentación.
   - Manager (000): en `<labels>` de su propio `ossec.conf`, porque `agent.conf` se reparte a los agentes, no al manager.
   - Despliegue: [`scripts/f5-srv01-desplegar.sh`](../../scripts/f5-srv01-desplegar.sh), que valida con `wazuh-analysisd -t` antes de reiniciar y tiene opción `--revertir`.
4. **El panel referencia el patrón de índice existente** (`wazuh-alerts-*`) y no lo exporta, para que importar el ndjson no sobrescriba el de Wazuh.
5. **Alertas de prueba:** las reglas 100901–100904 ([`detections/wazuh/test/f5_reglas_prueba.xml`](../../detections/wazuh/test/f5_reglas_prueba.xml)) generan una alerta en cada categoría (niveles 5, 8, 12 y 15) a partir de un `logger -t soc-f5-test`. No son detecciones y no cuentan para la meta de F6.

## Comprobaciones (2026-12-02)

- Las etiquetas en el `ossec.conf` del manager **sí** se aplican a las alertas del agente 000, aunque la documentación solo hable de agentes. Se comprobó en el indexer: 000 → `alta`.
- En el indexer, el campo `agent.labels.criticidad` queda mapeado como `keyword` por la plantilla dinámica de Wazuh (`string_as_keyword`), así que se puede agregar en el panel sin tocar la plantilla.
- Los agentes recargan `agent.conf` sin intervención (el de Windows reinicia su servicio unos segundos). Las alertas que el agente tenía en cola al reiniciarse salieron sin etiqueta.

## Consecuencias

- La criticidad es una etiqueta que pone el propio agente. Un atacante con control del equipo podría cambiarla en el `ossec.conf` local, aunque `agent.conf` se aplica después y prevalece. Se acepta en un laboratorio. En una empresa, la criticidad saldría de un inventario de activos (CMDB) y se cruzaría en el SIEM, no en el origen.
- `rule.level` mide la gravedad que el autor de la regla le dio al evento, no el riesgo real para este entorno. Por eso la matriz cruza las dos dimensiones. Una alerta Media en SRV-01 puede merecer más atención que una Alta en PC-02, y la priorización final la hace el analista.
- Los tramos de riesgo condicionan F7 (solo Media o superior entra en la cola) y F8 (notificación solo Alta y Crítica). Cambiarlos obliga a revisar las dos fases.
- Los equipos nuevos necesitan su bloque en `agent.conf`. Si no lo tienen, aparecen como "sin etiqueta" en la matriz, que hace visible el olvido.
