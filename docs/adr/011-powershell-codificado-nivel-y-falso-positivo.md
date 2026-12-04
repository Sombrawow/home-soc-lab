# ADR-011: Nivel de la regla de PowerShell codificado y falso positivo de Claude Code

- **Estado:** aceptado por Javier G. el 2026-12-04 (respuesta literal: "C").
- **Fecha:** 2026-12-04
- **Decide:** Javier G. Las opciones y el análisis son de Claude.
- **Regla:** 100960, [`t1059_powershell_codificado.xml`](../../detections/wazuh/t1059_powershell_codificado.xml). Evidencia: [`f6-t1059-powershell-codificado.json`](../../evidence/f6-t1059-powershell-codificado.json).

## Contexto

La regla 100960 detecta PowerShell lanzado con `-EncodedCommand` (o sus abreviaturas) desde cualquier proceso padre (T1059.001). Antes de escribirla se midió el ruido en LAPTOP. En las alertas del indexer de los 14 días anteriores al 2026-12-04 había **19 ejecuciones con `-encodedCommand`**. Todas eran del 2026-11-22, entre las 19:13 y las 19:38 UTC, y su padre era `powershell.exe`. Descodificadas, eran consultas de diagnóstico del propio laboratorio (memoria, Hyper-V, Edge). Encajan con la herramienta PowerShell de Claude Code, que lanza los comandos como `powershell -NoProfile -encodedCommand …`.

Solo están las alertas, no todos los eventos (no hay archivo de eventos). Por eso la línea base es parcial.

Según [ADR-007](007-clasificacion-riesgo-panel.md), el riesgo Alta (11–13) llega a la cola de F7 y genera notificación en F8; el riesgo Media (7–10) llega a la cola sin notificar.

## Opciones

1. **(a) Sin excepción, nivel Alta.** Cada uso de la herramienta de Claude Code generaría una notificación.
2. **(b) Excepción por proceso** (padre o abuelo `claude.exe`). Menos ruido, pero una exclusión por nombre de imagen es trivial de suplantar. Daría a un atacante una vía para ejecutar PowerShell codificado sin alerta. [ADR-009](009-tuning-falsos-positivos-windows.md) ya descartó este tipo de excepción por el mismo motivo.
3. **(c) Sin excepción, nivel Media.** La alerta entra en la cola para triaje, pero no notifica. El padre aparece en la descripción de la alerta para cerrar el triaje rápido.

## Decisión

Opción (c), decidida por Javier G.: sin excepción por proceso. La 100960 tiene nivel 8 (riesgo Media); el nivel concreto dentro del tramo lo eligió Javier G. al escribir la regla.

## Consecuencias

- Un PowerShell codificado lanzado por un padre que no sea PowerShell (`cmd /c`, script, PsExec, ejecutable renombrado) entra como Media en la cola de F7.
- **El falso positivo de Claude Code no lo genera esta regla.** Cuando el padre es PowerShell, la regla oficial 92057 (nivel 12) se evalúa antes y la 100960 no salta. Lo confirmaron la prueba del 2026-12-04 y los datos de 30 días (92057 ×19). Hoy ese ruido llega como **riesgo Alta a través de la 92057**. Hay que decidir su ajuste antes de F7, con el mismo criterio que aquí: sin excepción por proceso.
- La prueba mostró además que la 92057 no detecta `/EncodedCommand`, porque su expresión exige `-`; la 100960 sí lo detecta.
- Limitación conocida: con la configuración de Sysmon de [ADR-004](004-configuracion-sysmon.md), `pwsh.exe` (PowerShell 7) no genera eventos de creación de proceso, así que esta regla no lo ve. Si se cubre, lo decidirá Javier G. en una revisión de ADR-004.
