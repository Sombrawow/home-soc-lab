# ADR-009: Ajuste (tuning) de falsos positivos en Windows

- **Estado:** propuesto; despliegue aprobado por Javier G. y ejecutado el 2026-12-02 a las 12:03 UTC. Pasa a aceptado cuando Javier G. lo confirme.
- **Despliegue y eficacia:** [`evidence/f6-tuning-antes-despues.json`](../../evidence/f6-tuning-antes-despues.json).
- **Fecha:** 2026-12-02
- **Decide:** Javier G. Javier G. pidió la recomendación ("¿cómo recomiendas ajustarlo?"); la propuesta y el triaje son de Claude.

## Contexto

En el triaje de F6 (2026-12-02) se revisaron todas las alertas de nivel ≥ 7 de los últimos 7 días. En LAPTOP, cinco reglas oficiales del ruleset de Sysmon sumaban **4474 alertas**, casi todas de riesgo Alta o Crítica según [ADR-007](007-clasificacion-riesgo-panel.md):

| Regla | Nivel | Alertas (7 d) | Causa principal |
|---|---|---|---|
| 92213 | 15 | 2065 | 1528–1529 (según la ventana) son `__PSScriptPolicyTest_*.ps1` en `%TEMP%`: los crea PowerShell al arrancar, probablemente para comprobar la política de ejecución o AppLocker (propósito sin verificar en documentación de Microsoft; el patrón se observa en cada arranque) |
| 92910 | 12 | 1732 | Aplicaciones de escritorio (OnVUE, Anki, Discord, instaladores) abren `explorer.exe`; 1425 con `GrantedAccess 0x40` |
| 92205 | 9 | 332 | El mismo artefacto `__PSScriptPolicyTest` cuando PowerShell corre como SYSTEM (`C:\Windows\SystemTemp`) |
| 92151 | 12 | 218 | `mscorsvw.exe` (NGEN de .NET, sin verificar en documentación) carga `System.Management.Automation.dll` al precompilarla |
| 92058 | 12 | 127 | 126 son `sdbinst.exe -m -bg` lanzado por `svchost.exe`: mantenimiento de la base de compatibilidad (semántica de `-m -bg` sin verificar en documentación) |

Las cuentas proceden de consultas al indexer. Los `__PSScriptPolicyTest` vienen de las dos cuentas de Windows de LAPTOP: la de uso diario (1231) y la que ejecuta Claude Code (298).

Sin ajuste, F7 (la cola solo admite riesgo Media o superior) y F8 (notificaciones de Alta y Crítica) recibirían cientos de alertas benignas al día. Eso es fatiga de alertas: el analista deja de mirar.

La definición de 92213 (`if_group sysmon_event_11`, regex sobre `targetFilename`, MITRE T1105) se tomó del issue [wazuh/wazuh#18465](https://github.com/wazuh/wazuh/issues/18465). El issue señala además que su expresión, al no terminar en `$`, hace que `.js` capture también los `.json` (sigue sin corregir en 4.14.7, según el propio issue).

## Opciones

1. **Excepción por usuario o por proceso** (p. ej., ignorar todo lo que lance la cuenta de Claude Code o `powershell.exe`). Descartada: crea un punto ciego. Un atacante que ejecute código desde ese contexto quedaría oculto.
2. **Desactivar o bajar de nivel las reglas padre.** Descartada: 92213 y 92910 detectan técnicas reales (T1105, acceso a procesos). Se perdería la detección para todo lo que no sea el artefacto benigno.
3. **Reglas hijas de excepción, estrechas.** Elegida. Cada una exige *todas* sus condiciones: proceso exacto del sistema, ruta exacta y patrón de nombre o línea de comandos exacta.
4. **Dejarlo como está y filtrar en el panel.** Descartada: el ruido seguiría llegando a la cola de F7 y a las notificaciones de F8.

## Decisión

Reglas en [`detections/wazuh/tuning_windows.xml`](../../detections/wazuh/tuning_windows.xml):

| Regla | Padre | Nivel | Condiciones (todas) |
|---|---|---|---|
| 100920 | 92213 | 0 | `powershell.exe` de System32/SysWOW64 y `C:\Users\<u>\AppData\Local\Temp\__PSScriptPolicyTest_<8>.<3>.ps1/.psm1` |
| 100921 | 92205 | 0 | `powershell.exe` de System32/SysWOW64 y `C:\Windows\SystemTemp\__PSScriptPolicyTest_<8>.<3>.ps1/.psm1` |
| 100922 | 92058 | 0 | Padre `svchost.exe` y línea de comandos exacta `sdbinst.exe -m -bg` |
| 100923 | 92151 | 0 | `mscorsvw.exe` de `Microsoft.NET\Framework(64)\v4.0.30319` y carga de `System.Management.Automation(.ni).dll` |
| 100924 | 92910 | **3** | Destino `explorer.exe` y `GrantedAccess` exactamente `0x40` (solo `PROCESS_DUP_HANDLE`) |

- 100924 baja a nivel 3 en lugar de 0, para conservar el rastro (que `0x40` sea solo `PROCESS_DUP_HANDLE` está sin verificar en la documentación de derechos de acceso de Microsoft): la regla padre detecta una técnica (acceso a procesos) y la máscara `0x40` no basta para inyectar código, pero sí deja constancia de quién toca `explorer.exe`. Cualquier otra máscara sigue en nivel 12.
- No se ajusta el resto de 92213 (unas 530 alertas en 7 días: OnVUE, instalador de Visual Studio, extensiones de Chrome, Antra y Discord). Son instalaciones esporádicas y verlas tiene valor.

**Validación previa (2026-12-02):** las 5 expresiones se probaron contra todas las alertas de 7 días de su regla padre y capturaron exactamente las previstas: 100920 → 1528 (todas las `__PSScriptPolicyTest` de la ventana), 100921 → 332/332, 100922 → 126/127, 100923 → 218/218 y 100924 → 1425/1732. Siete casos sintéticos que no deben capturar no se capturaron: el nombre del artefacto escrito por `cmd.exe`, un `evil.ps1`, un `powershell.exe` fuera de System32, una doble extensión `.ps1.exe`, `sdbinst -q` con otra base de datos y accesos a `explorer.exe` con `0x1F0FFF` y `0x1410`. La prueba usó el motor de expresiones de Python, no el pcre2 de Wazuh: es equivalente para estos patrones, pero queda por confirmar en el SIEM tras el despliegue (las alertas deben dejar de llegar).

## Consecuencias

- **Riesgo residual aceptado:** un atacante que use el PowerShell del sistema para escribir un script llamado exactamente `__PSScriptPolicyTest_xxxxxxxx.xxx.ps1` en `%TEMP%` no generaría la alerta 92213. Para ejecutarlo, sin embargo, dispararía otras reglas (creación de proceso, línea de comandos), que no se tocan.
- Cada excepción depende de rutas de Windows actuales. Si cambian (nueva versión de .NET, otra ruta de `SystemTemp`), la excepción deja de aplicarse y el ruido vuelve: el fallo es seguro, no oculta nada.
- Las excepciones se revisan cuando haya más equipos Windows (PC-02): lo que es benigno en LAPTOP puede no serlo en otro equipo.
- Este ADR responde a una pregunta típica de entrevista: «¿cómo reduces los falsos positivos sin crear puntos ciegos?».
