# ADR-014: Registrar PowerShell 7 (pwsh.exe) en Sysmon

- **Estado:** aceptado (validado en LAPTOP el 2026-12-08)
- **Fecha:** 2026-12-08
- **Decide:** Javier G. ("se corrige", 2026-12-08, sobre el punto ciego de pwsh.exe declarado en la 100960 y en el README). La propuesta técnica es de Claude.

## Contexto

La configuración de Sysmon de [ADR-004](004-configuracion-sysmon.md) (sysmon-modular 15.21, perfil *balanced*, sin modificar) registra la creación de procesos de `powershell.exe` y `powershell_ise.exe` por `OriginalFileName` (`configs/windows/sysmon/sysmonconfig-15.21.xml`, l. 2702-2704), pero no la de `pwsh.exe`. `pwsh.exe` solo aparece en la regla de `Clear-EventLog` (l. 2213-2216) y en secciones de otros tipos de evento. Consecuencia: `pwsh -EncodedCommand …` no genera Sysmon EventID 1 y la [100960](../../detections/wazuh/t1059_powershell_codificado.xml) no puede verlo, aunque su expresión ya admite `pwsh.dll`.

Datos consultados el 2026-12-08:

- **sysmon-modular:** la versión más reciente publicada sigue siendo `configs-a45dedb13a43` (2026-10-14), la que ya usamos (https://github.com/olafhartong/sysmon-modular/releases). El módulo `1_process_creation/include_suspicious_powershell.xml` solo filtra por `CommandLine` (FromBase64, gzip, decompress, http, replace) y no incluye `pwsh` (https://github.com/olafhartong/sysmon-modular/blob/master/1_process_creation/include_suspicious_powershell.xml). Actualizar no lo resuelve.
- **Sysmon (Microsoft Learn):** "exclude matches take precedence"; la condición `image` coincide con la ruta completa o solo con el nombre de la imagen; la condición por defecto es `is` (https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
- **OriginalFileName de pwsh.exe:** no aparece en las fuentes oficiales consultadas (`src/powershell-win-core/powershell-win-core.csproj` y `PowerShell.Common.props` del repositorio PowerShell/PowerShell). Comprobado después en un evento real: `pwsh.dll` (ver Validación).

## Opciones

- **A. Modificar el archivo de sysmon-modular en el sitio.** Simple, pero rompe el "sin modificar" de ADR-004 y la comprobación de sha256 contra el `SHA256SUMS` del proyecto.
- **B. Archivo derivado y reproducible.** El original no se toca. `scripts/generar-sysmon-soc.py` comprueba su sha256 y añade dos entradas al `ProcessCreate onmatch="include"` que ya existe (mismo `RuleGroup`, `groupRelation="or"`): `Image condition="image" pwsh.exe` (ruta normal) y `OriginalFileName condition="is" pwsh.dll` (binario renombrado). Salida: `configs/windows/sysmon/sysmonconfig-15.21-soc.xml`, con su propio sha256.
- **C. Esperar a que sysmon-modular lo incluya.** No hay fecha y el punto ciego sigue abierto.
- **D. Aceptar el punto ciego** y declararlo (situación actual). Javier G. decidió corregirlo.

## Decisión

**B.** Mantiene el original verificable contra su proyecto, el cambio propio queda aislado en 4 líneas con su motivo, y se puede regenerar al actualizar sysmon-modular. Las entradas van dentro del `RuleGroup` existente para no depender de cómo combina Sysmon varios `RuleGroup` del mismo tipo de evento (sin verificar).

## Consecuencias

- **Antes de aplicar:** en LAPTOP, `(Get-Item (Get-Command pwsh).Source).VersionInfo.OriginalFilename`. Si no es `pwsh.dll`, se corrige el valor en el script, se regenera el archivo y cambia el sha256.
- **Aplicación:** `Sysmon64.exe -c sysmonconfig-15.21-soc.xml` en cada equipo Windows (administrador; lo ejecuta Javier G.). **Reversión:** `Sysmon64.exe -c sysmonconfig-15.21.xml`.
- **Validación:** `pwsh -EncodedCommand <Base64>` lanzado desde cmd en LAPTOP (desde PowerShell, la oficial 92057 se queda el evento antes que la 100960) → Sysmon EventID 1 y alerta 100960 en el indexer, con evidencia en `evidence/`. Hasta entonces la cobertura de pwsh no se afirma.
- **Después de validar:** `scripts/enroll-windows.ps1` pasa a usar el archivo derivado por defecto (ruta y `-SysmonConfigSha256`), y `configs/windows/sysmon/README.md` añade su fila.
- **Volumen:** cada `pwsh.exe` genera un EventID 1. En LAPTOP se espera poco (uso interactivo); se mide una semana después, como en ADR-012.
- **Riesgo residual:** las exclusiones de sysmon-modular siguen ganando. Un `pwsh.exe` lanzado por un proceso ya excluido por `ParentImage` (p. ej. actualizadores de NVIDIA o Google Update) no se registra. Tampoco se ve PowerShell alojado en otro proceso sin crear `pwsh.exe` (runspaces en .NET); para eso haría falta el canal PowerShell/Operational, que LAPTOP no envía.
- **Actualización de sysmon-modular:** se sustituye el original, se actualizan `SHA_ORIGEN` en el script y la tabla de `configs/windows/sysmon/README.md`, y se regenera el derivado.

## Validación (2026-12-08)

- **Aplicación (Javier G., PowerShell de administrador en LAPTOP):** sha256 del derivado comprobado (`b4a0b84c…55d4`), copia de la configuración en vigor en `%TEMP%\sysmon-config-antes.txt` y `Sysmon64.exe -c sysmonconfig-15.21-soc.xml` → "Configuration file validated. Configuration updated." (Sysmon v15.22, esquema 4.91).
- **LAPTOP no tiene PowerShell 7 instalado.** Por eso falló la comprobación previa del `OriginalFilename`, y el archivo se aplicó sin ella. Para la prueba se usó el ZIP portable oficial `PowerShell-7.7.0-win-x64.zip` (https://github.com/PowerShell/PowerShell/releases/tag/v7.7.0, sha256 `7c74e03b20a75b59715847439d046a6214b1863ee79b187872980f139bb4a05f`, comprobado por Javier G.), descomprimido en `C:\Users\Public\pwsh-prueba` y borrado después. Es el escenario de un atacante que trae su propio pwsh.
- **Prueba (Javier G., cmd sin administrador):** `pwsh.exe -NoProfile -EncodedCommand <Base64>` (12:03:33 UTC) y la copia renombrada `upd.exe` (12:03:40 UTC) → Sysmon EventID 1 con `originalFileName` **pwsh.dll** y padre `cmd.exe` → alerta **100960** (nivel 8, T1059.001) en los dos casos. Entra por las dos entradas: `Image` en el primero y `OriginalFileName` en el renombrado.
- **Reglas oficiales adicionales:** 92151 (nivel 12, EventID 7: un binario que no es `powershell.exe` carga `System.Management.Automation.dll`) y 92213 (nivel 15, EventID 11: `__PSScriptPolicyTest_*.ps1` en Temp, archivo que PowerShell crea al arrancar). La 92213 es un falso positivo conocido. Entre las dos suman 3332 alertas en los 30 días anteriores: es ruido que ya existía y que hay que ajustar antes de F7.
- **Evidencia:** clave `adr_014_pwsh` de [`evidence/f6-t1059-powershell-codificado.json`](../../evidence/f6-t1059-powershell-codificado.json).
- **Pendiente:** medir el volumen de EventID 1 de pwsh una semana después.
