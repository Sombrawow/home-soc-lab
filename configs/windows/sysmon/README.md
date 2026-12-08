# Configuración de Sysmon

Decisión: [ADR-004](../../../docs/adr/004-configuracion-sysmon.md), sysmon-modular, perfil *balanced*.

| Archivo | Origen | sha256 |
|---|---|---|
| `sysmonconfig-15.21.xml` | Versión `configs-a45dedb13a43` (2026-10-14) de https://github.com/olafhartong/sysmon-modular/releases/tag/configs-a45dedb13a43, sin modificar. Esquema `4.91`. | `64bec37ba849c5f2934a55d2a29e7ddfae46a30d56f7f2908d1f8a454898797e` |
| `sysmonconfig-15.21-soc.xml` | Derivado de `sysmonconfig-15.21.xml` por `scripts/generar-sysmon-soc.py` ([ADR-014](../../../docs/adr/014-sysmon-registro-pwsh.md)): el original sin cambios más dos entradas de `ProcessCreate` para PowerShell 7 (`Image` pwsh.exe y `OriginalFileName` pwsh.dll). Es el que usa `enroll-windows.ps1 -Sysmon` por defecto. Validado en LAPTOP el 2026-12-08. | `b4a0b84c8596d9f5b09b6d9f45c143947db5a5a2b4a5c495d02da39cc04755d4` |
| `LICENSE-sysmon-modular` | Licencia MIT del proyecto, copiada tal cual del `license.md` de la rama por defecto (API de GitHub, 2026-11-22). El original no tiene línea de copyright: el titular es el autor del repositorio (Olaf Hartong). | — |

El sha256 se contrastó con el `SHA256SUMS` publicado en esa misma versión (2026-11-22). `scripts/enroll-windows.ps1 -Sysmon` lo vuelve a comprobar antes de instalar.

Para actualizarla: descargar el archivo de una versión nueva, comprobar su sha256 con el `SHA256SUMS` de esa versión, sustituir el archivo, actualizar `SHA_ORIGEN` en `scripts/generar-sysmon-soc.py`, regenerar el derivado, poner los dos hashes en esta tabla y el del derivado en el parámetro `-SysmonConfigSha256` del script, y aplicarlo en cada equipo con `Sysmon64.exe -c sysmonconfig-15.21-soc.xml`.

Los cambios propios del laboratorio no se hacen sobre el original: van al derivado, generado por script y con su motivo (ADR-004, Consecuencias; ADR-014).
