# Configuración de Sysmon

Decisión: [ADR-004](../../../docs/adr/004-configuracion-sysmon.md), sysmon-modular, perfil *balanced*.

| Archivo | Origen | sha256 |
|---|---|---|
| `sysmonconfig-15.21.xml` | Versión `configs-a45dedb13a43` (2026-10-14) de https://github.com/olafhartong/sysmon-modular/releases/tag/configs-a45dedb13a43, sin modificar. Esquema `4.91`. | `64bec37ba849c5f2934a55d2a29e7ddfae46a30d56f7f2908d1f8a454898797e` |
| `LICENSE-sysmon-modular` | Licencia MIT del proyecto, copiada tal cual del `license.md` de la rama por defecto (API de GitHub, 2026-11-22). El original no tiene línea de copyright: el titular es el autor del repositorio (Olaf Hartong). | — |

El sha256 se contrastó con el `SHA256SUMS` publicado en esa misma versión (2026-11-22). `scripts/enroll-windows.ps1 -Sysmon` lo vuelve a comprobar antes de instalar.

Para actualizarla: descargar el archivo de una versión nueva, comprobar su sha256 con el `SHA256SUMS` de esa versión, sustituir el archivo y el hash de esta tabla y del parámetro `-SysmonConfigSha256` del script, y aplicarla en cada equipo con `Sysmon64.exe -c <archivo>`.

Las exclusiones propias del laboratorio, si hacen falta, se versionarán aparte y con su motivo (ADR-004, Consecuencias).
