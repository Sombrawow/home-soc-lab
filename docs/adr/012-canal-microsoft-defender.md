# ADR-012: Recoger el canal de Microsoft Defender en los agentes Windows

- **Estado:** aceptado por Javier G. el 2026-12-06 (respuestas literales: "otra regla y añade el canal de Defender" y "acepto ADR-012 (a)").
- **Fecha:** 2026-12-06
- **Decide:** Javier G. Las opciones y el análisis son de Claude.
- **Reglas relacionadas:** 100980, [`t1105_certutil_descarga.xml`](../../detections/wazuh/t1105_certutil_descarga.xml) (no validada), y 100981, [`t1105_defender_bloqueo_certutil.xml`](../../detections/wazuh/t1105_defender_bloqueo_certutil.xml).

## Contexto

El 2026-12-06 se probó en LAPTOP la regla 100980 (descarga con `certutil -urlcache`/`-verifyctl`, T1105) con las pruebas de Atomic Red Team. Microsoft Defender bloqueó las tres descargas antes de crear el proceso. Su registro local (`Microsoft-Windows-Windows Defender/Operational`) muestra los eventos 1116 `Trojan:Win32/Ceprolad.A` y `.B` y 1117 entre las 14:15:24 y las 14:15:54 UTC. Como no hubo proceso, Sysmon no generó el EventID 1 y la regla no saltó.

El agente de LAPTOP recoge Application, Security, System y Sysmon/Operational. **No recoge el canal de Defender**: el SIEM no vio ni el intento ni el bloqueo. Para el analista, un intento de descarga bloqueado sigue siendo un indicio de que hay alguien dentro del equipo.

Wazuh documenta la recogida de este canal con un bloque `<localfile>` en formato `eventchannel` ([Windows Defender logs collection](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/win-defender-logs-collection.html)). Las reglas oficiales están en [`0600-win-wdefender_rules.xml`](https://raw.githubusercontent.com/wazuh/wazuh/v4.14.10/ruleset/rules/0600-win-wdefender_rules.xml): 62123 (detección, 1116, nivel 12), 62124 (acción, 1117, nivel 3) y 62152 (protección en tiempo real desactivada, 5001, nivel 5). Ninguna lleva técnica MITRE (comprobado en el tag v4.14.10).

## Opciones

1. **(a) `<localfile>` en el `ossec.conf` de cada agente Windows**, añadido por `scripts/enroll-windows.ps1 -Defender`. Es el mismo mecanismo que ya usa el canal de Sysmon ([ADR-004](004-configuracion-sysmon.md)). El cambio se hace en el equipo monitorizado, con privilegios de administrador; no toca SRV-01.
2. **(b) Configuración centralizada (`agent.conf` de un grupo en el manager).** Se reparte sola a todos los agentes del grupo. Exige cambiar la configuración del manager en SRV-01 (§Producción) y crear grupos de agentes que hoy no existen.
3. **(c) No recoger el canal** y declarar la limitación. La prevención de Defender sigue funcionando, pero sus detecciones no llegan al SIEM ni a la cola de F7.

## Decisión

Opción **(a)**, aceptada por Javier G. Hay pocos agentes Windows (LAPTOP y, cuando se enrole, PC-02), el mecanismo ya existe y no hace falta tocar producción. Si el número de equipos creciera, se pasaría a (b).

## Consecuencias

- LAPTOP envía el canal de Defender. Las detecciones (62123, nivel 12) entran en la cola de F7 y notifican en F8 (riesgo Alta según [ADR-007](007-clasificacion-riesgo-panel.md)).
- La 100981 etiqueta como T1105 los bloqueos de `certutil -urlcache`/`-verifyctl`. La 100980 (Sysmon) sigue desplegada para equipos sin Defender o variantes que Defender no reconozca, pero sin evidencia de disparo **no cuenta** para la meta de F6.
- Más volumen: actualizaciones de firmas (62130, nivel 3) y análisis programados (62107/62108, nivel 3) generan alertas de riesgo Baja. Se medirá tras una semana y, si hace falta, se ajustará en un ADR de tuning.
- Se ganan alertas útiles para el triaje: protección en tiempo real desactivada (62152) y cambios de configuración (62153/62154).
- **Reversión en el equipo** (PowerShell como administrador): restaurar `ossec.conf.pre-defender`, que guarda el script, y reiniciar `WazuhSvc`. Los pasos están en la ayuda del script.
- **Limitación que se declara:** el SIEM solo ve lo que Defender detecta. Si un atacante desactiva Defender, queda la alerta 62152, siempre que el evento se envíe antes de perder el agente.
