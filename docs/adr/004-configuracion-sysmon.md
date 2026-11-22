# ADR-004: Configuración de Sysmon en los equipos Windows

- **Estado:** aceptado
- **Fecha:** 2026-11-22
- **Decide:** Javier G. La propuesta es de Claude; Javier G. la aceptó el 2026-11-22.

## Contexto

F2 pide Sysmon en los equipos Windows (LAPTOP y PC-02; PC-01 resultó ser el mismo equipo que LAPTOP) con una configuración de la comunidad justificada en un ADR. Sysmon solo genera los eventos que su configuración filtra, así que la configuración decide qué técnicas se pueden detectar después (F6) y cuánto volumen llega al indexer.

Datos consultados el 2026-11-22:

- **Sysmon v15.22**, publicado el 2026-09-10. Se instala con `sysmon64 -i <config>`, la configuración se actualiza con `sysmon64 -c <config>` y se desinstala con `sysmon64 -u`. Los eventos van a `Applications and Services Logs/Microsoft/Windows/Sysmon/Operational` (https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
- **Wazuh** recoge ese canal añadiendo al `ossec.conf` del agente un bloque `localfile` con `<location>Microsoft-Windows-Sysmon/Operational</location>` y `<log_format>eventchannel</log_format>`. Sin ese bloque, el agente solo lee System, Application y Security (https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html, https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html).
- **Agente Wazuh 4.14.10:** paquete `wazuh-agent-4.14.10-1.msi`. Según la documentación, usa de media 35 MB de RAM y funciona en Windows desde XP hasta Windows 11 (https://documentation.wazuh.com/current/installation-guide/wazuh-agent/index.html, https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html).
- **Restricciones del laboratorio:**
  - el indexer tiene un disco limitado (63G libres) y la RAM del portátil va justa ([ADR-002](002-recursos-vm-portatil.md));
  - en el futuro puede haber equipos con Windows 11 Home (nota del inventario del 2026-11-19).

## Opciones

### A. SwiftOnSecurity `sysmon-config`
(https://github.com/SwiftOnSecurity/sysmon-config)

- Un solo archivo, comentado casi línea a línea. Se presenta como plantilla de inicio y tutorial (*"it should also function as a tutorial for Sysmon"*).
- Filtrado deliberado para tener poco impacto en el rendimiento.
- **Última actualización visible: 2021-10-17.** No mapea a MITRE ATT&CK. La propia página remite a sysmon-modular como *"a far more exhaustive and detailed approach"* que *"can act as a superset of sysmon-config"*.
- Licencia: la página no la indica (sin verificar en el repositorio).

### B. Olaf Hartong `sysmon-modular`, perfil *balanced* (`sysmonconfig.xml`)
(https://github.com/olafhartong/sysmon-modular)

- Configuración compuesta de módulos XML pequeños, generada con su herramienta. El perfil *balanced* es *"the regular starting configuration"*.
- **Mantenido:** la última versión publicada es de 2026-10-14. Licencia MIT.
- **Mapeo a MITRE ATT&CK** por módulo, con una capa de ATT&CK Navigator. El propio repositorio avisa de que el mapeo indica telemetría útil, no que cada técnica quede detectada.
- Soporta Sysmon de la 12 a la 15; los alias sin versión corresponden a 15.21 (esquema 4.91). Que admita **15.22 está sin verificar**: hay que comprobarlo con `sysmon64 -s` frente a la cabecera `schemaversion` del XML.

### C. Otros perfiles de sysmon-modular

- *excludes-only*: "very verbose". *research*: "extremely verbose", solo para sesiones cortas.
- *mde-augment*: pensado para complementar Microsoft Defender for Endpoint, que aquí no hay.
- Los tres generan demasiado volumen para el indexer y el portátil, o no encajan con el entorno.

### D. Configuración propia desde cero

- Contradice el principio de CLAUDE.md de integrar software existente. Además, sin experiencia previa en filtros de Sysmon, el riesgo de dejar huecos o de generar ruido es alto.

## Decisión

**B: sysmon-modular, perfil *balanced* (`sysmonconfig.xml`)**, con el archivo fijado a un commit o versión concretos y su sha256 anotado en `configs/windows/sysmon/`. El archivo de SwiftOnSecurity se usa como material de lectura para entender los filtros, no se despliega.

Motivos:

1. Está mantenido. Una configuración de 2021 no recoge técnicas ni binarios LOLBin documentados después.
2. El mapeo a ATT&CK facilita F6, que exige técnica MITRE por regla, y la pregunta de entrevista "¿por qué ves esto?".
3. *balanced* es el punto de partida que recomienda su autor; los perfiles más verbosos no caben en los recursos medidos.
4. Licencia MIT: se puede versionar en el repositorio.

## Consecuencias

- Hay que añadir el bloque `localfile` del canal Sysmon al agente de cada equipo Windows. Se incluirá en `scripts/enroll-windows.*` (o en un `agent.conf` de grupo en el manager, decisión de F2).
- **Volumen:** sin medir. Tras desplegar en LAPTOP, se cuentan los eventos Sysmon por hora en el indexer antes de extenderlo a PC-01 y PC-02. Si el volumen amenaza el disco (ADR-003, ISM de 90 días), se añaden exclusiones documentadas.
- **Falsos positivos y ruido:** el perfil *balanced* incluye exclusiones genéricas. El ruido propio del laboratorio (Hyper-V, WSL, Docker, Portmaster, el script de examen) se afinará con exclusiones versionadas.
- **Actualización:** si se cambia la configuración (`sysmon64 -c`), se anota la versión nueva y su sha256. Al actualizar Sysmon, se comprueba la compatibilidad del esquema.
- **Reversión:** `sysmon64 -u` desinstala el servicio y el driver. Después se quita el bloque `localfile` del agente.
- **Limitación:** Sysmon registra telemetría, no bloquea nada. Detectar depende de las reglas de Wazuh (de serie y de F6).
