# Home SOC Lab

SOC casero construido como proyecto de portfolio para puestos de SOC Analyst L1. Integra software existente (Wazuh, Sysmon, Suricata, Microsoft Defender) sobre equipos reales de una red doméstica, con un servidor en producción 24/7. El trabajo propio está en la arquitectura, la configuración, las detecciones, la automatización y la documentación de cada decisión.

**Estado (2026-12-06):** F0, F1 y F3–F6 cerradas; F2 abierta a falta de un equipo (PC-02). Siguiente fase: F7, cola de alertas y casos.

## Arquitectura

```mermaid
flowchart LR
    subgraph SRV01["SRV-01 · Ubuntu 24.04 · producción 24/7"]
        M[Wazuh manager 4.14.10]
        S[Suricata 8.0.8<br/>LAN y wg0]
        D[dnsmasq<br/>DNS de la LAN]
        F[Filebeat]
        S --> M
        D --> M
        M --> F
    end
    subgraph LAPTOP["LAPTOP · Windows"]
        A1[Agente Wazuh<br/>Sysmon · Security · System<br/>Application · Defender]
        subgraph VM["SIEM-VM · Hyper-V"]
            I[Wazuh indexer]
            DB[Wazuh dashboard<br/>panel de riesgo]
        end
    end
    AND[AND-01 · Android<br/>solo DNS]
    A1 --> M
    AND -. consultas DNS .-> D
    F --> I --> DB
```

- **Diseño híbrido** ([ADR-001](docs/adr/001-ubicacion-siem.md)): el manager vive en SRV-01 y detecta las 24 horas; el indexer y el dashboard van en una VM del portátil. Mientras el portátil está apagado, la detección sigue, pero la búsqueda y el panel no.
- **Producción primero:** todo cambio en SRV-01 sigue un procedimiento con aprobación previa, plan de reversión y comprobación del servicio antes, después y a las 24 horas. Los componentes del SIEM en SRV-01 llevan límites de CPU y memoria por debajo del servicio de producción.

## Qué detecta

10 reglas con evidencia de disparo en `evidence/`: 7 técnicas y 6 tácticas según la base MITRE de Wazuh; 8 técnicas y 8 tácticas si se cuenta T1078, que acompaña a T1110.001 en la 100940 y añade Initial Access y Privilege Escalation. Cada regla documenta su técnica, la fuente de datos, los falsos positivos conocidos y la prueba de validación.

| Regla | Detección | ATT&CK | Nivel | Evidencia |
|---|---|---|---|---|
| [100930](detections/wazuh/t1136_cuenta_local.xml) | Cuenta local creada con shell interactiva (Linux) | T1136.001 | 12 | [json](evidence/f6-t1136-cuenta-local.json) |
| [100940](detections/wazuh/t1110_ssh_exito_tras_fuerza_bruta.xml) | Login SSH correcto desde una IP con fuerza bruta reciente (correlación) | T1110.001, T1078 | 14 | [json](evidence/f6-t1110-ssh-exito-tras-fuerza-bruta.json) |
| [100950, 100952](detections/wazuh/t1685_borrado_registros.xml) | Registro de eventos vaciado con `wevtutil cl` o `Clear-EventLog`, incluido el ejecutable renombrado | T1070.001 (v19: T1685.005) | 12 | [json](evidence/f6-t1685-borrado-registros.json) |
| [100951](detections/wazuh/t1685_registro_borrado_evento104.xml) | EventID 104: registro de eventos vaciado | T1070.001 (v19: T1685.005) | 12 | [json](evidence/f6-t1685-borrado-registros.json) |
| [100960](detections/wazuh/t1059_powershell_codificado.xml) | PowerShell con `-EncodedCommand` y sus variantes | T1059.001 | 8 | [json](evidence/f6-t1059-powershell-codificado.json) |
| [100970–100972](detections/wazuh/t1087_t1033_descubrimiento_cuentas.xml) | Enumeración de cuentas locales (`net`, `net1`) y `whoami` | T1087.001, T1033 | 7–10 | [json](evidence/f6-t1087-t1033-descubrimiento.json) |
| [100981](detections/wazuh/t1105_defender_bloqueo_certutil.xml) | Defender bloquea una descarga hecha con `certutil` | T1105 | 12 | [json](evidence/f6-t1105-defender-certutil.json) |

- **Sin evidencia, no cuenta:** la [100980](detections/wazuh/t1105_certutil_descarga.xml) (descarga con `certutil` vista por Sysmon) está desplegada, pero no tiene evidencia porque Defender bloquea el proceso antes. Por eso no entra en el recuento.
- **Concentración:** 5 de las 10 reglas se reparten en 2 técnicas (T1070.001 ×3, T1087.001 ×2).
- **Sigma:** cada regla tiene su equivalente en [Sigma](detections/sigma/README.md), probado contra los eventos reales de `evidence/`, salvo la 100940, que es una correlación ([ADR-013](docs/adr/013-reglas-sigma-equivalentes.md)).
- **Tuning:** [ADR-009](docs/adr/009-tuning-falsos-positivos-windows.md) recoge las excepciones a falsos positivos de Windows, con el antes y el después en [evidencia](evidence/f6-tuning-antes-despues.json).

## Panel de riesgo

Dashboard propio dentro de Wazuh ([ADR-007](docs/adr/007-clasificacion-riesgo-panel.md), [ndjson](configs/dashboards/panel-riesgo.ndjson)). Clasifica el riesgo según el nivel de la regla (Baja 3–6, Media 7–10, Alta 11–13, Crítica 14–15) y lo cruza con la criticidad del activo, que va en una etiqueta del agente.

![Panel de riesgo](evidence/f5-panel-riesgo.png)

## Decisiones

Cada elección entre alternativas queda registrada en un [ADR](docs/adr/) con su contexto, las opciones, la decisión y las consecuencias:

| ADR | Tema |
|---|---|
| [001](docs/adr/001-ubicacion-siem.md) | Ubicación de los componentes del SIEM |
| [002](docs/adr/002-recursos-vm-portatil.md) | Recursos de la VM del SIEM en el portátil |
| [003](docs/adr/003-retencion-y-alerta-disco.md) | Retención de datos y alerta de disco |
| [004](docs/adr/004-configuracion-sysmon.md) | Configuración de Sysmon en los equipos Windows |
| [005](docs/adr/005-agentes-y-enrolado.md) | Agentes y enrolado |
| [006](docs/adr/006-dns-y-suricata.md) | Visibilidad de red, DNS de dnsmasq y Suricata en SRV-01 |
| [007](docs/adr/007-clasificacion-riesgo-panel.md) | Clasificación por riesgo y criticidad del activo |
| [008](docs/adr/008-sentinel-en-lugar-de-splunk.md) | Microsoft Sentinel en lugar de Splunk (F11) |
| [009](docs/adr/009-tuning-falsos-positivos-windows.md) | Ajuste de falsos positivos en Windows |
| [010](docs/adr/010-mitre-attack-v19-y-base-de-wazuh.md) | IDs de MITRE ATT&CK v19 frente a la base MITRE de Wazuh 4.14 |
| [011](docs/adr/011-powershell-codificado-nivel-y-falso-positivo.md) | Nivel de la regla de PowerShell codificado y su falso positivo |
| [012](docs/adr/012-canal-microsoft-defender.md) | Recoger el canal de Microsoft Defender en los agentes Windows |
| [013](docs/adr/013-reglas-sigma-equivalentes.md) | Reglas Sigma equivalentes a las reglas Wazuh |
| [014](docs/adr/014-sysmon-registro-pwsh.md) | Registrar PowerShell 7 (pwsh.exe) en Sysmon |

## Limitaciones

- **Indexación con el portátil apagado:** las alertas de los días que el manager ya ha rotado pueden quedarse sin indexar. Se ha observado de las dos formas: un apagado de varios días (25-29 nov) dejó esos días sin indexar, mientras que un hueco de unas 45 h (6-8 dic) se rellenó solo ([evidencia](evidence/f2-hueco-diciembre.md)). Por qué difieren está sin verificar. Tras cada hueco se comparan los recuentos por día y, si falta algo, se recupera con el [playbook de reingesta](docs/playbooks/reingesta-hueco-indexacion.md) ([ADR-001](docs/adr/001-ubicacion-siem.md)).
- **El SIEM vive en el host que vigila:** si SRV-01 se compromete, el atacante puede manipular el manager.
- **Android sin agente:** del móvil solo se ven sus consultas DNS en claro; el DNS cifrado queda fuera ([ADR-006](docs/adr/006-dns-y-suricata.md)).
- **Sin port mirroring:** Suricata solo ve el tráfico que pasa por SRV-01.
- **No es un EDR:** Sysmon con Wazuh y las alertas de Defender dan telemetría y detección en el endpoint, pero no las capacidades de contención de un EDR comercial.

## Cómo se construyó

El proyecto se hizo con Claude Code como asistente de implementación. Por eso los commits llevan el trailer `Co-Authored-By` de Claude. El reparto de trabajo fue este:

- **Javier G.:** decidió la arquitectura y cada ADR; escribió la lógica de las reglas 100930, 100940 y 100960; aprobó la clasificación por riesgo y por criticidad del activo; instaló agentes y ejecutó todos los cambios en el servidor de producción.
- **Claude:** implementó la configuración y los scripts, redactó la documentación y escribió el resto de reglas a petición de Javier G.
- **Controles sobre el trabajo de la IA:** un subagente verificador independiente revisa cada entrega contra su criterio de aceptación antes de cada commit; una regla solo cuenta si tiene evidencia real de disparo; gitleaks se pasa en cada commit; y todo cambio en producción requiere aprobación previa por escrito.

## Estructura

```
configs/      configuración saneada (SIEM-VM, SRV-01, Sysmon, dashboard)
detections/   reglas Wazuh (XML) y Sigma
docs/         ADR, playbooks y preguntas de entrevista
evidence/     alertas saneadas que demuestran cada disparo
scripts/      enrolado de agentes, despliegue de reglas, panel y pruebas
```

## Próximas fases

F7, cola de alertas y casos con DFIR-IRIS · F8, respuesta y notificación · F9, threat intel · F10, Velociraptor (opcional) · F11, Microsoft Sentinel (opcional) · F12, informe de defensa.

Autor: Javier G. · Contacto: jvrgs98@gmail.com
