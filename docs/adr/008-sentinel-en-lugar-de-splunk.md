# ADR-008: Microsoft Sentinel en lugar de Splunk (F11)

- **Estado:** aceptado
- **Fecha:** 2026-12-02
- **Decide:** Javier G. (2026-12-02). Javier G. pidió añadir Sentinel porque, según su criterio, es lo que usan la mayoría de empresas. Claude propuso cómo encajarlo y Javier G. eligió esa opción.

## Contexto

El plan original tenía una fase opcional F11 con Splunk Free, para practicar un segundo SIEM y un segundo lenguaje de consulta (SPL). Javier G. pide incorporar Microsoft Sentinel.

Datos consultados el 2026-12-02:

- **Coste.** Sentinel es un servicio de Azure. Al activarlo sobre un espacio de trabajo de Log Analytics, los primeros 10 GB/día del plan Analytics son gratis durante 31 días. Durante esa prueba no se cobran la ingesta en Log Analytics ni el análisis de Sentinel hasta ese límite ([billing](https://learn.microsoft.com/en-us/azure/sentinel/billing)). Después se paga por GB ingerido; el precio en la región elegida está sin verificar.
- **Portal.** La gestión de Sentinel en el portal de Azure se retira el 31-mar-2027. Después solo se gestionará desde el portal de Microsoft Defender ([anuncio oficial](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/update-new-timeline-for-transitioning-sentinel-experience-to-defender-portal/4490464), actualizado el 30-ene-2026).
- **Mercado.** No se ha medido cuántas ofertas de SOC L1 en España piden Sentinel frente a Splunk u otros SIEM. La afirmación "lo usan la mayoría de empresas" es de Javier G. y está sin verificar.
- **Recursos.** Sentinel no consume RAM del laboratorio salvo el agente de recogida en LAPTOP. Splunk Free tendría que correr en LAPTOP o en la VM, que ya van justas ([ADR-002](002-recursos-vm-portatil.md)).

## Opciones

1. **Sustituir Wazuh por Sentinel.** Descartada: tira el trabajo de F1–F4, que ya tiene PASS. Además, pasado el mes de prueba habría que pagar cada día o el SIEM se quedaría sin datos, y los logs de casa saldrían a la nube.
2. **Sentinel y Splunk, los dos.** Descartada: duplica el trabajo de traducción de reglas y Splunk compite por la RAM de LAPTOP.
3. **Sentinel ya, antes de F5/F6.** Descartada: habría pocas reglas validadas que traducir a KQL y se gastarían días de la prueba gratuita sin contenido.
4. **Sentinel sustituye a Splunk en F11, después de F6.** Elegida.

## Decisión

F11 pasa a ser Microsoft Sentinel, como complemento de Wazuh (que sigue siendo el SIEM principal). Condiciones, recogidas en CLAUDE.md:

- Empieza después de F6. La prueba de 31 días se activa solo cuando haya reglas validadas que traducir a KQL.
- Fuentes: solo LAPTOP (eventos de seguridad de Windows y Sysmon). SRV-01 queda fuera por §Producción.
  - La vía de recogida en un equipo que no está en Azure está sin verificar. Lectura previa: Azure Monitor Agent con Azure Arc. Se confirma en la documentación antes de instalar nada, y la instalación pasa por la puerta de recursos.
- Antes de ingerir datos: tope diario de ingesta en el espacio de trabajo y alerta de presupuesto en Azure. Al acabar la prueba, el espacio de trabajo se desactiva o se borra, salvo que Javier G. decida pagar.
- Entregables: 5 reglas analíticas en KQL equivalentes a reglas de F6, cada una con evidencia saneada de disparo; un incidente gestionado de principio a fin en el portal de Defender; consultas en `detections/sentinel/`.

## Consecuencias

- El proyecto practica dos lenguajes de detección: las reglas XML de Wazuh y KQL. Cada regla se escribe dos veces, y la versión KQL solo cuenta con evidencia de disparo.
- La telemetría de LAPTOP sale a Azure durante la prueba. Se sanea igual que el resto antes de llevar evidencias al repositorio.
- La cobertura en Sentinel es menor que en Wazuh: solo LAPTOP y solo durante la prueba. El informe lo declara así y no lo presenta como un segundo SIEM en producción.
- Splunk queda fuera del alcance. Si una nueva medición de recursos lo permitiera, se replantearía en otro ADR.
