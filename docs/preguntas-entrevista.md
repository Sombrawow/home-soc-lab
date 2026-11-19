# Preguntas de entrevista

Cada respuesta se basa en lo implementado y enlaza a la evidencia del repositorio.

## F0 — Inventario y plataforma

### 1. ¿Por qué no instalaste todo el SIEM en el servidor que está encendido 24/7?

Cabía, pero demasiado justo para un host de producción. Medí la RAM y la CPU de SRV-01 durante 12,3 h continuas: en el pico quedaban ~13 GB de RAM libres, y el all-in-one oficial pide 8 GiB, así que quedaban unos 5 GB para el servicio de producción y para un trading cuyo consumo no había medido. En disco, el all-in-one estima 50 GB para 90 días más 11 GB de la base de datos de vulnerabilidades. Eso dejaba el SSD de producción en ~75 % y por encima del 80 % (mi umbral de alerta) en cuanto añadiera Suricata y DNS o en el primer arranque del manager. El indexer, una JVM que es el componente que más escribe, competiría en RAM y E/S con lo que de verdad importa en ese host. Por eso elegí un modelo híbrido: el manager, que detecta y responde, en el servidor 24/7, y el indexer y el dashboard en una VM del portátil. La decisión, los números y las alternativas descartadas están en [ADR-001](adr/001-ubicacion-siem.md).

### 2. ¿Qué pierdes con ese modelo híbrido cuando el portátil está apagado?

Pierdo la búsqueda y el panel, no la detección. El manager sigue aplicando reglas, notificando y ejecutando respuestas. El riesgo está en la indexación: según la documentación, el manager comprime `alerts.json` a diario y Filebeat cierra los archivos borrados. Así que lo que no se envió al indexer antes de esa rotación no se indexa solo, aunque sigue en disco en el manager. Lo declaré como limitación aceptada y lo voy a comprobar en F1 apagando el indexer más de 24 h ([ADR-001](adr/001-ubicacion-siem.md), sección Decisión).

### 3. ¿Cómo dimensionaste los recursos? ¿Con qué datos?

Con dos fuentes. La primera, los requisitos oficiales de Wazuh: mínimo de 2 GB para el manager y de 4 GB para el indexer y para el dashboard; 8 GiB para un all-in-one de hasta 25 agentes; y el disco por agente según las alertas por segundo (APS), que con 1 servidor y 3 estaciones sale en ~8,2 GB para 90 días. La segunda, una medición propia en el servidor de producción: un script de solo lectura ([`scripts/medir-recursos.sh`](../scripts/medir-recursos.sh)) que cada 5 minutos guardaba la RAM disponible, la CPU ociosa (de `vmstat`), el load y el consumo del servicio de producción. Usé el mínimo de RAM libre y el mínimo de CPU ociosa, no la media, porque lo que importa es el peor momento. También declaré las limitaciones de la medición: no llegó a 24 h, no incluye el trading y probablemente no hubo jugadores. Me comprometí a repetirla cuando cambie la carga ([ADR-001](adr/001-ubicacion-siem.md), sección Contexto).
