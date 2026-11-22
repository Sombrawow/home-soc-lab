# Preguntas de entrevista

Cada respuesta se basa en lo implementado y enlaza a la evidencia del repositorio.

## F0 — Inventario y plataforma

### 1. ¿Por qué no instalaste todo el SIEM en el servidor que está encendido 24/7?

Cabía, pero demasiado justo para un host de producción. Medí la RAM y la CPU de SRV-01 durante 12,3 h continuas: en el pico quedaban ~13 GB de RAM libres, y el all-in-one oficial pide 8 GiB, así que quedaban unos 5 GB para el servicio de producción y para un trading cuyo consumo no había medido. En disco, el all-in-one estima 50 GB para 90 días más 11 GB de la base de datos de vulnerabilidades. Eso dejaba el SSD de producción en ~75 % y por encima del 80 % (mi umbral de alerta) en cuanto añadiera Suricata y DNS o en el primer arranque del manager. El indexer, una JVM que es el componente que más escribe, competiría en RAM y E/S con lo que de verdad importa en ese host. Por eso elegí un modelo híbrido: el manager, que detecta y responde, en el servidor 24/7, y el indexer y el dashboard en una VM del portátil. La decisión, los números y las alternativas descartadas están en [ADR-001](adr/001-ubicacion-siem.md).

### 2. ¿Qué pierdes con ese modelo híbrido cuando el portátil está apagado?

Pierdo la búsqueda y el panel, no la detección. El manager sigue aplicando reglas, notificando y ejecutando respuestas. El riesgo está en la indexación: según la documentación, el manager comprime `alerts.json` a diario y Filebeat cierra los archivos borrados. Así que lo que no se envió al indexer antes de esa rotación no se indexa solo, aunque sigue en disco en el manager. Lo declaré como limitación aceptada y lo voy a comprobar en F2 apagando el indexer más de 24 h ([ADR-001](adr/001-ubicacion-siem.md), sección Decisión).

### 3. ¿Cómo dimensionaste los recursos? ¿Con qué datos?

Con dos fuentes. La primera, los requisitos oficiales de Wazuh: mínimo de 2 GB para el manager y de 4 GB para el indexer y para el dashboard; 8 GiB para un all-in-one de hasta 25 agentes; y el disco por agente según las alertas por segundo (APS), que con 1 servidor y 3 estaciones sale en ~8,2 GB para 90 días. La segunda, una medición propia en el servidor de producción: un script de solo lectura ([`scripts/medir-recursos.sh`](../scripts/medir-recursos.sh)) que cada 5 minutos guardaba la RAM disponible, la CPU ociosa (de `vmstat`), el load y el consumo del servicio de producción. Usé el mínimo de RAM libre y el mínimo de CPU ociosa, no la media, porque lo que importa es el peor momento. También declaré las limitaciones de la medición: no llegó a 24 h, no incluye el trading y probablemente no hubo jugadores. Me comprometí a repetirla cuando cambie la carga ([ADR-001](adr/001-ubicacion-siem.md), sección Contexto).

## F1 — SIEM núcleo

### 1. Tienes el manager en un servidor de producción. ¿Cómo evitas que el SIEM afecte al servicio que vigila?

Con tres medidas:
- **Prioridad.** El manager y Filebeat corren con límites de systemd (cgroups v2): `CPUWeight` e `IOWeight` en 50, la mitad del valor por defecto que conserva el servicio de producción. Si compiten por CPU o disco, gana producción.
- **Memoria.** Con `MemoryHigh=2G`, el kernel frena al manager y recupera primero su caché. Con `MemoryMax=3G`, si se pasa, el OOM killer actúa dentro de su propio cgroup y nunca mata al servicio de producción ([configuración](../configs/srv-01/systemd/wazuh-manager.service.d/10-limites-soc.conf)). Tras el arranque, el manager tocó los 2 GB, pero al mirar `memory.stat` solo ~315 MB eran memoria de proceso; el resto era caché de disco, que el freno libera primero.
- **Superficie expuesta.** Solo abrí los puertos imprescindibles y con origen restringido: agentes desde la LAN y desde un único peer de WireGuard, y la API solo desde la VM del dashboard ([reglas](../configs/srv-01/ufw-reglas-wazuh.sh)).

Además, el procedimiento incluía la comprobación del servicio de producción antes y después de instalar, y la repito a las 24 h, con un plan de reversión escrito. La limitación que declaro: si ese servidor se compromete, el atacante puede manipular el SIEM que lo vigila ([ADR-001](adr/001-ubicacion-siem.md), Consecuencias).

### 2. El indexer y el dashboard comparten 6 GB, por debajo de los mínimos oficiales. ¿Cómo lo justificas y qué vigilas?

Medí el portátil durante 2 h 40 min de uso normal y la mediana de RAM libre era de ~6,8 GB, así que 8 GB fijos lo habrían hecho paginar. Elegí 6 GB fijos, sin memoria dinámica, y un heap del indexer de 3 GB, la mitad de la RAM, que es lo que recomienda Wazuh, con `Xms` igual a `Xmx` ([ADR-002](adr/002-recursos-vm-portatil.md), [heap](../configs/siem-vm/wazuh-indexer/jvm-heap.options)). Activé `bootstrap.memory_lock` para que la JVM nunca vaya a swap; necesita `LimitMEMLOCK=infinity` en systemd ([indexer](../configs/siem-vm/wazuh-indexer/opensearch-cambios.yml), [systemd](../configs/siem-vm/systemd/wazuh-indexer.service.d/wazuh-indexer.conf)). Lo validé con la API del indexer: `mlockall: true`, heap máximo de 3 GB y clúster en verde. Con 4 agentes debería bastar, pero lo declaro como limitación. Vigilo errores `OutOfMemory`, los *circuit breakers* y si el portátil pagina con la VM encendida; cualquiera de esas señales reabre el ADR.

### 3. ¿Cómo aseguraste la comunicación entre componentes y las credenciales?

- **TLS en todo el tráfico entre componentes.** Generé una CA propia con la herramienta oficial. Cada nodo lleva un certificado con su IP, y Filebeat verifica la cadena al conectar con el indexer (TLS 1.3). Para instalar el servidor le copié solo su certificado, su clave y el certificado de la CA, nunca la clave privada de la CA.
- **Un error que corregí.** La primera copia de seguridad de la VM, que guardé en el servidor para tenerla fuera de su host, incluía la clave de la CA y una contraseña de la API. Si el servidor se comprometía, el atacante se llevaba también la CA del SIEM. La sustituí por una copia sin secretos. Desde entonces separo dos cosas: la configuración, que puede ir a otro host, y el material criptográfico, que tiene su propia custodia.
- **Credenciales por defecto.** Cambié las de los 7 usuarios internos del indexer y las de los dos usuarios de la API. Comprobé usuario por usuario que la contraseña de fábrica devuelve 401 en los 9. Con las nuevas comprobé que funcionan las que usan los componentes: `admin` (Filebeat y acceso al dashboard), `kibanaserver` (el dashboard arranca y conecta) y `wazuh-wui` (el dashboard llama a la API).
- **Secretos fuera de la pantalla, con un fallo.** Las contraseñas se generaron en cada host y pasaron entre máquinas por SSH, sin mostrarse en pantalla ni quedar en el historial (`read -s`, keystores de Filebeat, del dashboard y del manager). Tres días después, al revisar el archivo de contraseñas del indexer con un filtro de enmascarado que no coincidía con su formato real, las 7 se mostraron en claro en la sesión de trabajo. Lo registré como incidente y hay una rotación pendiente. Lección: un filtro de enmascarado se prueba primero con datos falsos, o se extrae solo el campo necesario sin imprimir nada.
- **Firewall.** Cerré el indexer para que solo acepte conexiones desde el servidor ([firewall de la VM](../configs/siem-vm/ufw-reglas.sh)).

Lo que no he resuelto: el navegador no confía en la CA interna, así que hay que importar `root-ca.pem` o aceptar la excepción.
