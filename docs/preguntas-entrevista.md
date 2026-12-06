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

## F2 — Agentes

### 1. ¿Cómo evitas que cualquiera de la red registre un agente falso y meta eventos en tu SIEM?

El servicio de enrolado del manager (authd, TCP 1515) venía sin contraseña, y el puerto está abierto a la LAN. Cualquier equipo podía darse de alta como agente y llenar el SIEM de eventos falsos, o suplantar a un equipo real. Activé el enrolado con contraseña: aleatoria, generada en el propio servidor y en un archivo legible solo por root y el grupo de Wazuh. Mis scripts la piden de forma interactiva, nunca en la línea de comandos (quedaría en el historial y en la lista de procesos), y borran su copia en el agente al terminar ([ADR-005](adr/005-agentes-y-enrolado.md), decisión 2; [`scripts/enroll-linux.sh`](../scripts/enroll-linux.sh), [`scripts/enroll-windows.ps1`](../scripts/enroll-windows.ps1)). Un intento con la contraseña equivocada deja en el log del manager "Invalid password provided by <IP>", que servirá de fuente para una regla de detección. Para un entorno mayor, el siguiente paso sería verificar cada agente con un certificado de la CA interna.

### 2. ¿Por qué elegiste sysmon-modular como configuración de Sysmon?

Comparé las dos configuraciones de comunidad más usadas. La de SwiftOnSecurity no se actualiza desde 2021 y no mapea a MITRE ATT&CK. Su propio autor remite a sysmon-modular como una versión más completa. sysmon-modular está mantenida, tiene licencia MIT (se puede versionar en el repositorio) y etiqueta cada evento con la técnica ATT&CK. Usé el perfil *balanced*, el punto de partida que recomienda su autor, porque los perfiles más verbosos no caben en los recursos que medí ([ADR-004](adr/004-configuracion-sysmon.md)). Un matiz importante: que un evento lleve la etiqueta de una técnica significa que tengo telemetría útil, no que la técnica esté detectada. La detección depende de las reglas. La prueba de que funciona: un EventID 1 (creación de proceso) de LAPTOP visible en el SIEM ([evidencia](../evidence/f2-sysmon-eid1-laptop.json)).

### 3. Tu indexer estuvo apagado cinco días. ¿Qué perdiste y cómo lo recuperaste?

La VM del indexer se cayó de golpe durante varios días. El manager siguió detectando todo el tiempo, pero al volver solo se indexó el día en curso: del 25 al 29 de noviembre no había ningún índice. Filebeat reenvía el `alerts.json` activo, pero los días que el manager ya ha rotado y comprimido no los vuelve a leer. Eso confirmó con datos lo que había previsto en el diseño: el modelo híbrido aguanta menos de un día de apagado sin perder indexación ([ADR-001](adr/001-ubicacion-siem.md)). Lo recuperé con el procedimiento oficial de Wazuh: extraje el rango de los archivos comprimidos y se lo pasé a Filebeat como ruta temporal. Antes comprobé que el día anterior al hueco estaba completo, para no duplicar nada, y después que cada día tenía en el indexer exactamente las mismas alertas que en el archivo: 32 583 en total ([evidencia](../evidence/f2-reingesta-hueco.md)). Lo dejé escrito como playbook ([reingesta](playbooks/reingesta-hueco-indexacion.md)), con un límite claro: pasados 30 días de retención en el manager, el hueco ya no se puede recuperar.

## F3 — Red y DNS

### 1. No tienes port mirroring. ¿Qué ve realmente tu IDS?

Suricata corre en el servidor, sobre la interfaz de la LAN y sobre la del túnel WireGuard. Ve el tráfico que entra o sale del servidor, todo lo que pasa por el túnel y el broadcast de la LAN. No ve el tráfico entre los demás equipos y el router, porque ese tráfico nunca pasa por el servidor. De toda la LAN solo veo el DNS, porque el servidor es el DNS de la casa, y ni siquiera todo: los clientes con DNS cifrado se lo saltan (ver F4). Lo declaro como limitación ([ADR-006](adr/006-dns-y-suricata.md), Contexto y Consecuencias). En una empresa pondría el sensor en un puerto SPAN o en un TAP del enlace troncal. Elegí Suricata 8 del PPA oficial y no la 7 de Ubuntu, porque la versión de la distribución tenía CVE sin evaluar y un IDS analiza justo el tráfico menos confiable. Limité el PPA con apt pinning para que no pudiera actualizar otros paquetes de producción.

### 2. ¿Cómo hiciste el tuning de Suricata sin perder capacidad de detección?

Con datos, no a ojo. Conté las alertas por firma y, para cada una, de qué IP salían y hacia dónde iban. Dos firmas eran casi todo el ruido: 788 alertas de TCP Fast Open, todas desde Quad9 (el resolvedor cifrado que usa el servidor), y 27 de DNS dinámico, todas del cliente de No-IP del propio servidor. No las desactivé. Las suprimí solo para ese origen ([`threshold.config`](../configs/srv-01/suricata/threshold.config)). La misma firma de DNS dinámico desde otro equipo sí me interesa, porque el DNS dinámico es infraestructura habitual de C2, y datos TFO desde otra IP pueden indicar un intento de evasión. Después comprobé que en dos horas no volvieron a aparecer y que Suricata seguía alertando con otras firmas ([ADR-006](adr/006-dns-y-suricata.md), decisión 6). Desactivar del todo lo reservo para firmas sin valor en mi red, como la de Ethertype desconocido (capa 2, sin IP), que era el 95 % de las alertas en los primeros minutos con Suricata en marcha.

### 3. Tu DNS hace unas 13 700 consultas al día. ¿Las mandas todas al SIEM?

No. Wazuh no trae decodificador para dnsmasq, así que lo escribí yo. Como el predecodificador de syslog interpretaba `dnsmasq[PID]:` como si fuera el hostname, tuve que anclarlo con un patrón PCRE2 sobre el mensaje. Mi primer intento no coincidía, y lo vi en `wazuh-logtest` antes de desplegar ([decodificador](../detections/wazuh/dnsmasq_decoders.xml)). La actividad normal la clasifico a nivel 0: el manager la procesa y la puede usar para correlacionar, pero no la indexa. Solo alertan los casos de interés: por ahora, el dominio de prueba; más adelante, los dominios de las listas de threat intel y los picos de NXDOMAIN ([reglas](../detections/wazuh/dns_rules.xml)). Indexar todo sería volumen sin valor de detección en un indexer con disco limitado. También tuve que cambiar la prueba de validación: el dominio de prueba clásico de IDS estaba aparcado y ya no devolvía el contenido que dispara la firma. Lo sustituí por un datagrama UDP propio que dispara la firma 2100498 ([evidencia](../evidence/f3-suricata-2100498.json)).

## F4 — Android

### 1. ¿Qué visibilidad tienes de un móvil que no admite agente?

Solo la de red: sus consultas DNS cuando usa el DNS de la casa y, si sale por el túnel WireGuard, lo que Suricata ve en esa interfaz. No veo procesos, apps ni archivos. Lo validé con una consulta a un dominio de prueba desde el navegador del móvil, que apareció en el SIEM ([evidencia](../evidence/f4-dns-movil.json)), y lo declaro como limitación ([ADR-006](adr/006-dns-y-suricata.md), decisión 7).

### 2. Tu primera prueba con el móvil falló. ¿Por qué y qué hiciste?

Con el "DNS privado" de Android en automático, la consulta de prueba no llegó a mi DNS: cero alertas. El router reparte por DHCP, además del mío, un DNS secundario público. Lo más probable, aunque no lo capturé, es que Android cifrara la consulta (DNS sobre TLS) y la enviara a ese servidor. Desactivando el DNS privado de Android y el DNS seguro de Chrome, sí llegó. Es decir, el DNS cifrado del cliente deja ciego a un SIEM que depende del DNS. Valoré quitar el DNS secundario del router (si el servidor cae, toda la casa se queda sin DNS) y configurar cada móvil, incluida la app Rethink, que por defecto manda todo el DNS por DoH a sus propios servidores. Lo descarté porque depende de cada dispositivo y no se puede imponer sin gestión de dispositivos. Lo acepté como limitación declarada ([ADR-006](adr/006-dns-y-suricata.md), decisión 7). La lección para el análisis: un cero en una prueba no demuestra que no haya actividad, puede demostrar que no tienes visibilidad.

### 3. ¿Cómo lo resolverías en una empresa?

Con control, no con la buena voluntad de cada usuario: un MDM que fije el DNS de los dispositivos corporativos, bloqueo del DoT en el perímetro (TCP 853, el puerto que fija la [RFC 7858](https://www.rfc-editor.org/rfc/rfc7858)) y bloqueo de los resolvedores DoH públicos conocidos. Así el DNS corporativo es la única salida, y sus logs vuelven a ser una fuente fiable. En mi laboratorio no aplico nada de eso porque no gestiono los móviles de otras personas ni configuro el router, y por eso lo declaro como limitación en lugar de afirmar una visibilidad que no tengo ([ADR-006](adr/006-dns-y-suricata.md), Consecuencias).

## F5 — Panel de alertas por riesgo

### 1. ¿Cómo priorizas las alertas en tu panel?

Con dos ejes. El primero es el riesgo de la alerta, a partir del nivel que Wazuh asigna a cada regla (`rule.level`): Baja 3–6, Media 7–10, Alta 11–13 y Crítica 14–15. El segundo es la criticidad del equipo afectado: alta, media o baja, según lo que aloja ([ADR-007](adr/007-clasificacion-riesgo-panel.md)). La matriz que cruza los dos me dice dónde mirar primero. Una alerta Media en el servidor de producción puede ir antes que una Alta en un PC de juego, porque el nivel lo puso el autor de la regla sin conocer mi entorno. Para validar el panel generé una alerta de prueba de cada nivel y comprobé que cada una caía en su categoría ([evidencia](../evidence/f5-alertas-prueba-clasificacion.json), [captura](../evidence/f5-panel-riesgo.png)).

### 2. ¿De dónde sale la criticidad del activo y qué debilidad tiene?

De una etiqueta de agente (`criticidad`) que Wazuh añade a cada alerta como `agent.labels.criticidad`. La gestiono de forma centralizada en `agent.conf` del manager, con un bloque por equipo, y para el propio manager en su `ossec.conf` ([script de despliegue](../scripts/f5-srv01-desplegar.sh)). La documentación solo habla de etiquetas en agentes, así que comprobé en el indexer que el manager también la recibía. La debilidad es que la etiqueta la pone el propio equipo: quien lo controle podría cambiarla, aunque la configuración central prevalece sobre la local. En una empresa, la criticidad vendría de un inventario de activos (CMDB) y se cruzaría en el SIEM, no en el origen ([ADR-007](adr/007-clasificacion-riesgo-panel.md), Consecuencias).

### 3. ¿Por qué tu panel está versionado como código y no hecho solo a mano en la interfaz?

Porque así se puede reconstruir y revisar. El panel sale de un generador en Python ([generar-panel-riesgo.py](../scripts/generar-panel-riesgo.py)) que produce el ndjson de objetos guardados ([panel-riesgo.ndjson](../configs/dashboards/panel-riesgo.ndjson)). Los tramos de riesgo están definidos una sola vez, así que cambiar la clasificación es cambiar una lista y regenerar. El ndjson no incluye el patrón de índice de Wazuh, solo lo referencia, para que importarlo no sobrescriba el original. Lo validé importándolo en el dashboard: se crearon los 6 objetos y cargaron los 5 paneles.

## F6 — Detección como código

### 1. Escribiste una regla correcta y no saltaba. ¿Por qué?

Por el orden de evaluación de Wazuh. analysisd prueba las hijas de una regla y baja por la primera que coincide. Mis reglas se cargan después de las oficiales, así que, si una oficial de nivel bajo se queda el evento, la mía no llega a evaluarse. Le pasó a la 100951 (la escribió Claude, que trabaja conmigo en el proyecto): colgaba de las reglas genéricas del canal System (61100) y el EventID 104 bajaba por la oficial 63104. La segunda versión cuelga de la 63104 ([t1685_registro_borrado_evento104.xml](../detections/wazuh/t1685_registro_borrado_evento104.xml)). Desde entonces, antes de desplegar simulamos en Python el árbol de reglas oficiales de Sysmon con casos positivos y negativos ([simular-arbol-sysmon.py](../scripts/pruebas/simular-arbol-sysmon.py)). Es una aproximación: solo evalúa los `<field>`, así que la prueba real en el equipo sigue siendo la que vale. Así la simulación mostró, antes de tocar el servidor, que con un `wscript` como padre la oficial 92000 se habría quedado la descarga con `certutil` ([t1105_certutil_descarga.xml](../detections/wazuh/t1105_certutil_descarga.xml)). También aprendimos a mirar el dato real: en el indexer, las rutas de Windows llevan la barra invertida duplicada, y una exclusión escrita con una sola barra no habría funcionado ([t1087_t1033_descubrimiento_cuentas.xml](../detections/wazuh/t1087_t1033_descubrimiento_cuentas.xml)).

### 2. Tu regla de descarga con certutil nunca saltó en la prueba. ¿Qué pasó?

Microsoft Defender bloqueó las tres descargas de Atomic Red Team (`Trojan:Win32/Ceprolad`) antes de que existiera el proceso. Sin proceso, Sysmon no genera el EventID 1 y la regla no tiene nada que evaluar. La prevención funcionó, pero el SIEM no vio ni el intento ni el bloqueo, porque el agente no recogía el canal de Defender. Decidimos no desactivar Defender para la prueba: recogimos su canal ([ADR-012](adr/012-canal-microsoft-defender.md)) y escribimos una regla que etiqueta esos bloqueos como T1105 ([t1105_defender_bloqueo_certutil.xml](../detections/wazuh/t1105_defender_bloqueo_certutil.xml), [evidencia](../evidence/f6-t1105-defender-certutil.json)). La regla de Sysmon sigue desplegada para equipos sin Defender, pero no la cuento porque no tiene evidencia de disparo. Para el analista, un intento bloqueado sigue siendo un indicio de que alguien ya está dentro.

### 3. ¿Cómo quitas falsos positivos sin abrir puntos ciegos?

Excluyo por el contexto más difícil de falsificar y, si no lo hay, bajo el nivel en vez de excluir. El agente de Wazuh lanza `net user` unas cuatro veces al día y se excluyó por el proceso padre. Pero la revisión independiente encontró que la expresión solo mira el final de la ruta (`…\ossec-agent\wazuh-agent.exe`): un atacante sin privilegios podría crear ese ejecutable en una carpeta escribible y lanzar `net user` sin esa alerta. Decidí corregirlo: la v2 ancla la ruta completa en `C:\Program Files (x86)\`, que solo puede escribir un administrador, y la prueba con un `wazuh-agent.exe` falso en `C:\Users\Public\` ya genera la alerta ([t1087_t1033_descubrimiento_cuentas.xml](../detections/wazuh/t1087_t1033_descubrimiento_cuentas.xml), [evidencia, clave `version_2_anclada`](../evidence/f6-t1087-t1033-descubrimiento.json)). La regla hermana de `net1.exe` tiene el mismo patrón de exclusión sin anclar, y está declarado en su cabecera. La lección es que una exclusión es tan fuerte como su expresión regular. En cambio, la herramienta de PowerShell de Claude Code usa `-EncodedCommand`, lo mismo que un atacante. Excluirla por nombre de proceso habría dado a un atacante una forma de no generar alertas, así que la regla quedó sin excepción y con riesgo Media: entra en la cola de triaje y no notifica ([ADR-011](adr/011-powershell-codificado-nivel-y-falso-positivo.md), [ADR-009](adr/009-tuning-falsos-positivos-windows.md)).
