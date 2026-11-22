# ADR-005: Agentes y enrolado

- **Estado:** aceptado
- **Fecha:** 2026-11-22
- **Decide:** Javier G. La propuesta es de Claude; Javier G. aceptó los puntos 1 y 4 el 2026-11-22, y después los puntos 3 y 5. El punto 2 lo aprobó y ejecutó él mismo en producción ese día.

## Contexto

F2 pide agentes Wazuh en SRV-01, en los equipos Windows y en LAPTOP, en estado Active según la API, y scripts parametrizados para añadir equipos nuevos. Tras inventariar, PC-01 resultó ser el mismo equipo que LAPTOP, así que los equipos son LAPTOP, PC-02 y SRV-01.

Datos de partida:

- **El manager ya está en SRV-01** ([ADR-001](001-ubicacion-siem.md)) y se monitoriza a sí mismo como agente **000**: la API lo muestra `active` desde la instalación. Según el equipo de Wazuh, *"By default, the Wazuh server monitors itself… a built-in agent with ID: 000"* (groups.google.com/g/wazuh, hilo oN5TOuxy82M, e issue wazuh/wazuh#18455). Es una fuente secundaria: no está en una página de la documentación oficial (sin verificar en ella).
- **Enrolado:** el servicio authd (TCP 1515) venía con `<use_password>no</use_password>`, y UFW abre 1515 a la LAN. Así, cualquier equipo de la LAN podía registrar un agente y meter eventos falsos en el SIEM. La documentación ofrece autenticación por contraseña con `authd.pass` (https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/security-options/using-password-authentication.html).
- **Nombre del agente:** por defecto es el hostname (*"By default, it will be the computer name"*, páginas de variables de despliegue de Windows y Linux). El hostname real aparece en todas las alertas y capturas, y CLAUDE.md exige sanearlo.
- **Regla 3 de CLAUDE.md:** Javier G. instala al menos un agente Windows (hecho: LAPTOP) y uno Linux. El único Linux del inventario es SRV-01, que ya es el manager.

## Decisiones

1. **SRV-01 no lleva un agente aparte; lo cubre el agente 000 del manager.**
   - Alternativa descartada: instalar `wazuh-agent` en el mismo host. Los dos paquetes se instalan en `/var/ossec` y la documentación consultada no contempla ese despliegue (sin verificar en la documentación si los paquetes son incompatibles). Además, sería un cambio más en producción sin ninguna ganancia de visibilidad.
   - `scripts/enroll-linux.sh` se niega a instalarse si detecta `wazuh-manager`.
2. **Enrolado con contraseña** (`use_password yes` y `authd.pass` 640 root:wazuh, aleatoria y generada en SRV-01). Aplicado el 2026-11-22 bajo §Producción, con aprobación, reversión y comprobación antes y después (registro privado).
   - La contraseña **nunca va en la línea de comandos** ni en las variables de despliegue. Los scripts la piden de forma interactiva, sin mostrarla, la escriben en `authd.pass` con permisos restringidos y la borran después del enrolado.
   - Alternativa no adoptada por ahora: verificar el agente con certificados (`WAZUH_REGISTRATION_CERTIFICATE`/`KEY`). Exigiría emitir un certificado por equipo con la CA interna; queda como mejora para un entorno mayor.
3. **El nombre del agente es el alias del inventario** (`LAPTOP`, `PC-02`…), no el hostname. Los dos scripts lo exigen como parámetro y validan su formato.
4. **Agente Linux de práctica en SIEM-VM** (instalado por Javier G. con `scripts/enroll-linux.sh`), para cumplir la regla 3 y probar el script de Linux.
   - Coste: la VM vigila el host que aloja el indexer y el dashboard, con unos 35 MB de RAM de media según la documentación del agente. La VM tenía 1389 MB disponibles antes de instalar y 1232 MB después; la diferencia incluye la variación de la caché y no se ha medido el agente por separado.
   - Alternativa: una VM Linux desechable aparte. Costaría más RAM en un portátil que ya va justo ([ADR-002](002-recursos-vm-portatil.md)).
5. **Versión fijada (4.14.10-1)**, igual que el manager. En Linux, el repositorio se desactiva y el paquete se retiene (`hold`) después de instalar, como recomienda la documentación, para evitar actualizaciones que dejen el agente por delante del manager.

## Consecuencias

- Un intento de enrolado con contraseña incorrecta lo rechaza el manager, y el agente lo registra como `ERROR: Invalid password. Unable to add agent (from manager)` (visto en LAPTOP el 2026-11-22). En el manager queda `wazuh-authd: ERROR: Invalid password provided by <IP>. Closing connection.` (visto el 2026-11-22 durante los primeros intentos de SIEM-VM). Es una fuente candidata para F6: indica un agente no autorizado.
- Cambiar la contraseña obliga a actualizarla en el gestor de Javier G. Previsiblemente no afecta a los agentes ya enrolados, que usan su `client.keys` (sin verificar).
- PC-02 queda pendiente, a la espera de que Javier G. pueda acceder al equipo.
- Si SRV-01 se compromete, el agente 000 y el manager caen juntos: es la limitación que ya declara ADR-001.
