# ADR-006: Visibilidad de red, DNS de dnsmasq y Suricata en SRV-01

- **Estado:** aceptado
- **Fecha:** 2026-11-22
- **Decide:** Javier G. Las propuestas son de Claude.

## Contexto

F3 pide ingerir los logs del DNS de SRV-01 con su decodificador y poner Suricata en SRV-01 sobre la interfaz LAN y sobre wg0. No hay port mirroring en el router ([ADR-001](001-ubicacion-siem.md)), así que Suricata en SRV-01 solo ve el tráfico que entra o sale de SRV-01 (también el que pasa por el túnel WireGuard que termina en él) y el broadcast de la LAN.

Datos (2026-11-22):

- El DNS de la LAN es dnsmasq en SRV-01: el router lo reparte por DHCP como DNS primario. Ya tiene `log-queries` y `log-facility=/var/log/dnsmasq.log`, con logrotate diario y 14 días. Se miden **~570 consultas por hora (~13 700 al día)**. Las líneas no llevan hostname (`Nov 22 14:47:21 dnsmasq[PID]: query[A] … from <IP>`). Referencia de las opciones: https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html.
- Wazuh 4.14.10 no incluye decodificador de dnsmasq: un `grep` en `/var/ossec/ruleset` no lo encuentra.
- Suricata:
  - Ubuntu 24.04 ofrece la 7.0.3 (universe). Su rastreador de seguridad muestra ≥ 10 CVE de 2026 en estado *Needs evaluation* para noble (https://ubuntu.com/security/cves?package=suricata).
  - El PPA oficial de OISF publica la **8.0.8** para noble, del 2026-10-30. Lo dice la API de Launchpad; la clave de firma del PPA es `121504ADE276E141AD704A75AC10378CF205C960`. La documentación de Suricata (https://docs.suricata.io/en/latest/install/ubuntu.html) y la de Wazuh (https://documentation.wazuh.com/current/proof-of-concept-guide/integrate-network-ids-suricata.html) recomiendan el PPA.
- Consentimiento (regla 6 de CLAUDE.md): el DNS y la LAN los usan personas distintas de Javier G., y por wg0 entran amigos que solo juegan en el servidor de Valheim.

## Decisiones

1. **Se registran todas las consultas DNS de la LAN.** Javier G. declara que todos los usuarios de la LAN han dado su consentimiento y que quien se conecte en el futuro está informado y lo acepta.
   - Alternativas descartadas: filtrar en Wazuh por IP de cliente, que deja igualmente las consultas de terceros en el syslog de SRV-01; y registrar solo los fallos (`log-queries=only_failed`), con menos visibilidad.
2. **Decodificador y reglas propios** (`detections/wazuh/dnsmasq_decoders.xml` y `dns_rules.xml`, IDs 100200–100219):
   - El predecodificador toma `dnsmasq[PID]:` como hostname, así que el decodificador se ancla con un `prematch` PCRE2 sobre el mensaje, no en `program_name`. El primer intento, con OS_Regex, no coincidió en `wazuh-logtest`.
   - La actividad normal va a **nivel 0**: se procesa y se puede usar en correlación, pero no genera alerta, para no indexar ~13 700 eventos al día.
   - Alertan solo los casos de interés: el dominio de prueba `soc-test-*.example` (nivel 3, validación de F3 y F4) y, más adelante, los dominios de las listas de threat intel (F9) y la frecuencia de NXDOMAIN (F6).
   - Alternativa descartada: activar `logall` (archivos de eventos) para tenerlo todo en el indexer. Es volumen sin valor de detección, en un indexer de 63G.
3. **Suricata en eno1 y en todo wg0, incluidos los peers de amigos** (198.51.100.128/25). Javier G. confirma que esos usuarios están informados y lo consienten (2026-11-22).
   - Alternativa descartada: excluirlos con un filtro BPF (`not net 198.51.100.128/25`), que fue la propuesta inicial de Claude, para no inspeccionar a terceros y reducir carga. Llegó a desplegarse y se retiró ese mismo día por decisión de Javier G. Así el IDS también ve los peers con menos confianza, que es donde un acceso indebido sería más probable.
   - Coste: Suricata inspecciona el tráfico de Valheim de esos peers. El consumo de CPU y RAM se mide después del cambio.
4. **Suricata 8.0.8 desde el PPA oficial de OISF**, no la 7.0.3 de Ubuntu. Lo decide Javier G.: Suricata analiza tráfico no confiable, así que un parser con CVE sin parchear es justo lo que no conviene.
   - El PPA se limita con **apt pinning** (`/etc/apt/preferences.d/oisf-suricata-stable.pref`): `suricata libhtp2` a 600 y todo lo demás del PPA a −1. Según el manual, la entrada específica gana a la genérica y una prioridad negativa impide instalar (https://manpages.ubuntu.com/manpages/noble/man5/apt_preferences.5.html). Así un `apt upgrade` no puede sustituir otros paquetes de producción con versiones del PPA. La simulación de instalación lo confirmó: solo `suricata` venía del PPA, y las dependencias, de Ubuntu.
   - Modo **IDS** (solo detecta, no bloquea; CLAUDE.md prohíbe bloquear en SRV-01). Reglas ET Open con `suricata-update`, que viene con Suricata desde la 4.1 y escribe en `/var/lib/suricata/rules/suricata.rules` (https://docs.suricata.io/en/suricata-8.0.8/rule-management/suricata-update.html).
   - Servicio con límites de cgroups y una prioridad inferior a la de producción, como el manager (§Producción de CLAUDE.md).
5. **El `suricata.yaml` de serie no se modifica.** Los ajustes van en `/etc/suricata/soc-lab.yaml` (con `--include`) y en `--set` desde un drop-in de systemd (`configs/srv-01/`). Comprobado con `--dump-config`: el include sustituye la clave de primer nivel entera. Por eso solo lleva `af-packet`, y HOME_NET va con `--set`, porque con un `vars:` en el include se perdían EXTERNAL_NET y los demás grupos.
6. **Tuning documentado** (`configs/srv-01/suricata/disable.conf` y `threshold.config`): se desactiva 2200121 (Ethertype unknown: 233 de 245 alertas, ~95 %, en los ~3 primeros minutos con salida; capa 2 sin IP) y se suprime 2048911 (DoH/DoT a Quad9) solo para el upstream stubby de SRV-01. Cada entrada lleva su medición y su motivo. El resto se decide con 24 h de datos.

## Consecuencias

- **La prueba de CLAUDE.md (`curl http://testmynids.org/uid/index.html`) ya no funciona:** el dominio está aparcado y no devuelve el contenido de prueba (2026-11-22). Se sustituye por un datagrama UDP con `uid=0(root) gid=0(root) groups=0(root)` hacia el puerto *discard* (9) de otro equipo de la LAN. Dispara la firma 2100498, que es `alert ip any any -> any any`, y no depende de terceros (`evidence/f3-suricata-2100498.json`).
- Lección: `suricata -T` ejecutado como root creó `eve.json`, `fast.log` y `stats.log` a nombre de root. El servicio, que baja a `suricata`, no pudo abrirlos (`logopenfile: Permission denied`) y estuvo detectando sin escribir hasta corregir los permisos y reiniciar. Las pruebas de configuración se hacen con `-l` a un directorio temporal.

- La visibilidad de red se limita al tráfico de SRV-01 y al de wg0 (todos los peers). El de LAPTOP, PC-02 y AND-01 por la LAN no pasa por SRV-01, salvo el DNS. Es una limitación que se declara en el informe.
- **Visibilidad DNS de móviles (F4, 2026-11-22):** el router reparte por DHCP un DNS secundario público (AdGuard) además de dnsmasq. Con el "DNS privado" de Android en *Automático*, el móvil cifró su DNS (DoT) y la consulta de prueba **no llegó a dnsmasq** (0 alertas 100202). Con DNS privado y "DNS seguro" de Chrome desactivados, sí llegó (`evidence/f4-dns-movil.json`). Otras consultas del móvil sí pasaban por dnsmasq. Ese tráfico va directo al router, así que Suricata tampoco lo ve. **Decisión de Javier G. (2026-11-22): se acepta como limitación declarada.** Alternativas descartadas: quitar el DNS secundario del DHCP del router (toda la LAN se queda sin DNS si SRV-01 cae) y desactivar el DNS privado por dispositivo. En una empresa: forzar el DNS corporativo y bloquear DoT (853) y los resolvedores DoH conocidos en el perímetro.
- dnsmasq conserva 14 días de log en SRV-01. Las alertas siguen la retención de [ADR-003](003-retencion-y-alerta-disco.md).
- El PPA no entra en las actualizaciones de seguridad automáticas de Ubuntu (sin verificar la configuración de unattended-upgrades en SRV-01). Hay que revisar a mano las versiones nuevas de Suricata.
- Suricata añade consumo de CPU y RAM en producción: se mide antes y después y se limita con cgroups.
