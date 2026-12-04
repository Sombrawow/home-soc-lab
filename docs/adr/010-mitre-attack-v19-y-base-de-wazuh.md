# ADR-010: IDs de MITRE ATT&CK v19 frente a la base MITRE de Wazuh 4.14

- **Estado:** aceptado por Javier G. el 2026-12-04 ("poner T1070.001 en el <mitre>").
- **Fecha:** 2026-12-04
- **Decide:** Javier G. La investigación y la recomendación son de Claude.

## Contexto

Al preparar la regla de borrado de registros de eventos de Windows (F6), la técnica elegida, T1070.001 "Indicator Removal: Clear Windows Event Logs", resultó haber cambiado de ID:

- En ATT&CK v19, `attack.mitre.org/techniques/T1070/001/` redirige a [T1685.005 "Clear Windows Event Logs"](https://attack.mitre.org/techniques/T1685/005/). Es una sub-técnica de T1685 "Disable or Modify Tools" dentro de la táctica nueva **TA0112 Defense Impairment** ([tácticas de Enterprise](https://attack.mitre.org/tactics/enterprise/)). La página indica "Created: 14 April 2026".
- Atomic Red Team migró sus pruebas al ID nuevo en el commit `113f30c97c` "Attack v19 migration" (2026-05-02). La prueba "Clear Logs" (GUID e6abb60e-26b8-41da-8aae-0c35174b0967) figura ahora como T1685.005 en su [índice](https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/Indexes/index.yaml).
- La configuración de Sysmon del proyecto ([ADR-004](004-configuracion-sysmon.md), sysmon-modular) ya etiqueta `wevtutil cl` y `Clear-EventLog` como `technique_id=T1685.005` ([`sysmonconfig-15.21.xml`](../../configs/windows/sysmon/sysmonconfig-15.21.xml)).
- La base MITRE de Wazuh 4.14.10 ([`ruleset/mitre/enterprise-attack.json`](https://github.com/wazuh/wazuh/blob/v4.14.10/ruleset/mitre/enterprise-attack.json)) es anterior a v19: tiene T1070.001 (defense-evasion) y **no tiene T1685.005**.
- Según el código de `analysisd` ([`src/analysisd/format/to_json.c`](https://github.com/wazuh/wazuh/blob/v4.14.10/src/analysisd/format/to_json.c), líneas 113–115), un ID que no está en la base genera el aviso "Mitre Technique ID '…' not found in database" y no se añade a la alerta. Es una inferencia a partir del código; no se ha probado con una regla real.
- La regla oficial 63104 (EventID 104, cualquier registro vaciado, nivel 5) está mapeada a la técnica padre T1070 ([`0610-win-ms_logs_rules.xml`](https://github.com/wazuh/wazuh/blob/v4.14.10/ruleset/rules/0610-win-ms_logs_rules.xml)).
- Además, la regla oficial 60117 (EventID 1102, registro de Seguridad vaciado) está mapeada a T1070.004 (borrado de archivos), no a la técnica de borrado de registros de eventos ([`0580-win-security_rules.xml`](https://github.com/wazuh/wazuh/blob/v4.14.10/ruleset/rules/0580-win-security_rules.xml)).

Las demás técnicas usadas hasta ahora (T1110.001, T1078, T1136.001) no cambian en v19 (comprobado en attack.mitre.org el 2026-12-04).

## Opciones

1. **ID anterior (T1070.001) en el bloque `<mitre>` y el ID de v19 en la cabecera de la regla.** Wazuh rellena `rule.mitre.id`, `technique` y `tactic` (Defense Evasion), y el panel de F5 y el filtro de F7 por táctica funcionan. La táctica mostrada no es la de v19.
2. **ID de v19 (T1685.005) en `<mitre>`.** Es el mapeo correcto hoy, pero la alerta sale sin datos MITRE hasta que Wazuh actualice su base, y analysisd registra un aviso por alerta.
3. **Los dos IDs.** T1070.001 rellena los campos y T1685.005 se descarta con un aviso en cada alerta.
4. **Actualizar la base MITRE de Wazuh a mano.** Descartada: es un cambio no soportado en el manager de SRV-01 (§Producción) y se perdería al actualizar Wazuh.

## Decisión

Opción 1, decidida por Javier G. Cada regla propia afectada:

- lleva en `<mitre>` el ID que conoce la base de Wazuh;
- documenta en la cabecera el ID y la táctica de ATT&CK v19.

Reglas afectadas por ahora: 100950, 100951 y 100952 ([`t1685_borrado_registros.xml`](../../detections/wazuh/t1685_borrado_registros.xml), [`t1685_registro_borrado_evento104.xml`](../../detections/wazuh/t1685_registro_borrado_evento104.xml)).

## Consecuencias

- El panel de riesgo y la cola de F7 muestran la táctica Defense Evasion para estas reglas. La matriz de cobertura del informe de defensa (F12) debe dar el ID de v19 y explicar el desfase.
- Al contar las tácticas de la meta de F6 (al menos 5), estas reglas cuentan una sola vez: como Defense Evasion según Wazuh, o como Defense Impairment según v19. No se cuentan como dos.
- Cuando una versión de Wazuh incluya ATT&CK v19, se revisan las reglas de este ADR y se cambia el ID. Hay que comprobarlo en cada actualización de Wazuh.
- Las reglas oficiales pueden tener mapeos antiguos, incorrectos o poco precisos (60117 → T1070.004; 63104 → T1070). No se tocan; se declara en el informe.
