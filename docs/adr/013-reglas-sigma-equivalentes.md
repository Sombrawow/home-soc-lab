# ADR-013: Reglas Sigma equivalentes a las reglas Wazuh de F6

- **Estado:** aceptado por Javier G. el 2026-12-06 (respuesta literal: "1. a").
- **Fecha:** 2026-12-06
- **Decide:** Javier G. Las opciones y el análisis son de Claude.

## Contexto

El criterio de F6 pide reglas en `detections/sigma/` "cuando exista equivalente". En la primera verificación del cierre de F6 (2026-12-06), el verificador dio FAIL porque no existía ninguna regla Sigma ni se justificaba su ausencia.

Fuentes consultadas el 2026-12-06:

- Especificación de Sigma: [reglas](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md), [modificadores](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md), [etiquetas](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-tags.md) y [correlaciones](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md).
- Reglas públicas de [SigmaHQ](https://github.com/SigmaHQ/sigma). Cada regla propia enlaza la suya en `references`.

Lo que condiciona la traducción:

- **El modificador `re` solo garantiza un subconjunto de PCRE**: `.`, anclas, cuantificadores, clases de caracteres, `|` y grupos. `\s`, `\b` y `(?:…)` no están en ese subconjunto. Las reglas Wazuh los usan, así que las traducciones los sustituyen por `[ ]`, `[^a-z0-9_]` o fin de línea, y por grupos simples. Siempre que basta se usan `contains` o `endswith`.
- **Sigma no tiene orden de evaluación entre reglas.** En Wazuh, una regla oficial que se evalúa antes se queda el evento: la 92057 con `powershell -e` y padre PowerShell, o la 92075 con descargas de `.exe` por certutil. En Sigma, la equivalente salta también en esos casos.
- **Etiquetas ATT&CK.** pySigma valida con ATT&CK v20.1, donde T1070.001 ya no existe. Las reglas Sigma de borrado de registros llevan `attack.t1685.005` y `attack.defense-impairment`, el mapeo actual que ya da la cabecera de las reglas Wazuh ([ADR-010](010-mitre-attack-v19-y-base-de-wazuh.md)).

## Opciones

1. **(a) Traducción propia de cada regla Wazuh con equivalente, probada contra los eventos reales de `evidence/`.** Cada regla enlaza en `references` la regla de SigmaHQ más próxima. La 100940 no se traduce y se justifica.
2. **(b) Reutilizar reglas de SigmaHQ en lugar de traducir.** Son reglas mantenidas por la comunidad, pero tienen otra lógica: algunas son más estrechas (`whoami /all`) y otras más amplias (Defender: cualquier 1116). No probarían lo que se ha validado en Wazuh.
3. **(c) Traducir también la 100940 como correlación `temporal_ordered`.** La especificación la admite, pero agrupar por IP de origen exige un campo, y Sigma no tiene campos normalizados para los registros de `sshd` en Linux: las reglas de SigmaHQ de esa fuente usan palabras clave. Haría falta un campo inventado (`src_ip`) que depende de cómo parsee cada SIEM. Además, la especificación advierte de que las ventanas de tiempo son fijas y pueden producir falsos negativos.

## Decisión

Opción **(a)**, aceptada por Javier G.: 10 reglas Sigma, que son las 9 reglas Wazuh validadas que no son correlación y la 100980. La 100940 queda sin equivalente Sigma, por los motivos de (c).

La validación es reproducible con [`scripts/pruebas/probar-sigma.py`](../../scripts/pruebas/probar-sigma.py):
- Convierte cada regla a SQL con el backend `sqlite` de pySigma (sigma-cli 4.1.2, pySigma 2.4.0).
- Ejecuta cada regla sobre los 46 eventos de todas las evidencias de F6. Cada regla tiene que saltar exactamente con los eventos con los que saltó su equivalente Wazuh y con ningún otro.
- Ejecuta además 64 casos sintéticos.
- Antes de evaluar, deshace el escapado que añade Wazuh (`\\` y `\"`).

Resultado del 2026-12-06: `sigma check` da 0 errores y 0 avisos; la prueba da OK en los 46 eventos y en los 64 casos (cifras tras añadir la prueba de la 100970 v2). Las dos diferencias de precedencia (92057 y 92075/92016) están declaradas.

## Consecuencias

- Las reglas Sigma no se han ejecutado en un SIEM. Su validación es fuera de línea, sobre los eventos reales que sí dispararon las reglas Wazuh. Por eso tienen `status: experimental`. La cobertura MITRE del proyecto se sigue afirmando solo con las alertas de Wazuh que constan en `evidence/`.
- La 100980 y su equivalente Sigma no tienen evidencia de disparo. Solo se han probado con casos sintéticos y no cuentan para la meta.
- La versión Sigma de la 100970 compara la ruta **completa** del padre en la exclusión del agente de Wazuh. Javier G. decidió el mismo día anclar también la regla Wazuh, que solo comparaba el final de la ruta. La prueba lo demuestra con un caso de evasión (`C:\Users\Public\ossec-agent\wazuh-agent.exe`).
- F11 (Microsoft Sentinel) puede partir de estas reglas para las consultas KQL.
- Si una regla Wazuh cambia, hay que cambiar su equivalente Sigma y repetir `probar-sigma.py`.
