# ADR-002: Recursos de la VM del SIEM en el portátil

- **Estado:** aceptado
- **Fecha:** 2026-11-19
- **Decide:** Javier G.

## Contexto

Según [ADR-001](001-ubicacion-siem.md), el Wazuh indexer y el Wazuh dashboard van en una VM Ubuntu Server 24.04 sobre Hyper-V en LAPTOP (15,7 GiB de RAM). El proyecto limita esa VM a 8 GB. Falta decidir cuánta RAM se le asigna y con qué heap del indexer.

### Medición en LAPTOP

Se tomó una muestra por minuto durante 2 h 40 min (160 muestras) con el uso típico del portátil: navegador, Claude Code, Spotify y aplicaciones con WebView2. El dato es `Win32_OperatingSystem.FreePhysicalMemory`.

| Mínimo | p5 | Mediana | Media | Máximo |
|---|---|---|---|---|
| 4,49 GB | 5,41 GB | 6,76 GB | 6,72 GB | 8,54 GB |

Los mayores consumidores son el navegador (1,4–4,0 GB), Claude Code (1,4–2,0 GB), Memory Compression (0,7–1,45 GB) y svchost (~1,3 GB). Spotify (~0,9–1,25 GB) solo está entre los cinco primeros durante los primeros 22 minutos.

*Sin verificar:* si `FreePhysicalMemory` incluye la memoria en *standby*. Si no la incluye, la RAM realmente disponible es algo mayor.

### Requisitos oficiales

- **Indexer y dashboard:** mínimo de 4 GB de RAM y 2 núcleos cada uno, como nodos separados. Las fuentes están en la tabla de ADR-001.
- **Heap del indexer:** Wazuh recomienda **la mitad de la RAM del sistema**, con `-Xms` igual a `-Xmx`, y bloquear la memoria de la JVM (`bootstrap.memory_lock: true` y `LimitMEMLOCK=infinity`) para que nunca vaya a swap.
  - https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-indexer-tuning.html
  - https://documentation.wazuh.com/current/installation-guide/wazuh-indexer/step-by-step.html

## Opciones

| Opción | Evaluación |
|---|---|
| **1. 6 GB fijos, encendida solo en sesiones de laboratorio** (con Spotify cerrado y menos pestañas abiertas) | En la mediana medida, al host le quedan ~0,7 GB. Cerrar Spotify y pestañas libera memoria, aunque no se ha medido cuánta (*estimación sin medir*). La mediana se tomó casi entera con Spotify fuera de los cinco primeros, así que cerrarlo aporta poco. La mayor parte del margen sale del navegador. Es una configuración predecible y compatible con el bloqueo de memoria de la JVM. Queda por debajo de la suma de mínimos (4 + 4 GB). **Elegida.** |
| 2. 4–5 GB con el heap acotado | Se aleja más de los mínimos oficiales y hay riesgo de que el indexer o el dashboard no arranquen o vayan muy lentos. Descartada. |
| 3. Memoria dinámica de Hyper-V | El heap de la JVM es fijo y está bloqueado en RAM, así que Hyper-V no podría recuperar esa memoria. La ventaja de la memoria dinámica desaparece (*sin verificar* en la documentación de Microsoft). Descartada. |
| 4. 8 GB fijos | Es el máximo permitido. Con la mediana medida (6,76 GB libres), el host entraría en paginación. Descartada. |

## Decisión

Opción 1, decidida por Javier G.:

- **Memoria de la VM:** 6 GB, fija (sin memoria dinámica).
- **Heap del indexer:** `-Xms3g -Xmx3g`, la mitad de la RAM de la VM, como recomienda Wazuh. Bloqueo de memoria activado.
- **Uso:** la VM se enciende solo en sesiones de laboratorio. Antes de arrancarla, se cierran Spotify y las pestañas del navegador que no hagan falta.

## Consecuencias

- **Limitación declarada:** el indexer y el dashboard comparten 6 GB, por debajo de los 4 + 4 GB mínimos de nodos separados. Con 4 agentes se espera que funcione (*sin verificar*). Se comprueba en F1: el indexer arranca, `mlockall` da `true` y el clúster está en estado verde o amarillo. Para `mlockall`, el comando de la documentación de tuning es `curl -k -u <usuario>:<contraseña> "https://<IP_INDEXER>:9200/_nodes?filter_path=**.mlockall&pretty"`.
- **Cobertura:** sin cambios respecto a ADR-001. La búsqueda y el panel solo están disponibles con la VM encendida.
- **Revisión:** este ADR se revisa si en F1 el indexer da errores de memoria (`OutOfMemory`, *circuit breakers*) o si el host pagina con la VM encendida. La vía alternativa es subir a 7–8 GB cerrando más aplicaciones en las sesiones.
- **Medición:** en el script de muestreo, la coma decimal de la configuración regional `es-ES` rompió el CSV. Las mediciones futuras formatean con `[cultureinfo]::InvariantCulture`.
