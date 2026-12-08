# Reglas Sigma

Equivalentes en [Sigma](https://github.com/SigmaHQ/sigma-specification) de las reglas Wazuh de F6. El SIEM del laboratorio es Wazuh, así que las reglas que se despliegan y que demuestran la cobertura son las de [`../wazuh/`](../wazuh/). Estas son su versión portable a otros SIEM. Decisión y límites: [ADR-013](../../docs/adr/013-reglas-sigma-equivalentes.md).

| Wazuh | Regla Sigma | ATT&CK (v20) | Diferencia con Wazuh |
|---|---|---|---|
| 100930 | [lnx_useradd_interactive_shell.yml](linux/lnx_useradd_interactive_shell.yml) | T1136.001 | Palabras clave sobre la línea completa (Sigma no normaliza campos de Linux) |
| 100940 | — | T1110.001, T1078 | Sin equivalente: es una correlación por IP de origen (ADR-013) |
| 100950 | [proc_creation_win_wevtutil_clear_log.yml](windows/proc_creation_win_wevtutil_clear_log.yml) | T1685.005 | Etiqueta v20; Wazuh lleva T1070.001 (ADR-010) |
| 100951 | [win_system_eventlog_cleared_104.yml](windows/win_system_eventlog_cleared_104.yml) | T1685.005 | Idem |
| 100952 | [proc_creation_win_powershell_clear_eventlog.yml](windows/proc_creation_win_powershell_clear_eventlog.yml) | T1685.005 | `contains` en lugar de `\b` |
| 100960 | [proc_creation_win_powershell_encoded_command.yml](windows/proc_creation_win_powershell_encoded_command.yml) | T1059.001 | También salta con padre PowerShell (en Wazuh se lo queda la 92057) |
| 100970 | [proc_creation_win_net_local_account_discovery.yml](windows/proc_creation_win_net_local_account_discovery.yml) | T1087.001 | — |
| 100971 | [proc_creation_win_net1_direct_account_discovery.yml](windows/proc_creation_win_net1_direct_account_discovery.yml) | T1087.001 | Exclusión de padre anclada a `System32\net.exe` y `SysWOW64\net.exe`, como la v2 de Wazuh (2026-12-08) |
| 100972 | [proc_creation_win_whoami_execution.yml](windows/proc_creation_win_whoami_execution.yml) | T1033 | — |
| 100980 | [proc_creation_win_certutil_download.yml](windows/proc_creation_win_certutil_download.yml) | T1105 | Sin evidencia de disparo, como la regla Wazuh. También cubre .exe/.dll (en Wazuh, 92075) |
| 100981 | [win_defender_threat_certutil_download.yml](windows/win_defender_threat_certutil_download.yml) | T1105 | — |

## Prueba

```
python -m venv venv-sigma
venv-sigma/Scripts/python -m pip install sigma-cli
venv-sigma/Scripts/sigma plugin install sqlite
venv-sigma/Scripts/sigma check detections/sigma
venv-sigma/Scripts/python -I scripts/pruebas/probar-sigma.py
```

[`probar-sigma.py`](../../scripts/pruebas/probar-sigma.py) convierte cada regla a SQL y la ejecuta sobre los eventos reales de `evidence/f6-*.json` y sobre casos sintéticos. Resultado del 2026-12-06: 46/46 eventos y 64/64 casos correctos. `sigma check` da 0 errores y 0 avisos.
