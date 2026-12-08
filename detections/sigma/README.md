# Sigma rules

[Sigma](https://github.com/SigmaHQ/sigma-specification) equivalents of the F6 Wazuh rules. The lab's SIEM is Wazuh, so the rules that are deployed and that prove coverage are the ones in [`../wazuh/`](../wazuh/). These are their portable version for other SIEMs. Decision and limits: [ADR-013](../../docs/adr/013-equivalent-sigma-rules.md).

| Wazuh | Sigma rule | ATT&CK (v20) | Difference from Wazuh |
|---|---|---|---|
| 100930 | [lnx_useradd_interactive_shell.yml](linux/lnx_useradd_interactive_shell.yml) | T1136.001 | Keywords over the whole line (Sigma does not normalize Linux fields) |
| 100940 | — | T1110.001, T1078 | No equivalent: it is a correlation by source IP (ADR-013) |
| 100950 | [proc_creation_win_wevtutil_clear_log.yml](windows/proc_creation_win_wevtutil_clear_log.yml) | T1685.005 | v20 tag; Wazuh carries T1070.001 (ADR-010) |
| 100951 | [win_system_eventlog_cleared_104.yml](windows/win_system_eventlog_cleared_104.yml) | T1685.005 | Same |
| 100952 | [proc_creation_win_powershell_clear_eventlog.yml](windows/proc_creation_win_powershell_clear_eventlog.yml) | T1685.005 | `contains` instead of `\b` |
| 100960 | [proc_creation_win_powershell_encoded_command.yml](windows/proc_creation_win_powershell_encoded_command.yml) | T1059.001 | Also fires with a PowerShell parent (in Wazuh, rule 92057 takes it) |
| 100970 | [proc_creation_win_net_local_account_discovery.yml](windows/proc_creation_win_net_local_account_discovery.yml) | T1087.001 | — |
| 100971 | [proc_creation_win_net1_direct_account_discovery.yml](windows/proc_creation_win_net1_direct_account_discovery.yml) | T1087.001 | Parent exclusion anchored to `System32\net.exe` and `SysWOW64\net.exe`, like the Wazuh v2 (2026-12-08) |
| 100972 | [proc_creation_win_whoami_execution.yml](windows/proc_creation_win_whoami_execution.yml) | T1033 | — |
| 100980 | [proc_creation_win_certutil_download.yml](windows/proc_creation_win_certutil_download.yml) | T1105 | No firing evidence, like the Wazuh rule. Also covers .exe/.dll (in Wazuh, rule 92075) |
| 100981 | [win_defender_threat_certutil_download.yml](windows/win_defender_threat_certutil_download.yml) | T1105 | — |

## Testing

```
python -m venv venv-sigma
venv-sigma/Scripts/python -m pip install sigma-cli
venv-sigma/Scripts/sigma plugin install sqlite
venv-sigma/Scripts/sigma check detections/sigma
venv-sigma/Scripts/python -I scripts/tests/test-sigma.py
```

[`test-sigma.py`](../../scripts/tests/test-sigma.py) converts each rule to SQL and runs it over the real events in `evidence/f6-*.json` and over synthetic cases. Result on 2026-12-06: 46/46 events and 64/64 cases correct. `sigma check` reports 0 errors and 0 warnings.
