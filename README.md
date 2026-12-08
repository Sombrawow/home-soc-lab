# Home SOC Lab

A home SOC built as a portfolio project for SOC Analyst L1 roles. It integrates existing software (Wazuh, Sysmon, Suricata, Microsoft Defender) on real machines in a home network, including a server that runs production workloads 24/7. The original work is in the architecture, the configuration, the detections, the automation and the documentation of every decision.

**Status (2026-12-06):** F0, F1 and F3–F6 closed; F2 open, pending one machine (PC-02). Next phase: F7, alert queue and case management.

## Architecture

```mermaid
flowchart LR
    subgraph SRV01["SRV-01 · Ubuntu 24.04 · production 24/7"]
        M[Wazuh manager 4.14.10]
        S[Suricata 8.0.8<br/>LAN and wg0]
        D[dnsmasq<br/>LAN DNS]
        F[Filebeat]
        S --> M
        D --> M
        M --> F
    end
    subgraph LAPTOP["LAPTOP · Windows"]
        A1[Wazuh agent<br/>Sysmon · Security · System<br/>Application · Defender]
        subgraph VM["SIEM-VM · Hyper-V"]
            I[Wazuh indexer]
            DB[Wazuh dashboard<br/>risk dashboard]
        end
    end
    AND[AND-01 · Android<br/>DNS only]
    A1 --> M
    AND -. DNS queries .-> D
    F --> I --> DB
```

- **Hybrid design** ([ADR-001](docs/adr/001-siem-placement.md)): the manager runs on SRV-01 and detects around the clock; the indexer and the dashboard run in a VM on the laptop. While the laptop is off, detection continues, but search and the dashboard do not.
- **Production first:** every change on SRV-01 follows a procedure with prior approval, a rollback plan and a service check before, after and 24 hours later. The SIEM components on SRV-01 have CPU and memory limits that rank them below the production service.

## What it detects

10 rules with firing evidence in `evidence/`: 7 techniques and 6 tactics according to Wazuh's MITRE database; 8 techniques and 8 tactics if T1078 is counted, which accompanies T1110.001 in rule 100940 and adds Initial Access and Privilege Escalation. Each rule documents its technique, data source, known false positives and validation test.

| Rule | Detection | ATT&CK | Level | Evidence |
|---|---|---|---|---|
| [100930](detections/wazuh/t1136_local_account.xml) | Local account created with an interactive shell (Linux) | T1136.001 | 12 | [json](evidence/f6-t1136-local-account.json) |
| [100940](detections/wazuh/t1110_ssh_success_after_brute_force.xml) | Successful SSH login from an IP with recent brute force (correlation) | T1110.001, T1078 | 14 | [json](evidence/f6-t1110-ssh-success-after-brute-force.json) |
| [100950, 100952](detections/wazuh/t1685_log_clearing.xml) | Event log cleared with `wevtutil cl` or `Clear-EventLog`, including a renamed executable | T1070.001 (v19: T1685.005) | 12 | [json](evidence/f6-t1685-log-clearing.json) |
| [100951](detections/wazuh/t1685_log_cleared_event104.xml) | EventID 104: event log cleared | T1070.001 (v19: T1685.005) | 12 | [json](evidence/f6-t1685-log-clearing.json) |
| [100960](detections/wazuh/t1059_encoded_powershell.xml) | PowerShell with `-EncodedCommand` and its variants | T1059.001 | 8 | [json](evidence/f6-t1059-encoded-powershell.json) |
| [100970–100972](detections/wazuh/t1087_t1033_account_discovery.xml) | Local account enumeration (`net`, `net1`) and `whoami` | T1087.001, T1033 | 7–10 | [json](evidence/f6-t1087-t1033-discovery.json) |
| [100981](detections/wazuh/t1105_defender_certutil_block.xml) | Defender blocks a download made with `certutil` | T1105 | 12 | [json](evidence/f6-t1105-defender-certutil.json) |

- **No evidence, no count:** rule [100980](detections/wazuh/t1105_certutil_download.xml) (`certutil` download seen by Sysmon) is deployed but has no evidence, because Defender blocks the process first. That is why it is not counted.
- **Concentration:** 5 of the 10 rules fall into 2 techniques (T1070.001 ×3, T1087.001 ×2).
- **Sigma:** every rule has a [Sigma](detections/sigma/README.md) equivalent, tested against the real events in `evidence/`, except 100940, which is a correlation ([ADR-013](docs/adr/013-equivalent-sigma-rules.md)).
- **Tuning:** [ADR-009](docs/adr/009-windows-false-positive-tuning.md) records the exceptions for Windows false positives, with the before and after in the [evidence](evidence/f6-tuning-before-after.json).
- **Language of the evidence:** the project was documented in Spanish and translated into English on 2026-12-08. The alerts in `evidence/` are kept exactly as captured, so their rule descriptions are in Spanish, and the dashboard screenshot (`evidence/f5-risk-dashboard.png`) shows the Spanish labels of that time. The evidence JSON files, including their `_comentario` ("comment") annotations, are kept unchanged and cite the original Spanish file names: `006-dns-y-suricata.md` is now [`006-dns-and-suricata.md`](docs/adr/006-dns-and-suricata.md), `f5_reglas_prueba.xml` is now [`f5_test_rules.xml`](detections/wazuh/test/f5_test_rules.xml) and `t1087_t1033_descubrimiento_cuentas.xml` is now [`t1087_t1033_account_discovery.xml`](detections/wazuh/t1087_t1033_account_discovery.xml). Until the translated rules are redeployed on the manager and the dashboard is reimported, new alerts and the live dashboard also keep the Spanish descriptions and titles.

## Risk dashboard

A custom dashboard inside Wazuh ([ADR-007](docs/adr/007-risk-classification-dashboard.md), [ndjson](configs/dashboards/risk-dashboard.ndjson)). It classifies risk by rule level (Low 3–6, Medium 7–10, High 11–13, Critical 14–15) and crosses it with asset criticality, which is stored in an agent label.

![Risk dashboard](evidence/f5-risk-dashboard.png)

## Decisions

Every choice between alternatives is recorded in an [ADR](docs/adr/) with its context, options, decision and consequences:

| ADR | Topic |
|---|---|
| [001](docs/adr/001-siem-placement.md) | Placement of the SIEM components |
| [002](docs/adr/002-laptop-vm-resources.md) | Resources of the SIEM VM on the laptop |
| [003](docs/adr/003-retention-and-disk-alert.md) | Data retention and disk alert |
| [004](docs/adr/004-sysmon-configuration.md) | Sysmon configuration on Windows machines |
| [005](docs/adr/005-agents-and-enrollment.md) | Agents and enrollment |
| [006](docs/adr/006-dns-and-suricata.md) | Network visibility, dnsmasq DNS and Suricata on SRV-01 |
| [007](docs/adr/007-risk-classification-dashboard.md) | Classification by risk and asset criticality |
| [008](docs/adr/008-sentinel-instead-of-splunk.md) | Microsoft Sentinel instead of Splunk (F11) |
| [009](docs/adr/009-windows-false-positive-tuning.md) | Windows false-positive tuning |
| [010](docs/adr/010-mitre-attack-v19-and-wazuh-base.md) | MITRE ATT&CK v19 IDs versus Wazuh 4.14's MITRE database |
| [011](docs/adr/011-encoded-powershell-level-and-false-positive.md) | Level of the encoded PowerShell rule and its false positive |
| [012](docs/adr/012-microsoft-defender-channel.md) | Collecting the Microsoft Defender channel on Windows agents |
| [013](docs/adr/013-equivalent-sigma-rules.md) | Sigma rules equivalent to the Wazuh rules |
| [014](docs/adr/014-sysmon-pwsh-logging.md) | Logging PowerShell 7 (pwsh.exe) in Sysmon |

## Limitations

- **Indexing while the laptop is off:** alerts from days the manager has already rotated may stay unindexed. Both outcomes have been observed: a shutdown of several days (Nov 25–29) left those days unindexed, while a gap of about 45 h (Dec 6–8) filled itself ([evidence](evidence/f2-december-gap.md)). Why they differ is unverified. After each gap the per-day counts are compared and, if anything is missing, it is recovered with the [reingestion playbook](docs/playbooks/indexing-gap-reingestion.md) ([ADR-001](docs/adr/001-siem-placement.md)).
- **The SIEM lives on the host it monitors:** if SRV-01 is compromised, the attacker can tamper with the manager.
- **Android without an agent:** only the phone's cleartext DNS queries are visible; encrypted DNS is out of scope ([ADR-006](docs/adr/006-dns-and-suricata.md)).
- **No port mirroring:** Suricata only sees traffic that passes through SRV-01.
- **Not an EDR:** Sysmon with Wazuh and Defender's alerts provide endpoint telemetry and detection, but not the containment capabilities of a commercial EDR.

## How it was built

The project was built with Claude Code as an implementation assistant. That is why the commits carry Claude's `Co-Authored-By` trailer. The work was split as follows:

- **Javier G.:** decided the architecture and every ADR; wrote the logic of rules 100930, 100940 and 100960; approved the classification by risk and asset criticality; installed agents and carried out every change on the production server.
- **Claude:** implemented the configuration and scripts, wrote the documentation and wrote the remaining rules at Javier G.'s request.
- **Controls on the AI's work:** an independent verifier subagent checks each deliverable against its acceptance criterion before every commit; a rule only counts if it has real firing evidence; gitleaks runs on every commit; and every production change requires prior written approval.

## Structure

```
configs/      sanitized configuration (SIEM-VM, SRV-01, Sysmon, dashboard)
detections/   Wazuh (XML) and Sigma rules
docs/         ADRs, playbooks and interview questions
evidence/     sanitized alerts that prove each rule fired
scripts/      agent enrollment, rule deployment, dashboard and tests
```

## Next phases

F7, alert queue and cases with DFIR-IRIS · F8, response and notification · F9, threat intel · F10, Velociraptor (optional) · F11, Microsoft Sentinel (optional) · F12, defense report.

Author: Javier G. · Contact: jvrgs98@gmail.com
