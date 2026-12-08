# ADR-012: Collecting the Microsoft Defender channel on Windows agents

- **Status:** accepted by Javier G. on 2026-12-06 (literal answers: "another rule and add the Defender channel" and "I accept ADR-012 (a)").
- **Date:** 2026-12-06
- **Decided by:** Javier G. The options and the analysis are Claude's.
- **Related rules:** 100980, [`t1105_certutil_download.xml`](../../detections/wazuh/t1105_certutil_download.xml) (not validated), and 100981, [`t1105_defender_certutil_block.xml`](../../detections/wazuh/t1105_defender_certutil_block.xml).

## Context

On 2026-12-06, rule 100980 (download with `certutil -urlcache`/`-verifyctl`, T1105) was tested on LAPTOP with the Atomic Red Team tests. Microsoft Defender blocked all three downloads before the process was created. Its local log (`Microsoft-Windows-Windows Defender/Operational`) shows events 1116 `Trojan:Win32/Ceprolad.A` and `.B` and 1117 between 14:15:24 and 14:15:54 UTC. Since there was no process, Sysmon did not generate EventID 1 and the rule did not fire.

LAPTOP's agent collects Application, Security, System and Sysmon/Operational. **It does not collect the Defender channel**: the SIEM saw neither the attempt nor the block. For the analyst, a blocked download attempt is still a sign that someone is inside the machine.

Wazuh documents collecting this channel with a `<localfile>` block in `eventchannel` format ([Windows Defender logs collection](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/win-defender-logs-collection.html)). The official rules are in [`0600-win-wdefender_rules.xml`](https://raw.githubusercontent.com/wazuh/wazuh/v4.14.10/ruleset/rules/0600-win-wdefender_rules.xml): 62123 (detection, 1116, level 12), 62124 (action, 1117, level 3) and 62152 (real-time protection disabled, 5001, level 5). None of them carries a MITRE technique (checked at tag v4.14.10).

## Options

1. **(a) `<localfile>` in each Windows agent's `ossec.conf`**, added by `scripts/enroll-windows.ps1 -Defender`. It is the same mechanism the Sysmon channel already uses ([ADR-004](004-sysmon-configuration.md)). The change is made on the monitored machine, with administrator privileges; it does not touch SRV-01.
2. **(b) Centralized configuration (a group's `agent.conf` on the manager).** It is distributed automatically to all agents in the group. It requires changing the manager's configuration on SRV-01 (§Production) and creating agent groups that do not exist today.
3. **(c) Not collecting the channel** and declaring the limitation. Defender's prevention keeps working, but its detections do not reach the SIEM or the F7 queue.

## Decision

Option **(a)**, accepted by Javier G. There are few Windows agents (LAPTOP and, once enrolled, PC-02), the mechanism already exists and production does not need to be touched. If the number of machines grew, it would move to (b).

## Consequences

- LAPTOP sends the Defender channel. Detections (62123, level 12) enter the F7 queue and notify in F8 (High risk according to [ADR-007](007-risk-classification-dashboard.md)).
- Rule 100981 tags `certutil -urlcache`/`-verifyctl` blocks as T1105. Rule 100980 (Sysmon) remains deployed for machines without Defender or variants Defender does not recognize, but without firing evidence it **does not count** towards the F6 goal.
- More volume: signature updates (62130, level 3) and scheduled scans (62107/62108, level 3) generate Low-risk alerts. It will be measured after a week and, if necessary, tuned in a tuning ADR.
- Useful alerts for triage are gained: real-time protection disabled (62152) and configuration changes (62153/62154).
- **Rollback on the machine** (PowerShell as administrator): restore `ossec.conf.pre-defender`, which the script saves, and restart `WazuhSvc`. The steps are in the script's help.
- **Declared limitation:** the SIEM only sees what Defender detects. If an attacker disables Defender, alert 62152 remains, provided the event is sent before the agent is lost.
