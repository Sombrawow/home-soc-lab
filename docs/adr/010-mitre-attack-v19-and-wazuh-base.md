# ADR-010: MITRE ATT&CK v19 IDs versus Wazuh 4.14's MITRE database

- **Status:** accepted by Javier G. on 2026-12-04 ("put T1070.001 in the <mitre>").
- **Date:** 2026-12-04
- **Decided by:** Javier G. The research and the recommendation are Claude's.

## Context

While preparing the Windows event log clearing rule (F6), the chosen technique, T1070.001 "Indicator Removal: Clear Windows Event Logs", turned out to have changed ID:

- In ATT&CK v19, `attack.mitre.org/techniques/T1070/001/` redirects to [T1685.005 "Clear Windows Event Logs"](https://attack.mitre.org/techniques/T1685/005/). It is a sub-technique of T1685 "Disable or Modify Tools" within the new tactic **TA0112 Defense Impairment** ([Enterprise tactics](https://attack.mitre.org/tactics/enterprise/)). The page says "Created: 14 April 2026".
- Atomic Red Team migrated its tests to the new ID in commit `113f30c97c` "Attack v19 migration" (2026-05-02). The "Clear Logs" test (GUID e6abb60e-26b8-41da-8aae-0c35174b0967) now appears as T1685.005 in its [index](https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/Indexes/index.yaml).
- The project's Sysmon configuration ([ADR-004](004-sysmon-configuration.md), sysmon-modular) already tags `wevtutil cl` and `Clear-EventLog` as `technique_id=T1685.005` ([`sysmonconfig-15.21.xml`](../../configs/windows/sysmon/sysmonconfig-15.21.xml)).
- Wazuh 4.14.10's MITRE database ([`ruleset/mitre/enterprise-attack.json`](https://github.com/wazuh/wazuh/blob/v4.14.10/ruleset/mitre/enterprise-attack.json)) predates v19: it has T1070.001 (defense-evasion) and **does not have T1685.005**.
- According to the `analysisd` code ([`src/analysisd/format/to_json.c`](https://github.com/wazuh/wazuh/blob/v4.14.10/src/analysisd/format/to_json.c), lines 113–115), an ID that is not in the database generates the warning "Mitre Technique ID '…' not found in database" and is not added to the alert. This is an inference from the code; it has not been tested with a real rule.
- Official rule 63104 (EventID 104, any log cleared, level 5) is mapped to the parent technique T1070 ([`0610-win-ms_logs_rules.xml`](https://github.com/wazuh/wazuh/blob/v4.14.10/ruleset/rules/0610-win-ms_logs_rules.xml)).
- In addition, official rule 60117 (EventID 1102, Security log cleared) is mapped to T1070.004 (file deletion), not to the event log clearing technique ([`0580-win-security_rules.xml`](https://github.com/wazuh/wazuh/blob/v4.14.10/ruleset/rules/0580-win-security_rules.xml)).

The other techniques used so far (T1110.001, T1078, T1136.001) do not change in v19 (checked on attack.mitre.org on 2026-12-04).

## Options

1. **Old ID (T1070.001) in the `<mitre>` block and the v19 ID in the rule header.** Wazuh fills in `rule.mitre.id`, `technique` and `tactic` (Defense Evasion), and the F5 dashboard and the F7 filter by tactic work. The tactic shown is not the v19 one.
2. **v19 ID (T1685.005) in `<mitre>`.** It is the correct mapping today, but the alert goes out without MITRE data until Wazuh updates its database, and analysisd logs a warning per alert.
3. **Both IDs.** T1070.001 fills in the fields and T1685.005 is discarded with a warning on every alert.
4. **Update Wazuh's MITRE database by hand.** Rejected: it is an unsupported change on SRV-01's manager (§Production) and it would be lost when Wazuh is updated.

## Decision

Option 1, decided by Javier G. Each affected custom rule:

- carries in `<mitre>` the ID that Wazuh's database knows;
- documents in its header the ATT&CK v19 ID and tactic.

Rules affected so far: 100950, 100951 and 100952 ([`t1685_log_clearing.xml`](../../detections/wazuh/t1685_log_clearing.xml), [`t1685_log_cleared_event104.xml`](../../detections/wazuh/t1685_log_cleared_event104.xml)).

## Consequences

- The risk dashboard and the F7 queue show the Defense Evasion tactic for these rules. The coverage matrix in the defense report (F12) must give the v19 ID and explain the mismatch.
- When counting the tactics for the F6 goal (at least 5), these rules count only once: as Defense Evasion according to Wazuh, or as Defense Impairment according to v19. They are not counted as two.
- When a Wazuh version includes ATT&CK v19, the rules in this ADR are reviewed and the ID is changed. This has to be checked at every Wazuh update.
- Official rules may have old, incorrect or imprecise mappings (60117 → T1070.004; 63104 → T1070). They are not touched; this is declared in the report.
