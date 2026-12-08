# ADR-007: Classification by risk and asset criticality (F5 dashboard)

- **Status:** accepted
- **Date:** 2026-12-02
- **Decided by:** Javier G. The risk bands and SRV-01's `criticidad` label are set by CLAUDE.md (F5). The criticality of the other machines was proposed by Claude and accepted by Javier G. on 2026-12-02. Javier G. approved and carried out the production change (SRV-01) that same day.

## Context

F5 requires a custom dashboard inside Wazuh Dashboard that sorts alerts by risk and crosses them with the importance of the affected machine. The same alert does not weigh the same on the production server as on a gaming PC. Two axes are needed:

- **Alert risk.** Wazuh already assigns each rule a level from 0 to 15 (`rule.level`). By default, the manager only generates alerts from level 3 upwards.
- **Asset criticality.** Wazuh does not provide it out of the box. The documented way to add the machine's own data to every alert is **agent labels** (`<labels>`), which appear in the alert as `agent.labels.<key>` ([labels](https://documentation.wazuh.com/current/user-manual/agent/agent-management/labels.html), consulted on 2026-12-02). They can be defined in each agent's `ossec.conf` or centrally in the manager's `agent.conf` ([centralized configuration](https://documentation.wazuh.com/current/user-manual/reference/centralized-configuration.html)).

## Options

- **Where to store asset criticality:**
  - *Label in each agent's local `ossec.conf`.* Rejected: every machine has to be touched (on Windows, with administrator privileges), and whoever controls the machine can change it without the manager noticing.
  - *Label in the manager's `agent.conf`.* Chosen for the agents: it is managed in one place, takes precedence over the local configuration and new agents receive it when they enroll.
  - *Asset inventory (CMDB) joined in the SIEM.* Rejected for the lab: there is no CMDB, and with four machines it is not worth building one. It is the reference option in a company (see Consequences).
- **How to classify risk on the dashboard:**
  - *Scripted field in the index pattern.* Rejected: it requires exporting and modifying Wazuh's `wazuh-alerts-*` pattern, and importing it would overwrite it.
  - *Labeled* filters *aggregations in each visualization.* Chosen: it does not touch the index pattern, and the bands are defined only once in the generator.
- **How to version the dashboard:**
  - *Export the ndjson from the UI.* Rejected: the nested JSON is hard to review in a diff.
  - *Generate it with a script.* Chosen: the readable source is versioned, and the ndjson is reproduced and compared with it.

## Decisions

1. **Risk by `rule.level`:**
   | Risk | `rule.level` |
   |---|---|
   | Low | 3–6 |
   | Medium | 7–10 |
   | High | 11–13 |
   | Critical | 14–15 |

   The dashboard implements them as labeled *filters* aggregations, defined in a single place ([`scripts/generate-risk-dashboard.py`](../../scripts/generate-risk-dashboard.py)).
2. **Asset criticality in the `criticidad` label** (field `agent.labels.criticidad`). The key and its values are Spanish identifiers that are live on the manager and the agents, so they were kept when the repository was translated: `alta` = high, `media` = medium, `baja` = low.
   | Machine | Criticality | Reason |
   |---|---|---|
   | SRV-01 (manager, agent 000) | alta | Production 24/7 and host of the SIEM manager (set in CLAUDE.md) |
   | SIEM-VM | alta | Hosts the indexer and the dashboard: if compromised, the SIEM can be blinded or tampered with |
   | LAPTOP | media | Administration console, with access to the dashboard and the VM |
   | PC-02 | baja | Gaming and study machine, with no SIEM or production functions |
3. **Where the label is defined:**
   - Agents: in the `default` group's `agent.conf`, with one `agent_config name="^ALIAS$"` block per machine. That way criticality is managed from a single place and a new machine inherits the configuration when it enrolls with its alias ([ADR-005](005-agents-and-enrollment.md), d. 3). Validation with `verify-agent-conf` comes before activating the file, as the documentation indicates.
   - Manager (000): in `<labels>` in its own `ossec.conf`, because `agent.conf` is distributed to the agents, not to the manager.
   - Deployment: [`scripts/f5-srv01-deploy.sh`](../../scripts/f5-srv01-deploy.sh), which validates with `wazuh-analysisd -t` before restarting and has a `--revert` option.
4. **The dashboard references the existing index pattern** (`wazuh-alerts-*`) and does not export it, so that importing the ndjson does not overwrite Wazuh's.
5. **Test alerts:** rules 100901–100904 ([`detections/wazuh/test/f5_test_rules.xml`](../../detections/wazuh/test/f5_test_rules.xml)) generate one alert in each category (levels 5, 8, 12 and 15) from a `logger -t soc-f5-test`. They are not detections and do not count towards the F6 goal.

## Checks (2026-12-02)

- The labels in the manager's `ossec.conf` **are** applied to agent 000's alerts, even though the documentation only talks about agents. Checked in the indexer: 000 → `alta`.
- In the indexer, the field `agent.labels.criticidad` is mapped as `keyword` by Wazuh's dynamic template (`string_as_keyword`), so it can be aggregated on the dashboard without touching the template.
- Agents reload `agent.conf` without intervention (the Windows one restarts its service for a few seconds). The alerts the agent had queued when it restarted went out without the label.

## Consequences

- Criticality is a label set by the agent itself. An attacker with control of the machine could change it in the local `ossec.conf`, although `agent.conf` is applied afterwards and takes precedence. This is accepted in a lab. In a company, criticality would come from an asset inventory (CMDB) and be joined in the SIEM, not at the source.
- `rule.level` measures the severity the rule's author gave the event, not the real risk for this environment. That is why the matrix crosses both dimensions. A Medium alert on SRV-01 may deserve more attention than a High one on PC-02, and the final prioritization is the analyst's.
- The risk bands drive F7 (only Medium or higher enters the queue) and F8 (notification only for High and Critical). Changing them requires reviewing both phases.
- New machines need their block in `agent.conf`. If they do not have it, they appear as "no label" in the matrix, which makes the omission visible.
