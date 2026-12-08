# ADR-003: Data retention and disk alert

- **Status:** accepted
- **Date:** 2026-11-19
- **Decided by:** Javier G. The proposal is Claude's; Javier G. received it on 2026-11-19 and went ahead without objections.

## Context

CLAUDE.md (§Production) requires, for SIEM components on SRV-01, a fixed retention period and a disk alert at 80 %. After installing the manager ([ADR-001](001-siem-placement.md)):

- According to the Wazuh documentation, the server **does not delete its logs**: *"By default, the Wazuh server retains logs and does not delete them automatically"* (https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/how-it-works.html). The manager compresses and archives `alerts.json` every day in `/var/ossec/logs/alerts/YYYY/Mon/` (https://documentation.wazuh.com/current/user-manual/manager/event-logging.html).
- The manager already runs `df -P` every 360 s (a stock `localfile` block in `ossec.conf`), but stock rule 531 only fires with the partition at **100 %**. Checked on the 4.14.10 installation: in `/var/ossec/ruleset/rules/0015-ossec_rules.xml`, rule 531 (level 7, `if_sid` 530) uses `<regex>100%</regex>` on `ossec: output: 'df -P': /dev/`. In addition, with `wazuh-logtest`, a line at 38 % only matches 530, which is level 0.
- On SRV-01, `/var/ossec` takes ~14 GB, of which ~11 GB is the vulnerability database (`queue/vd`), and the alert logs, 1.9 MB on the first day. `/` is 115 GB.
- The indexer is on SIEM-VM ([ADR-002](002-laptop-vm-resources.md)), with ~62 GB free. Wazuh estimates ~8.2 GB for 90 days with 1 server and 3 workstations (ADR-001).

## Options

| Item | Options | Evaluation |
|---|---|---|
| Manager logs (SRV-01) | 30 days / 90 days / no retention | It is the production disk, and the logs are already in the indexer. 30 days is CLAUDE.md's example and leaves room to reingest an indexing gap by hand (ADR-001). **30 days.** |
| Alert indices (SIEM-VM) | 30 / 90 days | 90 days is the period the disk was sized for in ADR-001 and it fits comfortably in the VM. More history for investigations. **90 days.** |
| Disk alert | External script / custom Wazuh rule on `df -P` | The custom rule reuses the collection that already exists and turns the alert into one more SIEM alert, with its risk level. **Custom rule.** |

## Decision

1. **Manager logs: 30 days.** A daily systemd timer (03:30, outside the 04:45 UTC backup window) runs [`wazuh-retencion-logs.sh`](../../configs/srv-01/retention/wazuh-retencion-logs.sh), which deletes the rotated `.gz` and `.sum` files older than 30 days in `alerts/` and `archives/`. It never touches the active files (`alerts.json`, `alerts.log`). It runs with the lowest CPU and I/O priority.
   - It is a custom mechanism: the documentation consulted offers no built-in one for the manager's logs.
2. **Alert indices: 90 days.** ISM policy `wazuh-alert-retention-policy`, taken from the official example (https://documentation.wazuh.com/current/user-manual/wazuh-indexer-cluster/index-lifecycle-management.html). It has an `ism_template` for `wazuh-alerts-*` and was applied to the existing index with `POST _plugins/_ism/add` (https://docs.opensearch.org/latest/im-plugin/ism/api/). The `wazuh-states-*` indices (inventory) are not touched. Policy: [`ism-wazuh-alerts-90d.json`](../../configs/siem-vm/wazuh-indexer/ism-wazuh-alerts-90d.json).
3. **Disk alert: rule 100100, level 10** (Medium risk according to the classification planned for F5). It fires when a partition is between 80 % and 99 %. At 100 %, stock rule 531 already fires. It uses PCRE2 on the output of `df -P` and has an `ignore` of 2 h so that it does not repeat every 6 minutes. Rule: [`local_rules-disk.xml`](../../detections/wazuh/local_rules-disk.xml). Rule syntax and custom IDs between 100000 and 120000: https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html and https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/regex.html.

## Consequences

- **SRV-01 disk:** growth is bounded to the vulnerability database (~11 GB, which is updated but does not accumulate, *unverified*) and to 30 days of logs.
- **Indexing gaps (ADR-001):** only gaps less than 30 days old can be reingested by hand.
- **Disk alert:** the manager sees it around the clock, but seeing it on the dashboard requires the VM to be on. Notifications outside the dashboard arrive in F8.
- **It does not cover the VM's disk.** The VM has no agent until F2. When it does, the same rule will cover it, because the Linux agent also ships `df -P` in its default configuration (*unverified*).
- **Validation:** the rule is tested with `wazuh-logtest` before restarting the manager, and the timer with a manual run and its record in the journal.
