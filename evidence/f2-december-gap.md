# Evidence: second indexing gap, filled by itself (2026-12-08)

Related to [ADR-001](../docs/adr/001-siem-placement.md) (section "Second gap") and to the evidence of the first gap, [f2-gap-reingestion.md](f2-gap-reingestion.md). Sanitized: aliases and counts only, no IPs or users.

## Gap

SIEM-VM did not index from 2026-12-06 at 15:05 UTC until 2026-12-08 at 11:55 UTC, about 45 h. The window spans two daily rotations of `alerts.json` on the manager, at 00:00 UTC on the 7th and the 8th. The alerts from the 6th and the 7th were already rotated and compressed when the indexer came back. The reingestion playbook was not applied.

## Per-day comparison, UTC (2026-12-08)

Manager (SRV-01, time zone `Etc/UTC`, `zcat /var/ossec/logs/alerts/2026/Dec/ossec-alerts-DD.json.gz | wc -l`) versus the indexer (`GET wazuh-alerts-4.x-*/_count` with a `range` on `timestamp` from `DDT00:00:00Z` to `DD+1T00:00:00Z`):

| Day (UTC) | Manager | Indexer |
|---|---|---|
| 2026-12-06 | 1736 | 1736 |
| 2026-12-07 | 2654 | 2654 |

Cluster `green` at the time of the query.

## Conclusion

- They match exactly: a gap of about 45 h was indexed in full without reingestion.
- The November gap (Nov 25–29, several days, [evidence](f2-gap-reingestion.md)) was not indexed by itself.
- **Unverified:** why the two cases differ and where the limit lies. It has not been checked against the Filebeat documentation.

## Short outage during the password rotation (2026-12-08)

While the indexer passwords were being rotated, Filebeat on SRV-01 could not authenticate between 16:45 and 17:24 UTC, about 40 min. Once the new password was loaded, the 10-minute histogram of `wazuh-alerts-4.x-*` from 16:30 UTC has no empty buckets:

| Bucket | Alerts |
|---|---|
| 16:30 | 3 |
| 16:40 | 50 |
| 16:50 | 44 |
| 17:00 | 9 |
| 17:10 | 26 |
| 17:20 | 80 |

That no alert is missing has not been verified: it has not been checked against the manager's count.
