# Evidence: indexing gap test and reingestion (2026-11-30)

Related to [ADR-001](../docs/adr/001-siem-placement.md) and the playbook [indexing-gap-reingestion](../docs/playbooks/indexing-gap-reingestion.md). Sanitized: aliases and counts only, no IPs or users.

## Gap detected

SIEM-VM was shut down abruptly (a script on LAPTOP stopped Hyper-V) and came back on 2026-11-30 at 13:44 UTC.

`GET _cat/indices/wazuh-alerts-*` (13:50 UTC):

```
wazuh-alerts-4.x-2026.11.23 green 5862
wazuh-alerts-4.x-2026.11.24 green 4294
wazuh-alerts-4.x-2026.11.30 green 1828
```

- Last alert of the 24th: `2026-11-24T23:59:00.746+0000`. First alert of the 30th: `2026-11-30T00:00:28.013+0000`.
- From the 25th to the 29th: **no index**. The current day was sent in full when the VM came back; the days already rotated were not.

## Alerts on SRV-01 (`zcat ossec-alerts-DD.json.gz | wc -l`)

```
24 4294
25 7045
26 4785
27 9231
28 5710
29 5812
```

The 24th has 4294 in the file and 4294 in the indexer: it was complete. Range to reingest: from 2026-11-25T00:00:00 to 2026-11-29T23:59:59.

## Reingestion (Javier G., on SRV-01, 13:58–14:01 UTC)

Script run: SHA-256 `1eb6ba74…7db80d49`. It matches the official `recovery.py` except for the header, the shebang and the indentation (7 spaces instead of 4, with no effect on behavior; `diff -w` shows no differences). At the time, the repository held the exact official version with the header (`1e8290c2…c816a04a`). On 2026-12-08 the repository copy's header comment was translated into English, which changed its hash; the code below the header is unchanged.

```
wazuh-reinjection: Extracted 7045 alerts from day 25-Nov-2026
wazuh-reinjection: Extracted 4785 alerts from day 26-Nov-2026
wazuh-reinjection: Extracted 9231 alerts from day 27-Nov-2026
wazuh-reinjection: Extracted 5710 alerts from day 28-Nov-2026
wazuh-reinjection: Extracted 5812 alerts from day 29-Nov-2026
32583 /tmp/recovery.json
6a7
>       - /tmp/recovery.json
Config OK
active
PRODUCCION_OK
```

## Verification in the indexer (14:02 UTC)

```
wazuh-alerts-4.x-2026.11.24 4294
wazuh-alerts-4.x-2026.11.25 7045
wazuh-alerts-4.x-2026.11.26 4785
wazuh-alerts-4.x-2026.11.27 9231
wazuh-alerts-4.x-2026.11.28 5710
wazuh-alerts-4.x-2026.11.29 5812
wazuh-alerts-4.x-2026.11.30 1967
```

- The five recovered days match the files. The 24th does not change, so there are no duplicates.
- The index of the 30th has 0 documents with a `timestamp` earlier than 2026-11-30T00:00:00Z.
- `_plugins/_ism/explain` on the 25th and the 29th: `policy_id: wazuh-alert-retention-policy` (90 days, ADR-003).
- Cluster `green`.
