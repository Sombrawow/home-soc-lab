# Playbook: reingesting an indexing gap

**When to use it:** the dashboard shows no alerts for one or more full days because SIEM-VM (indexer) was off while UTC midnight passed. The manager on SRV-01 kept detecting, but Filebeat only forwards the current day's `alerts.json`, not the days already rotated ([ADR-001](../adr/001-siem-placement.md)).

**Limit:** the rotated `.gz` files are kept for 30 days on SRV-01 ([ADR-003](../adr/003-retention-and-disk-alert.md)). After that, the gap can no longer be recovered.

**Source:** official "Restoring old logs" procedure (https://documentation.wazuh.com/current/migration-guide/restoring/wazuh-central-components.html#restoring-old-logs). Script: [`scripts/wazuh-recovery.py`](../../scripts/wazuh-recovery.py), a verbatim copy except for its header comment.

SRV-01 is production: steps 3 to 5 require explicit approval and the production check before and after.

## 1. Delimit the gap (on the indexer, read-only)

```bash
# On SIEM-VM. The indexer listens on the LAN IP, not on localhost.
C="sudo curl -sk --cert /etc/wazuh-indexer/certs/admin.pem --key /etc/wazuh-indexer/certs/admin-key.pem"
$C "https://<VM-IP>:9200/_cat/indices/wazuh-alerts-*?h=index,docs.count&s=index"
```

Note the missing days, the last alert before the gap and the first one after it (a `_search` query sorted by `timestamp`).

## 2. Count what is on SRV-01 (read-only)

```bash
for d in <DAYS>; do printf "%s " $d; sudo zcat /var/ossec/logs/alerts/<YYYY>/<Mon>/ossec-alerts-$d.json.gz | wc -l; done
sudo zcat /var/ossec/logs/alerts/<YYYY>/<Mon>/ossec-alerts-<PREVIOUS-DAY>.json.gz | grep -oE '"timestamp":"[^"]+"' | tail -3
systemctl show filebeat -p PrivateTmp -p User
```

- If the day before the gap has as many lines in the file as documents in the indexer, it is complete and the range starts at 00:00:00 on the first missing day. Otherwise, the range starts one second after the last indexed alert.
- With `PrivateTmp=yes`, Filebeat would have its own `/tmp` and would not see `/tmp/recovery.json` (*unverified* in the systemd documentation): another path would be needed. On SRV-01 it is `no` (2026-11-30).

## 3. Generate the reingestion file

```bash
sha256sum ~/wazuh-recovery.py          # must match the repository's copy
sudo python3 ~/wazuh-recovery.py -min <YYYY-MM-DD>T00:00:00 -max <YYYY-MM-DD>T23:59:59 -o /tmp/recovery.json -log /tmp/recovery.log
sudo wc -l /tmp/recovery.json          # must equal the sum of the counts from step 2
```

## 4. Add the path to Filebeat and restart it

```bash
M=/usr/share/filebeat/module/wazuh/alerts/manifest.yml
sudo cp -a $M $M.pre-recovery
sudo sed -i 's#^      - /var/ossec/logs/alerts/alerts.json$#&\n      - /tmp/recovery.json#' $M
sudo diff $M.pre-recovery $M           # only: >       - /tmp/recovery.json
sudo filebeat test config              # Config OK
sudo systemctl restart filebeat
```

Each alert ended up in the daily index of its `timestamp`, not in the index of the reingestion day, and the 90-day ISM policy was applied to the new indices. This was verified in the 2026-11-30 run ([evidence](../../evidence/f2-gap-reingestion.md): indices from the 25th to the 29th with the file counts, and 0 earlier documents in the index of the 30th). The official documentation's note ("will have a creation date of the day when the restoration is performed") refers to the index creation date, not to the destination index. Likely consequence: the ISM policy (`min_index_age: 90d`, [policy](../../configs/siem-vm/wazuh-indexer/ism-wazuh-alerts-90d.json)) counts age from creation, so the recovered indices will live 90 days from the reingestion and not from the date of their data (unverified in the OpenSearch documentation).

## 5. Verify and clean up

- In the indexer, each recovered index must have exactly the count from step 2. The neighboring days must not grow (that would mean duplicates).
- Cleanup (mandatory, so that Filebeat does not read the file again in a future reingestion):

```bash
sudo cp -a $M.pre-recovery $M && sudo diff $M.pre-recovery $M && echo MANIFEST_ORIGINAL
sudo grep -c recovery $M               # must return 0
sudo systemctl restart filebeat && systemctl is-active filebeat
sudo rm -f /tmp/recovery.json /tmp/recovery.log $M.pre-recovery
```

Do not use `sudo diff <(…) <(…)`: the `/dev/fd` descriptors from process substitution belong to your shell, and `diff`, launched with sudo, cannot read them (failure on 2026-11-30).

**Rollback, if the reingestion goes wrong** (duplicates or wrong dates): do the cleanup and delete in the indexer only the indices of the recovered days (`DELETE wazuh-alerts-4.x-<date>`), which contained nothing before the reingestion.

## Run log

| Date | Gap | Alerts reingested | Result | Evidence |
|---|---|---|---|---|
| 2026-11-30 | Nov 25–29, 2026 (SIEM-VM shut down abruptly) | 32,583 | All 5 counts match; the 24th and the 30th do not change; no duplicates | [`evidence/f2-gap-reingestion.md`](../../evidence/f2-gap-reingestion.md) |
