# ADR-001: Placement of the SIEM components

- **Status:** accepted
- **Revised:** 2026-11-22 (gap test moved from F1 to F2, Javier G.'s decision); 2026-11-30 (result of the gap test and manual reingestion); 2026-12-08 (second gap, which filled itself)
- **Date:** 2026-11-19
- **Decided by:** Javier G.

## Context

The lab needs a SIEM (Wazuh: manager, indexer and dashboard) and, later, a case queue (DFIR-IRIS, F7). There are two candidate hosts:

| Host | Measured resources | Constraints |
|---|---|---|
| **SRV-01** (Ubuntu 24.04, 24/7) | 15 GiB of RAM, 4 cores. 119 GB SSD with 85 GB free on `/`; additional 1.8 TB HDD | It is production: it currently hosts a game server; MT5 trading is temporarily disabled. Its availability takes priority over the SIEM. |
| **LAPTOP** (Windows 11 Pro, i7-12700H, 20 threads) | 15.7 GiB of RAM, with 3.8 GiB free in a one-off measurement (browser and applications open; a measurement under typical use is still pending). Two SSDs: 325 GB free on C: and 754 GB on D: | It gets switched off. It is also the console (browser). CLAUDE.md caps the VM at 8 GB. |

### Inventory relevant to the decision

- **SRV-01:**
  - DNS served by **dnsmasq** on the LAN, on `wg0` and on localhost, with **stubby** (DNS over TLS) as the *upstream* resolver; this last point is *unverified* in its configuration.
  - There is also a dynamic DNS client.
  - The dnsmasq logs are the DNS source for F3.
- **PC-01 and PC-02:** Windows 11 Pro, personal use (gaming and study), with their owner's consent. Machines with Windows 11 Home may be added later.
- **AND-01:** uses only SRV-01's DNS and does not go out through WireGuard. Its visibility will be DNS only (F4).
- **LAPTOP:** Windows 11 Pro with WSL2 available; the Hyper-V role is not enabled and VirtualBox is not installed.

### Measurement on SRV-01

Samples were taken every ~5 min with a read-only script; [`scripts/measure-resources.sh`](../../scripts/measure-resources.sh) is its parameterized, sanitized version, with the same metrics (`free -m`, `vmstat 60 2`, `/proc/loadavg` and `ps`), with the game server running (no trading):

| Window | Duration | Minimum available RAM | Minimum idle CPU | Swap |
|---|---|---|---|---|
| 2026-11-18 15:37 → 18:37 UTC | 3.0 h (37 samples) | 13,285 MB | 71 % | 0 |
| 2026-11-18 21:14 → 2026-11-19 09:29 UTC | 12.3 h continuous (148 samples) | 13,404 MB | 86 % | 0 |

Sampling every 5 min does not capture short peaks. systemd recorded a **memory peak of 2.3 GB** for the game service, during its daily restart scheduled for backups, versus the maximum RSS of 1.8 GB in the sampling. Even adding that difference, the minimum free RAM stays above 12 GB.

**Deviation from the original F0 criterion:** the criterion required at least 24 h with trading running. Here there are 12.3 continuous hours (15.3 h in total) and MT5 is disabled. In addition, there were probably no players connected. Javier G. approved an exception on 2026-11-19 and added it to the project's F0 criterion: this measurement is accepted and is repeated when trading is re-enabled. The observed margin (~13 GB free versus the ≥ 3 GB option B requires) makes it unlikely that a longer measurement would change the decision. Even so, **the measurement must be repeated when trading is re-enabled** (see Consequences).

### Official requirements consulted

Consulted on 2026-11-18 and 2026-11-19:

| Component | Minimum | Recommended | Source |
|---|---|---|---|
| Wazuh server (manager) | 2 GB of RAM, 2 cores | 4 GB, 8 cores | https://documentation.wazuh.com/current/installation-guide/wazuh-server/index.html |
| Wazuh indexer | 4 GB of RAM, 2 cores | 16 GB, 8 cores | https://documentation.wazuh.com/current/installation-guide/wazuh-indexer/index.html |
| Wazuh dashboard | 4 GB of RAM, 2 cores | 8 GB, 4 cores | https://documentation.wazuh.com/current/installation-guide/wazuh-dashboard/index.html |
| All-in-one, 1–25 agents | 4 vCPU, 8 GiB, 50 GB for 90 days | — | https://documentation.wazuh.com/current/quickstart.html |
| DFIR-IRIS | not specified | 4 cores, 16 GB, 1 TB SSD | https://docs.dfir-iris.org/latest/getting_started/ |

Estimated disk with 1 server and 3 workstations:
- **Indexer:** ~8.2 GB over 90 days. This is the official estimate based on alerts per second (APS), not counting Suricata or DNS.
- **Manager:** ~0.2 GB of alerts plus 11 GB for the vulnerability database. It requires ≥ 20 GB free on the `/var/ossec` volume for the first start.

## Options

CLAUDE.md rules, with the thresholds adjusted to the official requirements. CLAUDE.md's indicative threshold for A (≥ 150 GB) is stricter than necessary: with the official figures, the all-in-one would fit in the 85 GB free. That is why A is evaluated with the real numbers and not with that threshold.

| Option | Adjusted condition | Evaluation |
|---|---|---|
| **A.** Everything on SRV-01 | RAM: 8 GiB all-in-one plus a margin for production. Disk: 50 GB for 90 days (all-in-one) + 11 GB for the vulnerability database, without exceeding the 80 % disk alert that CLAUDE.md requires | **RAM:** it fits (13.3 GB free − 8 GiB = ~5 GB for the game and for MT5, whose consumption has not been measured). **Disk:** ~61 GB on top of the 25 GB already used leaves `/` at ~86 of 115 GB (~75 %). With the 20 GB free the manager requires on first start, or with Suricata and DNS (not included in the estimate), it goes over 80 %. **Rejected.** The reason is not that it does not fit, but the margin of a production host: the indexer (JVM, the component that writes the most) would leave the production disk at the edge of the alert threshold and would compete for RAM and I/O with the service that comes first. Using the HDD would require changing the production storage. |
| **B.** Hybrid | ≥ 3 GB free at peak (≥ 5 GB with IRIS) | Met with a wide margin: the manager needs 2–4 GB versus 13.3 GB free, and 20 GB of disk versus 85 GB. **Chosen.** |
| **C.** Everything on the laptop | Only if B is not met | No 24/7 coverage. **Rejected.** |

For the laptop VM, these platforms were considered:

| Platform | Evaluation |
|---|---|
| **Hyper-V** (external bridged switch) | Windows 11 Pro includes it and a Windows hypervisor is loaded (`HypervisorPresent: True`). The value `VirtualizationFirmwareEnabled: False` is interpreted as that hypervisor hiding VT-x (*unverified*; WSL2 works). It offers native checkpoints (*unverified* in Microsoft's documentation), which serve as the snapshot of the disposable VM that CLAUDE.md requires. Ubuntu 24.04 is on the list of supported systems (https://documentation.wazuh.com/current/installation-guide/wazuh-dashboard/index.html, Recommended operating systems). The role must be enabled and the machine rebooted. **Chosen.** |
| WSL2 in *mirrored* mode | Lighter and no reboot. But incoming connections from SRV-01 (Filebeat → indexer:9200) would depend on the WSL/Hyper-V firewall configuration (*unverified*), and snapshots require `wsl --export`. Rejected. |
| VirtualBox | Not installed. With the Windows hypervisor active it would run on its backend, possibly with lower performance (*unverified*). Rejected. |

## Decision

**Option B (hybrid)**, decided by Javier G.:

- **SRV-01, 24/7:** Wazuh manager (analysis, rules, active response, notification integrations and API) and Filebeat.
- **LAPTOP:** Ubuntu Server 24.04 VM on Hyper-V, bridged to the LAN, with the Wazuh indexer and the Wazuh dashboard.
- **DFIR-IRIS (F7):** not decided here. Its official recommendation (16 GB) exceeds what is left on SRV-01 alongside the manager. It will be decided in F7, after the resource gate, by measuring its real consumption.

**Indexing gaps, Javier G.'s decision: they are accepted.** While the laptop is off, the manager keeps detecting, notifying and responding, but alerts that are not indexed are lost to the dashboard.

The above is an inference from the documentation, not a test:
- The manager compresses `alerts.json` daily. See https://documentation.wazuh.com/current/user-manual/manager/event-logging.html.
- Filebeat closes the *harvester* of a deleted file (`close_removed`, enabled by default). See https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-log; this is 9.0+ documentation, while Wazuh uses Filebeat-OSS 7.10.2; whether there are differences is unverified.

Those alerts remain on disk, compressed, in `/var/ossec/logs/alerts/` on SRV-01. **It will be tested in F2** by switching the indexer off for more than 24 h, with an orderly shutdown of the VM that crosses UTC midnight. It was originally planned for F1; Javier G. decided on 2026-11-22 to postpone it to F2 so as not to block closing F1 until the laptop spends a whole day switched off.

Partial data from F1 (2026-11-22): with the VM off for 1 h 23 min within the same day, the alerts from the window it was off appeared in the indexer less than 30 s after it came back (not checked against the count in the manager's `alerts.json`). This says nothing about the critical case, the daily rotation of `alerts.json` with the indexer off. When the laptop is shut down, Hyper-V seems to save the VM's state and restore it (inferred from the continuity of the journal; the value of AutomaticStopAction is unverified), so shutting down the laptop is not the same as shutting down the indexer.

**How many days option B can last without losing indexing** (F0 question): **there is no verified fixed limit.** On 2026-11-30, a shutdown of several days left the already-rotated days unindexed. On 2026-12-08, a gap of about 45 h was indexed by itself (see "Second gap", below). The initial hypothesis was that the limit is set by the daily rotation of `alerts.json`, but the second gap does not confirm it as a general rule (unverified). In F0 the configuration of Filebeat's Wazuh module could not be consulted (404 on GitHub). On 2026-11-30 it was read on SRV-01: the module's `manifest.yml` only watches `/var/ossec/logs/alerts/alerts.json`.

Mitigations considered in F0:
- reingesting the pending `.gz` files: **adopted manually on 2026-11-30**, see below;
- a persistent on-disk Filebeat queue (not adopted; whether it exists and is stable in 7.10.2 is unverified);
- the indexer 24/7 on another host (not adopted).

If the F2 test shows that gaps are frequent or large, this decision will be revisited.

**Result of the gap test (2026-11-30; Javier G. accepts it as the F2 test).** It was not the planned orderly shutdown. SIEM-VM went down abruptly because a script on LAPTOP stopped Hyper-V, and it stayed off for several days (exactly since when is unknown). It came back on 2026-11-30 at 13:44 UTC.
- `wazuh-alerts-4.x-*` indices: the last alert of the 24th is from 23:59:00 UTC and there are no indices from the 25th to the 29th. The 30th was indexed in full from 00:00:28, as soon as the indexer came back.
- Observation from this gap: the days the manager had already rotated were not indexed by themselves; the current day was. It was interpreted at the time as Filebeat only forwarding the active `alerts.json`. The second gap (below) does not fit that interpretation as a general rule, so the mechanism remains **unverified**.
- Gaps do happen in practice (the laptop is used for other things, such as exams). Option B is kept, and as a mitigation **manual reingestion with the official procedure** is adopted (`recovery.py` and an extra path in Filebeat's Wazuh module: https://documentation.wazuh.com/current/migration-guide/restoring/wazuh-central-components.html#restoring-old-logs), within the 30 days of retention from [ADR-003](003-retention-and-disk-alert.md). The procedure is in a playbook.

**Second gap (2026-12-08): it qualifies the previous conclusion.** The indexer did not index from 2026-12-06 at 15:05 until 2026-12-08 at 11:55 UTC (about 45 h, crossing two daily rotations, those of the 6th and the 7th). When it came back, that window was indexed by itself, without reingestion: the indexer's count per UTC day matches the manager's rotated file exactly (Dec 6: 1736 and 1736; Dec 7: 2654 and 2654; [evidence](../../evidence/f2-december-gap.md)).
- Therefore, "less than a day" is not a fixed limit: a gap of about 45 h recovered by itself and one of several days (Nov 25–29) did not.
- **Unverified:** why they behaved differently and where the limit lies. It has not been checked against the Filebeat documentation, so no mechanism is claimed.
- The decision does not change. After each gap the per-day counts are compared (indexer versus `ossec-alerts-DD.json.gz`) and, if anything is missing, the reingestion playbook is applied.

## Consequences

- **Coverage:** detection, notifications and response work 24/7. Search, the risk dashboard (F5) and the F7 queue, if they depend on the indexer, only work with the laptop on. This is declared in the report as a limitation.
- **Production (CLAUDE.md §Production):**
  - The manager runs on SRV-01 with memory and CPU limits and a lower priority than the production service (systemd/cgroups); they are defined in F1.
  - Fixed retention and a disk alert at 80 %.
  - Manager ports open in UFW only to the LAN and to `wg0`.
  - Installation with express approval, a rollback plan, a production check before, after and 24 h later, and preferably at the weekend.
- **Security:** the manager is on the same host it monitors. If SRV-01 is compromised, the attacker can tamper with detection. This is declared in the report.
- **Laptop VM:**
  - The Hyper-V role must be enabled, which requires rebooting LAPTOP.
  - The VM does not exceed 8 GB. With 3.8 GB free in the one-off measurement, memory will have to be freed to start it (mainly by closing browser tabs).
  - The VM's initial memory and the indexer heap are set in F1, after the resource gate.
- **Production check:** it currently only checks the game server. When MT5 is re-enabled, its own check must be added.
- **Pending measurement:**
  - Repeat the SRV-01 measurement (≥ 24 h, with players and with MT5) when trading is re-enabled.
  - If the free RAM at peak drops below 3 GB plus the limit assigned to the manager, revisit this ADR.
