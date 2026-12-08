# ADR-002: Resources of the SIEM VM on the laptop

- **Status:** accepted
- **Date:** 2026-11-19
- **Decided by:** Javier G.

## Context

According to [ADR-001](001-siem-placement.md), the Wazuh indexer and the Wazuh dashboard go in an Ubuntu Server 24.04 VM on Hyper-V on LAPTOP (15.7 GiB of RAM). The project caps that VM at 8 GB. It remains to decide how much RAM it gets and with what indexer heap.

### Measurement on LAPTOP

One sample per minute was taken for 2 h 40 min (160 samples) under typical laptop use: browser, Claude Code, Spotify and applications with WebView2. The value is `Win32_OperatingSystem.FreePhysicalMemory`.

| Minimum | p5 | Median | Mean | Maximum |
|---|---|---|---|---|
| 4.49 GB | 5.41 GB | 6.76 GB | 6.72 GB | 8.54 GB |

The largest consumers are the browser (1.4–4.0 GB), Claude Code (1.4–2.0 GB), Memory Compression (0.7–1.45 GB) and svchost (~1.3 GB). Spotify (~0.9–1.25 GB) is only among the top five during the first 22 minutes.

*Unverified:* whether `FreePhysicalMemory` includes *standby* memory. If it does not, the RAM actually available is somewhat higher.

### Official requirements

- **Indexer and dashboard:** minimum of 4 GB of RAM and 2 cores each, as separate nodes. The sources are in the ADR-001 table.
- **Indexer heap:** Wazuh recommends **half of the system's RAM**, with `-Xms` equal to `-Xmx`, and locking the JVM's memory (`bootstrap.memory_lock: true` and `LimitMEMLOCK=infinity`) so that it never goes to swap.
  - https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-indexer-tuning.html
  - https://documentation.wazuh.com/current/installation-guide/wazuh-indexer/step-by-step.html

## Options

| Option | Evaluation |
|---|---|
| **1. Fixed 6 GB, on only during lab sessions** (with Spotify closed and fewer tabs open) | At the measured median, the host is left with ~0.7 GB. Closing Spotify and tabs frees memory, although how much has not been measured (*unmeasured estimate*). The median was taken almost entirely with Spotify outside the top five, so closing it contributes little. Most of the margin comes from the browser. It is a predictable configuration, compatible with locking the JVM's memory. It is below the sum of the minimums (4 + 4 GB). **Chosen.** |
| 2. 4–5 GB with a capped heap | Further from the official minimums, with a risk that the indexer or the dashboard will not start or will be very slow. Rejected. |
| 3. Hyper-V dynamic memory | The JVM heap is fixed and locked in RAM, so Hyper-V could not reclaim that memory. The advantage of dynamic memory disappears (*unverified* in Microsoft's documentation). Rejected. |
| 4. Fixed 8 GB | It is the maximum allowed. With the measured median (6.76 GB free), the host would start paging. Rejected. |

## Decision

Option 1, decided by Javier G.:

- **VM memory:** 6 GB, fixed (no dynamic memory).
- **Indexer heap:** `-Xms3g -Xmx3g`, half of the VM's RAM, as Wazuh recommends. Memory locking enabled.
- **Use:** the VM is only switched on during lab sessions. Before starting it, Spotify and the browser tabs that are not needed are closed.

## Consequences

- **Declared limitation:** the indexer and the dashboard share 6 GB, below the 4 + 4 GB minimum for separate nodes. With 4 agents it is expected to work (*unverified*). It is checked in F1: the indexer starts, `mlockall` returns `true` and the cluster is green or yellow. For `mlockall`, the command from the tuning documentation is `curl -k -u <user>:<password> "https://<INDEXER_IP>:9200/_nodes?filter_path=**.mlockall&pretty"`.
- **Coverage:** no change from ADR-001. Search and the dashboard are only available with the VM on.
- **Review:** this ADR is revisited if in F1 the indexer shows memory errors (`OutOfMemory`, *circuit breakers*) or if the host pages with the VM on. The alternative is to go up to 7–8 GB by closing more applications during sessions.
- **Measurement:** in the sampling script, the decimal comma of the `es-ES` locale broke the CSV. Future measurements format with `[cultureinfo]::InvariantCulture`.
