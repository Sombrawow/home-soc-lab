# ADR-009: Windows false-positive tuning

- **Status:** accepted by Javier G. on 2026-12-02. The deployment was approved and carried out that day at 12:03 UTC.
- **Deployment and effectiveness:** [`evidence/f6-tuning-before-after.json`](../../evidence/f6-tuning-before-after.json).
- **Date:** 2026-12-02
- **Decided by:** Javier G. Javier G. asked for the recommendation ("how do you recommend tuning it?"); the proposal and the triage are Claude's.

## Context

In the F6 triage (2026-12-02), all alerts of level ≥ 7 from the last 7 days were reviewed. On LAPTOP, five official rules from the Sysmon ruleset added up to **4474 alerts**, almost all of High or Critical risk according to [ADR-007](007-risk-classification-dashboard.md):

| Rule | Level | Alerts (7 d) | Main cause |
|---|---|---|---|
| 92213 | 15 | 2065 | 1528–1529 (depending on the window) are `__PSScriptPolicyTest_*.ps1` in `%TEMP%`: PowerShell creates them at startup, probably to check the execution policy or AppLocker (purpose unverified in Microsoft's documentation; the pattern is observed at every startup) |
| 92910 | 12 | 1732 | Desktop applications (OnVUE, Anki, Discord, installers) open `explorer.exe`; 1425 with `GrantedAccess 0x40` |
| 92205 | 9 | 332 | The same `__PSScriptPolicyTest` artifact when PowerShell runs as SYSTEM (`C:\Windows\SystemTemp`) |
| 92151 | 12 | 218 | `mscorsvw.exe` (.NET NGEN, unverified in documentation) loads `System.Management.Automation.dll` when precompiling it |
| 92058 | 12 | 127 | 126 are `sdbinst.exe -m -bg` launched by `svchost.exe`: maintenance of the compatibility database (semantics of `-m -bg` unverified in documentation) |

The counts come from queries to the indexer. The `__PSScriptPolicyTest` files come from LAPTOP's two Windows accounts: the everyday one (1231) and the one that runs Claude Code (298).

Without tuning, F7 (the queue only accepts Medium risk or higher) and F8 (High and Critical notifications) would receive hundreds of benign alerts a day. That is alert fatigue: the analyst stops looking.

The definition of 92213 (`if_group sysmon_event_11`, regex on `targetFilename`, MITRE T1105) was taken from issue [wazuh/wazuh#18465](https://github.com/wazuh/wazuh/issues/18465). The issue also points out that its expression, since it does not end in `$`, makes `.js` also match `.json` (still not fixed in 4.14.7, according to the issue itself).

## Options

1. **Exception by user or by process** (e.g. ignore everything launched by the Claude Code account or by `powershell.exe`). Rejected: it creates a blind spot. An attacker running code from that context would be hidden.
2. **Disable the parent rules or lower their level.** Rejected: 92213 and 92910 detect real techniques (T1105, process access). Detection would be lost for everything that is not the benign artifact.
3. **Narrow child exception rules.** Chosen. Each one requires *all* its conditions: exact system process, exact path and name pattern, or exact command line.
4. **Leave it as it is and filter on the dashboard.** Rejected: the noise would still reach the F7 queue and the F8 notifications.

## Decision

Rules in [`detections/wazuh/tuning_windows.xml`](../../detections/wazuh/tuning_windows.xml):

| Rule | Parent | Level | Conditions (all) |
|---|---|---|---|
| 100920 | 92213 | 0 | `powershell.exe` from System32/SysWOW64 and `C:\Users\<u>\AppData\Local\Temp\__PSScriptPolicyTest_<8>.<3>.ps1/.psm1` |
| 100921 | 92205 | 0 | `powershell.exe` from System32/SysWOW64 and `C:\Windows\SystemTemp\__PSScriptPolicyTest_<8>.<3>.ps1/.psm1` |
| 100922 | 92058 | 0 | Parent `svchost.exe` and exact command line `sdbinst.exe -m -bg` |
| 100923 | 92151 | 0 | `mscorsvw.exe` from `Microsoft.NET\Framework(64)\v4.0.30319` and a load of `System.Management.Automation(.ni).dll` |
| 100924 | 92910 | **3** | Target `explorer.exe` and `GrantedAccess` exactly `0x40` (only `PROCESS_DUP_HANDLE`) |

- 100924 goes down to level 3 instead of 0, to keep a trace (that `0x40` is only `PROCESS_DUP_HANDLE` is unverified in Microsoft's access rights documentation): the parent rule detects a technique (process access) and the `0x40` mask is not enough to inject code, but it does record who touches `explorer.exe`. Any other mask stays at level 12.
- The rest of 92213 is not tuned (about 530 alerts in 7 days: OnVUE, the Visual Studio installer, Chrome extensions, Antra and Discord). They are sporadic installations and seeing them has value.

**Prior validation (2026-12-02):** the 5 expressions were tested against all 7 days of alerts from their parent rule and captured exactly the expected ones: 100920 → 1528 (all the `__PSScriptPolicyTest` in the window), 100921 → 332/332, 100922 → 126/127, 100923 → 218/218 and 100924 → 1425/1732. Seven synthetic cases that must not be captured were not captured: the artifact name written by `cmd.exe`, an `evil.ps1`, a `powershell.exe` outside System32, a double extension `.ps1.exe`, `sdbinst -q` with another database, and accesses to `explorer.exe` with `0x1F0FFF` and `0x1410`. The test used Python's regular expression engine, not Wazuh's pcre2: it is equivalent for these patterns, but it remained to be confirmed in the SIEM after deployment (the alerts must stop arriving).

## Consequences

- **Accepted residual risk:** an attacker who uses the system's PowerShell to write a script named exactly `__PSScriptPolicyTest_xxxxxxxx.xxx.ps1` in `%TEMP%` would not generate alert 92213. To run it, however, they would trigger other rules (process creation, command line), which are not touched.
- Each exception depends on current Windows paths. If they change (a new .NET version, another `SystemTemp` path), the exception stops applying and the noise comes back: the failure is safe, it does not hide anything.
- The exceptions are reviewed when there are more Windows machines (PC-02): what is benign on LAPTOP may not be on another machine.
- This ADR answers a typical interview question: "how do you reduce false positives without creating blind spots?".
