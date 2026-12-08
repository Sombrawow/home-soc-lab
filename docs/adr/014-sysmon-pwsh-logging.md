# ADR-014: Logging PowerShell 7 (pwsh.exe) in Sysmon

- **Status:** accepted (validated on LAPTOP on 2026-12-08)
- **Date:** 2026-12-08
- **Decided by:** Javier G. ("fix it", 2026-12-08, about the pwsh.exe blind spot declared in rule 100960 and in the README). The technical proposal is Claude's.

## Context

The Sysmon configuration from [ADR-004](004-sysmon-configuration.md) (sysmon-modular 15.21, *balanced* profile, unmodified) logs process creation for `powershell.exe` and `powershell_ise.exe` by `OriginalFileName` (`configs/windows/sysmon/sysmonconfig-15.21.xml`, l. 2702-2704), but not for `pwsh.exe`. `pwsh.exe` only appears in the `Clear-EventLog` rule (l. 2213-2216) and in sections for other event types. Consequence: `pwsh -EncodedCommand …` does not generate Sysmon EventID 1 and [100960](../../detections/wazuh/t1059_encoded_powershell.xml) cannot see it, even though its expression already accepts `pwsh.dll`.

Data consulted on 2026-12-08:

- **sysmon-modular:** the latest published release is still `configs-a45dedb13a43` (2026-10-14), the one already in use (https://github.com/olafhartong/sysmon-modular/releases). The module `1_process_creation/include_suspicious_powershell.xml` only filters on `CommandLine` (FromBase64, gzip, decompress, http, replace) and does not include `pwsh` (https://github.com/olafhartong/sysmon-modular/blob/master/1_process_creation/include_suspicious_powershell.xml). Updating does not solve it.
- **Sysmon (Microsoft Learn):** "exclude matches take precedence"; the `image` condition matches the full path or just the image name; the default condition is `is` (https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
- **OriginalFileName of pwsh.exe:** it does not appear in the official sources consulted (`src/powershell-win-core/powershell-win-core.csproj` and `PowerShell.Common.props` in the PowerShell/PowerShell repository). Checked later on a real event: `pwsh.dll` (see Validation).

## Options

- **A. Modify the sysmon-modular file in place.** Simple, but it breaks ADR-004's "unmodified" and the sha256 check against the project's `SHA256SUMS`.
- **B. A derived, reproducible file.** The original is not touched. `scripts/generate-sysmon-soc.py` checks its sha256 and adds two entries to the existing `ProcessCreate onmatch="include"` (same `RuleGroup`, `groupRelation="or"`): `Image condition="image" pwsh.exe` (normal path) and `OriginalFileName condition="is" pwsh.dll` (renamed binary). Output: `configs/windows/sysmon/sysmonconfig-15.21-soc.xml`, with its own sha256.
- **C. Wait for sysmon-modular to include it.** There is no date and the blind spot stays open.
- **D. Accept the blind spot** and declare it (the situation so far). Javier G. decided to fix it.

## Decision

**B.** It keeps the original verifiable against its project, the lab's own change is isolated in 4 lines with its reason, and it can be regenerated when sysmon-modular is updated. The entries go inside the existing `RuleGroup` so as not to depend on how Sysmon combines several `RuleGroup`s of the same event type (unverified).

## Consequences

- **Before applying:** on LAPTOP, `(Get-Item (Get-Command pwsh).Source).VersionInfo.OriginalFilename`. If it is not `pwsh.dll`, the value is corrected in the script, the file is regenerated and the sha256 changes.
- **Applying:** `Sysmon64.exe -c sysmonconfig-15.21-soc.xml` on each Windows machine (administrator; Javier G. runs it). **Rollback:** `Sysmon64.exe -c sysmonconfig-15.21.xml`.
- **Validation:** `pwsh -EncodedCommand <Base64>` launched from cmd on LAPTOP (from PowerShell, official rule 92057 takes the event before 100960) → Sysmon EventID 1 and alert 100960 in the indexer, with evidence in `evidence/`. Until then, pwsh coverage is not claimed.
- **After validating:** `scripts/enroll-windows.ps1` switches to the derived file by default (path and `-SysmonConfigSha256`), and `configs/windows/sysmon/README.md` adds its row.
- **Volume:** each `pwsh.exe` generates an EventID 1. Little is expected on LAPTOP (interactive use); it is measured a week later, as in ADR-012.
- **Residual risk:** sysmon-modular's exclusions still win. A `pwsh.exe` launched by a process already excluded by `ParentImage` (e.g. NVIDIA updaters or Google Update) is not logged. Nor is PowerShell hosted inside another process without creating `pwsh.exe` (runspaces in .NET); that would need the PowerShell/Operational channel, which LAPTOP does not send.
- **Updating sysmon-modular:** the original is replaced, `SOURCE_SHA` in the script and the table in `configs/windows/sysmon/README.md` are updated, and the derived file is regenerated.

## Validation (2026-12-08)

- **Applying (Javier G., administrator PowerShell on LAPTOP):** the derived file's sha256 checked (`b4a0b84c…55d4`), a copy of the configuration in force saved to `%TEMP%\sysmon-config-antes.txt` and `Sysmon64.exe -c sysmonconfig-15.21-soc.xml` → "Configuration file validated. Configuration updated." (Sysmon v15.22, schema 4.91).
- **LAPTOP does not have PowerShell 7 installed.** That is why the prior `OriginalFilename` check failed, and the file was applied without it. For the test, the official portable ZIP `PowerShell-7.7.0-win-x64.zip` was used (https://github.com/PowerShell/PowerShell/releases/tag/v7.7.0, sha256 `7c74e03b20a75b59715847439d046a6214b1863ee79b187872980f139bb4a05f`, checked by Javier G.), extracted to `C:\Users\Public\pwsh-prueba` and deleted afterwards. It is the scenario of an attacker who brings their own pwsh.
- **Test (Javier G., non-administrator cmd):** `pwsh.exe -NoProfile -EncodedCommand <Base64>` (12:03:33 UTC) and the renamed copy `upd.exe` (12:03:40 UTC) → Sysmon EventID 1 with `originalFileName` **pwsh.dll** and parent `cmd.exe` → alert **100960** (level 8, T1059.001) in both cases. It comes in through both entries: `Image` in the first and `OriginalFileName` in the renamed one.
- **Additional official rules:** 92151 (level 12, EventID 7: a binary that is not `powershell.exe` loads `System.Management.Automation.dll`) and 92213 (level 15, EventID 11: `__PSScriptPolicyTest_*.ps1` in Temp, a file PowerShell creates at startup). 92213 is a known false positive. Together they add up to 3332 alerts in the previous 30 days: it is noise that already existed and has to be tuned before F7.
- **Evidence:** key `adr_014_pwsh` in [`evidence/f6-t1059-encoded-powershell.json`](../../evidence/f6-t1059-encoded-powershell.json).
- **Pending:** measure the volume of pwsh EventID 1 a week later.
