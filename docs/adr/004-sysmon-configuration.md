# ADR-004: Sysmon configuration on Windows machines

- **Status:** accepted
- **Date:** 2026-11-22
- **Decided by:** Javier G. The proposal is Claude's; Javier G. accepted it on 2026-11-22.

## Context

F2 requires Sysmon on the Windows machines (LAPTOP and PC-02; PC-01 turned out to be the same machine as LAPTOP) with a community configuration justified in an ADR. Sysmon only generates the events its configuration lets through, so the configuration decides which techniques can be detected later (F6) and how much volume reaches the indexer.

Data consulted on 2026-11-22:

- **Sysmon v15.22**, released on 2026-09-10. It is installed with `sysmon64 -i <config>`, the configuration is updated with `sysmon64 -c <config>` and it is uninstalled with `sysmon64 -u`. Events go to `Applications and Services Logs/Microsoft/Windows/Sysmon/Operational` (https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
- **Wazuh** collects that channel by adding to the agent's `ossec.conf` a `localfile` block with `<location>Microsoft-Windows-Sysmon/Operational</location>` and `<log_format>eventchannel</log_format>`. Without that block, the agent only reads System, Application and Security (https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html, https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html).
- **Wazuh agent 4.14.10:** package `wazuh-agent-4.14.10-1.msi`. According to the documentation, it uses 35 MB of RAM on average and works on Windows from XP to Windows 11 (https://documentation.wazuh.com/current/installation-guide/wazuh-agent/index.html, https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html).
- **Lab constraints:**
  - the indexer has limited disk (63G free) and the laptop's RAM is tight ([ADR-002](002-laptop-vm-resources.md));
  - in the future there may be machines with Windows 11 Home (inventory note from 2026-11-19).

## Options

### A. SwiftOnSecurity `sysmon-config`
(https://github.com/SwiftOnSecurity/sysmon-config)

- A single file, commented almost line by line. It presents itself as a starting template and tutorial (*"it should also function as a tutorial for Sysmon"*).
- Deliberately filtered to have little performance impact.
- **Last visible update: 2021-10-17.** It does not map to MITRE ATT&CK. Its own page refers to sysmon-modular as *"a far more exhaustive and detailed approach"* that *"can act as a superset of sysmon-config"*.
- License: the page does not state it (unverified in the repository).

### B. Olaf Hartong `sysmon-modular`, *balanced* profile (`sysmonconfig.xml`)
(https://github.com/olafhartong/sysmon-modular)

- A configuration composed of small XML modules, generated with its tool. The *balanced* profile is *"the regular starting configuration"*.
- **Maintained:** the latest release is from 2026-10-14. MIT license.
- **MITRE ATT&CK mapping** per module, with an ATT&CK Navigator layer. The repository itself warns that the mapping indicates useful telemetry, not that each technique is detected.
- Supports Sysmon 12 to 15; the unversioned aliases correspond to 15.21 (schema 4.91). Whether it supports **15.22 is unverified**: it has to be checked with `sysmon64 -s` against the XML's `schemaversion` header.

### C. Other sysmon-modular profiles

- *excludes-only*: "very verbose". *research*: "extremely verbose", only for short sessions.
- *mde-augment*: designed to complement Microsoft Defender for Endpoint, which is not present here.
- All three generate too much volume for the indexer and the laptop, or do not fit the environment.

### D. Custom configuration from scratch

- It contradicts CLAUDE.md's principle of integrating existing software. In addition, without prior experience with Sysmon filters, the risk of leaving gaps or generating noise is high.

## Decision

**B: sysmon-modular, *balanced* profile (`sysmonconfig.xml`)**, with the file pinned to a specific commit or release and its sha256 recorded in `configs/windows/sysmon/`. The SwiftOnSecurity file is used as reading material to understand the filters; it is not deployed.

Reasons:

1. It is maintained. A 2021 configuration does not cover techniques or LOLBins documented afterwards.
2. The ATT&CK mapping helps F6, which requires a MITRE technique per rule, and the interview question "why do you see this?".
3. *balanced* is the starting point its author recommends; the more verbose profiles do not fit the measured resources.
4. MIT license: it can be versioned in the repository.

## Consequences

- The Sysmon channel's `localfile` block has to be added to the agent on each Windows machine. It will be included in `scripts/enroll-windows.*` (or in a group `agent.conf` on the manager, an F2 decision).
- **Volume:** unmeasured. After deploying on LAPTOP, Sysmon events per hour are counted in the indexer before extending it to PC-02. If the volume threatens the disk (ADR-003, 90-day ISM), documented exclusions are added.
- **False positives and noise:** the *balanced* profile includes generic exclusions. The lab's own noise (Hyper-V, WSL, Docker, Portmaster, the exam script) will be tuned with versioned exclusions.
- **Updates:** if the configuration is changed (`sysmon64 -c`), the new version and its sha256 are recorded. When Sysmon is updated, schema compatibility is checked.
- **Rollback:** `sysmon64 -u` uninstalls the service and the driver. Then the `localfile` block is removed from the agent.
- **Limitation:** Sysmon records telemetry; it does not block anything. Detection depends on the Wazuh rules (stock and F6).
