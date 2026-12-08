# ADR-013: Sigma rules equivalent to the F6 Wazuh rules

- **Status:** accepted by Javier G. on 2026-12-06 (literal answer: "1. a").
- **Date:** 2026-12-06
- **Decided by:** Javier G. The options and the analysis are Claude's.

## Context

The F6 criterion requires rules in `detections/sigma/` "when an equivalent exists". In the first verification of the F6 closure (2026-12-06), the verifier returned FAIL because there was no Sigma rule and their absence was not justified.

Sources consulted on 2026-12-06:

- Sigma specification: [rules](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md), [modifiers](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md), [tags](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-tags.md) and [correlations](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md).
- Public rules from [SigmaHQ](https://github.com/SigmaHQ/sigma). Each custom rule links its counterpart in `references`.

What constrains the translation:

- **The `re` modifier only guarantees a subset of PCRE**: `.`, anchors, quantifiers, character classes, `|` and groups. `\s`, `\b` and `(?:…)` are not in that subset. The Wazuh rules use them, so the translations replace them with `[ ]`, `[^a-z0-9_]` or end of line, and with simple groups. Whenever it is enough, `contains` or `endswith` is used.
- **Sigma has no evaluation order between rules.** In Wazuh, an official rule that is evaluated first takes the event: 92057 with `powershell -e` and a PowerShell parent, or 92075 with `.exe` downloads by certutil. In Sigma, the equivalent also fires in those cases.
- **ATT&CK tags.** pySigma validates against ATT&CK v20.1, where T1070.001 no longer exists. The Sigma log-clearing rules carry `attack.t1685.005` and `attack.defense-impairment`, the current mapping that the Wazuh rule headers already give ([ADR-010](010-mitre-attack-v19-and-wazuh-base.md)).

## Options

1. **(a) Own translation of each Wazuh rule that has an equivalent, tested against the real events in `evidence/`.** Each rule links the closest SigmaHQ rule in `references`. Rule 100940 is not translated and the reason is given.
2. **(b) Reuse SigmaHQ rules instead of translating.** They are community-maintained rules, but they have different logic: some are narrower (`whoami /all`) and others broader (Defender: any 1116). They would not prove what has been validated in Wazuh.
3. **(c) Also translate 100940 as a `temporal_ordered` correlation.** The specification allows it, but grouping by source IP requires a field, and Sigma has no normalized fields for Linux `sshd` logs: SigmaHQ's rules for that source use keywords. It would need an invented field (`src_ip`) that depends on how each SIEM parses it. In addition, the specification warns that the time windows are fixed and can produce false negatives.

## Decision

Option **(a)**, accepted by Javier G.: 10 Sigma rules, which are the 9 validated Wazuh rules that are not correlations plus 100980. Rule 100940 has no Sigma equivalent, for the reasons in (c).

The validation is reproducible with [`scripts/tests/test-sigma.py`](../../scripts/tests/test-sigma.py):
- It converts each rule to SQL with pySigma's `sqlite` backend (sigma-cli 4.1.2, pySigma 2.4.0).
- It runs each rule over the 46 events from all the F6 evidence. Each rule has to fire on exactly the events its Wazuh equivalent fired on and on no others.
- It also runs 64 synthetic cases.
- Before evaluating, it undoes the escaping that Wazuh adds (`\\` and `\"`).

Result on 2026-12-06: `sigma check` reports 0 errors and 0 warnings; the test is OK on the 46 events and the 64 cases (figures after adding the test for 100970 v2). The two precedence differences (92057 and 92075/92016) are declared.

## Consequences

- The Sigma rules have not been run in a SIEM. Their validation is offline, over the real events that did fire the Wazuh rules. That is why they have `status: experimental`. The project's MITRE coverage is still claimed only with the Wazuh alerts recorded in `evidence/`.
- Rule 100980 and its Sigma equivalent have no firing evidence. They have only been tested with synthetic cases and do not count towards the goal.
- The Sigma version of 100970 compares the parent's **full** path in the Wazuh agent exclusion. Javier G. decided the same day to anchor the Wazuh rule too, which only compared the end of the path. The test proves it with an evasion case (`C:\Users\Public\ossec-agent\wazuh-agent.exe`).
- F11 (Microsoft Sentinel) can start from these rules for the KQL queries.
- If a Wazuh rule changes, its Sigma equivalent has to be changed and `test-sigma.py` rerun.
