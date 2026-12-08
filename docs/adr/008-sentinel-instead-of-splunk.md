# ADR-008: Microsoft Sentinel instead of Splunk (F11)

- **Status:** accepted
- **Date:** 2026-12-02
- **Decided by:** Javier G. (2026-12-02). Javier G. asked to add Sentinel because, in his view, it is what most companies use. Claude proposed how to fit it in and Javier G. chose that option.

## Context

The original plan had an optional phase F11 with Splunk Free, to practice a second SIEM and a second query language (SPL). Javier G. asks to bring in Microsoft Sentinel.

Data consulted on 2026-12-02:

- **Cost.** Sentinel is an Azure service. When it is enabled on a Log Analytics workspace, the first 10 GB/day of the Analytics plan are free for 31 days. During that trial, neither Log Analytics ingestion nor Sentinel analysis is charged up to that limit ([billing](https://learn.microsoft.com/en-us/azure/sentinel/billing)). After that it is paid per GB ingested; the price in the chosen region is unverified.
- **Portal.** Management of Sentinel in the Azure portal is retired on 31 Mar 2027. After that it will only be managed from the Microsoft Defender portal ([official announcement](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/update-new-timeline-for-transitioning-sentinel-experience-to-defender-portal/4490464), updated on 30 Jan 2026).
- **Market.** How many SOC L1 job offers in Spain ask for Sentinel versus Splunk or other SIEMs has not been measured. The claim "most companies use it" is Javier G.'s and is unverified.
- **Resources.** Sentinel does not consume lab RAM except for the collection agent on LAPTOP. Splunk Free would have to run on LAPTOP or in the VM, which are already tight ([ADR-002](002-laptop-vm-resources.md)).

## Options

1. **Replace Wazuh with Sentinel.** Rejected: it throws away the work of F1–F4, which already has a PASS. In addition, after the trial month it would have to be paid for every day or the SIEM would be left without data, and the home logs would go out to the cloud.
2. **Both Sentinel and Splunk.** Rejected: it doubles the rule translation work and Splunk competes for LAPTOP's RAM.
3. **Sentinel now, before F5/F6.** Rejected: there would be few validated rules to translate to KQL and days of the free trial would be spent without content.
4. **Sentinel replaces Splunk in F11, after F6.** Chosen.

## Decision

F11 becomes Microsoft Sentinel, as a complement to Wazuh (which remains the main SIEM). Conditions, recorded in CLAUDE.md:

- It starts after F6. The 31-day trial is only activated when there are validated rules to translate to KQL.
- Sources: LAPTOP only (Windows security events and Sysmon). SRV-01 is left out because of §Production.
  - The collection path on a machine that is not in Azure is unverified. Preliminary reading: Azure Monitor Agent with Azure Arc. It is confirmed in the documentation before installing anything, and the installation goes through the resource gate.
- Before ingesting data: a daily ingestion cap on the workspace and a budget alert in Azure. When the trial ends, the workspace is disabled or deleted, unless Javier G. decides to pay.
- Deliverables: 5 KQL analytics rules equivalent to F6 rules, each with sanitized firing evidence; one incident handled end to end in the Defender portal; queries in `detections/sentinel/`.

## Consequences

- The project practices two detection languages: Wazuh XML rules and KQL. Each rule is written twice, and the KQL version only counts with firing evidence.
- LAPTOP's telemetry goes out to Azure during the trial. It is sanitized like everything else before evidence is brought into the repository.
- Coverage in Sentinel is smaller than in Wazuh: LAPTOP only and only during the trial. The report states it that way and does not present it as a second SIEM in production.
- Splunk is out of scope. If a new resource measurement allowed it, it would be reconsidered in another ADR.
