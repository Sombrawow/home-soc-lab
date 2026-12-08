# ADR-006: Network visibility, dnsmasq DNS and Suricata on SRV-01

- **Status:** accepted
- **Date:** 2026-11-22
- **Decided by:** Javier G. The proposals are Claude's.

## Context

F3 requires ingesting the logs of SRV-01's DNS with its decoder and running Suricata on SRV-01 on the LAN interface and on wg0. There is no port mirroring on the router ([ADR-001](001-siem-placement.md)), so Suricata on SRV-01 only sees traffic entering or leaving SRV-01 (including traffic through the WireGuard tunnel that terminates on it) and LAN broadcast.

Data (2026-11-22):

- The LAN DNS is dnsmasq on SRV-01: the router hands it out over DHCP as the primary DNS. It already has `log-queries` and `log-facility=/var/log/dnsmasq.log`, with daily logrotate and 14 days. **~570 queries per hour (~13,700 per day)** are measured. The lines carry no hostname (`Nov 22 14:47:21 dnsmasq[PID]: query[A] … from <IP>`). Options reference: https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html.
- Wazuh 4.14.10 does not include a dnsmasq decoder: a `grep` in `/var/ossec/ruleset` does not find one.
- Suricata:
  - Ubuntu 24.04 offers 7.0.3 (universe). Its security tracker shows ≥ 10 CVEs from 2026 in *Needs evaluation* state for noble (https://ubuntu.com/security/cves?package=suricata).
  - OISF's official PPA publishes **8.0.8** for noble, dated 2026-10-30. This is according to the Launchpad API; the PPA's signing key is `121504ADE276E141AD704A75AC10378CF205C960`. The Suricata documentation (https://docs.suricata.io/en/latest/install/ubuntu.html) and the Wazuh documentation (https://documentation.wazuh.com/current/proof-of-concept-guide/integrate-network-ids-suricata.html) recommend the PPA.
- Consent (CLAUDE.md rule 6): the DNS and the LAN are used by people other than Javier G., and friends who only play on the Valheim server come in through wg0.

## Decisions

1. **All LAN DNS queries are logged.** Javier G. declares that all LAN users have given their consent and that anyone who connects in the future is informed and accepts it.
   - Rejected alternatives: filtering in Wazuh by client IP, which still leaves third parties' queries in SRV-01's syslog; and logging only failures (`log-queries=only_failed`), with less visibility.
2. **Custom decoder and rules** (`detections/wazuh/dnsmasq_decoders.xml` and `dns_rules.xml`, IDs 100200–100219):
   - The predecoder takes `dnsmasq[PID]:` as the hostname, so the decoder is anchored with a PCRE2 `prematch` on the message, not on `program_name`. The first attempt, with OS_Regex, did not match in `wazuh-logtest`.
   - Normal activity goes to **level 0**: it is processed and can be used in correlation, but it does not generate an alert, so as not to index ~13,700 events a day.
   - Only the cases of interest alert: the test domain `soc-test-*.example` (level 3, F3 and F4 validation) and, later, domains from threat intel lists (F9) and NXDOMAIN frequency (F6).
   - Rejected alternative: enabling `logall` (event archives) to have everything in the indexer. It is volume with no detection value, on a 63G indexer.
3. **Suricata on eno1 and on all of wg0, including friends' peers** (198.51.100.128/25). Javier G. confirms that those users are informed and consent (2026-11-22).
   - Rejected alternative: excluding them with a BPF filter (`not net 198.51.100.128/25`), which was Claude's initial proposal, so as not to inspect third parties and to reduce load. It was actually deployed and removed the same day by Javier G.'s decision. That way the IDS also sees the less-trusted peers, which is where unauthorized access would be most likely.
   - Cost: Suricata inspects those peers' Valheim traffic. CPU and RAM consumption is measured after the change.
4. **Suricata 8.0.8 from OISF's official PPA**, not Ubuntu's 7.0.3. Javier G. decides it: Suricata analyzes untrusted traffic, so a parser with unpatched CVEs is exactly what should be avoided.
   - The PPA is restricted with **apt pinning** (`/etc/apt/preferences.d/oisf-suricata-stable.pref`): `suricata libhtp2` at 600 and everything else from the PPA at −1. According to the manual, the specific entry wins over the generic one and a negative priority prevents installation (https://manpages.ubuntu.com/manpages/noble/man5/apt_preferences.5.html). That way an `apt upgrade` cannot replace other production packages with PPA versions. The install simulation confirmed it: only `suricata` came from the PPA, and the dependencies from Ubuntu.
   - **IDS** mode (detects only, does not block; CLAUDE.md forbids blocking on SRV-01). ET Open rules with `suricata-update`, which ships with Suricata since 4.1 and writes to `/var/lib/suricata/rules/suricata.rules` (https://docs.suricata.io/en/suricata-8.0.8/rule-management/suricata-update.html).
   - Service with cgroup limits and a lower priority than production, like the manager (CLAUDE.md §Production).
5. **The stock `suricata.yaml` is not modified.** The settings go in `/etc/suricata/soc-lab.yaml` (with `--include`) and in `--set` from a systemd drop-in (`configs/srv-01/`). Checked with `--dump-config`: the include replaces the whole top-level key. That is why it only contains `af-packet`, and HOME_NET goes with `--set`, because with a `vars:` in the include, EXTERNAL_NET and the other groups were lost.
6. **Documented tuning** (`configs/srv-01/suricata/disable.conf` and `threshold.config`): 2200121 is disabled (Ethertype unknown: 233 of 245 alerts, ~95 %, in the first ~3 minutes with output; layer 2 without IP) and 2048911 (DoH/DoT to Quad9) is suppressed only for SRV-01's stubby upstream. Each entry carries its measurement and its reason. The rest is decided with 24 h of data.
   - **Second round (2026-11-30, with 13.7 h of fast.log, from 00:00 UTC):** 2210064 (STREAM TFO: 788 alerts, all with source 9.9.9.9, Quad9's SYN/ACK replies with TCP Fast Open to stubby's DoT) and 2013744 (no-ip: 27, all with source SRV-01, the `noip2` client) are suppressed. Both only for that source. A dynamic DNS signature from another machine is of interest (common C2 infrastructure, T1568), and TFO data from another IP may indicate IDS evasion. After reloading the rules, suricata.log shows "Threshold config parsed: 3 rule(s) found".
   - Kept unchanged: 2028651 (Steam User-Agent, 22) and 2013504 (APT User-Agent, 21), which correspond to expected SRV-01 activity and have low volume, and 2210020 (STREAM out of window, 13).
   - Volume measured on 2026-11-30: eve.json takes ~150 MB a day uncompressed and ~9–14 MB compressed. With 7 rotations, about 250 MB must be allowed for on SRV-01.
7. **Encrypted DNS on phones: accepted as a declared limitation** (Javier G.'s decision of 2026-11-22, completed on 2026-11-30). The router hands out over DHCP a public secondary DNS (AdGuard) in addition to dnsmasq. With Android's "Private DNS" set to *Automatic*, the F4 test query did not reach dnsmasq. Most likely it traveled encrypted (DoT), but it was not captured (inference, unverified). The Rethink app, which AND-01 uses, by default sends all DNS over DoH to its servers: "`https://sky.rethinkdns.com/rs` … is the default DNS endpoint on the app" (https://github.com/celzero/rethink-app, README). It was disabled during the test (reported by Javier G. on 2026-11-30).
   - Rejected alternative: removing the secondary DNS from the router's DHCP. If SRV-01 goes down, the whole LAN is left without DNS.
   - Rejected alternative: configuring each device (disabling Android's Private DNS and Chrome's "Secure DNS", or putting Rethink in *DNS Proxy* mode towards SRV-01). It depends on the configuration of each phone and each app, it cannot be enforced without MDM, and Rethink does not switch DNS depending on the Wi-Fi network: it is a requested and unimplemented feature in https://github.com/celzero/rethink-app/issues/1130 (unverified whether a recent version adds it). With *DNS Proxy* towards SRV-01, the phone is left without DNS away from home.
   - Optional mitigation, not applied: Rethink in *System DNS* mode (https://github.com/celzero/rethink-app/issues/2161 lists the DNS server types). On the home Wi-Fi it uses the DHCP DNS; away from home, the carrier's. In exchange, Rethink's blocklists are lost.

## Consequences

- **CLAUDE.md's test (`curl http://testmynids.org/uid/index.html`) no longer works:** the domain is parked and does not return the test content (2026-11-22). It is replaced by a UDP datagram with `uid=0(root) gid=0(root) groups=0(root)` to the *discard* port (9) of another LAN machine. It fires signature 2100498, which is `alert ip any any -> any any`, and does not depend on third parties (`evidence/f3-suricata-2100498.json`).
- Lesson: `suricata -T` run as root created `eve.json`, `fast.log` and `stats.log` owned by root. The service, which drops to `suricata`, could not open them (`logopenfile: Permission denied`) and kept detecting without writing until the permissions were fixed and it was restarted. Configuration tests are run with `-l` pointing at a temporary directory.

- Network visibility is limited to SRV-01's traffic and to wg0's (all peers). LAN traffic from LAPTOP, PC-02 and AND-01 does not pass through SRV-01, except DNS. It is a limitation declared in the report.
- **DNS visibility of phones (F4, decision 7):** with Android's Private DNS on *Automatic* and Chrome's Secure DNS enabled, the test query **did not reach dnsmasq** (0 alerts 100202). The effect of each setting separately and that of Rethink on DoH have not been measured (unverified), although the same is to be expected. That traffic goes straight to the router, so Suricata does not see it either. With encryption disabled, it did arrive (`evidence/f4-dns-mobile.json`). It is declared in the report (§7). In a company: enforce the corporate DNS and block DoT (TCP 853, RFC 7858: https://www.rfc-editor.org/rfc/rfc7858) and known DoH resolvers at the perimeter.
- **AND-01 through the WireGuard tunnel:** UFW denies it access to SRV-01 over wg0, including port 53, so its DNS through the tunnel probably does not go through dnsmasq (unverified). In that case, over wg0 only Suricata would see it, as traffic, not as logged queries. It is declared in the report (§7).
- dnsmasq keeps 14 days of logs on SRV-01. Alerts follow the retention in [ADR-003](003-retention-and-disk-alert.md).
- The PPA is not part of Ubuntu's automatic security updates (the unattended-upgrades configuration on SRV-01 is unverified). New Suricata versions have to be reviewed by hand.
- Suricata adds CPU and RAM consumption in production: it is measured before and after and limited with cgroups.
