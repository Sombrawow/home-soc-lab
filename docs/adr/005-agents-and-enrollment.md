# ADR-005: Agents and enrollment

- **Status:** accepted
- **Date:** 2026-11-22
- **Decided by:** Javier G. The proposal is Claude's; Javier G. accepted points 1 and 4 on 2026-11-22, and then points 3 and 5. He approved point 2 and carried it out himself in production that day.

## Context

F2 requires Wazuh agents on SRV-01, on the Windows machines and on LAPTOP, in Active state according to the API, and parameterized scripts to add new machines. After the inventory, PC-01 turned out to be the same machine as LAPTOP, so the machines are LAPTOP, PC-02 and SRV-01.

Starting data:

- **The manager is already on SRV-01** ([ADR-001](001-siem-placement.md)) and monitors itself as agent **000**: the API has shown it as `active` since installation. According to the Wazuh team, *"By default, the Wazuh server monitors itself… a built-in agent with ID: 000"* (groups.google.com/g/wazuh, thread oN5TOuxy82M, and issue wazuh/wazuh#18455). It is a secondary source: it is not on an official documentation page (unverified there).
- **Enrollment:** the authd service (TCP 1515) came with `<use_password>no</use_password>`, and UFW opens 1515 to the LAN. So any machine on the LAN could register an agent and feed fake events into the SIEM. The documentation offers password authentication with `authd.pass` (https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/security-options/using-password-authentication.html).
- **Agent name:** by default it is the hostname (*"By default, it will be the computer name"*, Windows and Linux deployment-variable pages). The real hostname appears in every alert and screenshot, and CLAUDE.md requires sanitizing it.
- **CLAUDE.md rule 3:** Javier G. installs at least one Windows agent (done: LAPTOP) and one Linux agent. The only Linux machine in the inventory is SRV-01, which is already the manager.

## Decisions

1. **SRV-01 does not get a separate agent; the manager's agent 000 covers it.**
   - Rejected alternative: installing `wazuh-agent` on the same host. Both packages install into `/var/ossec` and the documentation consulted does not cover that deployment (whether the packages are incompatible is unverified in the documentation). It would also be one more change in production with no gain in visibility.
   - `scripts/enroll-linux.sh` refuses to install if it detects `wazuh-manager`.
2. **Password-based enrollment** (`use_password yes` and `authd.pass` 640 root:wazuh, random and generated on SRV-01). Applied on 2026-11-22 under §Production, with approval, rollback and a check before and after (private log).
   - The password **never goes on the command line** or in the deployment variables. The scripts ask for it interactively, without echoing it, write it to `authd.pass` with restricted permissions and delete it after enrollment.
   - Alternative not adopted for now: verifying the agent with certificates (`WAZUH_REGISTRATION_CERTIFICATE`/`KEY`). It would require issuing a certificate per machine with the internal CA; it remains an improvement for a larger environment.
3. **The agent name is the inventory alias** (`LAPTOP`, `PC-02`…), not the hostname. Both scripts require it as a parameter and validate its format.
4. **Practice Linux agent on SIEM-VM** (installed by Javier G. with `scripts/enroll-linux.sh`), to satisfy rule 3 and test the Linux script.
   - Cost: the VM monitors the host running the indexer and the dashboard, with about 35 MB of RAM on average according to the agent documentation. The VM had 1389 MB available before installing and 1232 MB after; the difference includes cache variation and the agent has not been measured on its own.
   - Alternative: a separate disposable Linux VM. It would cost more RAM on a laptop that is already tight ([ADR-002](002-laptop-vm-resources.md)).
5. **Pinned version (4.14.10-1)**, the same as the manager. On Linux, the repository is disabled and the package is held (`hold`) after installation, as the documentation recommends, to avoid updates that put the agent ahead of the manager.

## Consequences

- An enrollment attempt with a wrong password is rejected by the manager, and the agent logs it as `ERROR: Invalid password. Unable to add agent (from manager)` (seen on LAPTOP on 2026-11-22). On the manager it leaves `wazuh-authd: ERROR: Invalid password provided by <IP>. Closing connection.` (seen on 2026-11-22 during SIEM-VM's first attempts). It is a candidate source for F6: it indicates an unauthorized agent.
- Changing the password requires updating it in Javier G.'s password manager. It presumably does not affect agents already enrolled, which use their `client.keys` (unverified).
- PC-02 is pending, waiting until Javier G. can access the machine.
- If SRV-01 is compromised, agent 000 and the manager fall together: this is the limitation ADR-001 already declares.
