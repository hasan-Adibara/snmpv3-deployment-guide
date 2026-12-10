# SNMPv3 deployment: the protocol is secure, the deployment decides everything, and the migration is not finished until v2c no longer answers

SNMPv3 deployments usually happen for the wrong reason and stop at the wrong depth. The wrong reason: an auditor flagged SNMPv2c, so v3 got enabled alongside it -- and v2c stayed listening. The wrong depth: authNoPriv gets declared done, when authPriv is the actual control, and the engine-level access controls that make v3 meaningful never get configured.

From the red-team side, SNMP remains one of the highest-yield information disclosure protocols on internal networks: a single UDP 161 datagram with a valid credential returns sysDescr, which hands over the exact OS and version for CVE matching, and a handful of walks produce the interface, routing, and connection tables that map a network. Every v3 deployment I assess teaches the same lesson: the protocol is secure, but the deployment decides everything.

## Why v2c keeps surviving migrations, and why that is the real finding

SNMPv2c authentication is a community string -- a plaintext password transmitted in every packet, guessable, sniffable, and frequently left at vendor defaults (`public`, `private`, or something derived from the hostname). When organizations "migrate," they add v3 users without removing v2c communities, because removing v2c risks breaking a collector nobody remembers owning. The cryptographic upgrade protects nothing: the same OID tree stays readable over v2c with a guessable string.

The attack economics are absurd in the attacker's favor -- snmpstatus probes with default communities, then walks build the map:

```
# probe with the default first; a working default community is a HIGH finding
snmpstatus -v 2c -c public 10.1.0.5
# if it answers: enumerate the system group and the route table
snmpwalk -v 2c -c public 10.1.0.5 1.3.6.1.2.1.1        # system
snmpwalk -v 2c -c public 10.1.0.5 1.3.6.1.2.1.4.21     # ipRouteTable
snmpwalk -v 2c -c public 10.1.0.5 1.3.6.1.2.1.25.4.2.1.2  # hrSWRunName
```

That last subtree -- HOST-RESOURCES-MIB hrSWRun -- is where the finding stops being "information disclosure" and starts being an operations inventory: process lists and installed software (hrSWInstalled, 1.3.6.1.2.1.25.6.3) on every agent that answers. The migration is not complete until v2c is disabled on the agent, full stop; anything else is v3 as decoration, and the honest report language is that the network's inventory is readable by anyone who guesses a word.

## authNoPriv is the halfway point people mistake for the destination

SNMPv3 defines three security levels, and most deployments ship authNoPriv: the user authenticates (HMAC-SHA-96 or the SHA-2 variants -- `authSHA-256`, `authSHA-384`, `authSHA-512` -- where the implementation supports them; MD5 authentication should be retired wherever possible) but the payload travels in cleartext. The reasoning is always "it is just monitoring data." The payload is the network's own inventory: sysDescr, ifTable, ipAddrTable, ipRouteTable, the TCP and UDP connection tables, sometimes process and installed-software tables.

On an internal network where an attacker has any packet position -- a compromised host, a spoofed trunk, an on-path position via the same L2 weaknesses that break NTLM -- cleartext SNMP is a passive reconnaissance feed running continuously, for free, forever. authPriv encrypts the PDU (AES-128, `privAES-128`, being the common baseline, with AES-192/256 variants on modern implementations), removing the passive collection channel entirely. The delta in configuration effort between authNoPriv and authPriv is a privacy protocol and a passphrase. The delta in attacker economics is the difference between a sniffable network inventory and nothing.

## The engine ID and VACM are where v3 gets misconfigured into uselessness

The part most migration guides skip: v3's security is keyed to the agent's engine ID (snmpEngineID, 1.3.6.1.6.3.10.2.1.1), and authentication and privacy keys are localized to that engine per RFC 3414's key-localization mechanics. Two failure modes dominate real estates. First, identical user credentials deployed with a predictable or duplicated engine ID pattern across a fleet: a guessable engine ID plus weak passphrases turns key localization from per-device entropy into fleet-wide math, and offline dictionary attacks against captured v3 traffic become tractable -- which is why passphrase length policy for SNMP users should match service-account policy, not "something we typed once." Second, view-based access control (VACM) left at default: a user in a group with read access to the entire OID tree. v3 users should be scoped with views the way database accounts are scoped -- a monitoring user gets the system and interface subtrees, not the whole MIB:

```
# Cisco IOS: scoped user, view, ACL, authPriv -- the complete block
snmp-server view SYSVIEW 1.3.6.1.2.1.1 included
snmp-server view SYSVIEW 1.3.6.1.2.1.2 included
snmp-server view IFVIEW  1.3.6.1.2.1.31.1.1 included
snmp-server group MON-GRP v3 priv read SYSVIEW read IFVIEW access 99
snmp-server user snmpmon MON-GRP v3 auth sha <authpass> priv aes 128 <privpass>
access-list 99 permit 10.90.0.0 0.0.0.255
```

## The write-access question

Not hypothetical. A v3 user with SET privileges is a device-reconfiguration primitive -- interface shutdown, config copy via the CISCO-CONFIG-COPY-MIB `ccCopyEntry` mechanism. Any deployment that has not explicitly answered "which users can SET" has not finished.

## ACLs: v3 authentication is not authorization

The most common conceptual error is treating protocol authentication as access control. It is not: v3 proves the user; the network still decides whether that user should be asking this device anything. Every agent should bind SNMP to a source ACL permitting only the monitoring servers -- the `access` clause in the group definition above, or the equivalent on Linux with `createUser`/`rouser` lines plus iptables/nftables scoping of UDP 161, and on Windows with the "Accept SNMP packets only from these hosts" setting in the service properties. Without it, valid v3 credentials leaking from one part of the estate -- config backups, NMS exports, hardcoded in a monitoring template -- work against every device. With source ACLs a leaked credential is a single-device problem; without them it is a fleet-wide master key. This is the same reasoning as VTY access-classes on IOS, and it is missed for the same reason -- the protocol layer looks like it already solved the problem.

## Migration is a decommissioning project, not an enabling project

Why does v2c still answer, years after the "migration"? Because the sequence was never a decommissioning. The sequence that works, learned across carrier and enterprise networks: inventory every agent and every community in use first (config backups contain the truth the monitoring team's documentation does not); deploy v3 users with authPriv alongside v2c, scoped with views and source ACLs; watch traffic to find what still speaks v2c -- the sniffing period is where you discover the forgotten collector; only then disable v2c, with a rollback window. Skipping discovery is why v2c never dies: you break the one collector nobody remembered, take an outage, and the organization's memory of "the SNMP migration caused an incident" outlives every security argument. Budget the discovery time or the migration quietly reverses itself.

| Deployment stage | Observable state | Attacker position | Remediation cost |
|---|---|---|---|
| v2c with defaults | sysDescr + tables on one guess | full internal map, CVE matching | minutes |
| v3 added, v2c alive | both languages answer | old language still works | hours (discovery) |
| v3 authNoPriv | cleartext PDUs on the wire | passive inventory feed | low (add priv) |
| v3 authPriv, no VACM scope | full MIB readable by valid users | one leak = whole MIB | low (add views) |
| v3 authPriv + views + source ACLs | scoped, encrypted, source-bound | per-device exposure only | the actual destination |

On detection: the strongest signal in an environment migrating to v3 is simply SNMPv2c traffic volume -- any v2c packet on the wire after the cutover date is either a forgotten collector or an attacker, and there is no third option, which makes it one of the few near-false-positive-free detections in network monitoring. Mirror that discipline onto v3 itself: monitor for SNMP authentication failures (`authenticationFailure` traps, and the net-snmp `snmpd` log lines for unknown users) as a probe indicator, alert on any SNMP packet from sources outside the ACL, and treat the appearance of write-class OIDs in traffic (SET requests, `ccCopyEntry` activity) as an incident rather than an anomaly -- a monitoring system has no legitimate reason to reconfigure an agent.

An agent that speaks two languages tells your whole inventory to whoever asks in the old one; the migration is finished when v2c no longer answers, not when v3 starts to.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
