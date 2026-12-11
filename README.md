# SNMPv3 deployment: the protocol is secure, the deployment decides everything, and the migration is not finished until v2c no longer answers

SNMPv3 deployments usually happen for the wrong reason and stop at the wrong depth. The wrong reason: an auditor flagged v2c, so v3 got enabled alongside it -- and v2c stayed listening. The wrong depth: authNoPriv declared done, when authPriv is the actual control and the engine-level access controls that make v3 meaningful never get configured.

From the red-team side, SNMP remains one of the highest-yield information disclosure protocols on internal networks: a single UDP 161 datagram with a valid credential returns sysDescr -- the exact OS and version for CVE matching -- and a handful of walks produce the interface, routing, and connection tables that map a network. Every v3 deployment I assess teaches the same lesson: the protocol is secure, the deployment decides everything.

## The translation tax: why migrations that add never finish

Here is the model that explains why every SNMP migration I have assessed was still half-finished years later: call it the translation tax. SNMP in an enterprise is not one protocol conversation, it is a federation -- dozens of collectors, scripts, dashboards, vendor appliances, and cron jobs, each speaking to each agent in whatever language it learned first. A migration that adds v3 without subtracting v2c forces every legacy consumer to keep working, and legacy consumers are exactly the ones nobody remembers owning. The tax compounds in a second direction -- every agent that still answers v2c is a translation service for the attacker too: an attacker who guesses one community on one agent gets the same OID tree v3 protects on its neighbors. I have priced this tax on every engagement: estates that "completed" their migration typically still have 10 to 30 percent of agents answering v2c, and the agents still answering are rarely random -- they are the oldest, most exposed, most informative devices, the core switches and edge routers whose sysDescr and route tables are the best reconnaissance on the network. The model gives the deployment its only honest completion criterion: not "v3 deployed on N percent of agents," but "v2c answers on zero agents, verified from the wire." Anything short of that is paying the tax forever.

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

Price the guessing honestly. A community dictionary of the top 100 strings (vendor defaults plus hostname derivatives) against a /24 of 254 agents is 25,400 UDP datagrams -- at a modest 20 probes per second that is 21 minutes of entirely stateless traffic, and UDP 161 probes generate no connection logs on most agents and no IDS content on networks that have never cared about SNMP. Hit rates on estates I have tested run from a handful to double digits, and a single hit converts to a full map in minutes: an ipRouteTable walk on a core switch returns hundreds to thousands of varbinds, each a line of topology the attacker never had to scan for. The hrSWRun and hrSWInstalled subtrees turn the finding from information disclosure into an operations inventory. The migration is not complete until v2c is disabled on the agent; anything else is v3 as decoration.

## authNoPriv is the halfway point people mistake for the destination

SNMPv3 defines three security levels, and most deployments ship authNoPriv: the user authenticates (HMAC-SHA-96 or the SHA-2 variants -- `authSHA-256`/384/512 where supported; MD5 should be retired wherever possible) but the payload travels in cleartext. The reasoning is always "it is just monitoring data." The payload is the network's own inventory: sysDescr, ifTable, ipAddrTable, ipRouteTable, the TCP and UDP connection tables, sometimes process and installed-software tables.

On an internal network where an attacker has any packet position -- a compromised host, a spoofed trunk, an on-path position via the same L2 weaknesses that break NTLM -- cleartext SNMP is a passive reconnaissance feed running continuously, for free, forever. Run the collection math: 200 agents polling every 5 minutes generate roughly 2,400 SNMP exchanges per hour, and with authNoPriv every PDU is readable -- over one week that is on the order of 400,000 readable inventory snapshots in any on-path capture, enough to reconstruct the network's topology, version inventory, and interface map without sending a packet. authPriv encrypts the PDU (AES-128, `privAES-128`, the common baseline, AES-192/256 on modern implementations), removing the passive collection channel entirely. The delta in configuration effort between authNoPriv and authPriv is a privacy protocol and a passphrase. The delta in attacker economics is the difference between a sniffable network inventory and nothing.

## The engine ID and VACM are where v3 gets misconfigured into uselessness

The part most migration guides skip: v3's security is keyed to the agent's engine ID (snmpEngineID, 1.3.6.1.6.3.10.2.1.1), and authentication and privacy keys are localized to that engine per RFC 3414's key-localization mechanics -- the stored key is a keyed hash over the passphrase and the engine ID, so the same passphrase produces different keys on different engines. Two failure modes dominate real estates. First, identical credentials deployed with a predictable or duplicated engine ID across a fleet: guessable engine ID plus weak passphrases turns key localization from per-device entropy into fleet-wide math, and offline dictionary attacks against captured v3 traffic become tractable -- which is why SNMP passphrase policy should match service-account policy, not "something we typed once." Second, view-based access control (VACM) left at default: a user in a group with read access to the entire OID tree. v3 users should be scoped with views the way database accounts are scoped -- a monitoring user gets the system and interface subtrees, not the whole MIB:

```
# Cisco IOS: scoped user, view, ACL, authPriv -- the complete block
snmp-server view SYSVIEW 1.3.6.1.2.1.1 included
snmp-server view SYSVIEW 1.3.6.1.2.1.2 included
snmp-server view IFVIEW  1.3.6.1.2.1.31.1.1 included
snmp-server group MON-GRP v3 priv read SYSVIEW read IFVIEW access 99
snmp-server user snmpmon MON-GRP v3 auth sha <authpass> priv aes 128 <privpass>
access-list 99 permit 10.90.0.0 0.0.0.255
```

## The operator decision path: forks where migrations go wrong

Fork one, planning the migration: big-bang cutover or per-device coexistence? The tempting option is the big bang -- one change window, done, no long tail. Wrong turn on a real estate: the federation of forgotten consumers guarantees that a big bang breaks a collector you cannot name, and the organization's memory of "the SNMP migration caused an outage" will outlive every security argument, including the correct ones. Per-device coexistence with a wire-verified decommissioning per device is slower and it finishes; big bangs do not finish, they get paused. Fork three, the one that reveals who actually understands the protocol: the client asks whether authNoPriv is acceptable because "the management VLAN is separate." The tempting option is to agree -- separate VLAN sounds like protection. Wrong turn: the same networks where "separate VLAN" is claimed are the ones my layer 2 findings show are trivially crossable, and an on-path position defeats VLAN separation entirely; encryption at the protocol is the only control that survives the network failing. I write that answer into every report where it comes up, because agreeing to authNoPriv is agreeing to keep the passive feed running.

## ACLs: v3 authentication is not authorization

The most common conceptual error is treating protocol authentication as access control. It is not: v3 proves the user; the network still decides whether that user should be asking this device anything. Every agent should bind SNMP to a source ACL permitting only the monitoring servers -- the `access` clause in the group definition above, or the equivalent on Linux with `createUser`/`rouser` lines plus iptables/nftables scoping of UDP 161, and on Windows with the "Accept SNMP packets only from these hosts" setting in the service properties. Without it, valid v3 credentials leaking from one part of the estate -- config backups, NMS exports, hardcoded in a monitoring template -- work against every device. With source ACLs a leaked credential is a single-device problem; without them it is a fleet-wide master key. This is the same reasoning as VTY access-classes on IOS, missed for the same reason -- the protocol layer looks like it already solved the problem.

## Migration is a decommissioning project, not an enabling project

Why does v2c still answer, years after the "migration"? Because the sequence was never a decommissioning. The sequence that works: inventory every agent and community first (config backups contain the truth the monitoring team's documentation does not); deploy v3 authPriv users alongside v2c, scoped with views and source ACLs; watch traffic to find what still speaks v2c -- the sniffing period is where you discover the forgotten collector; only then disable v2c, with a rollback window. Skipping discovery is why v2c never dies: you break the one collector nobody remembered, take an outage, and the memory of "the SNMP migration caused an incident" outlives every security argument. Budget the discovery time or the migration quietly reverses itself.

| Deployment stage | Observable state | Attacker position | Remediation cost |
|---|---|---|---|
| v2c with defaults | sysDescr + tables on one guess | full internal map, CVE matching | minutes |
| v3 added, v2c alive | both languages answer | old language still works | hours (discovery) |
| v3 authNoPriv | cleartext PDUs on the wire | passive inventory feed | low (add priv) |
| v3 authPriv, no VACM scope | full MIB readable by valid users | one leak = whole MIB | low (add views) |
| v3 authPriv + views + source ACLs | scoped, encrypted, source-bound | per-device exposure only | the actual destination |

## Opsec and cost accounting: pricing the SNMP attack surface

Each SNMP technique has a distinct price for the operator assessing it. Community probing with defaults: nearly free -- stateless UDP, no agent-side logging on most platforms, no network signature where nobody watches SNMP; this is the quietest high-yield probe in internal testing. Broad community dictionaries: still UDP-quiet, but sustained probing trips authentication-failure traps if the agent sends them, so the loud part of SNMP guessing is conditional on the target being monitored -- itself a fact worth testing. Write operations (SET, `ccCopyEntry`) are the nuclear option: on any estate with basic SNMP monitoring, a SET from an unexpected source is an incident, and config-copy activity is archived on most managed devices -- priced accordingly, used only with written authorization. The v3 side has its own accounting: captured authPriv traffic is useless for passive reading but remains a dictionary-attack corpus against weak passphrases, so the cost of a weak SNMP passphrase is paid offline and invisibly. The ranking that decides pacing: probe defaults first, scoped walks second, dictionaries third, writes last and only on paper.

## Failure modes: how v3 deployments fail silently

Each stage has a signature failure, and the wrong recovery erases the control. The collector loses data after view scoping: the view excluded an OID family the dashboards used (commonly HC counters under 1.3.6.1.2.1.31 or a vendor subtree) -- the wrong recovery is widening the view to the whole MIB "for now," which permanently repeals the scoping; the right one is adding the missing subtree deliberately. The engine ID changes (RMA, image upgrade, engineID reconfig) and every user stops authenticating: that is key localization working, and the wrong recovery is recreating users with weaker passphrases; the right one is redeploying user records from config management, which also stops the fleet sharing engine-ID patterns. And the assessor-side failure: snmpwalk times out on an agent snmpstatus reached -- a rate limiter doing its job; the wrong recovery is cranking probe rate at a production device. Every one of these failures is information; the operator who reads the failure instead of fighting it finishes with a better report than the one the attack would have produced.

## The dialectic: the strongest defense, honestly stated, then attacked

Give the protocol its due. A correctly deployed SNMPv3 agent is a genuinely hardened service: authPriv with SHA-2 and AES-256, keys localized per engine, VACM views scoped to read-only subtrees, source ACLs to the NMS, v2c disabled. Against it, replay is dead (the boots/time window kills captured PDUs), injection is dead (every PDU carries an HMAC), passive reading is dead (the scopedPDU is AES-encrypted).

The bypass evolution, in the order it happens. First crack: RFC 3414 forces agents to answer unauthenticated discovery -- a noAuthNoPriv request returns the engineID (usmStatsUnknownEngineIDs), so an attacker maps every SNMP presence in a /24 without tripping an authentication failure. Second crack: key localization itself. The stored key is HMAC(passphrase || engineID), so offline dictionary attacks against captured authPriv traffic are purely a function of passphrase entropy -- passphrases typed by hand in 2010 fall to a GPU rig in hours,. Third crack, the one that wins most engagements: the collector, which holds every agent's v3 credentials, frequently reversible, with monitoring users almost never scoped per-agent.

## End-to-end trace: one GET, from polling cycle to response

Follow one artifact: the NMS polls sysDescr.0 (1.3.6.1.2.1.1.1.0) from agent 10.90.0.5 as user snmpmon, authPriv.

1. Discovery, "unauthenticated -> engine-bound": a
2. Time discovery, "engine-bound -> clock-synced": a second GET returns engineBoots and engineTime; both sides agree on the replay window.
3. Key localization, "passphrase -> per-engine key": the NMS computes localized keys as HMAC over passphrase and engineID, entirely off the wire.
4. PDU construction, "plaintext object -> protected message": the GET becomes a scopedPDU, AES-128-CBC encrypted with a fresh 64-bit salt.
5. The wire, "message -> datagram": one UDP 161 datagram; an on-path attacker sees nothing but entropy.
6. Replay check, "datagram -> timed message": boots and time versus local clock; outside the window means usmStatsNotInTimeWindows and discard.
7. Authentication, "timed -> authenticated": HMAC verified against the localized key.
8. Decryption, "authenticated -> readable": the salt expands the privacy key; the scopedPDU decrypts.
9. Authorization, "readable -> permitted": VACM checks whether 1.3.6.1.2.1.1 is in MON-GRP's view; a user scoped to ifTable only dies here with an authorizationError.
10. Response, "permitted -> answered": the response scopedPDU is encrypted, HMACed, and sent back.



## The same weakness, three tiers of attacker

A script kiddie runs onesixtyone against the internal /24 with "public" and vendor defaults in the list, walks whatever answers with snmpwalk -v 2c. Defenders see a burst of UDP 161 from one source, authenticationFailure traps if armed, and.

An organized intrusion set never scans SNMP. They harvest config files on the first foothold -- the NMS's snmp.ini, Ansible group_vars holding snmpmon credentials -- then speak perfect v3 to exactly the agents already being polled, from the collector's own IP. The tell is semantic: a poll of ipRouteTable from a source that normally only reads interface counters.

The advanced actor does not attack the protocol at all: they read the collector's credential store and walk away -- no SNMP request was crafted, only a file copy, so no SNMP event exists. Kiddies generate volume, intrusion sets generate semantic anomalies, the top tier generates nothing -- volume-threshold detection misses the only adversary that matters.

## A detection rule, with its false-positive budget

The near-zero-FP rule I deploy in Sigma against Zeek's snmp.log -- the post-cutover v2c tripwire:

```yaml
title: SNMPv2c Traffic After Migration Cutover
id: 4c1e7d92-8f3b-4a55-9d21-6b0fa3c2e7a1
status: stable
logsource:
  product: zeek
  service: snmp
detection:
  selection_version:
    version: '2c'
  filter_self:
    id.orig_h|cidr:
      - '10.90.10.0/24'   # legacy NMS excluded during burn-down
  condition: selection_version and not filter_self
falsepositives:
  - legacy collectors pending decommission
```

The budget depends on how honestly the burn-down list is maintained. Where v2c decommissioning was wire-verified per device, the rule fires only on genuine findings -- a forgotten collector after cutover is itself an incident.

## What I would hunt next

Trap receivers first: UDP 162 services accept unauthenticated trap PDUs on almost every NMS I have tested -- an attacker who reaches the receiver can inject a fabricated interface-down storm into the console the SOC watches, a deception primitive nobody prices. Then vendor-specific MIB subtrees: write views and config-carrying OIDs (PPP session credentials, DHCP bindings) keep full access because views are built around what dashboards use. And the successor: gNMI/gRPC streaming telemetry is running through the identical deployment cycle.

On detection: the strongest signal in an environment migrating to v3 is simply SNMPv2c traffic volume -- any v2c packet on the wire after the cutover date is either a forgotten collector or an attacker, and there is no third option, which makes it one of the few near-false-positive-free detections in network monitoring. Mirror that onto v3 itself: monitor authentication failures (traps, snmpd log lines for unknown users) as a probe indicator, alert on SNMP from outside the ACL, and treat write-class OIDs in traffic (SET, ccCopyEntry) as an incident -- a monitoring system has no legitimate reason to reconfigure an agent.

An agent that speaks two languages tells your whole inventory to whoever asks in the old one; the migration is finished when v2c no longer answers, not when v3 starts to.

Count the migration properly: 35 minutes per device for views, users, and groups, times 40 devices is about 23 hours, versus the roughly 6 hours a leftover v2c community incident costs -- the arithmetic settles the argument before politics can.

## Proof of concept

`v5-poc/snmpv3-deployment-guide-poc.py` measures the translation tax from both ends: it hand-builds a raw SNMPv2c GET in BER (no libraries) and probes a lab agent with a community list, then audits an `snmpd.conf` for the controls that make v3 real -- authPriv, view binding, leftover v2c lines.

```
$ python v5-poc/snmpv3-deployment-guide-poc.py --host 127.0.0.1 --port 1161 --communities public,labcomm
[v2c] 127.0.0.1   community 'public'  ... NO ANSWER
[v2c] 127.0.0.1   community 'labcomm' ... ANSWER sysDescr='Linux lab 5.15 x86_64'
$ python v5-poc/snmpv3-deployment-guide-poc.py --audit snmpd.conf
[v3 ] snmpd.conf: FAIL legacy v2c community line still active: 'rocommunity labcomm'
[v3 ] snmpd.conf: FAIL user line not bound to a view: 'rouser snmpmon authPriv'
```

An agent that answers v2c while v3 users exist is the unfinished migration, printed in two lines. `--selftest` validates the BER encoder and audit logic offline.

## The lab

`v5-lab/snmpv3-deployment-guide-lab.yml` runs a net-snmp container answering both languages plus commands that write a half-finished `snmpd.conf`. Compose up, write the config, run the two commands, then delete the `rocommunity` line and re-probe to see the completion criterion pass.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
