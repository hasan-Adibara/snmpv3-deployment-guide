# SNMPv3 Secure Deployment Guide

SNMPv2c transmits its community string in cleartext, and "monitoring can't change" has justified that cleartext credential on more networks than any other sentence in IT. This guide covers the full migration from v2c to SNMPv3 authPriv without breaking monitoring, written from the assessor's side of the conversation after too many engagements where a shared community was the cheapest critical finding of the day.

## Why this matters in engagement terms

A working SNMP community is an information disclosure finding that feeds everything else. With read access I enumerate system descriptions, interface maps, ARP and routing tables, TCP and UDP connection tables, listening services, and on hosts with the right MIBs, running processes and installed software. In one telecom assessment, a shared v2c community on the transit network mapped the entire management topology for me in an afternoon. A write community is critical on its own, independent of what it leaks. Every framework I report against (CIS, GSMA FS.31 in operator contexts) treats exposed v2c as a real finding, and the fix is a migration, which is why the operational half of this guide exists.

## Deployment design

AuthPriv always: SHA-256 or SHA-512 with AES-128 or better where the platform supports it, and no SHA-1 or DES on new deployments, because the hash and cipher choices are the difference between authPriv on paper and authPriv in practice. Per-role principals: separate read-only monitoring users, trap-receiver users, and admin users, with write views defaulting to none; a deployment where every principal can write is one credential away from a configuration change nobody planned. View restriction: expose only the OID subtrees monitoring actually uses, because full MIB-II access is what turns an SNMP exposure into a network map. ACL discipline: engine access limited to the monitoring VLAN or host list with implicit deny, verified from an unauthorized source, not just from the monitoring server. Engine ID planning: unique per device and documented, because HA pairs and trap receivers behave strangely with duplicated engine IDs, and that strange behavior is exactly how an outage finds your migration.

## Migration without outages

Run v3 in parallel with v2c, per device, with the collector updated before the device loses v2c. The classic breakage is traps: polling migrates cleanly and traps silently die after the cutover, and nobody notices until an incident has no notifications. Verify trap delivery with a test trap per device before removing v2c. Cutover in maintenance windows per site or per role, with rollback being simply re-enabling v2c, which is the advantage of parallel running. The inventory script in this guide discovers v2c usage across a fleet from configuration backups: it flags community strings, ACL coverage per community, and devices where the community appears in multiple configs, which is how shared communities get proven rather than suspected.

## The assessment checklist (the other side)

The guide includes the checklist I use when testing SNMP during assessments, so deployments can self-test against the same bar. Default and vendor-name communities on v1 and v2c, from a non-monitoring source. Version support per device, because a device that only speaks v1 is a different finding than one that speaks v3 but was never configured for it. What enumeration leaks once access works: I document the specific tables read, because "SNMP exposure" closes slowly and "community string reveals routing and connection tables" closes fast. Write access tested only with written authorization and only against a harmless OID, per the discipline of proving capability without causing change.

## Detection and reporting angle

From the defense side, SNMP abuse is visible: unauthenticated UDP 161 traffic from non-monitoring sources, bulk query patterns, and configuration retrieval from unexpected hosts all deserve rules, and the ACL logging recommended above is what makes those rules possible. In reports I map the finding to the exposure it enables and to CIS control mappings, and I always state the migration as a sequenced plan rather than a standard, because the objection to SNMPv3 is never the standard; it is the fear of breaking monitoring, and a sequenced plan with a trap test answers that fear.

## Scope and authorization

Self-testing steps are for networks and devices you own or are authorized to assess, with write-access verification only under explicit written approval and against harmless OIDs. Migration steps belong to the device owner's change process, tested in maintenance windows with trap verification before v2c removal.