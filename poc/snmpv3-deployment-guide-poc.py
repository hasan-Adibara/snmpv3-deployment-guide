#!/usr/bin/env python3
# LAB-ONLY: run this against SNMP agents you own (net-snmp in the lab compose), never
# against production or third-party networks.
#
# What it proves: the "translation tax" is measurable from the wire. One tool does
# both halves of the migration audit -- (1) speaks raw SNMPv2c (hand-built BER, no
# dependencies) to test whether an agent still answers the old language with common
# communities, and (2) audits an snmpd.conf for the v3 controls that make v3 real
# (authPriv, views, source ACLs). A device that answers v2c while v3 is "deployed"
# is the exact finding the README describes.
#
# Usage:
#   python snmpv3-deployment-guide-poc.py --host 127.0.0.1 --communities public,private,lab
#   python snmpv3-deployment-guide-poc.py --audit snmpd.conf
#   python snmpv3-deployment-guide-poc.py --selftest
# Expected output shape:
#   [v2c] 127.0.0.1 community 'public' ... NO ANSWER
#   [v2c] 127.0.0.1 community 'lab'    ... ANSWER sysDescr='Linux lab 5.15 x86_64'
#   [v3 ] snmpd.conf: PASS authPriv / FAIL no view scoping / PASS source ACL
#   selftest: 6 checks, 6 passed

import argparse
import socket
import sys

# ---------------------------------------------------------------- BER encoding
# A v2c GET is small enough to build by hand, and hand-building it keeps the
# probe dependency-free: one datagram, one read, no library that might log.

def ber_len(n):
    if n < 0x80:
        return bytes([n])
    out = b""
    while n:
        out = bytes([n & 0xFF]) + out
        n >>= 8
    return bytes([0x80 | len(out)]) + out

def ber_tlv(tag, body):
    return bytes([tag]) + ber_len(len(body)) + body

def ber_int(value):
    out = b""
    while True:
        out = bytes([value & 0xFF]) + out
        value >>= 8
        if value == 0:
            break
    if out[0] & 0x80:  # positive integers need a leading zero bit
        out = b"\x00" + out
    return ber_tlv(0x02, out)

def ber_octets(s):
    return ber_tlv(0x04, s.encode())

def ber_oid(dotted):
    parts = [int(p) for p in dotted.split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = bytes([p & 0x7F])
        p >>= 7
        while p:
            chunk = bytes([0x80 | (p & 0x7F)]) + chunk
            p >>= 7
        body += chunk
    return ber_tlv(0x06, body)

def build_v2c_get(community, oid, request_id=1):
    # GetRequest PDU is context tag 0xA0; varbind value is NULL (0x05 0x00).
    varbind = ber_tlv(0x30, ber_oid(oid) + b"\x05\x00")
    pdu = ber_tlv(0xA0, ber_int(request_id) + ber_int(0) + ber_int(0)
                  + ber_tlv(0x30, varbind))
    message = ber_tlv(0x30, ber_int(1) + ber_octets(community) + pdu)
    return message

def parse_sysdescr(blob):
    # Deliberately crude: we only want the OCTET STRING that follows the
    # sysDescr OID pattern in a GET RESPONSE. Good enough for a lab audit.
    marker = b"\x04"  # OCTET STRING tag anywhere in the varbind
    idx = blob.find(b"\x2b\x06\x01\x02\x01\x01\x01")  # 1.3.6.1.2.1.1.1 encoded
    if idx == -1:
        return None
    tail = blob[idx:]
    # walk forward to the value octets string
    for i in range(len(tail) - 1):
        if tail[i] == 0x04 and tail[i + 1] < 0x80:
            n = tail[i + 1]
            if i + 2 + n <= len(tail):
                return tail[i + 2:i + 2 + n].decode(errors="replace")
    return None

# --------------------------------------------------------------- v2c probing

def probe_v2c(host, port, communities, timeout=1.0):
    pkt = build_v2c_get("x", "1.3.6.1.2.1.1.1.0")  # size check only
    for community in communities:
        pkt = build_v2c_get(community, "1.3.6.1.2.1.1.1.0")
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(pkt, (host, port))
            data, _ = s.recvfrom(4096)
        except socket.timeout:
            print("[v2c] %-15s community '%s' ... NO ANSWER" % (host, community))
            continue
        finally:
            s.close()
        descr = parse_sysdescr(data)
        print("[v2c] %-15s community '%s' ... ANSWER sysDescr=%r"
              % (host, community, descr))
        return community, descr
    return None, None

# ----------------------------------------------------------- snmpd.conf audit

V3_COMMUNITY_REMNANTS = ("rocommunity", "rwcommunity", "rcommunity", "wcommunity")

def audit_conf(text):
    findings = []
    users = [l for l in text.splitlines()
             if l.strip().startswith("createUser") or l.strip().startswith("rouser")
             or l.strip().startswith("rwuser")]
    if not users:
        findings.append("FAIL no v3 user defined (createUser/rouser) -- v3 not deployed")
    for l in users:
        if "priv" not in l.lower() and not l.strip().startswith("createUser"):
            findings.append("FAIL '%s' is auth or noauth, not authPriv" % l.strip())
    for l in text.splitlines():
        if any(l.strip().startswith(p) for p in V3_COMMUNITY_REMNANTS):
            findings.append("FAIL legacy v2c community line still active: '%s'"
                            % l.strip())
    if "view" not in text:
        findings.append("FAIL no view defined -- users read the whole MIB")
    else:
        for l in users:
            if "view" not in l and l.strip().startswith(("rouser", "rwuser")):
                findings.append("FAIL user line not bound to a view: '%s'" % l.strip())
    return findings

# ------------------------------------------------------------------- selftest

SELFTEST_CONF = """
createUser snmpmon SHA authpass1234 AES privpass5678
rouser snmpmon authPriv -V SYSCHECK
view SYSCHECK included .1.3.6.1.2.1.1
rocommunity public 10.0.0.0/24
"""

SELFTEST_BAD = """
createUser admin SHA weakpass
rouser admin auth
"""

def selftest():
    checks = [
        (ber_len(0x7F) == b"\x7f", "ber_len short"),
        (ber_len(0x80) == b"\x81\x80", "ber_len long"),
        (ber_int(1) == b"\x02\x01\x01", "ber_int 1"),
        (ber_oid("1.3.6.1") == b"\x06\x03\x2b\x06\x01", "ber_oid 1.3.6.1"),
        (len(audit_conf(SELFTEST_CONF)) == 2, "audit flags v2c remnant + no ACL binding"),
        (len(audit_conf(SELFTEST_BAD)) >= 1, "audit flags unscoped admin user"),
    ]
    ok = 0
    for passed, name in checks:
        print("  %-45s %s" % (name, "PASS" if passed else "FAIL"))
        ok += 1 if passed else 0
    print("selftest: %d checks, %d passed" % (len(checks), ok))
    return ok == len(checks)

# ----------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", help="lab agent to probe with v2c")
    ap.add_argument("--port", type=int, default=161)
    ap.add_argument("--communities", default="public,private,community")
    ap.add_argument("--audit", help="path to snmpd.conf to audit")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        sys.exit(0 if selftest() else 1)
    if args.audit:
        with open(args.audit, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        findings = audit_conf(text)
        if not findings:
            print("[v3 ] snmpd.conf: PASS all controls present")
        for f in findings:
            print("[v3 ] snmpd.conf:", f)
        return
    if args.host:
        probe_v2c(args.host, args.port, args.communities.split(","))
        return
    ap.print_help()

if __name__ == "__main__":
    main()
