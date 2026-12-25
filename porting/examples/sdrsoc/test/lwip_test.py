# SPDX-License-Identifier: MIT
"""Vectors for src/net_lwip.c on the host (test/lwip_host.c; `make lwip-test LWIP=1 LWIP_SRC=... [MDNS=1]`).

Frames are built here from the RFCs (4861 neighbour discovery and router advertisements, 4443 echo, 2710 MLDv1,
6762/6763 mDNS / DNS-SD), independent of the C code. Checks: the RA bytes and timing (RFC 4861 6.2.4 / 6.2.6: first
after 0.5 s, the first three at most 16 s apart, then 66..200 s; a soliciting host gets a unicast RA 0..0.5 s later;
an RS from :: gets a multicast RA 3..3.5 s after the last multicast one), NS -> NA for the ULA address (R | S | O,
DAD -> ff02::1 with R | O), echo to the ULA address, nothing for the link-local address's echo / NS or for echo to
ff02::1 (the fabric answers those), RA input ignored, MLD reports for the solicited-node groups, and with
--mdns: AAAA for <host>.local, PTR / SRV for a service.
Usage: lwip_test.py <lwip_host binary> [--mdns]"""
import struct
import subprocess
import sys

MAC = bytes.fromhex("020000000001")
ULA = bytes.fromhex("fd00000000000000")
HOST_MAC = bytes.fromhex("020000aabbcc")
HOST_LL = bytes.fromhex("fe80000000000000000000fffeaabbcc")
ALL_NODES = bytes.fromhex("ff020000000000000000000000000001")
ALL_ROUTERS = bytes.fromhex("ff020000000000000000000000000002")
MDNS_GRP = bytes.fromhex("ff0200000000000000000000000000fb")
DEBUG = False
# as many services as lwipopts.h's MDNS_MAX_SERVICES (4), as the station's build has: lwIP takes every service's state
# from the same heap as its outgoing packets, so a full table is the case that runs out of room
HOST, SERVICES = "board", "_etherbone._udp:60368 _hci._udp:5002 _litex._udp:1234 _spinel._udp:5003"


def ll_of(mac):
    return b"\xfe\x80" + bytes(6) + bytes([mac[0] ^ 2]) + mac[1:3] + b"\xff\xfe" + mac[3:6]


LL = ll_of(MAC)
ULA1 = ULA + bytes(7) + b"\x01"


def csum(data, s=0):
    if len(data) & 1:
        data += b"\0"
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def mcast_mac(ip):
    return b"\x33\x33" + ip[12:16]


def ip6(smac, dmac, sip, dip, nh, payload, hop):
    return dmac + smac + b"\x86\xdd" + struct.pack(">IHBB", 0x60000000, len(payload), nh, hop) + sip + dip + payload


def l4(sip, dip, nh, msg, off):
    m = bytearray(msg)
    m[off:off + 2] = b"\0\0"
    c = ~csum(bytes(m), csum(sip + dip) + len(m) + nh) & 0xFFFF
    struct.pack_into(">H", m, off, c or (0xFFFF if nh == 17 else 0))
    return bytes(m)


def icmp6(smac, dmac, sip, dip, msg, hop=255):
    return ip6(smac, dmac, sip, dip, 58, l4(sip, dip, 58, msg, 2), hop)


def udp6(smac, dmac, sip, dip, sport, dport, data, hop=255):
    u = struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data
    return ip6(smac, dmac, sip, dip, 17, l4(sip, dip, 17, u, 6), hop)


def ra(dmac, dip):
    msg = struct.pack(">BBHBBHII", 134, 0, 0, 0, 0, 0, 0, 0) + b"\x01\x01" + MAC
    msg += struct.pack(">BBBBIII", 3, 4, 64, 0xC0, 7200, 3600, 0) + ULA + bytes(8)
    return icmp6(MAC, dmac, LL, dip, msg)


def rs(src_ip, src_mac=HOST_MAC):
    msg = struct.pack(">BBHI", 133, 0, 0, 0) + (b"\x01\x01" + src_mac if src_ip != bytes(16) else b"")
    return icmp6(src_mac, mcast_mac(ALL_ROUTERS), src_ip, ALL_ROUTERS, msg)


def sn(ip):
    return bytes.fromhex("ff0200000000000000000001ff") + ip[13:16]


def ns(target, src_ip=HOST_LL):
    msg = struct.pack(">BBHI", 135, 0, 0, 0) + target + (b"\x01\x01" + HOST_MAC if src_ip != bytes(16) else b"")
    return icmp6(HOST_MAC, mcast_mac(sn(target)), src_ip, sn(target), msg)


def na(target, dad=False):
    msg = struct.pack(">BBHB3x", 136, 0, 0, 0xA0 if dad else 0xE0) + target + b"\x02\x01" + MAC   # R: we send RAs
    if dad:
        return icmp6(MAC, mcast_mac(ALL_NODES), target, ALL_NODES, msg)
    return icmp6(MAC, HOST_MAC, target, HOST_LL, msg)


def echo(dst, typ=128, smac=HOST_MAC, dmac=MAC, sip=HOST_LL, hop=64):
    msg = struct.pack(">BBHHH", typ, 0, 0, 0x1234, 7) + bytes(range(40))
    return icmp6(smac, dmac, sip, dst, msg, hop)


def run(binary, records, mdns=False):
    """records: [(t_us, frame or b"")] -> [(t_us, frame)] the stack sent"""
    args = [binary, MAC.hex(), ULA.hex()] + ([HOST, SERVICES] if mdns else [])
    inp = b"".join(struct.pack("<II", t, len(f)) + f for t, f in records)
    r = subprocess.run(args, input=inp, capture_output=True, check=True)
    if DEBUG: sys.stderr.write(r.stderr.decode())
    out, o = [], r.stdout
    while o:
        t, n = struct.unpack_from("<II", o)
        out.append((t, o[8:8 + n]))
        o = o[8 + n:]
    return out


def icmp_type(f):
    if f[12:14] != b"\x86\xdd":
        return None
    nh, p = f[20], 54
    if nh == 0:                                     # hop-by-hop (MLD's router alert)
        nh, p = f[54], 54 + 8 * (f[55] + 1)
    return f[p] if nh == 58 else None


def no_mld(out):
    return [(t, f) for t, f in out if icmp_type(f) not in (131, 132, 143)]


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (": " + str(detail) if detail and not cond else ""))
    return bool(cond)


def dns_name(b, o):
    labels, jumped, end = [], False, None
    while True:
        n = b[o]
        if n >= 0xC0:
            if not jumped:
                end = o + 2
            o, jumped = ((n & 0x3F) << 8) | b[o + 1], True
            continue
        o += 1
        if n == 0:
            break
        labels.append(b[o:o + n].decode())
        o += n
    return ".".join(labels), (end if jumped else o)


def dns_records(msg):
    qd, an, ns_, ar = struct.unpack_from(">HHHH", msg, 4)
    o, recs = 12, []
    for _ in range(qd):
        _, o = dns_name(msg, o)
        o += 4
    for _ in range(an + ns_ + ar):
        name, o = dns_name(msg, o)
        typ, cls, ttl, rl = struct.unpack_from(">HHIH", msg, o)
        o += 10
        rd = msg[o:o + rl]
        if typ == 12:
            rd = dns_name(msg, o)[0]
        elif typ == 33:
            rd = (struct.unpack_from(">HHH", msg, o), dns_name(msg, o + 6)[0])
        recs.append((name, typ, rd))
        o += rl
    return recs


def dns_query(name, qtype):
    q = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
    for lab in name.split("."):
        q += bytes([len(lab)]) + lab.encode()
    return q + b"\0" + struct.pack(">HH", qtype, 1)


def mdns_out(out):
    for t, f in out:
        if f[12:14] == b"\x86\xdd" and f[20] == 17 and f[38:54] == MDNS_GRP and f[56:58] == b"\x14\xe9":
            yield t, f, f[62:]


def dns_msg(qid, flags, questions):
    """a DNS message with questions [(name, qtype, qu)]"""
    q = struct.pack(">HHHHHH", qid, flags, len(questions), 0, 0, 0)
    for name, qtype, qu in questions:
        for lab in name.split("."):
            q += bytes([len(lab)]) + lab.encode()
        q += b"\0" + struct.pack(">HH", qtype, 1 | (0x8000 if qu else 0))
    return q


def udp_out(out, t0, t1):
    return [(t, f) for t, f in out if t0 <= t < t1 and f[12:14] == b"\x86\xdd" and f[20] == 17]


def nsec_of(msg):
    """the NSEC records of a response: [(owner, class, ttl, next name, type bitmap bytes)]"""
    qd, an, ns_, ar = struct.unpack_from(">HHHH", msg, 4)
    o, recs = 12, []
    for _ in range(qd):
        _, o = dns_name(msg, o)
        o += 4
    for _ in range(an + ns_ + ar):
        name, o = dns_name(msg, o)
        typ, cls, ttl, rl = struct.unpack_from(">HHIH", msg, o)
        o += 10
        if typ == 47:
            nxt, e = dns_name(msg, o)
            recs.append((name, cls, ttl, nxt, msg[e:o + rl]))
        o += rl
    return recs


def mdns_interop(binary):
    """What real queriers (Avahi, systemd-resolved, python-zeroconf) rely on beyond the basic answers: a second query
    inside lwIP's one-second multicast limit is answered once the second has passed; a unicast answer to a querier not
    yet in the neighbour cache waits for its NA; a type <host>.local lacks gets an NSEC (RFC 6762 6.1), by multicast
    or, for a legacy query (6.7), by unicast with the query's ID and question"""
    ok = True
    start = [(0, b"")] + [(t, b"") for t in range(5000, 4000001, 5000)]
    tick = lambda t0, t1: [(t, b"") for t in range(t0, t1, 5000)]
    mq = lambda payload, sport=5353: udp6(HOST_MAC, mcast_mac(MDNS_GRP), HOST_LL, MDNS_GRP, sport, 5353, payload)
    # RFC 6762 6 limits each record to one multicast a second; lwIP limits the whole interface. A question about
    # another record 200 ms after an answer is answered at once (20-120 ms); the same question again 200 ms after its
    # answer only once that record's second has passed
    q1 = mq(dns_msg(0, 0, [("_etherbone._udp.local", 12, False)]))
    q2 = mq(dns_msg(0, 0, [("_litex._udp.local", 12, False)]))
    out = run(binary, start + [(5000000, q1)] + tick(5005000, 5200000) + [(5200000, q2)] + tick(5205000, 7000000), True)
    ans = [(t, dns_records(f[62:])) for t, f in udp_out(out, 5000000, 7000000) if f[62 + 2] & 0x80]
    first = [t for t, rs_ in ans if any(n == "_etherbone._udp.local" and ty == 12 for n, ty, rd in rs_)]
    second = [t for t, rs_ in ans if any(n == "_litex._udp.local" and ty == 12 for n, ty, rd in rs_)]
    ok &= check("a question about another record inside lwIP's one-second interface limit is answered at once",
                first and second and first[0] < 5200000 and 5200000 + 20000 <= second[0] <= 5200000 + 125000,
                (first, second))
    # the reverse name (34 labels) of an address 200 ms after the AAAA answer: answered at once too
    rq = mq(dns_msg(0, 0, [(".".join("%x" % (b >> s & 15) for b in ULA1[::-1] for s in (0, 4)) + ".ip6.arpa", 12,
                            False)]))
    aaaa = mq(dns_msg(0, 0, [(HOST + ".local", 28, False)]))
    out = run(binary, start + [(5000000, aaaa)] + tick(5005000, 5200000) + [(5200000, rq)] + tick(5205000, 6500000),
              True)
    rev = [t for t, f in udp_out(out, 5200000, 6500000) if f[62 + 2] & 0x80 and
           any(n.endswith(".ip6.arpa") and ty == 12 for n, ty, rd in dns_records(f[62:]))]
    ok &= check("a reverse-name question 200 ms after the AAAA answer is answered at once", rev and rev[0] < 5330000,
                rev)
    t1 = first[0] if first else 5100000
    out = run(binary, start + [(5000000, q1)] + tick(5005000, t1 + 200000) + [(t1 + 200000, q1)] +
              tick(t1 + 205000, 7000000), True)
    ans = [t for t, f in udp_out(out, 5000000, 7000000) if f[62 + 2] & 0x80 and
           any(n == "_etherbone._udp.local" and ty == 12 for n, ty, rd in dns_records(f[62:]))]
    ok &= check("the same question again inside its record's second is answered once the second has passed",
                len(ans) == 2 and ans[1] >= ans[0] + 1000000 and ans[1] < ans[0] + 1200000, ans)
    # legacy unicast query from a host lwIP has not resolved: NS, then the answer as soon as the NA arrives (lwIP keeps
    # one packet per unresolved neighbour even with LWIP_ND6_QUEUEING 0)
    lq = mq(dns_msg(0x1234, 0, [(HOST + ".local", 28, False)]), sport=40000)
    nah = icmp6(HOST_MAC, MAC, HOST_LL, LL, struct.pack(">BBHB3x", 136, 0, 0, 0x60) + HOST_LL + b"\x02\x01" + HOST_MAC)
    out = run(binary, start + [(5000000, lq)] + tick(5005000, 5020000) + [(5020000, nah)] + tick(5025000, 5300000), True)
    nss = [t for t, f in out if t >= 5000000 and icmp_type(f) == 135 and f[62:78] == HOST_LL]
    rep = [(t, f) for t, f in udp_out(out, 5000000, 5300000) if f[38:54] == HOST_LL and f[56:58] == b"\x9c\x40"]
    m = rep[0][1][62:] if rep else b"\0" * 12
    recs = dns_records(m) if rep else []
    ok &= check("legacy unicast query from an unresolved host: NS, then the answer (ID, question, TTL 10) after the NA",
                nss and rep and rep[0][0] >= 5020000 and struct.unpack_from(">HHH", m) == (0x1234, 0x8400, 1) and
                {rd for n, ty, rd in recs if ty == 28} >= {ULA1, LL} and
                all(struct.unpack_from(">I", m, m.find(rd) - 6)[0] == 10 for n, ty, rd in recs if ty == 28),
                (nss, [(t, f.hex()) for t, f in rep]))
    # A for <host>.local (no IPv4 in this build): NSEC naming AAAA only, multicast with cache flush, TTL 120
    aq = mq(dns_msg(0, 0, [(HOST + ".local", 1, False)]))
    out = run(binary, start + [(5000000, aq)] + tick(5005000, 5300000), True)
    ns_m = [(f[38:54], nsec_of(f[62:])) for t, f in udp_out(out, 5000000, 5300000)]
    want = [(HOST + ".local", 0x8001, 120, HOST + ".local", b"\x00\x04\x00\x00\x00\x08")]
    ok &= check("A query for <host>.local -> multicast NSEC (AAAA only, no NSEC bit, cache flush, TTL 120)",
                (MDNS_GRP, want) in ns_m, ns_m)
    laq = mq(dns_msg(0x4321, 0, [(HOST + ".local", 1, False)]), sport=40001)
    out = run(binary, start + [(5000000, ns(ULA1)), (5000100, laq)] + tick(5005000, 5300000), True)
    ns_u = [(f[38:54], f[56:58], f[62:68], nsec_of(f[62:])) for t, f in udp_out(out, 5000000, 5300000)]
    want = [(HOST + ".local", 1, 10, HOST + ".local", b"\x00\x04\x00\x00\x00\x08")]
    ok &= check("legacy A query -> unicast NSEC with the query's ID and question, TTL 10, no cache flush",
                (HOST_LL, b"\x9c\x41", struct.pack(">HHH", 0x4321, 0x8400, 1), want) in ns_u, ns_u)
    return ok


def main():
    binary, mdns = sys.argv[1], "--mdns" in sys.argv
    ok = True
    # timing and bytes of the periodic RA (RFC 4861 6.2.4): 10 ms ticks to 40 s, then 100 ms ticks to 260 s
    mra = ra(mcast_mac(ALL_NODES), ALL_NODES)
    ticks = [(t, b"") for t in range(0, 40000000, 10000)] + [(t, b"") for t in range(40000000, 260000001, 100000)]
    out = no_mld(run(binary, ticks, mdns))
    ras = [(t, f) for t, f in out if icmp_type(f) == 134]
    ts = [t for t, f in ras]
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    ok &= check("periodic RAs byte for byte, the first at 0.5 s", ras and all(f == mra for t, f in ras) and
                ts[0] == 500000, [(t, f.hex()) for t, f in ras[:2]])
    ok &= check("the first three RAs at most 16 s apart, then 66..200 s (MinRtrAdvInterval / MaxRtrAdvInterval)",
                len(ts) >= 4 and max(gaps[:2]) <= 16000000 and all(66000000 <= g <= 200100000 for g in gaps[2:]), gaps)
    # RS from a host address: a unicast RA 0..0.5 s later (6.2.6, MAX_RA_DELAY_TIME), no multicast one
    out = no_mld(run(binary, sorted([(0, b"")] + [(t, b"") for t in range(500000, 2000001, 10000)] +
                                    [(1000000, rs(HOST_LL))], key=lambda r: r[0]), mdns))
    got = [(t, f) for t, f in out if icmp_type(f) == 134 and t > 500000]
    ok &= check("RS from fe80:: -> unicast RA 0..0.5 s later", len(got) == 1 and got[0][1] == ra(HOST_MAC, HOST_LL)
                and 1000000 <= got[0][0] <= 1500000, got)
    # RS from :: right after the first multicast RA: the next multicast RA 3..3.5 s after it (MIN_DELAY_BETWEEN_RAS)
    out = no_mld(run(binary, sorted([(t, b"") for t in range(0, 5000001, 10000)] + [(1000000, rs(bytes(16)))],
                                    key=lambda r: r[0]), mdns))
    got = [t for t, f in out if f == mra]
    ok &= check("RS from :: -> multicast RA 3..3.5 s after the last", len(got) == 2 and got[0] == 500000 and
                3500000 <= got[1] <= 4000000, got)
    # neighbour discovery and echo for the ULA address (lwIP's), not for the link-local one (the fabric's)
    recs = [(0, b""), (1000, ns(ULA1)), (2000, ns(ULA1, bytes(16))), (3000, echo(ULA1)), (4000, echo(LL)),
            (5000, ns(LL)), (6000, ra(HOST_MAC, LL)),
            (7000, echo(ALL_NODES, dmac=mcast_mac(ALL_NODES)))]
    out = [(t, f) for t, f in no_mld(run(binary, recs, mdns)) if icmp_type(f) != 134]
    ok &= check("NS for the ULA -> NA R|S|O with the target link-layer address", (1000, na(ULA1)) in out, out)
    ok &= check("DAD NS for the ULA -> NA to ff02::1 with R|O", (2000, na(ULA1, dad=True)) in out, out)
    reply = icmp6(MAC, HOST_MAC, ULA1, HOST_LL, struct.pack(">BBHHH", 129, 0, 0, 0x1234, 7) + bytes(range(40)), 64)
    ok &= check("echo to the ULA -> reply, hop limit 64", (3000, reply) in out, out)
    ok &= check("nothing else (link-local and ff02::1 echo / link-local NS left to the fabric, RA input ignored)",
                len(out) == 3,
                [(t, f.hex()) for t, f in out])
    # MLD: reports for the solicited-node groups the stack joined. The very first report for the link-local's own
    # group leaves from :: (lwIP joins while it assigns that address; RFC 3590 allows ::), the unsolicited repeat
    # (RFC 2710 4) from the link-local; every group must have a report from the link-local within a second
    out = run(binary, [(0, b"")] + [(t, b"") for t in range(100000, 1000001, 100000)], mdns)
    mld = [f for t, f in out if icmp_type(f) == 131]
    from_ll = {f[70:86] for f in mld if f[22:38] == LL}
    groups = {f[70:86] for f in mld}
    ok &= check("MLDv1 reports for ff02::1:ff00:1 and every joined group from the link-local, hop limit 1",
                sn(ULA1) in from_ll and groups <= from_ll and all(f[21] == 1 and f[22:38] in (LL, bytes(16))
                                                                 for f in mld), [f.hex() for f in mld])
    if mdns:
        q1 = udp6(HOST_MAC, mcast_mac(MDNS_GRP), HOST_LL, MDNS_GRP, 5353, 5353, dns_query(HOST + ".local", 28))
        q2 = udp6(HOST_MAC, mcast_mac(MDNS_GRP), HOST_LL, MDNS_GRP, 5353, 5353, dns_query("_etherbone._udp.local", 12))
        out = run(binary, [(0, b"")] + [(t, b"") for t in range(100000, 3000001, 50000)] +
                  [(3100000, q1), (3200000, b""), (3300000, b""), (3600000, b""), (4500000, q2), (4600000, b""),
                   (4800000, b""), (5100000, b"")], mdns)
        ms = list(mdns_out(out))           # q2 > 1 s after q1's answer: a record is multicast at most once a second
                                           # (RFC 6762 6), and q2's answer carries the AAAA records again
        ok &= check("mDNS probes and announces at start-up", any(t < 3000000 for t, f, m in ms), len(ms))
        # probes and announcements leave one record set per packet (net_lwip.c, "Probes and announcements in
        # slices"): every announcement packet answers one name only, and together they carry every record
        ann = [dns_records(m) for t, f, m in ms if t < 3000000 and m[2] & 0x80]
        ann_an = [r[:struct.unpack_from(">H", m, 6)[0]] for r, (t, f, m) in
                  zip(ann, [x for x in ms if x[0] < 3000000 and x[2][2] & 0x80])]
        names = [{n for n, ty, rd in an if ty != 12 or not n.startswith("_services.")} for an in ann_an]
        got = {(n, ty) for an in ann_an for n, ty, rd in an}
        want = {(HOST + ".local", 28), ("_services._dns-sd._udp.local", 12), ("_etherbone._udp.local", 12),
                ("_hci._udp.local", 12), (HOST + "._etherbone._udp.local", 33), (HOST + "._hci._udp.local", 33),
                (HOST + "._etherbone._udp.local", 16), (HOST + "._hci._udp.local", 16)}
        rev = [n for n, ty in got if ty == 12 and n.endswith(".ip6.arpa")]
        ok &= check("announcements: one record set per packet, all records, both reverse names",
                    want <= got and len(set(rev)) == 2 and all(len(n) <= 3 for n in names) and
                    all(not ({HOST + ".local"} & n and len(n) > 1) for n in names), (sorted(got), names))
        probes = [dns_records(m) for t, f, m in ms if t < 3000000 and not m[2] & 0x80]
        ok &= check("probes: one name per packet (its question and its records)",
                    probes and all(len({n for n, ty, rd in p_ if ty != 28}) <= 1 for p_ in probes), probes)
        after = [(t, dns_records(m)) for t, f, m in ms if t >= 3100000]
        aaaa = {rd for t, rs_ in after for n, ty, rd in rs_ if t < 4500000 and ty == 28 and n == HOST + ".local"}
        ok &= check("AAAA query for <host>.local -> both addresses", {ULA1, LL} <= aaaa, aaaa)
        srv = [rd for t, rs_ in after for n, ty, rd in rs_ if t >= 4500000 and ty == 33]
        ptr = [rd for t, rs_ in after for n, ty, rd in rs_ if t >= 4500000 and ty == 12]
        ok &= check("PTR query for _etherbone._udp.local -> PTR + SRV port 60368 on <host>.local",
                    "%s._etherbone._udp.local" % HOST in ptr and any(p[2] == 60368 and h == HOST + ".local"
                                                                     for p, h in srv), (ptr, srv))
        ok &= check("mDNS answers to ff02::fb from the link-local, hop limit 255",
                    all(f[21] == 255 and f[22:38] == LL for t, f, m in ms))
    if mdns:
        ok &= mdns_interop(binary)
    print("ALL PASS" if ok else "FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
