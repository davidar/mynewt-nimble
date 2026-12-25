# SPDX-License-Identifier: MIT
"""src/net_lwip.c (lwIP, MDNS=1) on RV32IM in tools/rv32sim.py: cycles and lowest stack per path (init, the RA timer,
NS -> NA, echo, an mDNS AAAA query and a PTR query). All of it runs in the LL task's event queue with interrupts
enabled (net_lwip masks nothing), so the numbers are how long one network event holds up the next queued LL event,
not an interrupt latency. Cycle model and its assumptions: tools/rv32sim.py. Usage: lwip_bench.py <lwip_bench.elf>

Probes and announcements go out one record set per poll (net_lwip.c, "Probes and announcements in slices"): exit 1
if any start-up poll holds the queue for longer than MAX_HOLD_US, or if the splitter never split anything."""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rv32sim import Sim, cycles  # noqa: E402
import lwip_test as T  # noqa: E402

MHZ = 120
MAX_HOLD_US = 500


def main(elf):
    s = Sim(elf)
    top = len(s.mem) - 16
    rows = []

    def call(what, name, *a):
        n0 = struct.unpack_from("<I", s.mem, s.sym["bench_out_n"])[0]
        st = s.call(name, *a)
        n1 = struct.unpack_from("<I", s.mem, s.sym["bench_out_n"])[0]
        rows.append((what, cycles(st), top - st["sp_min"], n1 - n0))

    def feed(what, frame, t):
        s.mem[s.sym["bench_in"]:s.sym["bench_in"] + len(frame)] = frame
        call(what, "bench_input", len(frame), t)

    T.MAC, T.LL, T.ULA1 = bytes.fromhex("020000000001"), T.ll_of(bytes.fromhex("020000000001")), T.ULA1
    call("init (lwip_init, addresses, MLD joins, mDNS netif + 2 services)", "bench_init", 0)
    t = 0
    for t in range(10000, 3000001, 10000):            # mDNS probing and announcing, polled every 10 ms
        call("poll t=%.2f s" % (t / 1e6), "bench_poll", t)
    feed("NS for the ULA -> NA", T.ns(T.ULA1), 3100000)
    feed("echo (40 bytes) to the ULA -> reply", T.echo(T.ULA1), 3200000)
    feed("echo to the link-local (filtered: the fabric's)", T.echo(T.LL), 3300000)
    feed("RS from fe80:: (unicast RA scheduled 0-0.5 s on)", T.rs(T.HOST_LL), 3400000)
    q1 = T.udp6(T.HOST_MAC, T.mcast_mac(T.MDNS_GRP), T.HOST_LL, T.MDNS_GRP, 5353, 5353,
                T.dns_query("board.local", 28))
    q2 = T.udp6(T.HOST_MAC, T.mcast_mac(T.MDNS_GRP), T.HOST_LL, T.MDNS_GRP, 5353, 5353,
                T.dns_query("_etherbone._udp.local", 12))
    feed("mDNS AAAA query -> answer", q1, 3500000)
    feed("mDNS PTR query (answer delayed 20-120 ms)", q2, 5000000)
    call("poll t=5.2 s (the delayed PTR answer)", "bench_poll", 5200000)
    call("poll t=5.6 s (nothing due)", "bench_poll", 5600000)
    w = max(len(r[0]) for r in rows)
    agg = {}
    for what, c, sp, n in rows:
        if what.startswith("poll t=") and "(" not in what:
            k = "poll during start-up, every 10 ms to 3 s (max)"
            if n:
                print("    %s: %d cycles, %d frames" % (what, c, n))
            a = agg.setdefault(k, [0, 0, 0])
            a[0], a[1], a[2] = max(a[0], c), max(a[1], sp), a[2] + n
            continue
        print("%-*s %8d cycles %7.1f us  stack %5d B  frames out %d" % (w, what, c, c / MHZ, sp, n))
    for k, (c, sp, n) in agg.items():
        print("%-*s %8d cycles %7.1f us  stack %5d B  frames out %d" % (w, k, c, c / MHZ, sp, n))
    # struct netl_stats: 10 counters, then mdns_split, mdns_chunks, mdns_whole
    split, chunks, whole = struct.unpack_from("<3I", s.mem, s.sym["netl_stats"] + 40)
    print("mDNS splitter: %d messages split into %d packets, %d sent whole" % (split, chunks, whole))
    worst = max(c for what, c, sp, n in rows if what.startswith("poll t=") and "(" not in what) / MHZ
    ok = worst <= MAX_HOLD_US and split > 0 and whole == 0
    print("longest start-up poll %.1f us (limit %d us): %s" % (worst, MAX_HOLD_US, "PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
