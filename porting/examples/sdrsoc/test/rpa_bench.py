# SPDX-License-Identifier: MIT
"""LL privacy's resolving list (nimble/drivers/sdrsoc/src/ble_hw.c) on RV32IM (tools/rv32sim.py): correctness against
`cryptography` (the Core spec's ah() sample, misses, the cache, list changes) and the cost of resolving one received
PDU, software AES and the AES block (modelled with the gateware's measured latencies, as test/bench_ccm.py).
Needs the rv32 syscfg: run `make rv32 OUT=<dir>` first. Run: python3 -I test/rpa_bench.py OUT [sw|hw ...]"""
import os, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
nimble = os.path.abspath(os.path.join(here, "..", "..", "..", ".."))
drv = os.path.join(nimble, "nimble", "drivers", "sdrsoc")
sys.path.insert(0, os.path.join(here, "..", "tools"))
sys.path.insert(0, here)
from rv32sim import Sim, cycles
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

aes = lambda k, b: Cipher(algorithms.AES(k), modes.ECB()).encryptor().update(b)
ah = lambda irk, prand: aes(irk, bytes(13) + prand)[13:]
IRK = bytes.fromhex("ec0234a357c8ad05341010a60a397d9b")       # Core Vol 3 Part H D.7
RPA = bytes.fromhex("7081940dfbaa")                           # prand 708194, hash 0dfbaa (msb first)
assert ah(IRK, RPA[:3]) == RPA[3:]


def build(out, mode):
    elf = os.path.join(out, f"rpa_bench-{mode}.elf")
    src = [os.path.join(here, "rpa_bench.c"), os.path.join(drv, "src", "ble_hw.c"), os.path.join(drv, "src", "aes128.c")]
    flags = ["-I" + os.path.join(out, "rv32", "include"), "-I" + os.path.join(here, "..", "include"),
             "-I" + os.path.join(drv, "include"), "-I" + os.path.join(drv, "src"),
             "-I" + os.path.join(nimble, "nimble", "include"), "-I" + os.path.join(nimble, "nimble", "controller", "include"),
             "-I" + os.path.join(nimble, "porting", "nimble", "include"), "-I" + os.path.join(nimble, "porting", "npl", "bare", "include"),
             "-DNIMBLE_CFG_CONTROLLER=1"]
    if mode == "hw":
        src.append(os.path.join(drv, "src", "ccm_hw.c"))
        src.append(os.path.join(drv, "src", "ble_ccm.c"))
        flags.append("-DMG_AES_HW")
    else:
        src.append(os.path.join(drv, "src", "ble_ccm.c"))
    subprocess.check_call(["riscv64-unknown-elf-gcc", "-march=rv32im", "-mabi=ilp32", "-Os",
                           "-specs=picolibc.specs", "-ffreestanding", "-nostdlib", *flags,
                           "-T", os.path.join(here, "../arch/rv32/soc.ld"), "-Wl,-e,b_rx", "-o", elf, *src, "-lgcc"])
    return elf


def main():
    args = sys.argv[1:]
    modes = [a for a in args if a in ("sw", "hw")] or ["sw", "hw"]
    out = [a for a in args if a not in ("sw", "hw")][0]
    fails = 0
    for mode in modes:
        elf = build(out, mode)
        dev = None
        if mode == "hw":
            from bench_ccm import AesDev
            dev = AesDev(False)
        s = Sim(elf, mmio=dev)
        put = lambda name, b: s.mem.__setitem__(slice(s.sym[name], s.sym[name] + len(b)), b)
        u32 = lambda name, off=0: int.from_bytes(s.mem[s.sym[name] + off:s.sym[name] + off + 4], "little")
        stats = lambda: [u32("g_mg_rpa_stats", 4 * k) for k in range(4)]      # pdus, resolved, cache_hits, aes_blocks

        def call(name, *a):
            st = s.call(name, *a)
            if dev:
                dev.ended(st)
            r = st["ret"]
            return (r - (1 << 32) if r >= 1 << 31 else r), st

        def check(name, cond, info=""):
            nonlocal fails
            print(f"  {'PASS' if cond else 'FAIL'} {name} {info}")
            fails += 0 if cond else 1

        def rx(addr, txadd=True):
            put("g_pdu", bytes([0x40 if txadd else 0, 9]) + addr[::-1] + b"\x02\x01\x06")
            return call("b_rx")

        print(f"{mode}:")
        call("b_clear"); call("b_enable", 1)
        r, _ = rx(RPA); check("empty list: no match, no AES", r == -1 and stats()[3] == 0, str(stats()))
        others = [bytes([k + 1]) * 16 for k in range(7)]
        for k in others:
            put("g_irk", k); call("b_add")
        put("g_irk", IRK); r, _ = call("b_add"); check("8th IRK added", r == 0)
        put("g_irk", bytes(16)); r, _ = call("b_add"); check("9th refused (BLE_ERR_MEM_CAPACITY)", r == 0x07, hex(r))
        st0 = stats()
        r, st = rx(RPA)
        check("spec sample RPA resolves to index 7 (8 AES blocks)", r == 7 and stats()[3] - st0[3] == 8, f"ret {r}")
        cy_hit8 = cycles(st)
        r, st = rx(RPA); check("heard again: cache hit, no AES", r == 7 and stats()[2] == st0[2] + 1 and stats()[3] - st0[3] == 8)
        cy_cache = cycles(st)
        stranger = bytes.fromhex("5a1b2c010203")
        r, st = rx(stranger); check("stranger's RPA: miss after 8 AES blocks", r == -1 and stats()[3] - st0[3] == 16)
        cy_miss8 = cycles(st)
        r, st = rx(stranger); check("stranger again: cached miss, no AES", r == -1 and stats()[3] - st0[3] == 16)
        r, st = rx(bytes.fromhex("c0ffee0000c1")); check("static random address: not an RPA, skipped", r == -1 and stats()[3] - st0[3] == 16)
        cy_skip = cycles(st)
        r, st = rx(RPA, txadd=False); check("TxAdd 0 (public): skipped", r == -1 and stats()[3] - st0[3] == 16)
        call("b_enable", 0); r, _ = rx(RPA); check("resolution disabled: -1", r == -1); call("b_enable", 1)
        call("b_rmv", 0)
        r, _ = rx(RPA); check("after removing entry 0: index 6, cache emptied (7 AES)", r == 6 and stats()[3] - st0[3] == 23, f"ret {r}")
        call("b_rmv", 6); r, _ = rx(RPA); check("its entry removed: miss", r == -1)
        call("b_clear")
        put("g_irk", IRK); call("b_add")
        r, st = rx(RPA); check("one-entry list: index 0", r == 0); cy_hit1 = cycles(st)
        # cache capacity: 16 strangers then the first again
        n0 = stats()[3]
        for k in range(17):
            rx(bytes([0x40 | k, 1, 2, 3, 4, 5]))
        rx(bytes([0x40, 1, 2, 3, 4, 5]))
        check("17 strangers through a 16-entry cache: the oldest evicted", stats()[3] - n0 == 18, str(stats()[3] - n0))
        print(f"  cost per received PDU, cycles (~us at 120 MHz): one IRK {cy_hit1} ({cy_hit1 / 120:.1f}), "
              f"8 IRKs match at the last {cy_hit8} ({cy_hit8 / 120:.1f}), 8 IRKs miss {cy_miss8} ({cy_miss8 / 120:.1f}), "
              f"cache hit {cy_cache} ({cy_cache / 120:.1f}), not an RPA {cy_skip} ({cy_skip / 120:.1f})")
    print("all passed" if not fails else f"{fails} FAILED")
    sys.exit(1 if fails else 0)


main()
