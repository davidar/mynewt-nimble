# SPDX-License-Identifier: MIT
"""Instruction counts and cycle estimates for the firmware's AES-128 and BLE CCM on RV32IM (tools/rv32sim.py).
  sw: aes128.c + ble_ccm.c (software AES)
  hw: ccm_hw.c on the AES block (the SDR SoC), modelled here with the gateware's measured latencies
      (INIT -> READY 15 clocks, NEXT -> VALID 53 clocks, Icarus simulation of the gateware) and checked against
      `cryptography`'s AESCCM
Run: python3 -I test/bench_ccm.py [OUTDIR] [sw|hw ...] [LEN ...]   (payload lengths, default 27 179 251;
179 = a 172-byte application payload + ATT 3 + L2CAP 4 in one data-length-extended PDU)"""
import os, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
drv = os.path.join(here, "..", "..", "..", "..", "nimble", "drivers", "sdrsoc", "src")
sys.path.insert(0, os.path.join(here, "..", "tools"))
from rv32sim import Sim, cycles, IO_LD_EXTRA, IO_ST_EXTRA

T_INIT, T_NEXT = 15, 53                    # clocks, measured in Icarus (gateware simulation)
AES_KEY0, AES_BLOCK0, AES_CTRL, AES_STATUS, AES_ID, AES_RESULT0 = 0x7000, 0x7010, 0x7020, 0x7024, 0x7028, 0x7030


class AesDev:
    """The AES block's registers with its timing: time = the simulator's running cycle estimate."""

    def __init__(self, bare):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        self.ecb = lambda k, b: Cipher(algorithms.AES(k), modes.ECB()).encryptor().update(b)
        self.bare = bare
        self.key = [0] * 4; self.blk = [0] * 4; self.res = [0] * 4
        self.exp_key = None; self.busy_until = 0; self.valid_at = None; self.inits = self.nexts = 0
        self.base = 0                      # absolute time of the current call's start (Sim.call restarts its counts)

    def now(self, st):
        return self.base + cycles(st, bare=self.bare)

    def ended(self, st):
        self.base += cycles(st, bare=self.bare) + 1000     # the call's length plus a gap before the next one

    def rd(self, off, st):
        t = self.now(st)
        valid = self.valid_at is not None and t >= self.valid_at
        if off == AES_STATUS:
            return (t >= self.busy_until) | (valid << 1)
        if off == AES_ID:
            return 0x41455331
        if AES_BLOCK0 <= off < AES_BLOCK0 + 16:
            return self.blk[(off - AES_BLOCK0) >> 2]
        if AES_RESULT0 <= off < AES_RESULT0 + 16:
            return self.res[(off - AES_RESULT0) >> 2] if valid else 0
        return 0

    def wr(self, off, v, st):
        t = self.now(st)
        if AES_KEY0 <= off < AES_KEY0 + 16:
            assert t >= self.busy_until, "KEY written while the core is busy"
            self.key[(off - AES_KEY0) >> 2] = v
        elif AES_BLOCK0 <= off < AES_BLOCK0 + 16:
            self.blk[(off - AES_BLOCK0) >> 2] = v
        elif off == AES_CTRL:
            start = max(t + 1, self.busy_until)
            wb = lambda w: b"".join(x.to_bytes(4, "little") for x in w)
            if v & 1:
                self.exp_key = wb(self.key); start += T_INIT; self.valid_at = None; self.inits += 1
            if v & 2:
                out = self.ecb(self.exp_key, wb(self.blk))
                self.res = [int.from_bytes(out[4 * i:4 * i + 4], "little") for i in range(4)]
                start += T_NEXT; self.valid_at = start; self.nexts += 1
            self.busy_until = start


def build(out, opt, mode):
    elf = os.path.join(out, f"ccm_bench{opt}-{mode}.elf")
    src = [os.path.join(here, "ccm_bench.c"), os.path.join(drv, "aes128.c"), os.path.join(drv, "ble_ccm.c")]
    flags = ["-I" + drv]
    if mode == "hw":
        src.append(os.path.join(drv, "ccm_hw.c"))
        flags += ["-DMG_AES_HW", "-I" + os.path.join(here, "../include")]
    subprocess.check_call(["riscv64-unknown-elf-gcc", "-march=rv32im", "-mabi=ilp32", opt, "-specs=picolibc.specs",
                           "-ffreestanding", "-nostdlib", *flags, "-T", os.path.join(here, "../arch/rv32/soc.ld"),
                           "-Wl,-e,b_init", "-o", elf, *src, "-lgcc"])
    return elf


def check(s, dev, length):
    """the encrypted buffer + MIC in simulator memory against cryptography's AESCCM"""
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    rd = lambda name, n: bytes(s.mem[s.sym[name]:s.sym[name] + n])
    ct = AESCCM(rd("g_key", 16), tag_length=4).encrypt(rd("g_nonce", 13), bytes(length), b"\x02")
    return rd("g_buf", length) + rd("g_mic", 4) == ct


def main():
    args = sys.argv[1:]
    modes = [a for a in args if a in ("sw", "hw")] or ["sw", "hw"]
    lens = [int(a) for a in args if a.isdigit()] or [27, 179, 251]
    rest = [a for a in args if a not in ("sw", "hw") and not a.isdigit()]
    out = rest[0] if rest else os.path.join(here, "..", "build", "bench")
    os.makedirs(out, exist_ok=True)
    for mode in modes:
        for opt in ("-Os", "-O2"):
            elf = build(out, opt, mode)
            for bare in (False, True):
                dev = AesDev(bare) if mode == "hw" else None
                s = Sim(elf, mmio=dev)
                s.call("b_init")
                st = s.call("b_init")              # (hw: no IO, the key goes to the block at first use)
                if not bare:
                    print(f"{mode} {opt}: init (key schedule{' + tables' if mode == 'sw' else ': 4 words'}) "
                          f"{st['insns']} insns" + (f"; IO load +{IO_LD_EXTRA}, IO store +{IO_ST_EXTRA} cycles"
                                                     if mode == "hw" else ""))
                runs = [("block", ()), ("block", ())] + [(n, (L,)) for L in lens for n in ("enc", "dec")]
                for k, (name, a) in enumerate(runs):
                    if name == "enc":
                        s.mem[s.sym["g_buf"]:s.sym["g_buf"] + a[0]] = bytes(a[0])
                    i0 = dev.inits if dev else 0
                    st = s.call("b_" + name, *a)
                    if dev:
                        dev.ended(st)
                    c = cycles(st, bare=bare)
                    lab = f"{name}{a[0] if a else (' (key load)' if k == 0 else '')}"
                    ok = ""
                    if name == "enc":
                        ok = "  AESCCM ok" if check(s, dev, a[0]) else "  AESCCM MISMATCH"
                    if name == "dec":
                        ok = "  MIC ok" if st["ret"] == 0 else "  MIC FAIL"
                    io = f" io {st['io_ld']:3}/{st['io_st']:3} init {dev.inits - i0}" if mode == "hw" else ""
                    print(f"  {'no cache' if bare else 'cached  '} {lab:16} insns {st['insns']:6} loads {st['loads']:5}{io}"
                          f"  cycles ~{c:6} = {c / 120:6.1f} us at 120 MHz{ok}")


if __name__ == "__main__":
    main()
