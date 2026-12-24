# SPDX-License-Identifier: MIT
"""Minimal RV32IM instruction-set simulator for timing firmware routines (no C extension, no traps).

Loads a bare ELF linked at 0 (flat binary via objcopy + symbols via nm), calls a function with up to 8 integer
arguments and counts what it executed: instructions, loads, stores, taken branches / jumps, mul, div. Cycle
estimates use stated penalties modelled on a Minerva-class core (taken branch 3, jal 2, jalr 3,
mul +2, div/rem +32; "bare" adds 1 per fetch and 1 per load/store for a cacheless Wishbone BRAM), which are
assumptions about the core, not measurements of it.
Usage (library): Sim(elf).call("sym", a0, a1, ...) -> stats dict
MMIO: Sim(elf, mmio=dev) sends loads/stores at 0x8000_0000 and above to dev.rd(offset, stats) / dev.wr(offset, value,
stats) (offset from 0x8000_0000; `stats` lets a device model read the running cycle estimate) and counts them as
io_ld / io_st, which cycles() charges IO_LD_EXTRA / IO_ST_EXTRA more than a RAM access (assumed, not measured: an
uncached access through the SoC's one-wait-state IO decode with registered read data).
CSRs: csrrw/csrrs/csrrc (and the immediate forms) on mstatus and mie are kept (others read 0); `wfi` is a no-op. The
stats then also carry the longest run with mstatus.MIE clear, in cycles (`irq_off_max`, the masked window a pending
interrupt would wait for; a call that starts with MIE set, as thread code does) and the lowest stack pointer reached
(`sp_min`).
"""
import subprocess

IO_BASE = 0x80000000
IO_LD_EXTRA = 4                                   # assumed: uncached load, 1 wait state + registered rdata + writeback
IO_ST_EXTRA = 2                                   # assumed: uncached store waits for the IO ack


def sx(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


class Sim:
    def __init__(self, elf, mem_size=1 << 18, prefix="riscv64-unknown-elf-", mmio=None):
        self.mmio = mmio
        subprocess.run([prefix + "objcopy", "-O", "binary", elf, elf + ".bin"], check=True)
        with open(elf + ".bin", "rb") as f:
            binary = f.read()
        self.mem = bytearray(mem_size)
        self.mem[:len(binary)] = binary
        self.sym = {}
        for line in subprocess.run([prefix + "nm", elf], capture_output=True, text=True, check=True).stdout.split("\n"):
            f = line.split()
            if len(f) == 3:
                self.sym[f[2]] = int(f[0], 16)

    def ld(self, a, n, signed=False):
        if a + n > len(self.mem):
            raise RuntimeError(f"load from {a:#x} outside RAM")
        v = int.from_bytes(self.mem[a:a + n], "little")
        return sx(v, 8 * n) & 0xFFFFFFFF if signed else v

    def st(self, a, n, v):
        if a + n > len(self.mem):
            raise RuntimeError(f"store to {a:#x} outside RAM")
        self.mem[a:a + n] = (v & ((1 << 8 * n) - 1)).to_bytes(n, "little")

    def call(self, name, *args, max_steps=50_000_000):
        x = [0] * 32
        x[1] = 0xFFFFFFF0                         # return address sentinel
        x[2] = len(self.mem) - 16                 # stack
        x[3] = self.sym.get("__global_pointer$", 0)   # gp: -Os/-O2 code addresses small globals gp-relative
        for i, a in enumerate(args):
            x[10 + i] = a & 0xFFFFFFFF
        pc = self.sym[name]
        st = dict(insns=0, loads=0, stores=0, taken=0, jal=0, jalr=0, mul=0, div=0, io_ld=0, io_st=0,
                  irq_off_max=0, irq_off_n=0, sp_min=x[2])
        csr = self.csr = getattr(self, "csr", {0x300: 0x8, 0x304: 0})
        off_at = None if csr[0x300] & 8 else 0
        mmio = self.mmio
        mem, ld, stv = self.mem, self.ld, self.st
        while pc != 0xFFFFFFF0:
            st["insns"] += 1
            if st["insns"] > max_steps:
                raise RuntimeError("too many steps")
            i = int.from_bytes(mem[pc:pc + 4], "little")
            op, rd, f3, rs1, rs2, f7 = i & 0x7F, (i >> 7) & 31, (i >> 12) & 7, (i >> 15) & 31, (i >> 20) & 31, i >> 25
            a, b = x[rs1], x[rs2]
            npc = pc + 4
            r = None
            if op == 0x37:
                r = i & 0xFFFFF000
            elif op == 0x17:
                r = (pc + (i & 0xFFFFF000)) & 0xFFFFFFFF
            elif op == 0x6F:
                imm = sx(((i >> 31) << 20) | (((i >> 12) & 0xFF) << 12) | (((i >> 20) & 1) << 11) | (((i >> 21) & 0x3FF) << 1), 21)
                r = npc; npc = (pc + imm) & 0xFFFFFFFF; st["jal"] += 1
            elif op == 0x67:
                r = npc; npc = (a + sx(i >> 20, 12)) & 0xFFFFFFFE; st["jalr"] += 1
            elif op == 0x63:
                imm = sx(((i >> 31) << 12) | (((i >> 7) & 1) << 11) | (((i >> 25) & 0x3F) << 5) | (((i >> 8) & 0xF) << 1), 13)
                sa, sb = sx(a, 32), sx(b, 32)
                t = [a == b, a != b, None, None, sa < sb, sa >= sb, a < b, a >= b][f3]
                if t:
                    npc = (pc + imm) & 0xFFFFFFFF; st["taken"] += 1
            elif op == 0x03:
                addr = (a + sx(i >> 20, 12)) & 0xFFFFFFFF
                if mmio is not None and addr >= IO_BASE:
                    st["io_ld"] += 1
                    r = mmio.rd(addr - IO_BASE, st) & 0xFFFFFFFF
                else:
                    r = {0: lambda: ld(addr, 1, True), 1: lambda: ld(addr, 2, True), 2: lambda: ld(addr, 4),
                         4: lambda: ld(addr, 1), 5: lambda: ld(addr, 2)}[f3]()
                st["loads"] += 1
            elif op == 0x23:
                addr = (a + sx(((i >> 25) << 5) | ((i >> 7) & 31), 12)) & 0xFFFFFFFF
                if mmio is not None and addr >= IO_BASE:
                    st["io_st"] += 1
                    mmio.wr(addr - IO_BASE, b, st)
                else:
                    stv(addr, [1, 2, 4][f3], b)
                st["stores"] += 1
            elif op == 0x13:
                imm = sx(i >> 20, 12) & 0xFFFFFFFF
                sh = rs2
                r = [lambda: a + imm, lambda: a << sh, lambda: int(sx(a, 32) < sx(imm, 32)), lambda: int(a < imm),
                     lambda: a ^ imm, lambda: (sx(a, 32) >> sh) if f7 & 0x20 else a >> sh, lambda: a | imm,
                     lambda: a & imm][f3]()
            elif op == 0x33:
                if f7 == 1:
                    sa, sb = sx(a, 32), sx(b, 32)
                    if f3 < 4:
                        st["mul"] += 1
                        r = [lambda: sa * sb, lambda: (sa * sb) >> 32, lambda: (sa * b) >> 32, lambda: (a * b) >> 32][f3]()
                    else:
                        st["div"] += 1
                        if f3 == 4: r = -1 if sb == 0 else int(abs(sa) // abs(sb)) * (1 if (sa < 0) == (sb < 0) else -1)
                        elif f3 == 5: r = 0xFFFFFFFF if b == 0 else a // b
                        elif f3 == 6: r = sa if sb == 0 else sa - sb * (int(abs(sa) // abs(sb)) * (1 if (sa < 0) == (sb < 0) else -1))
                        else: r = a if b == 0 else a % b
                else:
                    sh = b & 31
                    r = [lambda: a - b if f7 else a + b, lambda: a << sh, lambda: int(sx(a, 32) < sx(b, 32)),
                         lambda: int(a < b), lambda: a ^ b, lambda: (sx(a, 32) >> sh) if f7 else a >> sh,
                         lambda: a | b, lambda: a & b][f3]()
            elif op == 0x0F:
                pass
            elif op == 0x73:
                if f3 == 0:                       # ecall/ebreak/mret/wfi: only wfi is expected, as a no-op
                    if i != 0x10500073:
                        raise RuntimeError(f"unsupported system insn {i:08x} at {pc:x}")
                else:
                    c = i >> 20
                    old = csr.get(c, 0)
                    v = rs1 if f3 & 4 else a         # immediate forms: the 5-bit zimm in the rs1 field
                    new = [None, v, old | v, old & ~v][f3 & 3]
                    if c in csr and not ((f3 & 3) in (2, 3) and rs1 == 0):
                        csr[c] = new & 0xFFFFFFFF
                    r = old
                    if c == 0x300:
                        mie = csr[0x300] & 8
                        if not mie and off_at is None:
                            off_at = cycles(st)
                        elif mie and off_at is not None:
                            st["irq_off_max"] = max(st["irq_off_max"], cycles(st) - off_at); st["irq_off_n"] += 1
                            off_at = None
            else:
                raise RuntimeError(f"unsupported insn {i:08x} at {pc:x}")
            if r is not None and rd:
                x[rd] = r & 0xFFFFFFFF
                if rd == 2 and x[2] < st["sp_min"]:
                    st["sp_min"] = x[2]
            pc = npc
        st["ret"] = x[10]
        return st


def cycles(st, bare=False):
    c = st["insns"] + 2 * st["taken"] + 1 * st["jal"] + 2 * st["jalr"] + 2 * st["mul"] + 32 * st["div"]
    if bare:
        c += st["insns"] + st["loads"] + st["stores"]
    return c + IO_LD_EXTRA * st.get("io_ld", 0) + IO_ST_EXTRA * st.get("io_st", 0)
