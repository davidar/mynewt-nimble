# SPDX-License-Identifier: MIT
"""ISS bench for OpenThread's RCP beside NimBLE (make otrcp-bench): the real platform layer + OpenThread libraries on
RV32IM in tools/rv32sim.py, with a model of IO page 9 (otrcp_regs.h). Prints, per path, the cycles of the interrupt
handler (a BLE interrupt arriving just after it would wait that long: interrupts do not nest), the cycles of each
OpenThread event in the joint loop (thread context, pre-emptible by any interrupt), the longest window with
interrupts masked inside those events (what a BLE interrupt would wait for there), and the lowest stack pointer.

Cycle model: rv32sim's stated Minerva-like penalties (an assumption about VexRiscv, not a measurement of it); add the
core's interrupt entry (77 clocks warm, measured on the SoC) to any ISR figure. 120 MHz."""
import os, random, struct, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
from rv32sim import Sim, cycles  # noqa: E402

MHZ = 120
IRQ_RX, IRQ_EV, IRQ_SRX, IRQ_STX = 1 << 16, 1 << 17, 1 << 18, 1 << 19
CAPS = 0x3F | 0x40 | 11 << 8 | 16 << 16 | 1 << 24

# ---- Spinel over HDLC-lite, enough to drive the RCP ------------------------------------------------------------
def fcs16(data):
    c = 0xFFFF
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ 0x8408 if c & 1 else c >> 1
    return c ^ 0xFFFF

def hdlc(frame):
    body = frame + struct.pack("<H", fcs16(frame))
    out = bytearray([0x7E])
    for b in body:
        if b in (0x7E, 0x7D, 0x11, 0x13, 0xF8): out += bytes([0x7D, b ^ 0x20])
        else: out.append(b)
    return bytes(out + b"\x7e")

def unhdlc(stream):
    frames, cur, esc = [], bytearray(), False
    for b in stream:
        if b == 0x7E:
            if len(cur) >= 3 and fcs16(cur[:-2]) == struct.unpack("<H", cur[-2:])[0]: frames.append(bytes(cur[:-2]))
            cur = bytearray(); continue
        if b == 0x7D: esc = True; continue
        cur.append(b ^ 0x20 if esc else b); esc = False
    return frames

def uint(v):
    out = bytearray()
    while True:
        out.append((v & 0x7F) | (0x80 if v > 0x7F else 0)); v >>= 7
        if not v: return bytes(out)

def spinel(tid, cmd, prop=None, payload=b""):
    return bytes([0x80 | tid]) + uint(cmd) + (uint(prop) if prop is not None else b"") + payload

def ieee_fcs(b):
    c = 0
    for x in b:
        c ^= x
        for _ in range(8): c = (c >> 1) ^ 0x8408 if c & 1 else c >> 1
    return struct.pack("<H", c)

CMD_RESET, CMD_GET, CMD_SET = 1, 2, 3
P_STATUS, P_PROTO, P_PHY_EN, P_CHAN, P_PANID, P_RAW_EN, P_STREAM_RAW = 0, 1, 0x20, 0x21, 0x36, 0x37, 0x71

# ---- IO model ----------------------------------------------------------------------------------------------------
class Dev:
    def __init__(self):
        self.base = 1_000_000                     # us at the start of the current call
        self.irq_en = 0; self.cmp = 0; self.cmp_en = 0
        self.smbx_rx = bytearray(); self.smbx_tx = bytearray(); self.eops = 0
        self.ring = []; self.ev = []; self.cmds = []; self.own = 0; self.ctrl = 0
    def us(self, st): return self.base + cycles(st) // MHZ
    def rd(self, off, st):
        if off == 0x0000: return self.pend()
        if off == 0x0004: return self.irq_en
        if off == 0x1000: return self.us(st) & 0xFFFFFFFF
        if off == 0x1004: return 0
        if off == 0x1008: return (self.us(st) * 60) & 0xFFFFFF
        if off == 0x100C: return self.cmp
        if off == 0x1010: return self.cmp_en
        if off == 0x3004: return 64
        if off == 0x6000: return 0x80000000 | random.getrandbits(8)
        if off == 0x9000: return 0x6D674F54
        if off == 0x9004: return CAPS
        if off == 0x9008: return self.ctrl
        if off == 0x9014: return (0x80000000 if self.ring else 0) | len(self.ring) << 16
        if off == 0x9018: return self.ring[0][1] if self.ring else 0
        if off == 0x901C: return 0
        if off == 0x9020: return self.ring[0][2] if self.ring else 0
        if 0x9400 <= off < 0x9480:
            b = self.ring[0][0] + bytes(4) if self.ring else bytes(132); i = off - 0x9400
            return int.from_bytes(b[i:i + 4], "little")
        if off == 0x9040: return self.ev.pop(0) if self.ev else 0
        if off == 0x9044: return (0x80000000 if self.ev else 0) | len(self.ev) << 16
        if off == 0x9060: return (self.us(st) + 0xFFF00000) & 0xFFFFFFFF
        if off == 0x9064: return (self.us(st) + 0xFFF00000) >> 32
        if off in (0x9080, 0x9084, 0x9088, 0x9090, 0x9094, 0x9098): return 0x0A0A0A0A
        if off == 0x90C0: return self.own
        if off == 0x9100: return 0
        if off == 0x9200: return (0x100 | self.smbx_rx.pop(0)) if self.smbx_rx else 0
        if off == 0x9204: return len(self.smbx_rx)
        if off == 0x920C: return 512
        return 0
    def wr(self, off, v, st):
        if off == 0x0004: self.irq_en = v
        elif off == 0x100C: self.cmp = v
        elif off == 0x1010: self.cmp_en = v
        elif off == 0x3000: self.cmds.append(v)
        elif off == 0x9008: self.ctrl = v
        elif off == 0x9024: self.ring and self.ring.pop(0)
        elif off == 0x90C0: self.own = v & 1
        elif off == 0x9208: self.smbx_tx.append(v & 0xFF)
        elif off == 0x9210: self.eops += 1
    def pend(self):
        return ((IRQ_RX if self.ring else 0) | (IRQ_EV if self.ev else 0) | (IRQ_SRX if self.smbx_rx else 0) | IRQ_STX)

rows = []

def call(s, dev, name, *a):
    st = s.call(name, *a)
    dev.base += cycles(st) // MHZ + 1
    return st

def path(s, dev, what, irq):
    """The interrupt handler for `irq`, then the queued OpenThread events, one by one."""
    isr = call(s, dev, "bench_isr", irq) if irq else None
    evs = []
    while True:
        st = call(s, dev, "bench_run_one")
        if not st["ret"]: break
        evs.append(st)
    tot = sum(cycles(e) for e in evs)
    off = max([e["irq_off_max"] for e in evs] + [0])
    spmin = min([e["sp_min"] for e in evs] + [isr["sp_min"] if isr else 1 << 32])
    rows.append((what, cycles(isr) if isr else None, len(evs), tot, max([cycles(e) for e in evs] + [0]), off, spmin))
    out = bytes(dev.smbx_tx); dev.smbx_tx.clear()
    return [f for f in unhdlc(out)]

def main(elf):
    dev = Dev()
    s = Sim(elf, mmio=dev)
    st = call(s, dev, "bench_init")
    assert st["ret"] == 1, "otrcp_init refused the modelled page"
    path(s, dev, "init (otrcp_init) + first events", 0)
    stack_top = len(s.mem) - 16
    def req(tid, *fr, what):
        dev.smbx_rx += hdlc(spinel(tid, *fr))
        return path(s, dev, what, IRQ_SRX)
    r = req(1, CMD_RESET, what="Spinel RESET")
    r = req(2, CMD_GET, P_PROTO, what="GET PROTOCOL_VERSION")
    assert r and r[0][2] == P_PROTO, r
    req(3, CMD_SET, P_PHY_EN, b"\x01", what="SET PHY_ENABLED 1")
    req(4, CMD_SET, P_PANID, struct.pack("<H", 0x1234), what="SET MAC_15_4_PANID")
    req(5, CMD_SET, P_CHAN, b"\x0d", what="SET PHY_CHAN 13")
    req(6, CMD_SET, P_RAW_EN, b"\x01", what="SET MAC_RAW_STREAM_ENABLED 1")
    for n in (12, 60, 127):
        mpdu = struct.pack("<HBHH", 0x8841, 7, 0x1234, 0xFFFF) + bytes(random.getrandbits(8) for _ in range(n - 2 - 7))
        psdu = mpdu + ieee_fcs(mpdu)
        desc = n | 0x80 | 40 << 8 | 2 << 20 | 17 << 24
        dev.ring.append((psdu, desc, dev.base))
        fr = path(s, dev, "received frame %d B -> STREAM_RAW" % n, IRQ_RX)
        assert fr and fr[0][1:3] == bytes([6, P_STREAM_RAW]) and psdu in fr[0], fr
    for n, tid in ((12, 7), (127, 8)):
        mpdu = struct.pack("<HBHHH", 0x8861, 9 + tid, 0x1234, 0x5400, 0x5401) + bytes(n - 2 - 9)
        psdu = mpdu + ieee_fcs(mpdu)
        pl = struct.pack("<H", len(psdu)) + psdu + bytes([13, 4, 3, 1, 0, 0, 0]) + bytes(8) + bytes([13, 0x7F])
        dev.cmds.clear()
        req(tid, CMD_SET, P_STREAM_RAW, pl, what="STREAM_RAW TX request %d B -> GO" % n)
        go = [w for w in dev.cmds if w >> 24 == 0x21]
        assert go and dev.own, (len(dev.cmds), dev.own)
        dev.ev.append(60 << 26 | 2 << 24 | 0 << 16 | (9 + tid) << 8)        # acked
        fr = path(s, dev, "  TX result (acked) -> LAST_STATUS", IRQ_EV)
        assert fr and fr[0][2] == P_STATUS and not dev.own, fr
        rows[-2] = rows[-2] + (len(dev.cmds),)
    # an alarm: OpenThread's millisecond timer as a hal_timer entry, fired in the timer ISR
    dev.base = max(dev.base, dev.cmp + 1)
    isr = call(s, dev, "bench_timer_isr")
    rows.append(("timer ISR (hal_timer callbacks, e.g. an OT alarm)", cycles(isr), 0, 0, 0, 0, isr["sp_min"]))
    print("%-48s %10s %4s %10s %10s %12s %7s" % ("path", "ISR cyc", "evs", "events cyc", "max event", "masked max", "stack"))
    for r in rows:
        isr = "%d" % r[1] if r[1] is not None else "-"
        print("%-48s %10s %4d %10d %10d %12d %7d%s" % (r[0], isr, r[2], r[3], r[4], r[5], stack_top - r[6],
                                                       "   (%d command words)" % r[7] if len(r) > 7 else ""))
    isr_max = max(r[1] or 0 for r in rows); off_max = max(r[5] for r in rows); ev_max = max(r[4] for r in rows)
    print("worst OpenThread ISR: %d cycles = %.1f us (+77 entry = %.1f us)" % (isr_max, isr_max / MHZ, (isr_max + 77) / MHZ))
    print("longest interrupts-masked window in OpenThread's events: %d cycles = %.2f us" % (off_max, off_max / MHZ))
    print("longest single OpenThread event (pre-emptible): %d cycles = %.1f us" % (ev_max, ev_max / MHZ))
    print("deepest stack below the call: %d bytes" % max(stack_top - r[6] for r in rows))

if __name__ == "__main__":
    main(sys.argv[1])
