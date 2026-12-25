# SPDX-License-Identifier: MIT
"""ISS bench for OpenThread's RCP beside NimBLE (make otrcp-bench): the real platform layer + OpenThread libraries on
RV32IM in tools/rv32sim.py, with a model of IO page 9 (otrcp_regs.h). Prints, per path, the cycles of the interrupt
handler (a BLE interrupt arriving just after it would wait that long: interrupts do not nest), the cycles of each
OpenThread event in the joint loop (thread context, pre-emptible by any interrupt), the longest window with
interrupts masked inside those events (what a BLE interrupt would wait for there), and the lowest stack pointer.

Cycle model: rv32sim's stated Minerva-like penalties (an assumption about VexRiscv, not a measurement of it); add the
core's interrupt entry (77 clocks warm, measured on the SoC) to any ISR figure. 120 MHz."""
import itertools, os, random, struct, sys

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
P_MAC_KEY, P_MAC_FCNT, P_ENH_PROBING = 0x800, 0x801, 0x803
P_EXT_ADDR, P_SADDR = 0x34, 0x35
P_TX_POWER, P_CHAN_MAX_POWER = 0x25, 0x2B

# ---- IO model ----------------------------------------------------------------------------------------------------
class Dev:
    def __init__(self):
        self.base = 1_000_000                     # us at the start of the current call
        self.irq_en = 0; self.cmp = 0; self.cmp_en = 0
        self.smbx_rx = bytearray(); self.smbx_tx = bytearray(); self.eops = 0
        self.ring = []; self.ev = []; self.cmds = []; self.own = 0; self.ctrl = 0; self.flags2 = 0
        self.rxgain = None; self.ed_live = None; self.ed_reads = 0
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
        if off == 0x9004: return CAPS | (0x80 if self.zthread else 0)
        if off == 0x9068: return 0x80000000 | ((self.us(st) + 0xFFF00000) * 60 & 0xFFFFFF)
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
        if off in (0x9080, 0x9084, 0x9088) and self.ed_live is not None:
            self.ed_reads += 1
            return self.ed_live * 0x01010101
        if off in (0x9080, 0x9084, 0x9088, 0x9090, 0x9094, 0x9098): return 0x0A0A0A0A
        if off == 0x9120: return 0 if self.rxgain is None else 0x80000000 | self.rxgain
        if off == 0x90C0: return self.own
        if off == 0x9100: return 0
        if off == 0x9124: return self.flags2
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

def main(elf, zthread=False):
    """zthread: page 9 shows the Thread block (CAPS [7]): the radio then secures frames itself (CCM* in the platform
    layer, OT_RADIO_CAPS_TRANSMIT_SEC) and holds 2015 frames with AR for their Enhanced ACK's event."""
    rows.clear()
    dev = Dev()
    dev.zthread = zthread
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
    # MAC keys + a secured data frame (key id mode 1, level 5): CCM* in SubMac (software security) or, with the Thread
    # block, in the platform layer; the deepest OpenThread path
    keys = b"".join(struct.pack("<H", 16) + bytes([k]) * 16 for k in (1, 2, 3))
    req(9, CMD_SET, P_EXT_ADDR, bytes(range(1, 9)), what="SET MAC_15_4_LADDR")
    req(10, CMD_SET, P_MAC_KEY, bytes([1 << 3, 1]) + keys, what="SET RCP_MAC_KEY")
    req(11, CMD_SET, P_MAC_FCNT, struct.pack("<I", 100), what="SET RCP_MAC_FRAME_COUNTER")
    secured = []
    for n, tid in ((40, 12), (127, 13)):
        mhr = struct.pack("<HBHHH", 0x9849, 20 + tid, 0x1234, 0x5400, 0x5401) + bytes([0x0D]) + bytes(4) + b"\x01"
        mpdu = mhr + bytes(n - 2 - len(mhr))
        psdu = mpdu + ieee_fcs(mpdu)
        pl = struct.pack("<H", len(psdu)) + psdu + bytes([13, 4, 3, 1, 0, 0, 0]) + bytes(8) + bytes([13, 0x7F])
        dev.cmds.clear()
        r = req(tid, CMD_SET, P_STREAM_RAW, pl, what="secured TX request %d B -> GO" % n)
        go = [w for w in dev.cmds if w >> 24 == 0x21]
        assert go and dev.own and not r, ("refused?", [hex(w) for w in dev.cmds[-4:]], r)
        sent = b"".join(bytes([w & 0xFF]) if w >> 24 == 0x20 else struct.pack("<I", w)[:3]
                        for w in dev.cmds if w >> 24 in (0x20, 0x23))                   # PUSH, PUSH3
        k = sent.index(mhr[:len(mhr) - 6])
        air = sent[k:k + len(mpdu)]
        fc = air[len(mhr) - 5:len(mhr) - 1]
        assert air[len(mhr) - 1] == 1, air.hex()                             # key index 1
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESCCM
        except ImportError:
            AESCCM = None
        if AESCCM:                                                           # CCM*, level 5: MIC-32 + encryption
            nonce = bytes(range(1, 9)) + fc[::-1] + bytes([5])
            plain = AESCCM(bytes([2]) * 16, tag_length=4).decrypt(nonce, air[len(mhr):], air[:len(mhr)])
            assert plain == mpdu[len(mhr):-4], "MIC or ciphertext wrong"
        else:
            assert mpdu[len(mhr):] not in sent, "not secured"
        secured.append(int.from_bytes(fc, "little"))
        dev.ev.append(60 << 26 | 2 << 24 | 3 << 16 | (20 + tid) << 8)        # sent (ST_SENT 3)
        fr = path(s, dev, "  TX result (sent) -> LAST_STATUS", IRQ_EV)
        assert fr and fr[0][2] == P_STATUS and fr[0][3] == 0, fr
    # the frame counter: SubMac's own from 100; the radio's (Thread block) skips FC_GAP 64 ahead of the gateware's
    assert secured == ([164, 229] if zthread else [100, 101]), secured
    if zthread:
        # a 2015 frame with AR to us: held for its Enhanced ACK's event (source 47), then forwarded with its facts
        req(14, CMD_SET, P_SADDR, struct.pack("<H", 0x4321), what="SET MAC_15_4_SADDR")
        mpdu = struct.pack("<HBHHH", 0xA861, 77, 0x1234, 0x4321, 0x5400) + bytes(20)
        psdu = mpdu + ieee_fcs(mpdu)
        dev.ring.append((psdu, len(psdu) | 0x80 | 40 << 8 | 1 << 16 | 2 << 20 | 17 << 24, dev.base))
        fr = path(s, dev, "received 2015 frame with AR (held)", IRQ_RX)
        assert not fr, fr
        dev.ev += [47 << 26 | 3 << 24 | 0x123456, 47 << 26 | 2 << 24 | 2 << 20 | 1 << 16 | 77 << 8 | 1 << 5 | 2]
        fr = path(s, dev, "  its Enhanced ACK event -> STREAM_RAW", IRQ_EV)
        assert fr and fr[0][1:3] == bytes([6, P_STREAM_RAW]) and psdu in fr[0], fr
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

# ---- the 802.15.4 transmit power rule: observe by default, apply when the host says (0xFFF4's transmit part) -------
FLAGS2_ZTXPWR = 1 << 9
CMD_GO, CMD_ZTXPWR = 0x21, 0x55
PFULL_BUILTIN = 0x7FFF

def rxcal(s, dev, params=b""):
    """vendor command 0xFFF4 inside the image: -> (status, reply bytes)"""
    a = s.sym["gBuf"]
    for i, b in enumerate(params): s.st(a + i, 1, b)
    st = call(s, dev, "bench_rxcal", len(params))
    n = st["ret"] >> 8
    return st["ret"] & 0xFF, bytes(s.ld(a + 512 + i, 1) for i in range(n))

def tx_part(r):
    """the reply's transmit part: (version, mode, state, P_full x10, frames, would, applied, would_db)"""
    assert len(r) == 55, len(r)
    return struct.unpack("<BBBhIIII", r[34:55])

def block23():
    """the receive block at its built-in values (rxcal.c RXCAL_DEFAULT)"""
    return struct.pack("<BBhhhh11bbb", 1, 40, -256, -37 * 256, 127 * 256, 0, *([0] * 11), -66, -68)

def main_ztx(elf):
    """An image with the transmit scale (FLAGS2 [9]): the rule observes until the host sets APPLY, then the GO word and
    the ACK table carry its attenuation; P_full from the host moves it dB for dB; back to observe = full scale again."""
    rows.clear()
    dev = Dev()
    dev.zthread = False
    dev.flags2 = FLAGS2_ZTXPWR
    s = Sim(elf, mmio=dev)
    assert call(s, dev, "bench_init")["ret"] == 1
    path(s, dev, "init", 0)
    tid = itertools.cycle(range(1, 15))           # Spinel TIDs 1-15
    def req(*fr, what):
        dev.smbx_rx += hdlc(spinel(next(tid), *fr))
        return path(s, dev, what, IRQ_SRX)
    for fr in ((CMD_RESET,), (CMD_SET, P_PHY_EN, b"\x01"), (CMD_SET, P_PANID, struct.pack("<H", 0x1234)),
               (CMD_SET, P_CHAN, b"\x0d"), (CMD_SET, P_RAW_EN, b"\x01")):
        req(*fr, what="setup")
    st, r = rxcal(s, dev)
    v = tx_part(r)
    assert st == 0 and v[0] == 1 and v[1] == 0 and v[2] == 1 and v[3] == 195, ("observe by default, built-in 19.5", v)
    acks = [w for w in dev.cmds if w >> 24 == CMD_ZTXPWR]
    assert len(acks) == 64 and all((w >> 8) & 0xFF == 0 for w in acks), ("observe: ACK table at full scale", acks[:4])
    # the peer 0x5400 heard at RSSI code 40 on channel 13 (about -54 dBm: inside the rule's range)
    mpdu = struct.pack("<HBHHH", 0x8841, 1, 0x1234, 0xFFFF, 0x5400) + bytes(10)
    psdu = mpdu + ieee_fcs(mpdu)
    dev.ring.append((psdu, len(psdu) | 0x80 | 40 << 8 | 2 << 20 | 17 << 24, dev.base))
    path(s, dev, "frame from the peer", IRQ_RX)
    def tx(what):
        mpdu = struct.pack("<HBHHH", 0x8861, 9, 0x1234, 0x5400, 0x5401) + bytes(10)
        psdu = mpdu + ieee_fcs(mpdu)
        pl = struct.pack("<H", len(psdu)) + psdu + bytes([13, 4, 3, 1, 0, 0, 0]) + bytes(8) + bytes([13, 0x7F])
        dev.cmds.clear()
        req(CMD_SET, P_STREAM_RAW, pl, what=what)
        go = [w for w in dev.cmds if w >> 24 == CMD_GO]
        assert go, what
        last_acks[:] = [(w >> 8) & 0xFF for w in dev.cmds if w >> 24 == CMD_ZTXPWR]
        dev.ev.append(60 << 26 | 2 << 24 | 0 << 16 | 9 << 8)
        path(s, dev, what + ": result", IRQ_EV)
        return (go[-1] >> 16) & 0x3F
    last_acks = []
    att = tx("observe: unicast to the peer")
    v = tx_part(rxcal(s, dev)[1])
    assert att == 0 and v[4] == 1 and v[5] == 1 and v[6] == 0, ("observe sends full scale, counts", att, v)
    would = v[7]
    # the host-side rule on the peer's RSSI as the radio holds it: P_full + rssi - P_peer - target
    rq4 = s.ld(s.sym["ztx_peers"] + 10, 2); rq4 -= (rq4 & 0x8000) << 1                # int16
    want = max(0, min(24, (195 * 16 + rq4 * 10 - (20 + (-70)) * 160 + 80) // 160))
    assert would == want, ("the rule disagrees with the host's", would, want, rq4 / 16)
    assert 3 <= would <= 20, ("the bench's peer should sit inside the rule's range", would, rq4 / 16)
    # OpenThread's ceilings (PHY_TX_POWER, PHY_CHAN_MAX_POWER per channel): the lower one holds the frame and the ACK
    # table at >= ceil(P_full - ceiling) dB in observe too; 127 removes a channel's maximum; channels outside 11-26 refused
    req(CMD_SET, P_TX_POWER, struct.pack("<b", 20), what="PHY_TX_POWER 20 (above P_full: no ceiling)")
    assert tx("observe, tx power 20: unicast") == 0
    dev.cmds.clear()
    req(CMD_SET, P_CHAN_MAX_POWER, bytes([13]) + struct.pack("<b", 10), what="PHY_CHAN_MAX_POWER ch13 10 dBm")
    assert [(w >> 8) & 0xFF for w in dev.cmds if w >> 24 == CMD_ZTXPWR] == [10] * 64, "ACK table at the ceiling"
    att_ceil = tx("observe, ch13 max 10 dBm: unicast")
    assert att_ceil == 10, att_ceil
    req(CMD_SET, P_TX_POWER, struct.pack("<b", 5), what="PHY_TX_POWER 5 (lower than the channel's maximum)")
    assert tx("observe, tx power 5: unicast") == 15
    req(CMD_SET, P_TX_POWER, struct.pack("<b", 20), what="PHY_TX_POWER 20 again")
    req(CMD_SET, P_CHAN_MAX_POWER, bytes([27, 0]), what="PHY_CHAN_MAX_POWER ch27 (refused)")
    dev.cmds.clear()
    req(CMD_SET, P_CHAN_MAX_POWER, bytes([13, 127]), what="PHY_CHAN_MAX_POWER ch13 removed")
    assert [(w >> 8) & 0xFF for w in dev.cmds if w >> 24 == CMD_ZTXPWR] == [0] * 64, "ceiling gone"
    assert tx("observe, no ceiling again: unicast") == 0
    # APPLY with the built-in P_full: the same attenuation goes on the air, and the ACK table is rewritten at once
    st, r = rxcal(s, dev, block23() + struct.pack("<Bh", 1, PFULL_BUILTIN))
    v = tx_part(r)
    assert st == 0 and v[1] == 1 and v[2] == 3, v
    att_apply = tx("apply: unicast to the peer")
    acks = list(last_acks)
    assert att_apply == would, (att_apply, would)
    assert len(acks) == 64 and any(acks) and acks == sorted(acks), ("apply: the ACK table carries the rule", acks)
    # P_full from the host, 3 dB lower: 3 dB less attenuation
    st, r = rxcal(s, dev, block23() + struct.pack("<Bh", 1, 165))
    v = tx_part(r)
    assert st == 0 and v[2] == 7 and v[3] == 165, v
    att_low = tx("apply, P_full 16.5 dBm: unicast")
    assert att_low == would - 3, (att_low, would)
    assert len(last_acks) == 64 and all(max(0, a - 3) <= b <= a for a, b in zip(acks, last_acks)), last_acks
    # out of range, or an unknown mode bit: refused, nothing changes
    assert rxcal(s, dev, block23() + struct.pack("<Bh", 2, 165))[0] == 0x12
    assert rxcal(s, dev, block23() + struct.pack("<Bh", 1, 401))[0] == 0x12
    # a 23-byte set (a host that knows only the receive block) keeps the mode and P_full
    v = tx_part(rxcal(s, dev, block23())[1])
    assert v[1] == 1 and v[3] == 165, v
    # back to observe: full scale again
    rxcal(s, dev, block23() + struct.pack("<Bh", 0, 165))
    att_obs = tx("observe again: unicast")
    assert last_acks == [0] * 64, last_acks
    v = tx_part(rxcal(s, dev)[1])
    assert att_obs == 0 and v[4] == 8 and v[5] == 8 and v[6] == 2, (att_obs, v)   # 4 of the frames were the ceiling's
    # defaults (0xFF): observe, built-in P_full
    v = tx_part(rxcal(s, dev, b"\xff")[1])
    assert v[1] == 0 and v[3] == 195 and not v[2] & 4, v
    print("ceilings in observe: ch13 max power 10 dBm -> %d dB, tx power 5 dBm -> 15 dB, removed -> 0" % att_ceil)
    print("transmit power rule: observe -> full scale (would %d dB), apply -> %d dB, P_full -3 dB -> %d dB, observe -> 0; "
          "ACK table: %d entries rewritten on apply (first nonzero entry %s); 23-byte set keeps the mode; defaults observe"
          % (would, att_apply, att_low, len(acks), next((k for k, a in enumerate(acks) if a), None)))

# ---- the CCA clamp against the receive gain (cfg 25): the floor is referred to the input ---------------------------
def ed_floor_code(gain):
    """The energy code of an idle channel at receive gain `gain` with the noise floor constant at the input, -62.8 dBm
    on ch13 (the 25 Dec measurement at gain 40, 10th percentile of 1500 band reports): the built-in scale reads
    0.376 x code + off + 34 - (gain - 40) dBm, the tilt cancels per slot, so code = (7.5 + gain - 40) / 0.376."""
    return int(round((7.5 + gain - 40) / 0.376))

def main_cca(elf):
    """Gain 40 -> 45 with the floor constant at the input: the clamp's code must rise with the gain (about 2.66 codes
    per dB) while the floor in dBm stays put, first on the block's model floor, then on the floor the port measures on
    the energy registers. Before 25 Dec the model floor fell 1 dB per gain step, so the clamp code stayed at 27 and at
    gain 45 sat 5 codes under the real floor (code 33): every CCA busy."""
    dev = Dev(); dev.zthread = False
    s = Sim(elf, mmio=dev)
    assert call(s, dev, "bench_init")["ret"] == 1
    path(s, dev, "init", 0)
    tid = itertools.cycle(range(1, 15))
    def req(*fr):
        dev.smbx_rx += hdlc(spinel(next(tid), *fr)); return path(s, dev, "cca", IRQ_SRX)
    for fr in ((CMD_RESET,), (CMD_SET, P_PHY_EN, b"\x01"), (CMD_SET, P_CHAN, b"\x0d"), (CMD_SET, P_RAW_EN, b"\x01")):
        req(*fr)
    def cca_code():
        # a transmission: cfg 25 is (re)derived before every frame on any firmware (firmware before 25 Dec only then)
        mpdu = struct.pack("<HBHHH", 0x8841, 3, 0x1234, 0xFFFF, 0x5401) + bytes(4)
        psdu = mpdu + ieee_fcs(mpdu)
        req(CMD_SET, P_STREAM_RAW, struct.pack("<H", len(psdu)) + psdu + bytes([13, 4, 3, 1, 0, 0, 0]) + bytes(8) + bytes([13, 0x7F]))
        dev.ev.append(60 << 26 | 2 << 24 | 0 << 16 | 9 << 8 | 3)
        path(s, dev, "result", IRQ_EV)
        w = [x & 0xFF for x in dev.cmds if x >> 24 == 0x10 and (x >> 16) & 0xFF == 25]
        return w[-1] if w else None
    def ticks(n):
        for _ in range(n):
            r0 = dev.ed_reads
            for _ in range(40):                    # fire timers until the floor sampler has run once (none before 25 Dec)
                if dev.ed_reads != r0: break
                dev.base = max(dev.base, dev.cmp + 1)
                call(s, dev, "bench_timer_isr"); path(s, dev, "tick", 0)
    out = {}
    for g in (40, 45):
        dev.rxgain = g; dev.ed_live = ed_floor_code(g)
        ticks(1)                                   # one sample: fewer than FLOOR_MIN_N, the model floor holds
        out["model", g] = cca_code()
    dev.rxgain = 40; dev.ed_live = ed_floor_code(40)
    ticks(25)
    out["measured", 40] = cca_code()
    dev.rxgain = 45; dev.ed_live = ed_floor_code(45)
    ticks(1)                                       # the gain step: re-derived at once on the samples' dBm (all gains)
    out["measured-step", 45] = cca_code()
    ticks(24)
    out["measured", 45] = cca_code()
    floor = {g: ed_floor_code(g) for g in (40, 45)}
    print("CCA clamp (cfg 25) vs receive gain, OT threshold -75 dBm, real floor -62.8 dBm (energy code %d at 40, %d at 45):"
          % (floor[40], floor[45]))
    print("  model floor -66 dBm: code %s at gain 40, %s at gain 45; measured floor: %s at 40, %s at 45 (%s right after the step)"
          % (out["model", 40], out["model", 45], out["measured", 40], out["measured", 45], out["measured-step", 45]))
    m40, m45 = out["model", 40], out["model", 45]
    assert m45 - m40 in (13, 14), ("model clamp follows the gain 5 dB = 13.3 codes", m40, m45)
    assert out["measured", 40] >= floor[40] + 15 and out["measured", 45] >= floor[45] + 15, ("~6 dB = 16 codes over the floor (whole-dBm target)", out)
    assert out["measured", 45] - out["measured", 40] in (13, 14), out
    assert abs(out["measured-step", 45] - out["measured", 45]) <= 1, out

if __name__ == "__main__":
    main(sys.argv[1])
    print("\n-- with the Thread block (CAPS [7]): security in the radio, Enhanced-ACK hold --")
    main(sys.argv[1], zthread=True)
    print("\n-- with the transmit scale (FLAGS2 [9]): the power rule's two modes --")
    main_ztx(sys.argv[1])
    print("\n-- the CCA clamp against the receive gain --")
    main_cca(sys.argv[1])
