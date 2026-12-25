# SPDX-License-Identifier: MIT
"""Drive the native controller build (arch/native, simulated SoC) over H4 on stdin/stdout: the HCI commands a host
(Bumble, BlueZ) sends to bring up a central, plus LE Encrypt checked against the `cryptography` package, then
advertising and scanning for a moment with the PHY trace on, the transmit power path (vendor commands 0x0002 and
0xFFF1, the attenuation in each BLE_SET word), the receive calibration block (0xFFF4) and the radio-away notice
(0xFFF5: validation, replies, advertising and scanning paused over the window). Run: python3 -I test/hci_smoke.py OUT/native/sdrsoc-ll [--no-txscale]
(--no-txscale: the simulated SoC reports an image without the BLE TX scale; only the power checks run)"""
import os, struct, subprocess, sys, threading, time
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

exe = sys.argv[1]
no_scale = "--no-txscale" in sys.argv[2:]
env = dict(os.environ, MG_TRACE="1")
if no_scale:
    env["MG_NO_TXSCALE"] = "1"
p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
events, trace = [], []

def rd_out():
    buf = b""
    while True:
        b = p.stdout.read1(4096)
        if not b:
            return
        buf += b
        while len(buf) >= 3 and buf[0] == 4 and len(buf) >= 3 + buf[2]:
            events.append(buf[1:3 + buf[2]]); buf = buf[3 + buf[2]:]

def rd_err():
    for line in p.stderr:
        trace.append(line.decode().rstrip())

threading.Thread(target=rd_out, daemon=True).start()
threading.Thread(target=rd_err, daemon=True).start()

def cmd(ogf, ocf, params=b"", wait=1.0):
    op = ogf << 10 | ocf
    n0 = len(events)
    p.stdin.write(bytes([1]) + struct.pack("<HB", op, len(params)) + params); p.stdin.flush()
    t = time.time()
    while time.time() - t < wait:
        for e in events[n0:]:
            if e[0] == 0x0E and struct.unpack_from("<H", e, 3)[0] == op:
                return e[5:]
            if e[0] == 0x0F and struct.unpack_from("<H", e, 4)[0] == op:
                return bytes([e[2]])
        time.sleep(0.005)
    raise SystemExit(f"no completion for {op:04x}")

ok = True
def check(name, cond, info=""):
    global ok
    print(f"{'PASS' if cond else 'FAIL'} {name} {info}")
    ok &= bool(cond)

r = cmd(3, 0x03); check("Reset", r[0] == 0)
# the build carries no public address (cfg/syscfg.yml): give it one, as a host would, with vendor command 0xFFF0
TEST_ADDR = bytes.fromhex("020000000001")       # locally administered, most significant byte first
r = cmd(0x3F, 0x3F0, TEST_ADDR[::-1]); check("0xFFF0 set public address", r[0] == 0, r.hex())
r = cmd(0x3F, 0x3F0, bytes(6)); check("0xFFF0 all-zero address refused", r[0] == 0x12, r.hex())

VS_TXPWR, VS_SET_TX_PWR = 0x3F1, 0x002          # the port's MG_VS_TXPWR (0xFFF1); NimBLE's VS Set TX Power (0xFC02)
def set_words(lines):
    """BLE_SET command words in trace lines -> their attenuation fields [21:16]"""
    out = []
    for l in lines:
        if " cmd 17" in l:
            out.append((int(l.split(" cmd ")[1], 16) >> 16) & 0x3F)
    return out

if no_scale:
    r = cmd(0x3F, VS_TXPWR); check("txpwr read (no scale)", r[0] == 0 and len(r) == 88 and r[1] == 0 and r[2] == 0, r.hex())
    r = cmd(0x3F, VS_TXPWR, b"\x01"); check("txpwr policy on refused without the scale", r[0] == 0x11, r.hex())
    r = cmd(0x3F, VS_SET_TX_PWR, struct.pack("<b", -10))
    check("VS Set TX Power -10 -> 0 dBm without the scale", r[0] == 0 and struct.unpack("<b", r[1:2])[0] == 0, r.hex())
    n0 = len(trace)
    r = cmd(8, 0x06, struct.pack("<HHBBB6sBB", 32, 32, 0, 0, 0, bytes(6), 7, 0)); check("LE Set Advertising Parameters", r[0] == 0)
    r = cmd(8, 0x0A, b"\x01"); time.sleep(0.3); r = cmd(8, 0x0A, b"\x00")
    att = set_words(trace[n0:])
    check("frames at full scale without the scale", att and set(att) == {0}, str(sorted(set(att))))
    p.terminate()
    sys.exit(0 if ok else 1)
r = cmd(4, 0x01); check("Read Local Version", r[0] == 0, f"HCI ver {r[1]} rev {r[2] | r[3] << 8} LMP {r[4]} manuf 0x{r[5] | r[6] << 8:04x}")
r = cmd(4, 0x02); check("Read Local Supported Commands", r[0] == 0 and len(r) == 65, f"{sum(bin(b).count('1') for b in r[1:])} commands")
r = cmd(4, 0x03); check("Read Local Supported Features", r[0] == 0, r[1:].hex())
r = cmd(4, 0x09); check("Read BD_ADDR", r[0] == 0 and r[1:7] == TEST_ADDR[::-1], r[1:][::-1].hex(":"))
r = cmd(8, 0x02); check("LE Read Buffer Size", r[0] == 0, f"ACL {r[1] | r[2] << 8} x {r[3]}")
r = cmd(8, 0x03); check("LE Read Local Supported Features", r[0] == 0, r[1:].hex())
r = cmd(8, 0x2F)    # page 7 is Aes128 here (no MG_SIM_AESCCM): no CCM engine, so the data length is capped at 128
check("LE Read Maximum Data Length: 128 octets both ways without the CCM engine", r[0] == 0 and
      struct.unpack_from("<4H", r, 1) == (128, 1136, 128, 1136), str(struct.unpack_from("<4H", r, 1)))
r = cmd(8, 0x0F); check("LE Read Filter Accept List Size", r[0] == 0, str(r[1]))
r = cmd(3, 0x01, bytes.fromhex("ffffffffffff1f00")); check("Set Event Mask", r[0] == 0)
r = cmd(8, 0x01, bytes.fromhex("ff19000000000000")); check("LE Set Event Mask", r[0] == 0)
key = bytes(range(16)); pt = bytes(range(16, 32))
r = cmd(8, 0x17, key[::-1] + pt[::-1])   # HCI carries LSO first
want = Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(pt)
check("LE Encrypt = AES-128 (cryptography)", r[0] == 0 and r[1:][::-1] == want, r[1:][::-1].hex())
r = cmd(8, 0x18); check("LE Rand", r[0] == 0, r[1:].hex())
r = cmd(8, 0x05, bytes.fromhex("c0ffee0000c0")[::-1]); check("LE Set Random Address", r[0] == 0)

# advertising: 100 ms, ADV_IND, random address, channels 37+38+39 (39 has no receiver/transmitter here)
n0 = len(trace)
r = cmd(8, 0x06, struct.pack("<HHBBB6sBB", 160, 160, 0, 1, 0, bytes(6), 7, 0)); check("LE Set Advertising Parameters", r[0] == 0)
r = cmd(8, 0x08, bytes([5, 4, 9, ord("s"), ord("d"), ord("r")]) + bytes(26)); check("LE Set Advertising Data", r[0] == 0)
r = cmd(8, 0x0A, b"\x01"); check("LE Set Advertising Enable", r[0] == 0)
time.sleep(0.6)
r = cmd(8, 0x0A, b"\x00"); check("LE Set Advertising Disable", r[0] == 0)
at = [l for l in trace[n0:] if "BLE_AT" in l]
check("advertising events armed BLE_AT", len(at) >= 4, f"{len(at)} frames in 0.6 s")
print("   e.g.", at[0] if at else "-")

n0 = len(trace)
r = cmd(8, 0x0B, struct.pack("<BHHBB", 0, 0x30, 0x30, 1, 0)); check("LE Set Scan Parameters", r[0] == 0)
r = cmd(8, 0x0C, b"\x01\x00"); check("LE Set Scan Enable", r[0] == 0)
time.sleep(0.2)
r = cmd(8, 0x0C, b"\x00\x00"); check("LE Set Scan Disable", r[0] == 0)
arms = [l for l in trace[n0:] if "rx arm" in l]
check("scan opened receive windows", len(arms) >= 1, arms[0] if arms else "")
# transmit power: the policy is on and the scale present; the LL's level reaches the BLE_SET words
r = cmd(0x3F, VS_TXPWR); check("txpwr read", r[0] == 0 and len(r) == 88 and r[1] == 1 and r[2] == 1, r.hex())
check("txpwr telemetry: default RSSI line (192, -25449), no connection (RSSI 0x7F, n 0, penalty 0, rule 0), no misses",
      struct.unpack("<HibBBBI", r[13:27]) == (192, -25449, 127, 0, 0, 0, 0), str(struct.unpack("<HibBBBI", r[13:27])))
check("txpwr defaults (target -70 dBm, peer 0 dBm, floor 24 dB, full scale +20 dBm)",
      struct.unpack("<bbB", r[3:6]) == (-70, 0, 24) and struct.unpack("<b", r[67:68])[0] == 20,
      str(struct.unpack("<bbB", r[3:6])) + " full %d" % struct.unpack("<b", r[67:68])[0])
check("txpwr telemetry tail: no misses by cause, no connection frames", struct.unpack("<5I", r[68:88]) == (0,) * 5,
      str(struct.unpack("<5I", r[68:88])))
r = cmd(0x3F, VS_TXPWR, b"\x00\x01"); check("txpwr bad length refused", r[0] == 0x12, r.hex())
r = cmd(0x3F, VS_TXPWR, b"\x01" + struct.pack("<bbB", -65, 4, 25)); check("txpwr set", r[0] == 0 and
      struct.unpack("<bbB", r[3:6]) == (-65, 4, 25), r.hex())
r = cmd(0x3F, VS_TXPWR, b"\x01" + struct.pack("<bbBb", -70, 0, 30, 17))
check("txpwr 5-byte form sets full scale", r[0] == 0 and struct.unpack("<bbB", r[3:6]) == (-70, 0, 30) and
      struct.unpack("<b", r[67:68])[0] == 17, r.hex())
r = cmd(0x3F, VS_TXPWR, b"\x01" + struct.pack("<bbBb", -70, 0, 30, 41)); check("txpwr full scale +41 dBm refused", r[0] == 0x12, r.hex())
r = cmd(0x3F, VS_TXPWR, b"\x01" + struct.pack("<bbBb", -70, 0, 24, 20)); check("txpwr back to defaults", r[0] == 0)
r = cmd(0x3F, VS_TXPWR, b"\x01" + struct.pack("<bbBHi", -70, 0, 30, 200, -95 * 256))
check("txpwr RSSI line 200/256 dB per code, -95 dB", r[0] == 0 and struct.unpack("<Hi", r[13:19]) == (200, -95 * 256), r.hex())
r = cmd(0x3F, VS_TXPWR, b"\x01" + struct.pack("<bbBHi", -70, 0, 30, 200, 51 * 256))
check("txpwr RSSI offset +51 dB refused, unchanged", r[0] == 0x12 and struct.unpack("<Hi", r[13:19]) == (200, -95 * 256), r.hex())
r = cmd(0x3F, VS_TXPWR, b"\x01" + struct.pack("<bbBHi", -70, 0, 30, 0, -95 * 256)); check("txpwr RSSI slope 0 refused", r[0] == 0x12, r.hex())
r = cmd(0x3F, VS_TXPWR, b"\x01" + struct.pack("<bbBh", -70, 0, 30, -110)); check("txpwr length 6 refused", r[0] == 0x12, r.hex())
r = cmd(0x3F, VS_TXPWR, b"\x01" + struct.pack("<bbBHi", -70, 0, 30, 192, -25449)); check("txpwr RSSI line back to the default", r[0] == 0)
DEF_CORR = list(struct.unpack("<40b", r[27:67]))
check("txpwr default channel corrections (0 at RF 12-14, +9 from RF 27)", DEF_CORR[12:15] == [0, 0, 0] and DEF_CORR[27:] == [9] * 13,
      str(DEF_CORR))
r = cmd(0x3F, VS_TXPWR, b"\x80" + struct.pack("<40b", *range(-20, 20)))
check("txpwr channel corrections set", r[0] == 0 and list(struct.unpack("<40b", r[27:67])) == list(range(-20, 20)), r.hex())
r = cmd(0x3F, VS_TXPWR, b"\x80" + struct.pack("<40b", *([0] * 39 + [40]))); check("txpwr correction 40 refused", r[0] == 0x12, r.hex())
r = cmd(0x3F, VS_TXPWR, b"\x80" + struct.pack("<40b", *DEF_CORR)); check("txpwr channel corrections back", r[0] == 0)
r = cmd(0x3F, VS_SET_TX_PWR, struct.pack("<b", -10))
check("VS Set TX Power -10 dBm", r[0] == 0 and struct.unpack("<b", r[1:2])[0] == -10, r.hex())
r = cmd(0x3F, VS_SET_TX_PWR, struct.pack("<b", -99))
check("VS Set TX Power -99 rounds to -63", r[0] == 0 and struct.unpack("<b", r[1:2])[0] == -63, r.hex())
r = cmd(0x3F, VS_SET_TX_PWR, struct.pack("<b", -10)); check("VS Set TX Power -10 dBm again", r[0] == 0)
n0 = len(trace)
r = cmd(8, 0x06, struct.pack("<HHBBB6sBB", 32, 32, 0, 0, 0, bytes(6), 7, 0)); check("LE Set Advertising Parameters", r[0] == 0)
r = cmd(8, 0x07); check("LE Read Advertising Physical Channel Tx Power = -10", r[0] == 0 and struct.unpack("<b", r[1:2])[0] == -10, r.hex())
r = cmd(8, 0x0A, b"\x01"); time.sleep(0.3); r = cmd(8, 0x0A, b"\x00")
att = set_words(trace[n0:])
check("advertising frames carry 10 dB in BLE_SET", att and set(att) == {10}, f"{len(att)} frames {sorted(set(att))}")
r = cmd(0x3F, VS_TXPWR); check("txpwr: last frame 10 dB, LL level 10 dB", r[0] == 0 and r[6] == 10 and r[8] == 10, r.hex())
# the advertising level is the LL's level when LE Set Advertising Parameters ran (NimBLE latches it there): a later
# 0xFC02 changes neither the running advertising set nor its frames until the parameters are sent again
r = cmd(0x3F, VS_SET_TX_PWR, struct.pack("<b", 0)); check("VS Set TX Power 0 dBm after the parameters", r[0] == 0)
n0 = len(trace)
r = cmd(8, 0x0A, b"\x01"); time.sleep(0.3); r = cmd(8, 0x0A, b"\x00")
att = set_words(trace[n0:])
check("advertising keeps the 10 dB latched at Set Advertising Parameters", att and set(att) == {10},
      f"{len(att)} frames {sorted(set(att))}")
n0 = len(trace)
r = cmd(8, 0x06, struct.pack("<HHBBB6sBB", 32, 32, 0, 0, 0, bytes(6), 7, 0)); check("LE Set Advertising Parameters at 0 dBm", r[0] == 0)
r = cmd(0x3F, VS_SET_TX_PWR, struct.pack("<b", -20)); check("VS Set TX Power -20 dBm after the parameters", r[0] == 0)
r = cmd(8, 0x0A, b"\x01"); time.sleep(0.3); r = cmd(8, 0x0A, b"\x00")
att = set_words(trace[n0:])
check("advertising stays at full scale (0 dBm latched)", att and set(att) == {0}, f"{len(att)} frames {sorted(set(att))}")
r = cmd(0x3F, VS_SET_TX_PWR, struct.pack("<b", 127)); check("VS Set TX Power default", r[0] == 0 and r[1] == 0, r.hex())

# 0xFFF2: PHY counters + T_IFS / CCM timing (mg_phystat.h). No connection here: frames sent, nothing encrypted.
VS_PHYSTAT = 0x3F2
PHYSTAT = "<B9I7H9Ii2H3I"        # the original 51 bytes + the 48-byte connection-role block + enc_defer, enc_reuse: 107
NPS = 1 + struct.calcsize(PHYSTAT)
r = cmd(0x3F, VS_PHYSTAT)
check("phystat read: format 1, 107 bytes", r[0] == 0 and len(r) == NPS and r[1] == 1, r.hex())
v = struct.unpack(PHYSTAT, r[1:]) if len(r) == NPS else (0,) * 32
check("phystat: frames sent, no MIC errors, no encrypted T_IFS reply, nothing encrypted yet",
      v[1] > 0 and v[5] == 0 and v[8] == 0 and v[9] == 0 and v[11] == 0xFFFF and v[13] == 0 and v[14] == 0
      and v[16] == 0, str(v))
check("phystat role block: no connection, no notice skips, nothing held back or reused, all zero",
      v[17:] == (0,) * 15, str(v[17:]))
r = cmd(0x3F, VS_PHYSTAT, b"\x02"); check("phystat bad parameter refused", r[0] == 0x12, r.hex())
r = cmd(0x3F, VS_PHYSTAT, b"\x01"); check("phystat read + clear", r[0] == 0 and len(r) == NPS)
r = cmd(0x3F, VS_PHYSTAT); v = struct.unpack(PHYSTAT, r[1:]) if len(r) == NPS else (1,) * 32
check("phystat cleared", v[1] == 0 and v[2] == 0 and v[7] == 0 and v[10] == 0xFFFF, str(v))

# 0xFFF4: the receive calibration block (include/sdrsoc/rxcal.h). The plain native SoC has no page 9, so the gain
# register reads 0 and the live gain is unknown (no gain motion).
VS_RXCAL = 0x3F4
RXCAL = "<BBBhhhh11bbbBBhbbI"    # version, the block (23 bytes), hw register, live gain, delta, sens, floor, sets: 34
RXCAL_TX = "<BBBhIIII"            # then the transmit power rule's part: version, mode, state, P_full x10, counts: 21
def rxcal(params=b"", tx=False):
    r = cmd(0x3F, VS_RXCAL, params)
    n = struct.calcsize(RXCAL)
    if len(r) != 1 + n + struct.calcsize(RXCAL_TX):
        return r[0], None
    return r[0], (struct.unpack(RXCAL_TX, r[1 + n:]) if tx else struct.unpack(RXCAL, r[1:1 + n]))
st, v = rxcal()
check("rxcal read: version 1, built-in defaults (follow the register, ref gain 40, -1 dB/step, floor -66, sens -68)",
      st == 0 and v and v[0] == 1 and v[1:7] == (1, 40, -256, -37 * 256, 127 * 256, 0) and v[7:18] == (0,) * 11
      and v[18:20] == (-66, -68), str(v))
check("rxcal: no gain register here, live gain unknown, no motion", v and v[20] == 0 and v[21] == 0xFF and v[22] == 0
      and v[23:25] == (-68, -66) and v[25] == 0, str(v[20:] if v else v))
blk = struct.pack("<BBhhhh11bbb", 1, 45, -256, -32 * 256, 127 * 256, -5 * 256 + 64, *([0] * 10 + [2]), -71, -73)
st, v = rxcal(blk)
check("rxcal set: stored as sent, sets 1", st == 0 and v and struct.pack("<BBhhhh11bbb", *v[1:20]) == blk and v[25] == 1,
      str(v))
check("rxcal set: sensitivity / floor at the ref gain while the gain is unknown", v and v[23:25] == (-73, -71), str(v))
for bad, why in ((blk[:-1], "short"), (bytes([2]) + blk[1:], "unknown flag"), (blk[:1] + bytes([128]) + blk[2:], "gain 128"),
                 (blk[:4] + struct.pack("<h", 1) + blk[6:], "delta_min > 0"), (blk[:21] + bytes([1]) + blk[22:], "floor > 0"),
                 (blk[:10] + bytes([33]) + blk[11:], "channel correction 33")):
    st, v2 = rxcal(bad)
    check("rxcal refused: %s" % why, st == 0x12 and v2 and v2[25] == 1 and struct.pack("<BBhhhh11bbb", *v2[1:20]) == blk)
st, t = rxcal(tx=True)
check("rxcal tx part: version 1, observe, no 802.15.4 radio port here (rule inactive), built-in P_full 19.5 dBm",
      st == 0 and t == (1, 0, 0, 195, 0, 0, 0, 0), str(t))
st, t = rxcal(blk + struct.pack("<Bh", 1, 172), tx=True)
check("rxcal 26-byte set: apply + host P_full 17.2 dBm (state: host P_full; not applying without the radio port)",
      st == 0 and t and t[1:4] == (1, 4, 172), str(t))
for bad, why in ((blk + struct.pack("<Bh", 2, 172), "unknown tx mode bit"), (blk + struct.pack("<Bh", 1, 401), "P_full 40.1"),
                 (blk + struct.pack("<Bh", 1, -101), "P_full -10.1"), (blk + b"\x01", "24 bytes"),
                 (blk + b"\x01\x00", "25 bytes")):
    st, t2 = rxcal(bad, tx=True)
    check("rxcal refused: %s" % why, st == 0x12 and t2 and t2[1:4] == (1, 4, 172), str(t2))
st, t = rxcal(blk, tx=True)
check("rxcal 23-byte set keeps the tx part", st == 0 and t and t[1:4] == (1, 4, 172), str(t))
st, t = rxcal(blk + struct.pack("<Bh", 0, 0x7FFF), tx=True)
check("rxcal tx part back to observe + built-in", st == 0 and t and t[1:4] == (0, 0, 195), str(t))
st, v = rxcal(b"\xff")
check("rxcal back to the defaults (sets 5)", st == 0 and v and v[2] == 40 and v[6] == 0 and v[19] == -68 and v[25] == 5, str(v))
st, t = rxcal(tx=True)
check("rxcal defaults: observe, built-in P_full", st == 0 and t and t[1:4] == (0, 0, 195), str(t))

# 0xFFF5: the radio-away notice (include/sdrsoc/lonotice.h). Validation as the host's model (lonotice.check_params):
# an invalid command answers the status byte alone; an accepted one 15 return bytes (version, seq, connections,
# clear_in_us, max_safe_us, skipped).
VS_LON = 0x3F5
NO_CONN = 0xFFFFFFFF
def lonp(lead, dur, seq=0, flags=0, ver=1, res=0):
    return struct.pack("<BBBBII", ver, flags, seq, res, lead, dur)
def lon(params):
    r = cmd(0x3F, VS_LON, params)
    return r[0], (struct.unpack("<BBBIII", r[1:]) if len(r) == 16 else None), len(r)
st, v, n = lon(lonp(0, 0, 7, flags=1))
check("lonotice CANCEL with nothing held: version 1, seq echoed, no connection, max_safe none, nothing skipped",
      st == 0 and v == (1, 7, 0, 0, NO_CONN, 0), str((st, v)))
for p_, why in ((lonp(0, 1000, ver=2), "version 2"), (lonp(0, 1000, flags=0x04), "flag bit 2"),
                (lonp(0, 1000, res=1), "reserved byte"), (lonp(1000001, 1000), "lead > 1 s"), (lonp(0, 0), "dur 0"),
                (lonp(0, 10000001), "dur > 10 s"), (lonp(0, 1000)[:11], "11 bytes"), (lonp(0, 1000) + b"\0", "13 bytes"),
                (b"", "no parameters")):
    st, v, n = lon(p_)
    check("lonotice refused: %s (0x12, status byte only)" % why, st == 0x12 and n == 1, str((st, n)))
st, v, n = lon(lonp(1000000, 10000000, 9))
check("lonotice at the limits (lead 1 s, dur 10 s) accepted, clear_in 0 with no connection",
      st == 0 and v == (1, 9, 0, 0, NO_CONN, 0), str(v))
st, v, n = lon(lonp(5, 0, 10, flags=2)); check("lonotice OPEN (dur 0) accepted", st == 0 and v and v[1] == 10, str(v))
st, v, n = lon(lonp(0, 0, 11, flags=3)); check("lonotice CANCEL|OPEN = CANCEL", st == 0 and v and v[1] == 11 and v[3] == 0, str(v))

def stamps(lines, key):
    return [int(l[1:12]) for l in lines if key in l]
def biggest_gap(ts):
    gaps = [(b - a, a, b) for a, b in zip(ts, ts[1:])]
    return max(gaps) if gaps else (0, 0, 0)

# advertising every 20 ms; a notice 50 ms ahead for 300 ms: no advertising frame inside, advertising carries on after
r = cmd(8, 0x06, struct.pack("<HHBBB6sBB", 32, 32, 0, 0, 0, bytes(6), 7, 0)); check("LE Set Advertising Parameters 20 ms", r[0] == 0)
r = cmd(8, 0x0A, b"\x01"); time.sleep(0.2)
n0 = len(trace)
st, v, n = lon(lonp(50000, 300000, 12)); check("lonotice 50 ms ahead for 300 ms while advertising", st == 0, str(v))
time.sleep(0.6); r = cmd(8, 0x0A, b"\x00")
at = stamps(trace[n0:], "BLE_AT")
g = biggest_gap(at)
# an event overlapping the window is dropped: the gap is the window plus up to one interval + advDelay (10 ms) each side
check("advertising paused for the window (largest gap 300..360 ms) and resumed after it",
      300000 <= g[0] <= 360000 and sum(1 for t in at if t > g[2]) >= 5 and sum(1 for t in at if t <= g[1]) >= 1,
      f"gap {g[0] / 1000:.1f} ms, {len(at)} frames")

# continuous scanning (30 ms windows): the same notice stops the receive windows, scanning resumes after
r = cmd(8, 0x0B, struct.pack("<BHHBB", 0, 0x30, 0x30, 1, 0)); check("LE Set Scan Parameters", r[0] == 0)
r = cmd(8, 0x0C, b"\x01\x00"); time.sleep(0.2)
n0 = len(trace)
st, v, n = lon(lonp(50000, 300000, 13)); check("lonotice while scanning", st == 0, str(v))
time.sleep(0.6)
arms = stamps(trace[n0:], "rx arm")
g = biggest_gap(arms)
# channel 39 has no receiver here (no "rx arm"), so a 30 ms window next to the notice's can widen the gap by one
check("scanning paused for the window (no receive window armed for 270..375 ms) and resumed after it",
      270000 <= g[0] <= 375000 and sum(1 for t in arms if t > g[2]) >= 3, f"gap {g[0] / 1000:.1f} ms, {len(arms)} arms")
# OPEN, then CANCEL after ~250 ms: scanning stops until the CANCEL, then resumes at once
n0 = len(trace)
st, v, n = lon(lonp(0, 0, 14, flags=2)); time.sleep(0.25)
n1 = len(trace)
st2, v2, n2 = lon(lonp(0, 0, 15, flags=1)); time.sleep(0.2)
arms_open = stamps(trace[n0:n1], "rx arm"); arms_after = stamps(trace[n1:], "rx arm")
check("lonotice OPEN stops scanning until CANCEL; CANCEL resumes it", st == 0 and st2 == 0 and len(arms_open) <= 1
      and len(arms_after) >= 3, f"arms while open {len(arms_open)}, after cancel {len(arms_after)}")
r = cmd(8, 0x0C, b"\x00\x00"); check("LE Set Scan Disable", r[0] == 0)
# HCI Reset clears a held window
st, v, n = lon(lonp(0, 0, 16, flags=2))
r = cmd(3, 0x03); check("Reset with an OPEN window held", r[0] == 0)
r = cmd(8, 0x05, bytes.fromhex("c0ffee0000c0")[::-1])      # Reset cleared the random address the scan uses
r2 = cmd(8, 0x0B, struct.pack("<BHHBB", 0, 0x30, 0x30, 1, 0)); r3 = cmd(8, 0x0C, b"\x01\x00")
n0 = len(trace); time.sleep(0.3)
check("scanning runs after the Reset (the window went with it)", r[0] == r2[0] == r3[0] == 0 and
      len(stamps(trace[n0:], "rx arm")) >= 3, f"{len(stamps(trace[n0:], 'rx arm'))} arms")
r = cmd(8, 0x0C, b"\x00\x00")

open(os.environ.get("MG_TRACE_OUT", "/dev/null"), "w").write("\n".join(trace) + "\n")
p.terminate()
print("trace lines:", len(trace))
sys.exit(0 if ok else 1)
