# SPDX-License-Identifier: MIT
"""LL privacy on the native controller build (arch/native, simulated SoC), over H4 on stdin/stdout: the resolving
list commands, local RPA generation, and resolution of received advertising PDUs. The simulated SoC captures the
PDUs given in MG_RX_INJECT while the scanner listens (arch/native/sim.c), so the controller's whole receive path
runs: ble_phy.c -> mg_rpa_rx -> the LL's scan filter -> ble_hw_resolv_list_match (ble_hw.c) -> the report.
The peer IRK and RPA are the Core specification's sample data for ah() (Vol 3 Part H, Appendix D.7).
Run: python3 -I test/privacy_smoke.py OUT/native/sdrsoc-ll"""
import os, struct, subprocess, sys, threading, time
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

exe = sys.argv[1]


def aes(k, b):
    return Cipher(algorithms.AES(k), modes.ECB()).encryptor().update(b)


def ah(irk, prand):
    """ah(k, r) = e(k, 0^104 || r) mod 2^24, most significant byte first (Core Vol 3 Part H 2.2.2)"""
    return aes(irk, bytes(13) + prand)[13:]


# Core Vol 3 Part H D.7: IRK ec0234a357c8ad05341010a60a397d9b, prand 708194 -> hash 0dfbaa
IRK = bytes.fromhex("ec0234a357c8ad05341010a60a397d9b")
PRAND = bytes.fromhex("708194")
assert ah(IRK, PRAND) == bytes.fromhex("0dfbaa"), "the spec sample does not hold for our ah()"
RPA = PRAND + bytes.fromhex("0dfbaa")              # address, most significant byte first: 70:81:94:0d:fb:aa
STRANGER = bytes.fromhex("5a1b2c") + bytes.fromhex("010203")      # an RPA (top bits 01) on no IRK
assert ah(IRK, STRANGER[:3]) != STRANGER[3:]
IDENTITY = bytes.fromhex("112233445566")           # the peer's public identity address
LOCAL_IRK = bytes(range(0x40, 0x50))
STATIC = bytes.fromhex("c0ffee0000c1")             # a static random address, not on the list


def adv_ind(addr, txadd=1, data=b"\x02\x01\x06"):
    """ADV_IND PDU as captured: header (TxAdd), length, AdvA (little-endian), AdvData"""
    return bytes([0x40 if txadd else 0x00, 6 + len(data)]) + addr[::-1] + data


frames = [adv_ind(RPA), adv_ind(STRANGER), adv_ind(IDENTITY, txadd=0), adv_ind(STATIC)]
env = dict(os.environ, MG_RX_INJECT=",".join(f.hex() for f in frames), MG_RX_INJECT_MS="5", MG_TRACE="1")
p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
events, trace = [], []


def rd_err():
    for line in p.stderr:
        trace.append(line.decode().rstrip())


def tx_pdus(lines):
    """the PDUs we transmitted, from the PUSH3 / PUSH1 command words before each BLE_AT (header, length, payload)"""
    out, cur = [], b""
    for l in lines:
        if " cmd " not in l:
            continue
        w = int(l.split(" cmd ")[1], 16)
        op = w >> 24
        if op == 0x15:
            cur += bytes([w & 0xFF, w >> 8 & 0xFF, w >> 16 & 0xFF])
        elif op == 0x16:
            cur += bytes([w & 0xFF])
        elif op == 0x18:
            out.append(cur); cur = b""
    return out


def rd_out():
    buf = b""
    while True:
        b = p.stdout.read1(4096)
        if not b:
            return
        buf += b
        while len(buf) >= 3 and buf[0] == 4 and len(buf) >= 3 + buf[2]:
            events.append(buf[1:3 + buf[2]]); buf = buf[3 + buf[2]:]


threading.Thread(target=rd_out, daemon=True).start()
threading.Thread(target=rd_err, daemon=True).start()


def cmd(ocf, params=b"", ogf=8, wait=1.0):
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


def reports(n0):
    """LE Advertising Reports since event n0 -> {(addr_type, address msb first)}"""
    out = set()
    for e in events[n0:]:
        if e[0] == 0x3E and e[2] == 0x02:
            k = 4
            for _ in range(e[3]):
                ev_type, at = e[k], e[k + 1]
                addr = bytes(e[k + 2:k + 8])[::-1]
                dl = e[k + 8]
                out.add((at, addr))
                k += 9 + dl + 1
    return out


def scan(secs=0.3):
    n0 = len(events)
    r = cmd(0x0C, b"\x01\x00")                      # scan enable, duplicates reported
    assert r[0] == 0, r.hex()
    time.sleep(secs)
    cmd(0x0C, b"\x00\x00")
    return reports(n0)


def add(id_type, id_addr, peer_irk, local_irk):
    return cmd(0x27, bytes([id_type]) + id_addr[::-1] + peer_irk[::-1] + local_irk[::-1])[0]


r = cmd(0x03, ogf=3); check("Reset", r[0] == 0)
r = cmd(0x3F0, bytes.fromhex("030000000002"), ogf=0x3F); check("0xFFF0 public address (the build has none)", r[0] == 0)
cmd(0x01, bytes.fromhex("ffffffffffff1f20"), ogf=3)     # bit 61: LE Meta
cmd(0x01, bytes.fromhex("ff19000000000000"))
r = cmd(0x03); feats = int.from_bytes(r[1:9], "little")
check("LE feature: LL Privacy (bit 6)", r[0] == 0 and feats >> 6 & 1, r[1:].hex())
r = cmd(0x2A); check("LE Read Resolving List Size = 8", r[0] == 0 and r[1] == 8, str(r[1:].hex()))
r = cmd(0x0B, struct.pack("<BHHBB", 0, 0x30, 0x30, 0, 0)); check("LE Set Scan Parameters (passive)", r[0] == 0)

# without a list: every address reported as it is on air
rep = scan()
check("no list: RPA reported as random", (1, RPA) in rep, str(sorted((a, x.hex()) for a, x in rep)))
check("no list: identity and static reported", (0, IDENTITY) in rep and (1, STATIC) in rep)

r = add(0, IDENTITY, IRK, LOCAL_IRK); check("LE Add Device To Resolving List", r == 0, hex(r))
r = add(0, IDENTITY, IRK, LOCAL_IRK); check("adding the same identity again is refused", r != 0, hex(r))
r = cmd(0x2C, b"\x00" + IDENTITY[::-1])
lrpa = r[1:7][::-1]
check("LE Read Local RPA: an RPA under the local IRK", r[0] == 0 and lrpa[0] >> 6 == 1 and ah(LOCAL_IRK, lrpa[:3]) == lrpa[3:],
      lrpa.hex(":"))
r = cmd(0x2C, b"\x00" + STATIC[::-1]); check("LE Read Local RPA for a device not on the list refused", r[0] == 0x02, r.hex())

# resolution off: the list is ignored
rep = scan()
check("resolution disabled: RPA still reported as random", (1, RPA) in rep and (0, IDENTITY) not in rep and (2, IDENTITY) not in rep,
      str(sorted((a, x.hex()) for a, x in rep)))

r = cmd(0x2D, b"\x01"); check("LE Set Address Resolution Enable", r[0] == 0)
rep = scan()
show = str(sorted((a, x.hex()) for a, x in rep))
check("RPA resolved: reported as the public identity (type 0x02)", (2, IDENTITY) in rep, show)
check("resolved RPA not reported raw", (1, RPA) not in rep, show)
check("stranger's RPA reported as random", (1, STRANGER) in rep, show)
check("static random address unaffected", (1, STATIC) in rep, show)
check("network privacy mode: the peer's identity address on air ignored", (0, IDENTITY) not in rep, show)
r = cmd(0x2B, b"\x00" + IDENTITY[::-1]); check("LE Read Peer RPA = the RPA heard", r[0] == 0 and r[1:7][::-1] == RPA, r[1:7][::-1].hex(":"))

cmd(0x0C, b"\x01\x00")
r = cmd(0x28, b"\x00" + IDENTITY[::-1]); check("list change while scanning with resolution on refused", r[0] == 0x0C, r.hex())
r = cmd(0x4E, b"\x00" + IDENTITY[::-1] + b"\x01"); check("privacy mode change while scanning refused", r[0] == 0x0C, r.hex())
cmd(0x0C, b"\x00\x00")
r = cmd(0x4E, b"\x00" + IDENTITY[::-1] + b"\x01"); check("LE Set Privacy Mode (device)", r[0] == 0, r.hex())
rep = scan()
show = str(sorted((a, x.hex()) for a, x in rep))
check("device privacy mode: identity address accepted as well", (0, IDENTITY) in rep and (2, IDENTITY) in rep, show)

cmd(0x2D, b"\x00")
r = cmd(0x28, b"\x00" + IDENTITY[::-1]); check("LE Remove Device From Resolving List", r[0] == 0)
cmd(0x2D, b"\x01")
rep = scan()
check("removed: RPA reported raw again (the cache was emptied)", (1, RPA) in rep and (2, IDENTITY) not in rep,
      str(sorted((a, x.hex()) for a, x in rep)))

cmd(0x2D, b"\x00")
for k in range(8):
    r = add(1, bytes([0xc0, 0, 0, 0, 0, k]), bytes([k + 1]) * 16, bytes(16))
    if r:
        break
check("8 entries fit", r == 0, hex(r))
r = add(0, IDENTITY, IRK, LOCAL_IRK); check("a 9th is refused (memory capacity)", r == 0x07, hex(r))
r = cmd(0x29); check("LE Clear Resolving List", r[0] == 0)
# as Bumble loads it (Device.refresh_resolving_list): an entry for 00:00:00:00:00:00 with only our local IRK (for
# undirected advertising from an RPA), then the bonded peers. The LL sorts entries with a peer IRK first; the
# driver's list must follow that order or a match would name the wrong identity.
ANY = bytes(6)
r = add(0, ANY, bytes(16), LOCAL_IRK); check("add the any-peer entry (local IRK only)", r == 0, hex(r))
r = add(0, IDENTITY, IRK, bytes(16)); check("add the peer after it, no local IRK", r == 0, hex(r))
cmd(0x2D, b"\x01")
rep = scan()
check("resolved again with the peer last of a fresh list", (2, IDENTITY) in rep and (1, STRANGER) in rep,
      str(sorted((a, x.hex()) for a, x in rep)))
r = cmd(0x2C, b"\x00" + IDENTITY[::-1]); check("no local IRK: Local RPA is all zero", r[0] == 0 and r[1:7] == bytes(6), r.hex())

# own RPA from the controller: advertise with own address type 0x02 (RPA from the list entry for the peer address in
# the parameters, here the any-peer entry; public if none) and read AdvA in the PDUs pushed to the radio
r = cmd(0x2C, b"\x00" + ANY); lrpa = r[1:7][::-1]
check("Local RPA for the any-peer entry", r[0] == 0 and lrpa[0] >> 6 == 1 and ah(LOCAL_IRK, lrpa[:3]) == lrpa[3:], lrpa.hex(":"))
n0 = len(trace)
r = cmd(0x06, struct.pack("<HHBBB6sBB", 160, 160, 0, 2, 0, ANY, 7, 0)); check("LE Set Advertising Parameters, own type RPA", r[0] == 0, r.hex())
r = cmd(0x0A, b"\x01"); check("LE Set Advertising Enable", r[0] == 0, r.hex())
time.sleep(0.4)
cmd(0x0A, b"\x00")
advs = [x for x in tx_pdus(trace[n0:]) if len(x) >= 8 and x[0] & 0x0F == 0]
addrs = {x[2:8][::-1] for x in advs}
check("ADV_IND sent from the controller's RPA (TxAdd 1)", advs and addrs == {lrpa} and all(x[0] & 0x40 for x in advs),
      f"{len(advs)} PDUs, AdvA {sorted(a.hex(':') for a in addrs)}")
r = cmd(0x2E, struct.pack("<H", 1)); check("LE Set RPA Timeout 1 s", r[0] == 0, r.hex())
n0 = len(trace)
cmd(0x0A, b"\x01"); time.sleep(2.5); cmd(0x0A, b"\x00")
addrs = {x[2:8][::-1] for x in tx_pdus(trace[n0:]) if len(x) >= 8 and x[0] & 0x0F == 0}
check("RPA rotates on the timeout, every one under the local IRK",
      len(addrs) >= 2 and all(a[0] >> 6 == 1 and ah(LOCAL_IRK, a[:3]) == a[3:] for a in addrs), str(len(addrs)) + " RPAs")
cmd(0x2D, b"\x00")

p.terminate()
print(f"{'all passed' if ok else 'FAILURES'}")
sys.exit(0 if ok else 1)
