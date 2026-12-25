# SPDX-License-Identifier: MIT
"""Link-layer encryption between two native controller builds on the simulated air (test/airsim.py), Bumble hosts
on both: the procedures the pairing test (conn_air.py) does not reach, and the T_IFS budget of encrypted replies
under the simulator's CPU-time cost model (arch/native/sim.c, MG_SIM_COST).

  1. encryption started without pairing: the central's host gives a fixed LTK with its EDIV / Rand in LE Enable
     Encryption, the peripheral's host answers the LTK request with it; LL_ENC_REQ carries the EDIV / Rand, and the
     first encrypted frames on air (LL_START_ENC_RSP both ways) decrypt under the session key computed here from
     the LTK and the SKD / IV halves of LL_ENC_REQ / LL_ENC_RSP
  2. data length 251 and an ATT MTU of 243: 240-byte writes and notifications, one 251-byte encrypted LL PDU each
     way (247 bytes of payload + MIC, the most the controller accepts)
  3. key refresh: LE Enable Encryption again on the encrypted link with a second LTK: LL_PAUSE_ENC_REQ / RSP (the
     central's last RSP in the clear), LL_ENC_REQ / RSP, LL_START_ENC_REQ / RSP; Encryption Key Refresh Complete on
     both hosts, the new session key on air, data after it
  4. a MIC failure: the coordinator flips a payload byte of one encrypted frame from the central; the peripheral's
     controller ends the link at once with 0x3D (MIC failure), the central sees a supervision timeout
  5. T_IFS with long frames both ways: a burst of 240-byte writes against 240-byte notifications, so a full-length
     encrypted frame is answered with one at T_IFS; 0xFFF2's dec_max / enc_max / ifs_max_used_enc /
     ifs_min_lead_enc / ifs_late_enc against the cost model's arithmetic. Full length is what the controller
     supports: 247 octets with the engine, 128 on the C path (ble_phy_max_data_pdu_pyld; the hosts ask for 251)

Run: python3 test/enc_air.py OUT/native/sdrsoc-ll --ccm engine|c [--no-cost] [--aes-ns N] [trace-dir]
  --ccm engine  page 7 modelled as AesCcm (MG_SIM_AESCCM=1): the whole PDU in the engine (mg_ccm_pdu)
  --ccm c       page 7 as Aes128: CCM in C on the AES block (ccm_hw.c), one block per register round trip
  --no-cost     CPU time free (the old air simulator): checks the procedures only, phase 5's timing is skipped
  --aes-ns N    the C path's AES block costs N ns instead of the measured 2410 (MG_SIM_COST_AES_NS): with N large
                enough that 128 + 128 octets no longer fit, phase 5 checks the fallback instead: a new PDU whose
                encryption would be late waits while an empty PDU goes out (0xFFF2 enc_defer), the link holds and
                both bursts arrive
The cost model's figures are the core's, measured on the Verilator SoC bench; this checks the driver's arithmetic and
the LL's behaviour when a reply is late, not the core's timing. The authority for that stays the bench and 0xFFF2 on
the board. (needs bumble and cryptography)"""
import asyncio, os, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from airsim import Air, US
from bumble import hci
from bumble.core import BT_LE_TRANSPORT, UUID
from bumble.device import Device, Peer
from bumble.gatt import Characteristic, CharacteristicValue, Service
from bumble.hci import Address
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

argv = sys.argv[1:]
CCM, COST, AES_NS_ARG, args = "engine", True, None, []
while argv:
    a = argv.pop(0)
    if a == "--ccm":
        CCM = argv.pop(0)
    elif a == "--no-cost":
        COST = False
    elif a == "--aes-ns":
        AES_NS_ARG = int(argv.pop(0))
    else:
        args.append(a)
exe = args[0]
trace_dir = args[1] if len(args) > 1 else None
assert CCM in ("engine", "c"), CCM

SVC = UUID("5d50c000-0000-4000-8000-000000000011")
CHR = UUID("5d50c000-0000-4000-8000-000000000012")
A_ADDR, B_ADDR = Address("C0:00:00:00:00:1A"), Address("C0:00:00:00:00:1B")
CORE_MAP = bytes([0xFF, 0xFF, 0xFF, 0x07, 0x00])
AA_ADV = 0x8E89BED6
OP_PHYSTAT = 0xFFF2
PHY_FIELDS = ("format tx_good tx_late rx_end rx_crc_err rx_mic_err wfr ifs_n ifs_enc_n ifs_late_enc ifs_min_lead "
              "ifs_min_lead_enc ifs_max_used_enc dec_max dec_max_len enc_max enc_max_len "
              "per_win per_hit per_empty per_deaf per_txwin per_ifs cen_ev cen_late per_err_n per_err_sum "
              "per_win_max_us per_err_max lon_skip enc_defer enc_reuse").split()
PHY_FMT = "<B9I7H9Ii2H3I"
LTK1, RAND1, EDIV1 = bytes(range(0x40, 0x50)), bytes.fromhex("0102030405060708"), 0x1234
LTK2, RAND2, EDIV2 = bytes(range(0x60, 0x70)), bytes.fromhex("1112131415161718"), 0xBEEF
MTU, BIG = 243, 240                     # ATT 240 + 3, L2CAP + 4 = 247 = the controller's largest payload
LL_ENC_REQ, LL_ENC_RSP, LL_START_ENC_REQ, LL_START_ENC_RSP, LL_PAUSE_ENC_REQ, LL_PAUSE_ENC_RSP = 3, 4, 5, 6, 10, 11

# the cost model's defaults (sim.c): RX_END path, engine call, AES block
RX_NS, CCM_BASE_NS, CCM_BYTE_NS, AES_NS = 34200, 4000, 100, 2410
if AES_NS_ARG is not None:
    assert CCM == "c" and COST, "--aes-ns is for the C path with the cost model"
    AES_NS = AES_NS_ARG
PAY = 247 if CCM == "engine" else 128   # the longest payload the controller supports (receive and transmit)
T_IFS_ARM_US = (150 * US - 245 - 87) / US          # EOF stamp -> latest BLE_AT (ble_phy_tx), 144.47 us


def ccm_us(n):
    """the model's time for one CCM call on an n-byte payload, us"""
    if CCM == "engine":
        return (CCM_BASE_NS + n * CCM_BYTE_NS) / 1000
    return (2 * ((n + 15) // 16) + 3) * AES_NS / 1000


ok = True


def check(name, cond, info=""):
    global ok
    print(f"{'PASS' if cond else 'FAIL'} {name} {info}", flush=True)
    ok &= bool(cond)


def aes(k, b):
    return Cipher(algorithms.AES(k), modes.ECB()).encryptor().update(b)


async def vs(dev, op, params=b""):
    r = await dev.host.send_command(hci.HCI_SyncCommand(params, op_code=op), response_timeout=5)
    rp = r.return_parameters
    return bytes(rp.data) if hasattr(rp, "data") else bytes(rp)


async def phystat(dev, clear=False):
    raw = await vs(dev, OP_PHYSTAT, b"\x01" if clear else b"")
    assert raw[0] == 0 and len(raw) >= 1 + struct.calcsize(PHY_FMT), raw.hex()
    return dict(zip(PHY_FIELDS, struct.unpack(PHY_FMT, raw[1:1 + struct.calcsize(PHY_FMT)])))


async def wait_for(pred, secs, step=0.02):
    t = time.monotonic()
    while time.monotonic() - t < secs:
        if pred():
            return True
        await asyncio.sleep(step)
    return pred()


def ctrl(air, start, sender=None):
    """LL control PDUs on data channels from frame index start: (index, sender, header, payload)"""
    return [(i, f[1], f[4][0], f[4][2:2 + f[4][1]]) for i, f in enumerate(air.frames[start:], start)
            if f[3] != AA_ADV and f[4][0] & 3 == 3 and (sender is None or f[1] == sender)]


def session(ltk, enc_req, enc_rsp):
    """session key and IV from the LTK (HCI order, LSO first) and the plaintext LL_ENC_REQ / RSP payloads
    (Core Vol 6 Part B 5.1.3.1: SKD = SKDm (LSO) || SKDs (MSO), SK = e(LTK, SKD), IV = IVm (LSO) || IVs (MSO);
    e() on most-significant-octet-first values)"""
    skdm, ivm = enc_req[11:19], enc_req[19:23]
    skds, ivs = enc_rsp[1:9], enc_rsp[9:13]
    sk = aes(ltk[::-1], (skdm + skds)[::-1])
    return sk, ivm + ivs


def decrypt(sk, iv, counter, central_to_peripheral, hdr, payload):
    """an encrypted PDU's payload (data + MIC) -> plaintext, None on a MIC failure (Core Vol 6 Part E)"""
    nonce = bytearray(counter.to_bytes(5, "little"))
    nonce[4] |= 0x80 if central_to_peripheral else 0
    try:
        return AESCCM(sk, tag_length=4).decrypt(bytes(nonce) + iv, payload, bytes([hdr & 0xE3]))
    except Exception:
        return None


def check_start_enc(air, n0, ltk, rand, ediv, what):
    """LL_ENC_REQ (EDIV / Rand), LL_ENC_RSP, LL_START_ENC_REQ in the clear, then LL_START_ENC_RSP both ways encrypted
    under the session key (counter 0): the controllers run the procedure and the CCM the Core spec describes"""
    cs = ctrl(air, n0)
    req = next((c for c in cs if c[1] == "central" and len(c[3]) == 23 and c[3][0] == LL_ENC_REQ), None)
    rsp = next((c for c in cs if c[1] == "peripheral" and len(c[3]) == 13 and c[3][0] == LL_ENC_RSP), None)
    sreq = next((c for c in cs if c[1] == "peripheral" and len(c[3]) == 1 and c[3][0] == LL_START_ENC_REQ), None)
    check(f"{what}: LL_ENC_REQ in the clear with the host's EDIV and Rand", req is not None and req[3][1:9] == rand and
          struct.unpack_from("<H", req[3], 9)[0] == ediv, req[3].hex() if req else "none")
    check(f"{what}: LL_ENC_RSP and LL_START_ENC_REQ in the clear from the peripheral", rsp is not None and sreq is not None
          and rsp[0] < sreq[0])
    if not (req and rsp and sreq):
        return
    sk, iv = session(ltk, req[3], rsp[3])
    later = [c for c in cs if c[0] > sreq[0] and len(c[3]) == 5]
    got = {}
    for c in later:
        if c[1] in got:
            continue
        pt = decrypt(sk, iv, 0, c[1] == "central", c[2], c[3])
        if pt is not None:
            got[c[1]] = pt
    check(f"{what}: LL_START_ENC_RSP both ways, encrypted under the session key from this LTK (counter 0)",
          got == {"central": bytes([LL_START_ENC_RSP]), "peripheral": bytes([LL_START_ENC_RSP])},
          {k: v.hex() for k, v in got.items()})


def make_server(dev, log):
    value = CharacteristicValue(read=lambda conn: b"r" * BIG, write=lambda conn, v: log.append(bytes(v)))
    ch = Characteristic(CHR, Characteristic.Properties.READ | Characteristic.Properties.WRITE |
                        Characteristic.Properties.WRITE_WITHOUT_RESPONSE | Characteristic.Properties.NOTIFY,
                        Characteristic.READABLE | Characteristic.WRITEABLE, value)
    dev.add_service(Service(SVC, [ch]))
    return ch


async def ltk_provider(connection_handle, rand, ediv):
    """the peripheral's host: the fixed keys by EDIV / Rand (no pairing, no key store)"""
    return {(RAND1, EDIV1): LTK1, (RAND2, EDIV2): LTK2}.get((bytes(rand), ediv))


async def enable_encryption(dev, conn, ltk, rand, ediv):
    await dev.send_command(hci.HCI_LE_Enable_Encryption_Command(connection_handle=conn.handle, random_number=rand,
                                                                encrypted_diversifier=ediv, long_term_key=ltk))


async def connect(air, A, B, b_conns):
    b_conns.clear()
    await B.start_advertising(auto_restart=False)
    conn = await asyncio.wait_for(A.connect(B_ADDR, transport=BT_LE_TRANSPORT), 10)
    await wait_for(lambda: b_conns, 2)
    bc = b_conns[0] if b_conns else None
    peer = Peer(conn)
    found = await asyncio.wait_for(peer.discover_services(), 10)
    svc = next(x for x in found if x.uuid == SVC)
    c = (await asyncio.wait_for(svc.discover_characteristics([CHR]), 10))[0]
    mtu = await asyncio.wait_for(peer.request_mtu(MTU), 10)
    await asyncio.wait_for(conn.set_data_length(251, 2120), 10)
    await asyncio.wait_for(bc.set_data_length(251, 2120), 10)
    await asyncio.sleep(0.3)
    return conn, bc, c, mtu


async def main():
    global air_ref
    air = air_ref = Air(exe, trace_dir=trace_dir)
    env = {"MG_SIM_AESCCM": "1"} if CCM == "engine" else {}
    if COST:
        env["MG_SIM_COST"] = "1"
    if AES_NS_ARG is not None:
        env["MG_SIM_COST_AES_NS"] = str(AES_NS_ARG)
    print(f"CCM path: {CCM}; cost model: {'on' if COST else 'off'}; AES block {AES_NS} ns")
    na = air.add("central", dict(env, MG_SEED="1"))
    nb = air.add("peripheral", dict(env, MG_SEED="2"))
    await air.start()
    A = Device.with_hci("central", A_ADDR, na.source, na.sink)
    B = Device.with_hci("peripheral", B_ADDR, nb.source, nb.sink)
    writes, notes, b_conns = [], [], []
    ch = make_server(B, writes)
    await asyncio.wait_for(A.power_on(), 10)
    await asyncio.wait_for(B.power_on(), 10)
    B.get_long_term_key = ltk_provider
    B.host.long_term_key_provider = ltk_provider
    B.on("connection", b_conns.append)
    await vs(A, 0x2014, CORE_MAP)
    for nm, dev in (("central", A), ("peripheral", B)):
        mx = struct.unpack("<4H", (await vs(dev, 0x202F))[1:9])     # LE Read Maximum Data Length
        want = (251, 2120, 247, 2088) if CCM == "engine" else (128, 1136, 128, 1136)
        check(f"{nm}: LE Read Maximum Data Length {want}", mx == want, str(mx))

    # ---- 1. encryption without pairing: a fixed LTK through LE Enable Encryption ------------------------------
    conn, bc, c, mtu = await connect(air, A, B, b_conns)
    check("connected, ATT MTU 243", bc is not None and mtu == MTU, f"mtu {mtu}")
    await asyncio.wait_for(c.subscribe(lambda v: notes.append(bytes(v))), 10)
    await phystat(A, True); await phystat(B, True)
    n0 = len(air.frames)
    await enable_encryption(A, conn, LTK1, RAND1, EDIV1)
    await wait_for(lambda: conn.is_encrypted and bc.is_encrypted, 5)
    check("encrypted on both ends with the fixed LTK, no pairing", conn.is_encrypted and bc.is_encrypted)
    check_start_enc(air, n0, LTK1, RAND1, EDIV1, "start")

    # ---- 2. long encrypted frames both ways ---------------------------------------------------------------------
    n1 = len(air.frames)
    w = bytes(range(BIG))
    await asyncio.wait_for(c.write_value(w, with_response=True), 10)
    check("encrypted 240-byte write to the peripheral", writes[-1:] == [w], str(len(writes)))
    await B.notify_subscribers(ch, w[::-1])
    await wait_for(lambda: notes[-1:] == [w[::-1]], 3)
    check("encrypted 240-byte notification from the peripheral", notes[-1:] == [w[::-1]])
    longs = {s: sum(1 for f in air.frames[n1:] if f[1] == s and f[3] != AA_ADV and f[4][1] == PAY + 4)
             for s in ("central", "peripheral")}
    over = sum(1 for f in air.frames[n1:] if f[3] != AA_ADV and f[4][1] > PAY + 4)
    check(f"{PAY + 4}-byte encrypted LL PDUs on air both ways ({PAY} payload + MIC), none longer",
          longs["central"] >= 1 and longs["peripheral"] >= 1 and over == 0, f"{longs}, longer {over}")
    sa, sb = await phystat(A), await phystat(B)
    check("no MIC failures, no CRC errors", sa["rx_mic_err"] == sb["rx_mic_err"] == 0 and sa["rx_crc_err"] == sb["rx_crc_err"] == 0)
    if COST:
        # The C path costs whole AES blocks, so a shorter fragment in the same
        # block count (119 of 128) ties with the longest and may be the one kept.
        lens = (sa["enc_max_len"], sa["dec_max_len"], sb["enc_max_len"], sb["dec_max_len"])
        check(f"longest encrypt / decrypt on both ends cost the {PAY}-byte payload's time",
              all(n <= PAY and abs(ccm_us(n) - ccm_us(PAY)) < 0.05 for n in lens),
              f"central enc {sa['enc_max_len']} dec {sa['dec_max_len']}, peripheral enc {sb['enc_max_len']} dec {sb['dec_max_len']}")
        want = ccm_us(PAY)
        for nm, s in (("central", sa), ("peripheral", sb)):
            check(f"{nm}: enc_max / dec_max = the model's {want:.1f} us for {PAY} bytes",
                  all(abs(s[k] / US - want) <= 0.1 for k in ("enc_max", "dec_max")),
                  f"enc {s['enc_max'] / US:.2f} us, dec {s['dec_max'] / US:.2f} us")
    else:
        check("cost model off: enc_max / dec_max read 0 (CPU time is free)", sa["enc_max"] == sa["dec_max"] == 0)

    # ---- 3. key refresh: pause, a second LTK, resume --------------------------------------------------------------
    refreshed = []
    conn.on("connection_encryption_key_refresh", lambda: refreshed.append("central"))
    bc.on("connection_encryption_key_refresh", lambda: refreshed.append("peripheral"))
    n2 = len(air.frames)
    await enable_encryption(A, conn, LTK2, RAND2, EDIV2)
    await wait_for(lambda: len(refreshed) == 2, 5)
    check("Encryption Key Refresh Complete on both hosts", sorted(refreshed) == ["central", "peripheral"], str(refreshed))
    check("still encrypted on both ends", conn.is_encrypted and bc.is_encrypted)
    cs = ctrl(air, n2)
    prsp = next((x for x in cs if x[1] == "central" and len(x[3]) == 1 and x[3][0] == LL_PAUSE_ENC_RSP), None)
    enc_before = [x for x in cs if prsp and x[0] < prsp[0] and len(x[3]) == 5]
    check("pause: encrypted control PDUs both ways, then the central's LL_PAUSE_ENC_RSP in the clear",
          prsp is not None and {x[1] for x in enc_before} == {"central", "peripheral"},
          f"{len(enc_before)} encrypted 1-byte control PDUs before it")
    check_start_enc(air, n2, LTK2, RAND2, EDIV2, "refresh")
    v = await asyncio.wait_for(c.read_value(), 10)
    check("240-byte read after the key refresh", v == b"r" * BIG, str(len(v)))
    await asyncio.wait_for(c.write_value(w[:200], with_response=True), 10)
    check("write after the key refresh", writes[-1:] == [w[:200]])

    # ---- 4. MIC failure: one encrypted frame from the central corrupted on air -------------------------------------
    s0 = await phystat(B)
    n4 = len(air.frames)
    reasons_a, reasons_b = [], []
    conn.on("disconnection", reasons_a.append)
    bc.on("disconnection", reasons_b.append)
    hit = []

    def tamper(sender, m):
        # the central's next data PDU with a payload (encrypted: length > 4): flip one payload bit
        if not hit and sender == "central" and struct.unpack_from("<I", m, 9)[0] != AA_ADV and m[18] > 4 and m[17] & 3 == 2:
            hit.append(bytes(m))
            m = bytearray(m)
            m[17 + 2 + 1] ^= 0x10
            return bytes(m)
        return m
    air.tamper = tamper
    t_mic = air.t_us()
    try:
        await asyncio.wait_for(c.write_value(b"x" * 30, with_response=False), 5)
    except Exception as e:
        print("     write:", repr(e))
    await wait_for(lambda: reasons_b, 5)
    air.tamper = None
    check("one encrypted frame corrupted on air", len(hit) == 1)
    check("peripheral: link ended with 0x3D (MIC failure)", reasons_b == [0x3D], str(reasons_b))
    sb = await phystat(B)
    check("peripheral: one MIC failure counted", sb["rx_mic_err"] - s0["rx_mic_err"] == 1, f"{sb['rx_mic_err']}")
    await wait_for(lambda: reasons_a, 10)
    check("central: supervision timeout (0x08): the peripheral went silent without LL_TERMINATE_IND",
          reasons_a == [0x08], f"{reasons_a} after {(air.t_us() - t_mic) / 1000:.0f} ms")
    term = [x for x in ctrl(air, n4) if x[1] == "peripheral" and len(x[3]) >= 1 and x[3][0] == 2]
    check("no LL_TERMINATE_IND from the peripheral", not term)

    # ---- 5. T_IFS with long frames both ways ----------------------------------------------------------------------
    conn, bc, c, mtu = await connect(air, A, B, b_conns)
    await asyncio.wait_for(c.subscribe(lambda v: notes.append(bytes(v))), 10)
    await enable_encryption(A, conn, LTK1, RAND1, EDIV1)
    await wait_for(lambda: conn.is_encrypted and bc.is_encrypted, 5)
    check("reconnected and encrypted for the bursts", conn.is_encrypted and bc.is_encrypted)
    lost = []
    conn.on("disconnection", lost.append)

    async def burst(octets, what):
        """N writes against N notifications of 240 bytes with the data length at octets both ways: long frames
        answered with long frames at T_IFS; returns (delivered, 0xFFF2 central, peripheral, long/long exchanges, model)"""
        await asyncio.wait_for(conn.set_data_length(octets, 2120), 10)
        await asyncio.wait_for(bc.set_data_length(octets, 2120), 10)
        await asyncio.sleep(0.3)
        await phystat(A, True); await phystat(B, True)
        n5, nw, nn = len(air.frames), len(writes), len(notes)
        N = 12
        t5 = air.t_us()

        async def writer():
            for k in range(N):
                await c.write_value(bytes([k]) * BIG, with_response=False)

        async def notifier():
            for k in range(N):
                await B.notify_subscribers(ch, bytes([0x80 | k]) * BIG)
        await asyncio.gather(writer(), notifier())
        await wait_for(lambda: len(writes) - nw >= N and len(notes) - nn >= N or lost, 20)
        dt = (air.t_us() - t5) / 1000
        sa, sb = await phystat(A), await phystat(B)
        pay = min(octets, PAY)
        both, fr = 0, air.frames[n5:]
        for i in range(1, len(fr)):     # a full-length encrypted frame answered with one 150 us after its end
            x, y = fr[i - 1], fr[i]
            if x[1] != y[1] and x[3] == y[3] != AA_ADV and x[4][1] == y[4][1] == pay + 4 and \
                    abs(y[0] - (x[0] + (1 + 4 + 2 + pay + 4 + 3) * 8 * US) - 150 * US) <= US:
                both += 1
        for nm, st in (("central", sa), ("peripheral", sb)):
            print(f"     {what} {nm:10s} 0xFFF2: ifs_enc_n {st['ifs_enc_n']} late {st['ifs_late_enc']} tx_late {st['tx_late']} "
                  f"min lead {st['ifs_min_lead_enc'] / US:.1f} us, max used {st['ifs_max_used_enc'] / US:.1f} us, "
                  f"dec_max {st['dec_max'] / US:.1f} us ({st['dec_max_len']} B), enc_max {st['enc_max'] / US:.1f} us ({st['enc_max_len']} B)")
        model = RX_NS / 1000 + 2 * ccm_us(pay)
        delivered = len(writes) - nw >= N and len(notes) - nn >= N
        print(f"     {what} model: RX path {RX_NS / 1000:.1f} + decrypt {ccm_us(pay):.1f} + encrypt {ccm_us(pay):.1f} = "
              f"{model:.1f} us of {T_IFS_ARM_US:.1f}; {N} + {N} took {dt:.0f} ms; {pay}/{pay} exchanges at T_IFS on air: "
              f"{both}; delivered writes {len(writes) - nw}/{N} notes {len(notes) - nn}/{N}; link lost {lost}")
        for nm, st in (("central", sa), ("peripheral", sb)):
            print(f"     {what} {nm:10s} 0xFFF2: enc_defer {st['enc_defer']} enc_reuse {st['enc_reuse']}")
        return delivered, sa, sb, both, model

    def fits(what, delivered, sa, sb, both, model):
        check(f"{what}: burst delivered both ways, link up", delivered and not lost)
        check(f"{what}: long frames answered with long frames at T_IFS", both > 0, str(both))
        if not COST:
            return
        check(f"{what}: no encrypted reply late on either end", sa["ifs_late_enc"] == sb["ifs_late_enc"] == 0)
        check(f"{what}: no PDU held back for time (enc_defer 0)", sa["enc_defer"] == sb["enc_defer"] == 0,
              f"{sa['enc_defer']} / {sb['enc_defer']}")
        mu = max(sa["ifs_max_used_enc"], sb["ifs_max_used_enc"]) / US
        ml = min(sa["ifs_min_lead_enc"], sb["ifs_min_lead_enc"]) / US
        check(f"{what}: longest EOF -> encrypted reply armed = the model's {model:.1f} us (+ the push)",
              model <= mu <= model + 3, f"{mu:.1f} us")
        check(f"{what}: T_IFS margin {T_IFS_ARM_US - model:.1f} us by the model, read back as the least lead",
              ml >= T_IFS_ARM_US - model - 3 and abs((mu + ml) - T_IFS_ARM_US) <= 1, f"min lead {ml:.1f} us")

    if AES_NS_ARG is None or not COST:
        # the hosts ask for 251; the controller grants what it supports (PAY): 247 with the engine, 128 on the C path
        # (34.2 + 2 x 19 x 2.41 = 125.8 us by the model, 138.4 with the 10 % margin the cap is chosen with; 247 + 247
        # would be about 203 us, so a long PDU answering a long one was late at every event and the link dropped)
        r = await burst(251, f"{PAY}/{PAY}")
        if COST:
            check(f"model: {PAY}-byte payloads both ways fit before the arm deadline", r[4] <= T_IFS_ARM_US,
                  f"{r[4]:.1f} us")
        fits(f"{PAY}/{PAY}", *r)
    else:
        # the AES block made slow on purpose: 128 + 128 octets no longer fit, so a new long PDU answering a long one
        # would be late. The PHY says so before the LL takes it off the queue (ble_phy_enc_tx_fits): an empty PDU
        # acknowledges the peer, the PDU waits; resent PDUs reuse their ciphertext. The link holds, both bursts arrive.
        delivered, sa, sb, both, model = await burst(251, f"{PAY}/{PAY} slow AES")
        check(f"model: {PAY} + {PAY} octets at {AES_NS} ns per AES block do not fit before the arm deadline",
              model > T_IFS_ARM_US, f"{model:.1f} > {T_IFS_ARM_US:.1f} us")
        check("slow AES: burst delivered both ways, link up (no supervision timeout)", delivered and not lost,
              f"lost {lost}")
        defer = sa["enc_defer"] + sb["enc_defer"]
        check("slow AES: new PDUs held back with an empty PDU sent instead (enc_defer)", defer > 0, str(defer))
        check("slow AES: no encrypted reply refused as late, none armed after the deadline",
              sa["ifs_late_enc"] == sb["ifs_late_enc"] == 0 and
              max(sa["ifs_max_used_enc"], sb["ifs_max_used_enc"]) / US < T_IFS_ARM_US,
              f"late {sa['ifs_late_enc']} / {sb['ifs_late_enc']}")
    if not lost:
        r = []
        conn.on("disconnection", r.append)
        await asyncio.wait_for(conn.disconnect(), 10)
        await wait_for(lambda: r, 3)
    print("air:", {n.name: n.frames_sent for n in air.nodes}, "host errors:", air.host_errors, "stalls:", air.stalls)
    check("no host-side exceptions", not air.host_errors, str(air.host_errors))
    await air.stop()


async def guarded():
    try:
        await main()
    except BaseException:
        a = air_ref
        if a:
            print("air at failure: t", a.t_us(), "us; busy", [(n.name, n.busy, n.n_sent, n.n_idle, n.deadline) for n in a.nodes],
                  "pending", len(a._pending), "host errors", a.host_errors)
        raise


air_ref = None
asyncio.run(guarded())
print("all passed" if ok else "FAILURES")
sys.exit(0 if ok else 1)
