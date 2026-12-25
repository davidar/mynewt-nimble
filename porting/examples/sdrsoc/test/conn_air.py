# SPDX-License-Identifier: MIT
"""Connections between two native controller builds on a simulated air (test/airsim.py, arch/native/sim.c air mode):
a Bumble central on one sdrsoc-ll and a Bumble peripheral (GATT server) on another. It checks the peripheral role
end to end (connectable advertising, CONNECT_IND, the transmit window, anchors, T_IFS replies, supervision) and,
because both ends are this controller, the central role and the link-layer procedures the injected-PDU smoke tests
cannot reach: data length, encryption start with a fresh LTK and with a bonded one, termination from either side.
Then LL privacy in a connection: after bonding, the peripheral advertises from an RPA the controller makes (Bumble
address_generation_offload) and the central's controller resolves it and connects by identity (resolution offload);
the frames on air are checked against the IRKs. Last, the peripheral's supervision timeout when the central vanishes.

Run: python3 test/conn_air.py OUT/native/sdrsoc-ll [trace-dir]   (needs bumble and cryptography)"""
import asyncio, os, signal, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from airsim import Air, US
from bumble import hci
from bumble.core import BT_LE_TRANSPORT, UUID
from bumble.device import Device, Peer
from bumble.gatt import Characteristic, CharacteristicValue, Service
from bumble.hci import Address, OwnAddressType
from bumble.keys import MemoryKeyStore
from bumble.pairing import PairingConfig
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

exe = sys.argv[1]
trace_dir = sys.argv[2] if len(sys.argv) > 2 else None
SVC = UUID("5d50c000-0000-4000-8000-000000000001")
CHR = UUID("5d50c000-0000-4000-8000-000000000002")
A_ADDR, B_ADDR = Address("C0:00:00:00:00:0A"), Address("C0:00:00:00:00:0B")      # random static
A_PUB, B_PUB = Address("02:00:00:00:00:0A", Address.PUBLIC_DEVICE_ADDRESS), Address("02:00:00:00:00:0B", Address.PUBLIC_DEVICE_ADDRESS)
CORE_MAP = bytes([0xFF, 0xFF, 0xFF, 0x07, 0x00])        # data channels 0..26: the ones the radio's receivers hear
OP_PHYSTAT = 0xFFF2
PHY_FIELDS = ("format tx_good tx_late rx_end rx_crc_err rx_mic_err wfr ifs_n ifs_enc_n ifs_late_enc ifs_min_lead "
              "ifs_min_lead_enc ifs_max_used_enc dec_max dec_max_len enc_max enc_max_len per_win per_hit per_empty "
              "per_deaf per_txwin per_ifs cen_ev cen_late per_err_n per_err_sum per_win_max_us per_err_max").split()
PHY_FMT = "<B9I7H9Ii2H"

ok = True


def check(name, cond, info=""):
    global ok
    print(f"{'PASS' if cond else 'FAIL'} {name} {info}", flush=True)
    ok &= bool(cond)


def aes(k, b):
    return Cipher(algorithms.AES(k), modes.ECB()).encryptor().update(b)


def resolves(irk, addr):
    """irk as Bumble and HCI carry it (least significant byte first), addr: 6 bytes, most significant first.
    Core Vol 6 Part B 1.3.2.3: RPA = prand (top bits 01) || ah(irk, prand); Vol 3 Part H 2.2.2: ah on the IRK msb first"""
    return addr[0] >> 6 == 1 and aes(irk[::-1], bytes(13) + addr[:3])[13:] == addr[3:]


async def vs(dev, op, params=b""):
    r = await dev.host.send_command(hci.HCI_SyncCommand(params, op_code=op), response_timeout=5)
    rp = r.return_parameters
    return bytes(rp.data) if hasattr(rp, "data") else bytes(rp)


async def phystat(dev, clear=False):
    raw = await vs(dev, OP_PHYSTAT, b"\x01" if clear else b"")
    assert raw[0] == 0, raw.hex()
    return dict(zip(PHY_FIELDS, struct.unpack(PHY_FMT, raw[1:1 + struct.calcsize(PHY_FMT)])))


def make_server(dev, log):
    def on_write(conn, value):
        log.append(bytes(value))
    value = CharacteristicValue(read=lambda conn: b"hello from the peripheral", write=on_write)
    ch = Characteristic(CHR, Characteristic.Properties.READ | Characteristic.Properties.WRITE |
                        Characteristic.Properties.NOTIFY, Characteristic.READABLE | Characteristic.WRITEABLE, value)
    dev.add_service(Service(SVC, [ch]))
    return ch


async def new_device(node, name, addr, irk, **cfg):
    dev = Device.with_hci(name, addr, node.source, node.sink)
    dev.keystore = MemoryKeyStore()
    dev.irk = irk
    for k, v in cfg.items():
        setattr(dev, k, v)
    return dev


async def wait_for(pred, secs, step=0.02):
    t = time.monotonic()
    while time.monotonic() - t < secs:
        if pred():
            return True
        await asyncio.sleep(step)
    return pred()


def pdus(air, sender, kinds, aa=0x8E89BED6):
    """advertising-channel PDUs a node put on air: (header, payload) for PDU types in kinds"""
    return [(f[4][0], f[4][2:2 + f[4][1]]) for f in air.frames if f[1] == sender and f[3] == aa and f[4][0] & 0x0F in kinds]


async def main():
    global air_ref
    air = air_ref = Air(exe, trace_dir=trace_dir)
    na = air.add("central", {"MG_SEED": "1"})
    nb = air.add("peripheral", {"MG_SEED": "2"})
    await air.start()
    IRK_A, IRK_B = bytes(range(0x10, 0x20)), bytes(range(0x30, 0x40))
    A = await new_device(na, "central", A_ADDR, IRK_A)
    B = await new_device(nb, "peripheral", B_ADDR, IRK_B)
    writes = []
    ch = make_server(B, writes)
    await asyncio.wait_for(A.power_on(), 10)
    await asyncio.wait_for(B.power_on(), 10)
    for d, pub in ((A, A_PUB), (B, B_PUB)):     # vendor command 0xFFF0: the public address (the builds have
        await vs(d, 0xFFF0, bytes(pub)[:6])     # none), the identity address SMP distributes
        d.public_address = pub

    # ---- 0. all 37 data channels: as peripheral the events on data channels 27..36 are deaf ------------------------
    b_conns = []
    B.on("connection", b_conns.append)
    await B.start_advertising(auto_restart=False)
    conn0 = await asyncio.wait_for(A.connect(B_ADDR, transport=BT_LE_TRANSPORT), 10)
    await phystat(A, True); await phystat(B, True)
    await asyncio.sleep(3.0)
    sb = await phystat(B)
    sa = await phystat(A)
    deaf = sb["per_deaf"] / max(1, sb["per_win"])
    check("full channel map: the link holds 3 s with the deaf channels", conn0.handle in A.connections and len(b_conns) == 1,
          f"{sb['per_win']} anchor windows")
    check("full channel map: about 10 of 37 anchor windows deaf (27 %), the rest heard",
          0.15 < deaf < 0.40 and sb["per_win"] - 1 <= sb["per_hit"] + sb["per_deaf"] <= sb["per_win"] and sb["per_empty"] == 0,
          f"deaf {sb['per_deaf']} of {sb['per_win']} = {100 * deaf:.0f} %, hit {sb['per_hit']}, empty {sb['per_empty']}; "
          f"central events {sa['cen_ev']}")
    r0 = []
    conn0.on("disconnection", r0.append)
    await asyncio.wait_for(conn0.disconnect(), 10)
    await wait_for(lambda: r0, 3)
    b_conns.clear()

    await vs(A, 0x2014, CORE_MAP)                           # LE Set Host Channel Classification
    await phystat(A, True); await phystat(B, True)

    # ---- 1. connect: connectable advertising, CONNECT_IND, the peripheral's first events --------------------------
    n_adv0 = len(air.frames)
    await B.start_advertising(auto_restart=False)
    t0 = air.t_us()
    conn = await asyncio.wait_for(A.connect(B_ADDR, transport=BT_LE_TRANSPORT), 10)
    check("central connects to the peripheral", conn.role == hci.Role.CENTRAL, f"after {(air.t_us() - t0) / 1000:.1f} ms")
    await wait_for(lambda: b_conns, 2)
    bc = b_conns[0] if b_conns else None
    check("LE Connection Complete on the peripheral, role peripheral",
          bc is not None and bc.role == hci.Role.PERIPHERAL and bc.peer_address == A_ADDR, str(bc))
    cind = [(f[4][0], f[4][2:2 + f[4][1]]) for f in air.frames[n_adv0:] if f[1] == "central" and f[4][0] & 0x0F == 5]
    check("one CONNECT_IND on air, InitA / AdvA the two static addresses",
          len(cind) == 1 and cind[0][1][:6] == bytes(A_ADDR)[:6] and cind[0][1][6:12] == bytes(B_ADDR)[:6],
          f"{len(cind)}")
    if cind:
        ll = cind[0][1][12:]
        interval, latency, timeout = struct.unpack_from("<HHH", ll, 10)
        print(f"     LLData: AA {ll[0:4][::-1].hex()} winsize {ll[7]} winoffset {struct.unpack_from('<H', ll, 8)[0]} "
              f"interval {interval * 1.25} ms latency {latency} timeout {timeout * 10} ms chm {ll[16:21].hex()}")
        check("the central sent the host's channel map (data channels 0..26)", ll[16:21] == CORE_MAP, ll[16:21].hex())

    # ---- 2. GATT both ways ---------------------------------------------------------------------------------------
    peer = Peer(conn)
    found = await asyncio.wait_for(peer.discover_services(), 10)
    svc = next((x for x in found if x.uuid == SVC), None)
    chars = await asyncio.wait_for(svc.discover_characteristics([CHR]), 10) if svc else []
    check("GATT discovery of the peripheral's service and characteristic", len(chars) == 1,
          str([str(x.uuid) for x in found]))
    c = chars[0]
    v = await asyncio.wait_for(c.read_value(), 10)
    check("read from the peripheral", v == b"hello from the peripheral", repr(v))
    await asyncio.wait_for(c.write_value(b"\x01\x02\x03", with_response=True), 10)
    check("write to the peripheral", writes == [b"\x01\x02\x03"], repr(writes))
    notes = []
    await asyncio.wait_for(c.subscribe(lambda val: notes.append(bytes(val))), 10)
    for k in range(3):
        await B.notify_subscribers(ch, bytes([k]) * 20)
    await wait_for(lambda: len(notes) == 3, 3)
    check("3 notifications from the peripheral", notes == [bytes([k]) * 20 for k in range(3)], str(len(notes)))
    mtu = await asyncio.wait_for(peer.request_mtu(247), 10)
    await asyncio.wait_for(conn.set_data_length(251, 2120), 10)
    await asyncio.sleep(0.3)
    check("ATT MTU 247 negotiated, data length 251 asked (128 granted: page 7 has no CCM engine here)", mtu == 247,
          f"mtu {mtu}")
    big = bytes(range(200))
    await B.notify_subscribers(ch, big)
    await wait_for(lambda: len(notes) == 4, 3)
    check("a 200-byte notification (207 octets of L2CAP, two LL PDUs under the 128 cap) from the peripheral",
          notes[-1:] == [big])
    lens = [f[4][1] for f in air.frames if f[1] == "peripheral" and f[3] != 0x8E89BED6 and len(f[4]) >= 2]
    check("peripheral's longest LL PDU payload is the granted 128 octets", max(lens, default=0) == 128,
          f"max {max(lens, default=0)}")

    # ---- 2b. connection update requested by the peripheral: 15 ms, peripheral latency 4 ---------------------------
    await phystat(A, True); await phystat(B, True)
    await asyncio.wait_for(bc.update_parameters(15, 15, 4, 2000), 10)
    await wait_for(lambda: conn.parameters.connection_interval == 15 and conn.parameters.peripheral_latency == 4, 3)
    check("peripheral-requested update to 15 ms / latency 4 / 2 s", conn.parameters.connection_interval == 15 and
          conn.parameters.peripheral_latency == 4, str(conn.parameters))
    await asyncio.sleep(0.2)
    await phystat(A, True); s0 = await phystat(B, True)
    await asyncio.sleep(1.5)
    sb, sa = await phystat(B), await phystat(A)
    check("peripheral latency: the idle peripheral listens about one event in five",
          sa["cen_ev"] > 80 and 0.15 < sb["per_win"] / sa["cen_ev"] < 0.30 and sb["per_empty"] == 0,
          f"{sb['per_win']} anchor windows for {sa['cen_ev']} central events, empty {sb['per_empty']}")
    check("the update's transmit window was counted", s0["per_txwin"] >= 1, str(s0["per_txwin"]))
    t = time.monotonic()
    await B.notify_subscribers(ch, b"latency")
    await wait_for(lambda: notes[-1:] == [b"latency"], 2)
    check("a notification goes out at once under latency (the peripheral wakes when it has data)",
          notes[-1:] == [b"latency"], f"{(time.monotonic() - t) * 1000:.0f} ms")

    # ---- 3. pairing (LE Secure Connections, Just Works) and encryption ------------------------------------------
    for d in (A, B):
        d.pairing_config_factory = lambda connection: PairingConfig(sc=True, mitm=False, bonding=True)
    await asyncio.wait_for(conn.pair(), 20)
    await wait_for(lambda: conn.is_encrypted and bc.is_encrypted, 3)
    check("paired and encrypted on both ends", conn.is_encrypted and bc.is_encrypted)
    v = await asyncio.wait_for(c.read_value(), 10)
    check("read over the encrypted link", v == b"hello from the peripheral")
    await B.notify_subscribers(ch, big[::-1])
    await wait_for(lambda: notes[-1:] == [big[::-1]], 3)
    check("encrypted 200-byte notification from the peripheral", notes[-1:] == [big[::-1]])
    await asyncio.wait_for(c.write_value(big[:180], with_response=True), 10)
    check("encrypted 180-byte write to the peripheral", writes[-1:] == [big[:180]])
    sb, sa = await phystat(B), await phystat(A)      # since the latency phase (counters cleared there)
    print("     peripheral 0xFFF2:", {k: sb[k] for k in PHY_FIELDS[1:]})
    print("     central    0xFFF2:", {k: sa[k] for k in PHY_FIELDS[1:]})
    # one window may straddle the counter clear (armed before it, hit after) or this read (armed, frame not yet in):
    # hits and windows then differ by one; a window that closed without the central's frame is per_empty, below
    check("peripheral: anchor windows armed and the central heard in every one",
          sb["per_win"] > 20 and abs(sb["per_hit"] - sb["per_win"]) <= 1, f"{sb['per_win']} windows / {sb['per_hit']} hits")
    check("peripheral: no empty anchor window and no deaf one under the core map", sb["per_empty"] == 0 and sb["per_deaf"] == 0,
          f"empty {sb['per_empty']} deaf {sb['per_deaf']}")
    check("peripheral: replies at T_IFS, encrypted ones among them", sb["per_ifs"] > 20 and sb["ifs_enc_n"] > 0 and sb["ifs_late_enc"] == 0,
          f"{sb['per_ifs']} / {sb['ifs_enc_n']}")
    check("peripheral: anchor error within 1 us (simulated air: rounding only)",
          sb["per_err_n"] > 0 and sb["per_err_max"] <= US, f"max {sb['per_err_max']} stamps, mean "
          f"{sb['per_err_sum'] / max(1, sb['per_err_n']):.1f} over {sb['per_err_n']}")
    check("peripheral: window = 61 us + 2 x widening (widening = 16 us jitter + SCA drift)",
          61 + 32 <= sb["per_win_max_us"] <= 200, f"{sb['per_win_max_us']} us")
    check("no MIC failures and no CRC errors on either end", sa["rx_mic_err"] == sb["rx_mic_err"] == 0 and
          sa["rx_crc_err"] == sb["rx_crc_err"] == 0)
    check("central: connection events counted, none late", sa["cen_ev"] > 20 and sa["cen_late"] == 0 and sa["per_win"] == 0,
          f"{sa['cen_ev']}")
    check("peripheral counts no central events", sb["cen_ev"] == 0)

    # ---- 4. termination from the peripheral ---------------------------------------------------------------------
    reasons = []
    conn.on("disconnection", reasons.append)
    await asyncio.wait_for(bc.disconnect(), 10)
    await wait_for(lambda: reasons, 3)
    check("peripheral terminates: the central sees 0x13 (remote user terminated)", reasons == [0x13], str(reasons))
    ka, kb = await A.keystore.get_all(), await B.keystore.get_all()
    keys_a = ka[0][1] if len(ka) == 1 else None
    keys_b = kb[0][1] if len(kb) == 1 else None
    print("     bonds:", [(n, k.irk.value.hex() if k.irk else None) for n, k in ka], [(n, k.irk.value.hex() if k.irk else None) for n, k in kb])
    check("bonded both ways with IRKs (identity keys) exchanged",
          keys_a is not None and keys_b is not None and keys_a.irk is not None and keys_b.irk is not None and
          keys_a.irk.value == IRK_B and keys_b.irk.value == IRK_A)

    # ---- 5. LL privacy: the peripheral advertises from a controller RPA, the central resolves it ----------------
    for d in (A, B):
        d.address_resolution_offload = True
        d.address_generation_offload = True
        await d.refresh_resolving_list()
        await d.send_sync_command(hci.HCI_LE_Set_Address_Resolution_Enable_Command(address_resolution_enable=1))
    n0 = len(air.frames)
    b_conns.clear()
    await B.start_advertising(auto_restart=False, own_address_type=OwnAddressType.RESOLVABLE_OR_RANDOM)
    await asyncio.sleep(0.2)
    advs = [(f[4][0], f[4][2:2 + f[4][1]]) for f in air.frames[n0:] if f[1] == "peripheral" and f[4][0] & 0x0F == 0]
    adva = {x[1][:6][::-1] for x in advs[-5:]}
    check("ADV_IND from an RPA that resolves under the peripheral's IRK", advs and all(resolves(IRK_B, a) for a in adva) and
          all(x[0] & 0x40 for x in advs[-5:]), str(sorted(a.hex(":") for a in adva)))
    conn2 = await asyncio.wait_for(A.connect(B_PUB, transport=BT_LE_TRANSPORT, own_address_type=OwnAddressType.RESOLVABLE_OR_RANDOM), 10)
    await wait_for(lambda: b_conns, 2)
    bc2 = b_conns[0] if b_conns else None
    ci = [f for f in air.frames[n0:] if f[1] == "central" and f[4][0] & 0x0F == 5]
    if ci:
        inita, adva2 = ci[0][4][2:8][::-1], ci[0][4][8:14][::-1]
        check("CONNECT_IND: InitA an RPA under the central's IRK, AdvA the peripheral's RPA",
              resolves(IRK_A, inita) and resolves(IRK_B, adva2) and ci[0][4][0] & 0xC0 == 0xC0,
              f"InitA {inita.hex(':')} AdvA {adva2.hex(':')}")
    else:
        check("CONNECT_IND on air", False)
    check("connected by identity: the central names the peripheral's identity and RPA",
          conn2.peer_address == B_PUB or (conn2.peer_resolvable_address is not None and resolves(IRK_B, bytes(conn2.peer_resolvable_address)[::-1])),
          f"peer {conn2.peer_address} rpa {conn2.peer_resolvable_address}")
    check("the peripheral resolved the central's RPA to its identity",
          bc2 is not None and bc2.peer_address == A_PUB and bc2.peer_resolvable_address is not None,
          f"{bc2.peer_address if bc2 else None} rpa {bc2.peer_resolvable_address if bc2 else None}")
    await asyncio.wait_for(conn2.encrypt(), 10)
    await wait_for(lambda: conn2.is_encrypted and bc2.is_encrypted, 3)
    check("bonded reconnection encrypted with the stored LTK", conn2.is_encrypted and bc2 is not None and bc2.is_encrypted)
    v = await asyncio.wait_for(Peer(conn2).gatt_client.read_value(c.handle), 10)
    check("read over the private, encrypted link", v == b"hello from the peripheral")

    # ---- 6. supervision: the central vanishes --------------------------------------------------------------------
    reasons_b = []
    bc2.on("disconnection", reasons_b.append)
    sup = 0
    if ci:
        sup = struct.unpack_from("<H", ci[0][4], 2 + 12 + 14)[0] * 10
    t_kill = air.t_us()
    na.proc.send_signal(signal.SIGSTOP)                     # its clock stops with it: the air keeps going without it
    air.nodes.remove(na)
    await wait_for(lambda: reasons_b, 15)
    dt = (air.t_us() - t_kill) / 1000
    check("peripheral: supervision timeout (0x08) after the central vanished", reasons_b == [0x08],
          f"{reasons_b} after {dt:.0f} ms (timeout {sup} ms)")
    check("... no earlier than the supervision timeout", reasons_b and dt >= sup * 0.95, f"{dt:.0f} >= {sup}")
    na.proc.kill()
    air.nodes.append(na)
    print("air:", {n.name: n.frames_sent for n in air.nodes}, "host errors:", air.host_errors, "stalls:", air.stalls)
    check("no host-side exceptions", not air.host_errors, str(air.host_errors))
    await air.stop()
    if trace_dir:
        print("PHY traces in", trace_dir)


async def guarded():
    global air_ref
    try:
        await main()
    except BaseException:
        a = air_ref
        if a:
            print("air at failure: t", a.t_us(), "us; busy", [(n.name, n.busy, n.n_sent, n.n_idle, n.deadline) for n in a.nodes],
                  "pending", len(a._pending), "host errors", a.host_errors, "loop", a._task)
        raise


air_ref = None
asyncio.run(guarded())
print("all passed" if ok else "FAILURES")
sys.exit(0 if ok else 1)
