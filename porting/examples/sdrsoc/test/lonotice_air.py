# SPDX-License-Identifier: MIT
"""The radio-away notice (vendor command 0xFFF5, include/sdrsoc/lonotice.h) on the simulated air (test/airsim.py):
two native controller builds, a Bumble central and a Bumble peripheral, one 7.5 ms connection.

- a 60 ms window on the central: its events inside are skipped (counted in 0xFFF5 and 0xFFF2, not as transmit power
  misses), the air shows the gap, the connection survives with no supervision timeout;
- the reply: one connection, clear_in within the lead, max_safe = supervision - since last rx - interval;
- an OPEN window cancelled after ~150 ms: the connection resumes at once, not at some planned end;
- the same on the peripheral (its anchor windows are skipped);
- initiating while a window is held: no CONNECT_IND until the CANCEL, then the connection is made;
- a window longer than max_safe: the link times out (0x08), as the reply warned.

Run: python3 test/lonotice_air.py OUT/native/sdrsoc-ll [trace-dir]   (needs bumble)"""
import asyncio, os, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from airsim import Air, US
from bumble import hci
from bumble.core import BT_LE_TRANSPORT
from bumble.device import ConnectionParametersPreferences, Device
from bumble.hci import Address

exe = sys.argv[1]
trace_dir = sys.argv[2] if len(sys.argv) > 2 else None
A_ADDR, B_ADDR = Address("C0:00:00:00:00:0A"), Address("C0:00:00:00:00:0B")
CORE_MAP = bytes([0xFF, 0xFF, 0xFF, 0x07, 0x00])        # data channels 0..26: the ones the radio's receivers hear
ADV_AA = 0x8E89BED6
OP_LON, OP_TXPWR, OP_PHYSTAT = 0xFFF5, 0xFFF1, 0xFFF2
F_CANCEL, F_OPEN = 1, 2
NO_CONN = 0xFFFFFFFF
ITVL_US, SUP_MS = 7500, 1000
PHY_FMT = "<B9I7H9Ii2HI"
LON_SKIP = 29                                           # index of lon_skip in PHY_FMT

ok = True


def check(name, cond, info=""):
    global ok
    print(f"{'PASS' if cond else 'FAIL'} {name} {info}", flush=True)
    ok &= bool(cond)


async def vs(dev, op, params=b""):
    r = await dev.host.send_command(hci.HCI_SyncCommand(params, op_code=op), response_timeout=5)
    rp = r.return_parameters
    return bytes(rp.data) if hasattr(rp, "data") else bytes(rp)


async def lon(dev, lead=0, dur=0, seq=0, flags=0):
    raw = await vs(dev, OP_LON, struct.pack("<BBBBII", 1, flags, seq, 0, lead, dur))
    if raw[0] != 0 or len(raw) != 16:
        return {"status": raw[0]}
    st, v, sq, n, clear_in, max_safe, skipped = struct.unpack("<BBBBIII", raw)
    return {"status": st, "version": v, "seq": sq, "n_conn": n, "clear_in": clear_in, "max_safe": max_safe,
            "skipped": skipped}


async def n_miss(dev):
    raw = await vs(dev, OP_TXPWR)
    return struct.unpack_from("<I", raw, 23)[0]         # 0xFFF1 return bytes [22..25]: n_miss (status first here)


async def phystat(dev, clear=False):
    raw = await vs(dev, OP_PHYSTAT, b"\x01" if clear else b"")
    return struct.unpack(PHY_FMT, raw[1:1 + struct.calcsize(PHY_FMT)])


async def wait_for(pred, secs, step=0.02):
    t = time.monotonic()
    while time.monotonic() - t < secs:
        if pred():
            return True
        await asyncio.sleep(step)
    return pred()


async def air_sleep(air, us):
    """wait for the simulated clock (it can run slower than wall time) to advance us"""
    t = air.t_us() + us
    while air.t_us() < t:
        await asyncio.sleep(0.01)


def data_frames(air, sender, t0, t1):
    """air start times (us) of sender's data-channel frames in [t0, t1]"""
    return [f[0] / US for f in air.frames if f[1] == sender and f[3] != ADV_AA and t0 <= f[0] / US <= t1]


def gap(ts):
    g = [(b - a, a, b) for a, b in zip(ts, ts[1:])]
    return max(g) if g else (0, 0, 0)


def prefs():
    p = ConnectionParametersPreferences(connection_interval_min=ITVL_US / 1000, connection_interval_max=ITVL_US / 1000,
                                        supervision_timeout=SUP_MS)
    return {hci.Phy.LE_1M: p}


async def connect(air, A, B, b_conns):
    b_conns.clear()
    await B.start_advertising(auto_restart=False)
    conn = await asyncio.wait_for(A.connect(B_ADDR, transport=BT_LE_TRANSPORT, connection_parameters_preferences=prefs()), 10)
    await wait_for(lambda: b_conns, 2)
    return conn, (b_conns[0] if b_conns else None)


async def window_on(air, dev, name, conn, lost, label, other=None):
    """a 60 ms window 20 ms ahead on dev: skipped events, the air gap of dev's frames, the connection held"""
    before = await lon(dev, seq=1, flags=F_CANCEL)
    miss0 = await n_miss(dev)
    other0 = await n_miss(other) if other else 0
    await phystat(dev, True)
    t0 = air.t_us()
    r = await lon(dev, 20000, 60000, seq=2)
    t_reply = air.t_us()                                # the controller's receipt lies in [t0, t_reply]
    await air_sleep(air, 300000)
    after = await lon(dev, seq=3, flags=F_CANCEL)
    t1 = air.t_us()
    ps = await phystat(dev)
    skipped = after["skipped"] - before["skipped"]
    check(f"{label}: notice accepted, one connection, seq echoed", r["status"] == 0 and r["n_conn"] == 1 and r["seq"] == 2,
          str(r))
    check(f"{label}: clear_in no later than the lead plus one event", r["status"] == 0 and r["clear_in"] <= 20000 + ITVL_US,
          f"{r.get('clear_in')} us")
    lo, hi = SUP_MS * 1000 - 2 * ITVL_US - 2500, SUP_MS * 1000 - ITVL_US
    check(f"{label}: max_safe = supervision - since last rx - interval", r["status"] == 0 and lo <= r["max_safe"] <= hi,
          f"{r.get('max_safe')} us in [{lo}, {hi}]")
    check(f"{label}: 8 or 9 events of 7.5 ms skipped for a 60 ms window", 8 <= skipped <= 9, f"{skipped}")
    check(f"{label}: 0xFFF2 lon_skip counts the same", ps[LON_SKIP] == skipped, f"{ps[LON_SKIP]}")
    ts = data_frames(air, name, t0 - 2 * ITVL_US, t1)  # from before the send: the last frame ahead of the gap
    g = gap(ts)
    check(f"{label}: the air shows one gap of (skipped + 1) intervals, none elsewhere",
          round(g[0] / ITVL_US) == skipped + 1 and abs(g[0] - (skipped + 1) * ITVL_US) < 300 and
          sorted(b - a for a, b in zip(ts, ts[1:]))[-2:][0] < 2 * ITVL_US,
          f"gap {g[0] / 1000:.2f} ms, {len(ts)} frames")
    check(f"{label}: the gap covers the window: last frame before receipt + lead, first after receipt + lead + dur",
          g[1] < t_reply + 20000 and g[2] >= t0 + 80000,
          f"last {(g[1] - t0) / 1000:.1f} ms, first {(g[2] - t0) / 1000:.1f} ms after the send (reply after "
          f"{(t_reply - t0) / 1000:.1f} ms)")
    miss1 = await n_miss(dev)
    check(f"{label}: skipped events are not transmit power misses", miss1 == miss0, f"n_miss {miss0} -> {miss1}")
    if other:
        other1 = await n_miss(other)
        check(f"{label}: the other end, without a notice, counts the silent events as misses (empty windows)",
              other1 - other0 >= skipped - 1, f"n_miss {other0} -> {other1}")
    check(f"{label}: connection held, no supervision timeout", conn.handle in dev.connections and not lost, str(lost))


async def main():
    global air_ref
    air = air_ref = Air(exe, trace_dir=trace_dir)
    na = air.add("central", {"MG_SEED": "1"})
    nb = air.add("peripheral", {"MG_SEED": "2"})
    await air.start()
    A = Device.with_hci("central", A_ADDR, na.source, na.sink)
    B = Device.with_hci("peripheral", B_ADDR, nb.source, nb.sink)
    await asyncio.wait_for(A.power_on(), 10)
    await asyncio.wait_for(B.power_on(), 10)
    await vs(A, 0x2014, CORE_MAP)                       # LE Set Host Channel Classification
    b_conns = []
    B.on("connection", b_conns.append)

    r = await lon(A, seq=9, flags=F_CANCEL)
    check("no connection: max_safe 0xFFFFFFFF, nothing skipped", r == {"status": 0, "version": 1, "seq": 9, "n_conn": 0,
          "clear_in": 0, "max_safe": NO_CONN, "skipped": 0}, str(r))

    conn, bc = await connect(air, A, B, b_conns)
    check("7.5 ms connection, supervision 1 s", conn.parameters.connection_interval == ITVL_US / 1000 and
          conn.parameters.supervision_timeout == SUP_MS, str(conn.parameters))
    lost_a, lost_b = [], []
    conn.on("disconnection", lost_a.append)
    bc.on("disconnection", lost_b.append)
    await asyncio.sleep(0.5)

    # ---- 1. a 60 ms window on the central, then on the peripheral ----------------------------------------------------
    await window_on(air, A, "central", conn, lost_a, "central")
    await asyncio.sleep(0.2)
    await window_on(air, B, "peripheral", bc, lost_b, "peripheral", other=A)

    # ---- 2. OPEN, cancelled after ~150 ms: the connection resumes at once --------------------------------------------
    await asyncio.sleep(0.2)
    s0 = (await lon(A, seq=20, flags=F_CANCEL))["skipped"]
    t0 = air.t_us()
    r = await lon(A, 10000, 0, seq=21, flags=F_OPEN)
    await air_sleep(air, 150000)
    tc = air.t_us()
    rc = await lon(A, seq=22, flags=F_CANCEL)
    await air_sleep(air, 200000)
    t1 = air.t_us()
    ts = data_frames(air, "central", t0 - 2 * ITVL_US, t1)
    g = gap(ts)
    skipped = rc["skipped"] - s0
    check("OPEN window: accepted, max_safe reported", r["status"] == 0 and r["max_safe"] < NO_CONN, str(r))
    check("CANCEL mid-window: central frames resume within two intervals of the CANCEL",
          g[2] - tc < 2 * ITVL_US + 2000 and len([t for t in ts if t > g[2]]) > 10,
          f"gap {g[0] / 1000:.1f} ms, first frame {(g[2] - tc) / 1000:.1f} ms after the CANCEL was sent")
    check("CANCEL mid-window: skipped matches the air gap", round(g[0] / ITVL_US) == skipped + 1, f"{skipped} skipped")
    check("connection held through the OPEN window", conn.handle in A.connections and not lost_a, str(lost_a))

    # ---- 3. initiating while a window is held: deferred until the CANCEL ---------------------------------------------
    await asyncio.wait_for(conn.disconnect(), 10)
    await wait_for(lambda: lost_a and lost_b, 3)
    lost_a.clear(); lost_b.clear(); b_conns.clear()
    await B.start_advertising(auto_restart=False, advertising_interval_min=50, advertising_interval_max=50)
    await lon(A, 0, 0, seq=30, flags=F_OPEN)
    n0 = len(air.frames)
    task = asyncio.ensure_future(A.connect(B_ADDR, transport=BT_LE_TRANSPORT, connection_parameters_preferences=prefs()))
    await air_sleep(air, 500000)
    advs = [f for f in air.frames[n0:] if f[1] == "peripheral" and f[3] == ADV_AA]
    cind = [f for f in air.frames[n0:] if f[1] == "central" and f[4][0] & 0x0F == 5]
    check("initiating under an OPEN window: the peripheral advertises, no CONNECT_IND goes out",
          len(advs) >= 5 and not cind and not task.done(), f"{len(advs)} adverts, {len(cind)} CONNECT_IND")
    tc = air.t_us()
    await lon(A, seq=31, flags=F_CANCEL)
    conn = await asyncio.wait_for(task, 5)
    cind = [f for f in air.frames[n0:] if f[1] == "central" and f[4][0] & 0x0F == 5]
    check("after the CANCEL the connection is made", conn is not None and len(cind) == 1 and cind[0][0] / US >= tc,
          f"CONNECT_IND {(cind[0][0] / US - tc) / 1000:.1f} ms after the CANCEL" if cind else "")
    await wait_for(lambda: b_conns, 2)
    bc = b_conns[0] if b_conns else None
    conn.on("disconnection", lost_a.append)
    if bc:
        bc.on("disconnection", lost_b.append)
    await asyncio.sleep(0.3)

    # ---- 4. a window longer than max_safe: the link times out, as the reply warned -----------------------------------
    r = await lon(A, 10000, 1500000, seq=40)
    check("a 1.5 s window exceeds max_safe", r["status"] == 0 and r["max_safe"] < 1500000, str(r))
    await wait_for(lambda: lost_a, 3)
    check("... and the central's supervision timeout ends the link (0x08)", lost_a == [0x08], str(lost_a))
    await wait_for(lambda: lost_b, 2)
    check("... the peripheral's too", lost_b == [0x08], str(lost_b))
    await lon(A, seq=41, flags=F_CANCEL)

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
