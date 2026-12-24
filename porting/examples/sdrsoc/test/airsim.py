# SPDX-License-Identifier: MIT
"""The air between native controller builds (arch/native/sim.c air mode): several sdrsoc-ll processes share one
virtual clock and hear each other's frames, and each one's HCI is a Bumble transport.

Each process runs until it would wait, then reports IDLE with its next deadline. When every process is idle the
coordinator delivers queued HCI packets, or advances the common clock to the earliest deadline (never ahead of wall
time since the start, so Bumble hosts see real time), and wakes every process. A frame one process arms (BLE_AT) is
announced at once, before its air time, to all the others; their simulated capture blocks decide whether to take it.
CPU work takes no virtual time unless a process runs with the cost model (MG_SIM_COST, arch/native/sim.c), which
moves that process's clock on by the core's measured time for the receive path and the CCM; either way this checks
the link layer and the driver's logic and arithmetic, and the T_IFS budget only as far as the model's three
figures go (the authority is the SoC: Verilator benches and 0xFFF2 on the board).

    air = Air(exe); a = air.add("central"); b = air.add("peripheral")
    await air.start()          # inside a running asyncio loop
    dev = Device.with_hci("x", Address(...), a.source, a.sink)
"""
import asyncio, os, socket, struct, subprocess, time

from bumble.transport.common import ParserSource

US = 60                                 # samples per microsecond (the radio's 60 MS/s stamp)


class _Sink:
    def __init__(self, node):
        self.node = node

    def on_packet(self, packet):
        self.node.air._hci_in(self.node, bytes(packet))


class Node:
    def __init__(self, air, name, exe, env, trace_path):
        self.air, self.name = air, name
        a, b = socket.socketpair()
        self.sock = a
        e = dict(os.environ, MG_AIR_FD=str(b.fileno()), **env)
        self.trace_f = open(trace_path, "w") if trace_path else subprocess.DEVNULL
        if trace_path:
            e["MG_TRACE"] = "1"
        self.proc = subprocess.Popen([exe], env=e, pass_fds=[b.fileno()], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=self.trace_f)
        b.close()
        self.busy = 1                   # wakes outstanding (start-up counts as one); IDLE answers each
        self.deadline = 0
        self.source = ParserSource()
        self.sink = _Sink(self)
        self.frames_sent = 0
        self.n_sent = self.n_idle = 0
        self.stats = None
        self._stats_fut = None

    def send(self, t, payload=b""):
        self.writer.write(bytes([t]) + struct.pack("<I", len(payload)) + payload)
        self.busy += 1
        self.n_sent += 1

    async def air_stats(self):
        """the process's air counters: frames sent, captured, missed, cancelled"""
        self._stats_fut = asyncio.get_running_loop().create_future()
        self.air._pending.append((self, b"S", b""))
        self.air._wake.set()
        return await self._stats_fut


class Air:
    def __init__(self, exe, speed=1.0, trace_dir=None):
        self.exe, self.speed, self.trace_dir = exe, speed, trace_dir
        self.nodes = []
        self.now = 0                    # common virtual clock, samples
        self._pending = []              # (node, kind, payload) to deliver when all are idle
        self._wake = asyncio.Event()
        self._idle = asyncio.Event()
        self.frames = []                # (air start, sender, rf, aa, pdu) of every frame put on air
        self._task = None
        self.host_errors = []
        self.stalls = 0
        self.tamper = None              # f(sender name, frame message) -> the message the others hear (tests:
                                        # flip a payload byte; the CRC check here is the CRC init only)

    def add(self, name, env=None):
        tp = os.path.join(self.trace_dir, f"{name}.trace") if self.trace_dir else None
        n = Node(self, name, self.exe, env or {}, tp)
        self.nodes.append(n)
        return n

    async def start(self):
        for n in self.nodes:
            n.reader, n.writer = await asyncio.open_connection(sock=n.sock)
            n.reader_task = asyncio.create_task(self._read(n))
        self.real0 = time.monotonic()
        self._task = asyncio.create_task(self._run())

    async def stop(self):
        if self._task:
            self._task.cancel()
        for n in self.nodes:
            n.writer.close()
            n.reader_task.cancel()
            try:
                n.proc.wait(2)
            except subprocess.TimeoutExpired:
                n.proc.kill()
            if n.trace_f is not subprocess.DEVNULL:
                n.trace_f.close()

    def t_us(self):
        return self.now / US

    def _hci_in(self, node, packet):
        self._pending.append((node, b"H", packet))
        self._wake.set()

    def _check_idle(self):
        if all(n.busy == 0 for n in self.nodes):
            self._idle.set()

    async def _read(self, n):
        try:
            while True:
                h = await n.reader.readexactly(5)
                t, ln = h[0], struct.unpack_from("<I", h, 1)[0]
                m = await n.reader.readexactly(ln) if ln else b""
                if t == ord("I"):
                    n.deadline = struct.unpack("<Q", m)[0]
                    n.busy -= 1
                    n.n_idle += 1
                    self._check_idle()
                elif t == ord("T"):
                    start, rf, aa = struct.unpack_from("<QBI", m)
                    self.frames.append((start, n.name, rf, aa, m[17:]))
                    n.frames_sent += 1
                    if self.tamper:
                        m = self.tamper(n.name, m)
                    for o in self.nodes:
                        if o is not n:
                            o.send(ord("A"), m)
                elif t == ord("X"):
                    for o in self.nodes:
                        if o is not n:
                            o.send(ord("X"), m)
                elif t == ord("H"):
                    try:
                        n.source.parser.feed_data(m)
                    except Exception as e:      # a host-side failure must not stop the clock
                        self.host_errors.append((n.name, repr(e)))
                elif t == ord("S"):
                    if n._stats_fut and not n._stats_fut.done():
                        n._stats_fut.set_result(struct.unpack("<%dI" % (len(m) // 4), m))
        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass

    def _advance(self, t):
        if t > self.now:
            self.now = t
            self._idle.clear()
            for n in self.nodes:
                n.send(ord("R"), struct.pack("<Q", t))

    async def _run(self):
        try:
            await self._loop()
        except asyncio.CancelledError:
            raise
        except Exception as e:
            self.host_errors.append(("air", repr(e)))
            raise

    async def _loop(self):
        while True:
            await self._idle.wait()
            await asyncio.sleep(0)
            if not all(n.busy == 0 for n in self.nodes):
                self._idle.clear()
                continue
            if self._pending:
                self._idle.clear()
                pend, self._pending = self._pending, []
                for node, kind, payload in pend:
                    node.send(kind[0], payload)
                continue
            nxt = min(n.deadline for n in self.nodes)
            if nxt <= self.now:
                self.stalls += 1
                nxt = self.now + 1
            real = (time.monotonic() - self.real0) * 1e6 * US * self.speed
            if nxt > real:
                self._wake.clear()
                try:
                    await asyncio.wait_for(self._wake.wait(), (nxt - real) / (1e6 * US * self.speed))
                    real = (time.monotonic() - self.real0) * 1e6 * US * self.speed
                    nxt = min(int(real), nxt)       # host packets go in at (about) wall time
                except asyncio.TimeoutError:
                    pass
            self._advance(nxt)
