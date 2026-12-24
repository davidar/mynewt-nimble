# SPDX-License-Identifier: MIT
"""The host-silence timer of hci_mbox.c on the native build (arch/native: H4 on stdin/stdout, the host's monotonic
clock). Build with a short timer, e.g. make native OUT=... HCI_DEFS=-DMG_HCI_HOST_SILENCE_US=2000000, then
    python3 -I test/hci_silence_smoke.py OUT/native/sdrsoc-ll 2.0
Checks: the build id and timer period from vendor command 0xFFF3; a host that keeps talking (a command every half
period) is never reset; a host that falls silent while the controller advertises gets one link-layer reset (LE Set
Advertising Parameters, Command Disallowed while advertising, is accepted again afterwards; silence_resets 1);
silence with nothing new from the host does not reset again; a half-sent command left by a dead host is freed
(the next host's Reset is answered)."""
import struct, subprocess, sys, threading, time

exe, period = sys.argv[1], float(sys.argv[2])
p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
events = []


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
    raise SystemExit(f"FAIL no completion for {op:04x}")


ok = True


def check(name, cond, info=""):
    global ok
    print(f"{'PASS' if cond else 'FAIL'} {name} {info}")
    ok &= bool(cond)


def build():
    r = cmd(0x3F, 0x3F3)
    silence_us, resets, pkts = struct.unpack_from("<III", r, 1)
    return r[0], silence_us, resets, pkts, r[13:].decode("ascii", "replace")


ADV_PARAMS = struct.pack("<HHBBB6sBB", 160, 160, 0, 0, 0, bytes(6), 7, 0)
r = cmd(3, 0x03); check("Reset", r[0] == 0)
r = cmd(0x3F, 0x3F0, bytes.fromhex("010000000002")); check("0xFFF0 public address (the build has none)", r[0] == 0)
st, silence_us, resets, pkts, ident = build()
check("0xFFF3 build id", st == 0 and ident.startswith("sdrsoc-ll "), repr(ident))
check("0xFFF3 timer period", silence_us == int(period * 1e6), f"{silence_us} us, {resets} resets, {pkts} host packets")
check("0xFFF3 with parameters refused", cmd(0x3F, 0x3F3, b"\x00")[0] == 0x12)

r = cmd(8, 0x06, ADV_PARAMS); check("LE Set Advertising Parameters", r[0] == 0)
r = cmd(8, 0x0A, b"\x01"); check("LE Set Advertising Enable", r[0] == 0)
r = cmd(8, 0x06, ADV_PARAMS); check("parameters refused while advertising", r[0] == 0x0C, f"status 0x{r[0]:02x}")

t_end = time.time() + 2.5 * period          # a live host: a probe every half period
while time.time() < t_end:
    time.sleep(period / 2)
    cmd(4, 0x09)                             # Read BD_ADDR, a host's keep-alive probe
check("a talking host is never reset", build()[2] == 0)
check("still advertising", cmd(8, 0x06, ADV_PARAMS)[0] == 0x0C)

n_ev = len(events)
time.sleep(period + 1.5)                     # the host dies (poll period 1 s)
check("no event to a silent host", len(events) == n_ev, f"{len(events) - n_ev} events")
st, _, resets, _, _ = build()
check("one silence reset", resets == 1, f"{resets}")
r = cmd(8, 0x06, ADV_PARAMS); check("advertising stopped by the reset", r[0] == 0, f"status 0x{r[0]:02x}")

time.sleep(period + 1.5)                     # the two commands above re-armed it: a second silence, a second reset
check("re-armed by the next host packets", build()[2] == 2)
time.sleep(period + 1.5)                     # that read re-armed it: reset 3
time.sleep(period + 1.5)                     # nothing from the host since reset 3: none
check("one reset per silence", build()[2] == 3)

# a dead host leaves half a command in the receiver: the next host's Reset must still be answered
p.stdin.write(bytes([1, 0x06, 0x20, 15, 1, 2, 3])); p.stdin.flush()   # LE Set Adv Params, 3 of 15 bytes
time.sleep(period + 1.5)
r = cmd(3, 0x03, wait=2.0); check("half a command freed: Reset answered", r[0] == 0)
check("Read BD_ADDR after it", cmd(4, 0x09)[0] == 0)
p.terminate()
sys.exit(0 if ok else 1)
