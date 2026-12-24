# SPDX-License-Identifier: MIT
"""Drive the native controller build (arch/native, simulated SoC) over H4 on stdin/stdout: the HCI commands a host
(Bumble, BlueZ) sends to bring up a central, plus LE Encrypt checked against the `cryptography` package, then
advertising and scanning for a moment with the PHY trace on. Run: python3 -I test/hci_smoke.py OUT/native/sdrsoc-ll"""
import os, struct, subprocess, sys, threading, time
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

exe = sys.argv[1]
env = dict(os.environ, MG_TRACE="1")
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
r = cmd(4, 0x01); check("Read Local Version", r[0] == 0, f"HCI ver {r[1]} rev {r[2] | r[3] << 8} LMP {r[4]} manuf 0x{r[5] | r[6] << 8:04x}")
r = cmd(4, 0x02); check("Read Local Supported Commands", r[0] == 0 and len(r) == 65, f"{sum(bin(b).count('1') for b in r[1:])} commands")
r = cmd(4, 0x03); check("Read Local Supported Features", r[0] == 0, r[1:].hex())
r = cmd(4, 0x09); check("Read BD_ADDR", r[0] == 0 and r[1:7] == TEST_ADDR[::-1], r[1:][::-1].hex(":"))
r = cmd(8, 0x02); check("LE Read Buffer Size", r[0] == 0, f"ACL {r[1] | r[2] << 8} x {r[3]}")
r = cmd(8, 0x03); check("LE Read Local Supported Features", r[0] == 0, r[1:].hex())
r = cmd(8, 0x2F); check("LE Read Maximum Data Length", r[0] == 0, str(struct.unpack_from("<4H", r, 1)))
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
open(os.environ.get("MG_TRACE_OUT", "/dev/null"), "w").write("\n".join(trace) + "\n")
p.terminate()
print("trace lines:", len(trace))
sys.exit(0 if ok else 1)
