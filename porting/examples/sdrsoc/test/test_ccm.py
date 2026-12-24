# SPDX-License-Identifier: MIT
"""Cross-check the firmware's AES-128 / BLE CCM (aes128.c, ble_ccm.c in nimble/drivers/sdrsoc/src) against the `cryptography` package's
AESCCM (tag 4, 13-byte nonce). Builds test/ccm_vec.c with the host compiler. Run: python3 -I test/test_ccm.py [sw|hw]
  sw  aes128.c + ble_ccm.c (software AES and CCM)
  hw  ccm_hw.c (CCM on the AES block's registers) with the registers modelled by arch/native/aes_model.c"""
import os, random, subprocess, sys, tempfile
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

here = os.path.dirname(os.path.abspath(__file__))
mode = sys.argv[1] if len(sys.argv) > 1 else "sw"
exe = os.path.join(tempfile.mkdtemp(), "ccm_vec")
fw = os.path.join(here, "..")
drv = os.path.join(here, "..", "..", "..", "..", "nimble", "drivers", "sdrsoc", "src")
srcs = [os.path.join(here, "ccm_vec.c"), os.path.join(drv, "aes128.c"), os.path.join(drv, "ble_ccm.c")]
flags = ["-I" + drv]
if mode == "hw":
    srcs += [os.path.join(drv, "ccm_hw.c"), os.path.join(fw, "arch/native/aes_model.c"), os.path.join(here, "mmio_stub.c")]
    flags += ["-DMG_AES_HW", "-DMG_NATIVE", "-I" + os.path.join(fw, "include"),
             "-I" + os.path.join(fw, "arch/native")]
elif mode != "sw":
    sys.exit("mode: sw or hw")
subprocess.check_call(["gcc", "-O2", "-Wall", *flags, "-o", exe, *srcs])
rng = random.Random(1)
cases, lines = [], []
for i in range(400):
    key = rng.randbytes(16); iv = rng.randbytes(8); ctr = rng.getrandbits(39); d = rng.getrandbits(1)
    aad = rng.getrandbits(8) & 0xE3; n = rng.choice([0, 1, 15, 16, 17, 27, 31, 32, 33, 100, 251]); pt = rng.randbytes(n)
    nonce = ctr.to_bytes(5, "little")[:4] + bytes([((ctr >> 32) & 0x7F) | (d << 7)]) + iv
    cases.append(AESCCM(key, tag_length=4).encrypt(nonce, pt, bytes([aad])).hex())
    lines.append(f"{key.hex()} {ctr} {d} {iv.hex()} {aad:02x} {pt.hex() or '-'}")
out = subprocess.run([exe], input="\n".join(lines) + "\n", capture_output=True, text=True, check=True).stdout.split("\n")
bad = 0
for want, got in zip(cases, out):
    ct, flag = got.split()
    if ct != want or flag != "ok":
        bad += 1
print(f"{mode}: {len(cases) - bad}/{len(cases)} CCM vectors match AESCCM (tag 4), decrypt + MIC reject ok")
sys.exit(1 if bad else 0)
