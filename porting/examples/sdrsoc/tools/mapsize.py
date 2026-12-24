# SPDX-License-Identifier: MIT
import re, sys, collections
txt = open(sys.argv[1]).read().split("Linker script and memory map", 1)[1]
groups = {"controller": "nimble/controller", "transport": "nimble/transport", "porting(os_mbuf etc)": "porting/nimble"}
acc = collections.defaultdict(lambda: collections.Counter())
cur = None
for m in re.finditer(r"^ (\.\S+)\s*(?:\n\s+)?(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(\S+)$", txt, re.M):
    sec, addr, size, obj = m.group(1), int(m.group(2), 16), int(m.group(3), 16), m.group(4)
    if size == 0 or addr >= 0x40000: continue
    kind = "text" if sec.startswith((".text",)) else "rodata" if sec.startswith((".rodata", ".srodata")) else \
           "data" if sec.startswith((".data", ".sdata", ".tdata")) else "bss" if sec.startswith((".bss", ".sbss", ".tbss")) else None
    if not kind: continue
    o = obj.split("/")[-1]
    if "libc.a" in obj or "libgcc" in obj: g = "libc+libgcc"
    elif o in ("start.o", "arch.o"): g = "ours: arch/rv32"
    elif o in ("ble_phy.o", "ble_hw.o", "aes128.o", "ble_ccm.o"): g = "ours: PHY HAL + crypto"
    elif o in ("npl_bare.o", "mg_hal_timer.o", "main.o"): g = "ours: NPL + timer + main"
    elif o == "hci_mbox.o": g = "ours: HCI mailbox"
    elif o.startswith("ble_ll"): g = "NimBLE controller"
    elif o in ("transport.o", "hci_h4.o"): g = "NimBLE transport + H4"
    else: g = "NimBLE porting (os_mbuf, mempool, msys, cputime)"
    acc[g][kind] += size
tot = collections.Counter()
print(f"{'group':48} {'text':>7} {'rodata':>7} {'data':>6} {'bss':>7}")
for g, c in sorted(acc.items()):
    print(f"{g:48} {c['text']:7} {c['rodata']:7} {c['data']:6} {c['bss']:7}"); tot.update(c)
print(f"{'total':48} {tot['text']:7} {tot['rodata']:7} {tot['data']:6} {tot['bss']:7}")
