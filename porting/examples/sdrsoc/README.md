# NimBLE controller on an SDR's soft RISC-V core (sdrsoc)

This example builds the Apache NimBLE **controller** (link layer only, HCI out) for a soft RISC-V core inside
an FPGA software-defined radio: an XC7K325T SDR built on the B210 design (AD9361 transceiver). The radio's gateware demodulates and modulates BLE LE 1M
itself; the core runs NimBLE's link layer and drives the gateware through memory-mapped registers. The BLE host
stack runs on a PC and talks HCI to the core.

Licensing: NimBLE is Apache-2.0. The port files listed below are MIT licensed, as each file's
`SPDX-License-Identifier` line says. They are offered under MIT so they can also be used outside this tree.

## Where the port lives

| path | what |
|---|---|
| `nimble/drivers/sdrsoc/` | the PHY driver: `ble_phy.c` (the `controller/ble_phy.h` API on the gateware), `ble_hw.c` (AES, RNG, software filter list), `ccm_hw.c` (BLE AES-CCM on the SoC's AES block), `aes128.c` + `ble_ccm.c` (software fallback), `include/ble/xcvr.h` (scheduler constants), `pkg.yml`, `syscfg.yml` (`MG_AES_HW`) |
| `porting/npl/bare/` | a single-thread, interrupt-driven NPL with no RTOS; its README says what it does and does not provide |
| `nimble/transport/sdrsoc_mbox/` | HCI transport over the SoC's byte mailbox in H4 framing (`BLE_TRANSPORT_HS: custom`), plus the vendor commands 0xFFF0-0xFFF2 |
| `porting/examples/sdrsoc/` | this standalone build: `Makefile`, `cfg/syscfg.yml` (syscfg overrides), `tools/nimble_syscfg.py` (makes `syscfg.h` without `newt`), `src/main.c`, `src/mg_hal_timer.c` (`hal_timer` on the SoC's 1 MHz timer), `include/sdrsoc/regs.h` + `arch.h` (the SoC contract), `arch/rv32` (reset, trap entry, linker script), `arch/native` (the SoC simulated in a host process), `test/` |

No NimBLE file outside these directories is modified. The port was written against commit
`aadc1b104ab97fce8cd12dfb9baa2f9553e8ebaa` (NimBLE 1.11.0-rc1, Core 5.4).

## The hardware contract

`include/sdrsoc/regs.h` is the register map, and the SoC implements every register in it. The SoC's own
tests check this header against the gateware's register table, so change the two together. RAM is
256 KB at address 0 and holds code, data and stack; the host loads the image. MMIO is at `0x8000_0000`.

| block | offsets | what the firmware uses it for |
|---|---|---|
| interrupt controller | 0x0000-0x0008 | pending, enable and acknowledge for the six sources below; one line into `mip.MEIP` |
| timer | 0x1000-0x1010 | 32-bit microsecond counter (NimBLE's cputime) with a level-sensitive compare on `mip.MTIP`; a read also latches the radio's 24-bit sample stamp |
| HCI mailbox | 0x2000-0x2010 | bytes to and from the host, with an end-of-packet write |
| radio command port | 0x3000-0x3004 | 32-bit command words into the gateware: load a PDU, set the slot, transmit at a sample stamp |
| receive capture | 0x4000-0x4400 | one channel's next frame, optionally only if its start falls in a stamp window; bytes, CRC flag, RSSI, start and end stamps |
| transmit results | 0x5000-0x5004 | the timed transmitter's outcome per frame (sent, late, preempted, ...) |
| RNG | 0x6000 | random bytes |
| AES-128 | 0x7000-0x703C | one-block AES-128 encryption: 15 clocks per key expansion, 53 per block |

Interrupts on the external line, bit by bit:

| bit | name | when |
|---|---|---|
| 0 | `MG_IRQ_RX_HDR` | the captured frame's header and length bytes are in the buffer |
| 1 | `MG_IRQ_RX_END` | the captured frame ended |
| 2 | `MG_IRQ_RX_WFR` | the capture window closed with no frame |
| 3 | `MG_IRQ_TX_RES` | a transmit result is waiting |
| 4 | `MG_IRQ_MBOX_RX` | the host sent bytes |
| 5 | `MG_IRQ_MBOX_TX` | the mailbox to the host has room |

The core needs RV32IMC with Zicsr, machine mode only. No MMU, PMP or misaligned access is needed.

## How the PHY maps onto the gateware

- **Receivers never turn off.** The gateware runs a receiver on every BLE RF channel from 2402 to 2458 MHz.
  `ble_phy_setchan` selects which channel's frames the capture block hands to the CPU, and which channel the
  transmitter uses. Data channels 27-36 and advertising channel 39 are outside that window.
- **Time is exact.** The microsecond timer advances on every 60th radio sample at 60 MS/s, so a cputime converts
  exactly into the radio's sample stamp and back.
- **T_IFS is done in hardware.** For the reply to a received frame, `ble_phy_tx`, called from inside
  `ble_ll_rx_end`, arms a transmission at the frame's end stamp plus 150 us. The gateware starts it on that
  sample.
- **Receive windows** from `ble_phy_rx_set_start_time` plus `ble_phy_wfr_enable`, or the turnaround after a
  transmission, become the capture block's open and close stamps.
- **AES-CCM** is done by the driver. It encrypts in `ble_phy_tx` before loading the PDU and decrypts and checks
  the MIC at the end of reception, before `ble_ll_rx_end`.

## Timing budget

| measurement | value | how it was measured |
|---|---|---|
| interrupt entry to the first register access | 60 clocks at 120 MHz | Verilator, the SoC with a trivial handler |
| end of a SCAN_REQ to the SCAN_RSP's transmit command | 25.6 us (3,075 clocks) of the 150 us T_IFS | Verilator, the SoC running this firmware |
| CCM of a 27-byte PDU on the AES block | about 16 us | instruction-set simulation of this code with the block's measured latencies |
| CCM of a 27-byte PDU in software | about 93 us | the same simulator, software AES with caches |
| CCM of a 251-byte PDU on the AES block | about 68 us | the same simulator |

Software CCM leaves too little of the T_IFS budget for an encrypted reply, which is why the AES block exists.
`XCVR_PROC_DELAY_USECS` is 400 us, the lead the scheduler gives the PHY before an event.

## What has run on air

Measured on the development board (a Kintex-7 FPGA with an AD9361 transceiver), with a PC BLE host talking HCI
to this controller:

- legacy advertising on channels 37 and 38;
- scanning, and connections as central;
- GATT discovery, read, write and notifications;
- LE Secure Connections pairing and link encryption;
- bonding: reconnection encrypted with the stored key;
- two concurrent connections.

## Building

Native, against the simulated SoC:

```
make native
make smoke          # HCI bring-up, LE Encrypt against the cryptography package, advertising and scanning
make test           # 400 random CCM vectors against cryptography's AESCCM, software and AES-block paths
```

For the soft core, with `gcc-riscv64-unknown-elf` 14.2.0 and `picolibc-riscv64-unknown-elf` 1.8.10 (Debian
and Ubuntu packages):

```
make rv32           # build/rv32/sdrsoc-ll.bin, loaded into the SoC's RAM at address 0
make rv32 AES=sw    # software AES and CCM, for a SoC without the AES block
```

The Python tools need PyYAML. The tests need the `cryptography` package. The Makefile finds its own directory, so
it also works as `make -f <tree>/porting/examples/sdrsoc/Makefile rv32` from anywhere, for example when this tree is
a submodule of another project. `NIMBLE` defaults to the root of the tree the Makefile is in, and `OUT` to `build/`
next to the Makefile. Both can be overridden, for example `OUT=/path/to/out`.

The default rv32 build is 51,510 bytes of text, 86 of data and 23,458 of bss including a 4 KB stack: about
75 KB of the 256 KB RAM. `__FILE__` strings in assert messages are recorded relative to the tree root through
`PREFIX_MAP`, so the image does not depend on where the tree is checked out.

Board identity is a set of build options, all empty by default so the tree carries no board's addresses:

```
make rv32 PUBLIC_ADDR=0x02AABBCCDDEE                  # public BD_ADDR at boot (else the host sets it with 0xFFF0)
```

## Limits

- One receive capture: the link layer sees one channel at a time, although the gateware hears all of them.
- Data channels 27-36 and advertising channel 39 are outside the radio window. As central the host should mask
  those channels. As peripheral about a quarter of connection events are missed when the central uses them.
- LE 1M only. No 2M, Coded PHY, extended or periodic advertising, ISO, or channel sounding.
- No LL privacy yet (no resolvable private address resolution in the PHY).
- The RNG is a ring-oscillator TRNG with von Neumann debiasing and SP 800-90B health tests in the fabric. Its
  min-entropy is still to be measured on the board, and there is no DRBG conditioner in firmware yet.
- RSSI is a placeholder scale; the host is expected to calibrate it.
- The manufacturer ID is NimBLE's default.

## Related projects

- The PHY and DSP blocks are in Amaranth HDL at <https://github.com/davidar/amaranth-sdr>.
- The SoC, the rest of the gateware and the host software are not public yet.
