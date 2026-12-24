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

## Transmit power

The gateware scales each BLE frame's samples by an attenuation the driver puts in the frame's `BLE_SET` command
(bits 21:16, 0-63 dB; gateware flag `bletxpwr`, `MG_X_SYS_STATUS` bit 0). Full scale at the AD9361's
transmit gain is taken as NimBLE's 0 dBm (`BLE_LL_TX_PWR_DBM`) for the LL's level. The per-connection policy uses
the real figure, `MG_BLE_TXPWR_FULL_DBM` (default +20: the full-scale output referred to our own RX scale, +19.5
+-5.5 dBm from a reciprocity measurement on the development board; re-derive it for another board or gain).

- `ble_phy_tx_power_round/_set/_get` work in 1 dB steps from 0 down to -63 dBm. The LL's level (default 0 dBm,
  NimBLE's vendor command 0xFC02 sets it) is the ceiling for every frame.
- **Advertising, SCAN_REQ, CONNECT_IND** go out at the LL's level; the per-connection policy below does not touch
  them. Legacy advertising takes the level in force when LE Set Advertising Parameters runs (NimBLE latches it in
  the advertising set; LE Read Advertising Physical Channel Tx Power reports the current level), so a host lowers
  advertising power with 0xFC02 and then (re)sends the parameters. Extended advertising's own TX power field is
  not available: `BLE_EXT_ADV` is 0 in `cfg/syscfg.yml` (turning it on changes the commands the host stack uses).
  Active scanning and initiating set the LL's level too, so SCAN_REQ and CONNECT_IND follow 0xFC02. They stay out
  of the policy on purpose: the peer is not yet a connection with an RSSI history, and a lost CONNECT_IND costs a
  whole connection attempt.
- **Per-connection policy** (this NimBLE version has no LE Power Control and sets one global level at each
  connection event, so the hook is in the driver), two rules:
  - *RSSI rule*: at the end of each good-CRC frame in a connection event the driver folds its RSSI into that
    connection's average. Once 4 frames are heard, it attenuates the connection's frames so that the peer receives
    us at `MG_BLE_TXPWR_TARGET_DBM` (-70 dBm: a -90 dBm sensitivity plus a 20 dB margin). The path loss is
    `MG_BLE_TXPWR_PEER_DBM` (0 dBm, the peer's own assumed power) minus its RSSI: `att = full + rssi - target -
    peer`. The attenuation stops at `MG_BLE_TXPWR_MAX_ATT` (24 dB: the deepest cap measured clean against a test
    peripheral, past the clipping knee of our own receiver), rises by at most 1 dB per frame heard, and falls at once.
    With the defaults a peer heard at -55 dBm (a peripheral a few metres away) gets the 24 dB floor; one at -66 dBm or weaker gets less and is heard
    at the target. A connection not heard yet is at full power. (Firmware before this had no full-scale term; the
    workaround there was `peer = -20`. Here that counts full scale twice: keep `peer` the peer's own power.)
  - *Miss rule*: power comes back only on evidence that the peer lost us, never because time passed. A connection
    event is missed when the peer's NESN asks for a frame of ours again (NACK; this covers the peripheral role too,
    whose frame usually ends the event: the central's first frame of the next event answers it). At most one miss
    counts per event. An isolated NACK gives nothing back: from `MG_BLE_TXPWR_MISS_RUN` (2) NACKed events in a row,
    each adds `MG_BLE_TXPWR_MISS_STEP` (6 dB) to a per-connection penalty subtracted from the RSSI rule's
    attenuation (never past full power). `MG_BLE_TXPWR_MISS_FULL` (3) in a row put the connection at full power (the
    penalty becomes the whole attenuation, so it comes back at the decay rate too; fewer than 3 when full power would
    otherwise come later than half the supervision timeout after the peripheral latency). The penalty falls 1 dB per
    `MG_BLE_TXPWR_MISS_DECAY` (4) clean events (answered and acknowledged), so the connection does not walk straight
    back to the level that just failed.
  - *Empty reply windows are not misses.* Against a test peripheral 23 % of reply windows read empty at every
    attenuation from 0 to 30 dB (most frames at full power), the peer NACKed 6 frames in 27,000, and 12 % of the
    replies we did catch failed CRC: our receiver loses replies, and more power cannot fix that. Counting them as misses pinned the link at 2-3 dB mean attenuation
    instead of the 24 dB floor. Empty windows (and replies that fail CRC) neither break nor extend a NACK run and
    neither reset nor advance the clean count. A reply that fails CRC is not a miss either: the peer synchronised on
    our access address and answered at T_IFS, so it heard us; the SN stays pending, so the peer's next good frame's
    NESN decides (counted apart, `n_miss_crc`).
  - *Silence guard*: a peer that cannot synchronise on us at all sends nothing, so a deep fade shows only as empty
    windows. `MG_BLE_TXPWR_SILENT_RUN` (8) consecutive events in which the window after our frame stayed empty
    (after the events the peer may skip under its peripheral latency; fewer when half the supervision timeout after
    the latency is shorter: at 30 ms / 720 ms that half is 12 events) put the connection at full power through a
    separate guard penalty. It falls `MG_BLE_TXPWR_SILENT_BACK` (3 dB) per answered event, so a trip that was our
    receiver's doing costs a few events. With our receiver missing 22 % of replies at random a trip is about
    0.22^8 per event (3 in 10^6 events in the native test, once in ~8 hours at 33 events/s). A reply that fails CRC
    ends the run (the peer is listening).
  - Not counted by either rule: deaf channels (no receiver, data channels 27-36), frames the arbiter refused or the
    LL cancelled, and the central's frame missed at the start of an event (as peripheral: an empty anchor window is
    our receiver's loss; the central's NESN says whether it got our last frame). Empty windows are still counted by
    cause (`n_miss_wfr`, inside `n_miss` = wfr + nack) for telemetry.
- **Switch**: syscfg `MG_BLE_TXPWR_POLICY` (on by default), and the port's vendor command 0xFFF1
  (`nimble/transport/sdrsoc_mbox`). With no parameters it only reads. With 1, 3, 4, 5 or 10 bytes it sets: policy
  on or off, target dBm (int8), the peer's assumed dBm (int8), the floor in dB, and the RSSI line: slope in dB per
  code x 256 (uint16 LE, 1..1023) and offset in dB at code 0 x 256 (int32 LE, -200..+50 dB). The 5-byte form is the
  4-byte one plus our full-scale output in dBm (int8, -40..+40); only it sets that. A new line remaps the
  stored per-connection RSSI averages, so the RSSI rule sees the new scale at once. Any other length or an
  out-of-range value answers 0x12 and changes nothing. A 41-byte form, `0x80` then 40 int8, loads the
  per-RF-channel RSSI corrections in dB (index = RF channel, 2402 + 2n MHz; -32..+32), added after the line; nothing
  else changes (the stored averages follow at the averaging rate). Command Complete returns 87 bytes (older
  firmware: the first 12, or the first 66):

  | bytes | field |
  |---|---|
  | 0 | hw: the image has the TX scale |
  | 1 | policy on |
  | 2, 3 | target dBm, the peer's assumed dBm (int8) |
  | 4 | floor dB |
  | 5 | the LL's attenuation (0xFC02 level) |
  | 6 | the last connection frame's policy attenuation |
  | 7 | the last frame's attenuation |
  | 8..11 | n_fade: trips to full power (`MG_BLE_TXPWR_MISS_FULL` NACKs in a row, or the silence guard), uint32 LE |
  | 12..13 | RSSI slope, dB per code x 256, uint16 LE |
  | 14..17 | RSSI offset, dB at code 0 x 256, int32 LE |
  | 18 | RSSI average of the connection the last frame went to or came from, dBm (int8; 0x7F = none) |
  | 19 | frames in that average (saturates at 255) |
  | 20 | that connection's penalty in force, dB: the larger of the miss penalty (NACK runs) and the silence guard's |
  | 21 | that connection's RSSI-rule attenuation before the penalty, dB (frames go out at max(0, [21] - [20])) |
  | 22..25 | n_miss: missed connection events by cause (67..70 + 71..74), all connections, uint32 LE; only the NACKs feed the miss penalty |
  | 26..65 | the per-RF-channel RSSI corrections, dB, int8 |
  | 66 | full-scale output, dBm (int8) |
  | 67..70, 71..74 | n_miss split by cause: empty reply window (silence guard only), NESN NACK (uint32 LE each; their sum is n_miss) |
  | 75..78 | n_miss_crc: replies to our frames that failed CRC (not misses), uint32 LE |
  | 79..82 | n_conn_tx: connection-event frames that went out, all connections, uint32 LE |
  | 83..86 | conn_att_sum: their attenuations summed, dB, uint32 LE (wraps; differences over a window give the mean) |

  Bytes 79..86 mark connection frames, which the gateware's own transmit results cannot tell apart: those count
  adverts and SCAN_REQs sent during a connection together with the connection frames.

  The miss rule's and the silence guard's knobs are syscfg only. Turning the policy off clears the per-connection state (bytes 18..21).
- **Without the gateware scale** (an older image) only 0 dBm exists: `_round` returns 0, `_set` below 0 dBm
  is refused and counted, and turning on the policy answers 0x11 (unsupported). Nothing reports a level the radio
  does not produce.
- RSSI: BleRx's log code (8 codes per octave of amplitude) on a straight line, dBm = (code x slope + offset) / 256.
  The default line is a host-side over-the-air calibration of the development board, fitted at receive gain 40
  near the LO (0.7499 dB per code, -99.41 dB at code 0, within 0.68 dB over codes 40..131 on RF channel 13), plus a per-RF-channel
  correction for the calibration's ~9 dB tilt across the band (defaults: the gain-40 residuals, so every channel is
  within 1 dB of the calibration). The host re-fits both for the gain in use and sends them with the 10- and 41-byte
  0xFFF1 forms (best at start-up, after a firmware load and on every gain change).

`make txpwr-test` is a unit test of the policy: the driver compiled with the LL and MMIO stubbed and driven through
its real ISRs (both rules, both roles, the not-counted cases, the 0xFFF1 reply; cases T1-T9). `make smoke` checks the
vendor commands and the attenuation in each `BLE_SET` (advertising at the 0xFC02 level, latched at Set Advertising
Parameters), with and without the scale (`--no-txscale`).

## LL privacy

The controller keeps a resolving list (`BLE_LL_CFG_FEAT_LL_PRIVACY` 1, `BLE_LL_RESOLV_LIST_SIZE` 8): LE Add /
Remove Device To / From Resolving List, Clear, Read Size, Read Local / Peer RPA, Set Address Resolution Enable,
Set RPA Timeout and Set Privacy Mode are NimBLE's own code, as are own-RPA generation (from the local IRK, rotated
on the RPA timeout) and the use of resolved identities in the scan filters, initiator and advertiser.

What NimBLE needs from the port is the nRF AAR's job: the index of the IRK that resolves the received PDU's first
address (AdvA, or ScanA / InitA in SCAN_REQ / CONNECT_IND), asked from the LL's RX-end handlers through
`ble_hw_resolv_list_match()`. Here that is software (`ble_hw.c`, `include/ble/mg_rpa.h`):

- `ble_phy_isr_rx_end` offers each good-CRC frame on the advertising access address (`mg_rpa_rx`). Only a random
  address (TxAdd) with the RPA mark (top bits 01) is kept, and only while the LL has resolution switched on
  (`ble_phy_resolv_list_enable`) and the list holds a peer IRK.
- The address is resolved on the LL's first `match()` for that frame: ah(IRK, prand) for each IRK on the list,
  one AES-128 block each on the SoC's AES block (`aes128_encrypt`, key reloaded per IRK).
- The answer, hit or miss, goes into a 16-entry cache keyed by the address (`MG_RPA_CACHE_SIZE`), so an RPA heard
  again (the next advertising channel, the next event) costs a lookup. Misses matter most: most RPAs nearby
  are phones that are not on the list. Any list change empties the cache.
- The driver's IRK list follows the LL's order (entries with a peer IRK first), so an index names the same entry
  in both.

`make smoke` runs `test/privacy_smoke.py`: the resolving list commands, local RPAs checked against `cryptography`,
and resolution of ADV_INDs injected into the simulated SoC's capture block (`MG_RX_INJECT`, `arch/native/sim.c`):
the Core specification's ah() sample RPA reported as its public identity, a stranger's RPA and a static address
as on air, network and device privacy modes, and our own advertising from a rotating RPA. `make rpa-bench` checks
the driver's list on the RV32 simulator, software and AES-block builds, and prints the cost per frame.

## Timing budget

| measurement | value | how it was measured |
|---|---|---|
| interrupt entry to the first register access | 60 clocks at 120 MHz | Verilator, the SoC with a trivial handler |
| end of a SCAN_REQ to the SCAN_RSP's transmit command | 25.6 us (3,075 clocks) of the 150 us T_IFS | Verilator, the SoC running this firmware |
| CCM of a 27-byte PDU on the AES block | about 16 us | instruction-set simulation of this code with the block's measured latencies |
| CCM of a 27-byte PDU in software | about 93 us | the same simulator, software AES with caches |
| CCM of a 251-byte PDU on the AES block | about 68 us | the same simulator |
| resolving a new RPA against 1 / 8 IRKs on the AES block | about 8 / 37 us | the same simulator (`make rpa-bench`) |
| the same RPA again (cache hit) / an address that is not an RPA | about 2.3 / 0.9 us | the same simulator |

Software CCM leaves too little of the T_IFS budget for an encrypted reply, which is why the AES block exists.
A new RPA against a full list (8 IRKs) adds about 37 us before a SCAN_REQ or CONNECT_IND is armed, inside the
150 us T_IFS together with the 25.6 us above; software AES would need about 97 us for the same.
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
make smoke          # HCI bring-up, LE Encrypt against the cryptography package, advertising and scanning,
                    # transmit power (vendor commands, BLE_SET attenuation), also against an image without the scale,
                    # and LL privacy against injected advertising PDUs
make txpwr-test     # the per-connection transmit power policy, the driver with the LL stubbed
make test           # 400 random CCM vectors against cryptography's AESCCM, software and AES-block paths
make rpa-bench      # the resolving list on the RV32 simulator: checks and cycles per frame (after make rv32)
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

The default rv32 build is 57,946 bytes of text, 98 of data and 24,354 of bss including a 4 KB stack: about
80 KB of the 256 KB RAM (LL privacy added 5,524 bytes of text and 856 of bss). `__FILE__` strings in assert messages are recorded relative to the tree root through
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
- LL privacy covers legacy advertising PDUs only (extended advertising is off). The resolving list is
  checked in simulation only; no private-address peer has been resolved on air yet.
- The RNG is a ring-oscillator TRNG with von Neumann debiasing and SP 800-90B health tests in the fabric. Its
  min-entropy is still to be measured on the board, and there is no DRBG conditioner in firmware yet.
- RSSI is a straight-line fit of the host's calibration (see "Transmit power"); the host re-sends it per gain.
- The manufacturer ID is NimBLE's default.

## Related projects

- The PHY and DSP blocks are in Amaranth HDL at <https://github.com/davidar/amaranth-sdr>.
- The SoC, the rest of the gateware and the host software are not public yet.
