/* SPDX-License-Identifier: MIT */
/* The SDR SoC's register map as the NimBLE port expects it.
 *
 * All registers are 32 bits wide, word aligned, in the MMIO window at MG_MMIO_BASE. Offsets below are from that
 * base. Fields not listed read 0. "W1C" = write one to clear. Time units:
 *   us     the 32-bit microsecond counter (NimBLE's cputime, 1 MHz)
 *   stamp  the radio gateware's 24-bit `now`, one unit per 60 MS/s input sample (the SOF TIME words' time base)
 * Both count the same input strobe: us increments on every 60th strobe, so
 *   stamp == (60 * us + sub) mod 2^24  at all times  (sub = the 0..59 phase, readable)
 * which lets firmware convert between the two exactly.
 */
#ifndef SDRSOC_REGS_H
#define SDRSOC_REGS_H

#ifndef MG_MMIO_BASE
#define MG_MMIO_BASE        0x80000000u
#endif

/* ---- interrupt controller (one external line into mip.MEIP; the timer uses mip.MTIP) ---------------------- */
#define MG_IRQ_PEND         0x0000  /* R: pending sources (level, after the per-source W1C latches) */
#define MG_IRQ_EN           0x0004  /* RW: enable mask */
#define MG_IRQ_ACK          0x0008  /* W1C: clears latched (edge) sources */
#define   MG_IRQ_RX_HDR       (1u << 0)   /* capture: header + length bytes of the accepted frame are in RXC_BUF */
#define   MG_IRQ_RX_END       (1u << 1)   /* capture: EOF of the accepted frame (RXC_STATUS has crc_ok) */
#define   MG_IRQ_RX_WFR       (1u << 2)   /* capture: window closed with no frame accepted */
#define   MG_IRQ_TX_RES       (1u << 3)   /* BleTimedTx result FIFO (source-55 kind 2) not empty */
#define   MG_IRQ_MBOX_RX      (1u << 4)   /* host -> controller mailbox not empty */
#define   MG_IRQ_MBOX_TX      (1u << 5)   /* controller -> host mailbox has room (below half) */
#define MG_SYS_ID           0x0010  /* R: 0x6D675343 "mgSC" */
#define MG_SYS_SCRATCH      0x0014
#define MG_X_SYS_STATUS     0x0024  /* R: status bits from the radio gateware (0 on images that predate it) */
#define   MG_X_SYS_ST_BLE_TXSCALE (1u << 0)   /* BLE_SET [21:16] = the frame's attenuation in dB is applied */
#define MG_X_SYS_WDT_FEED   0x0030  /* W: bit k set = one watchdog kick from core index k (0 = B NimBLE LL, 1 = T ot-rcp,
                                     * 2 = N network, 3 spare); the gateware maps each transmitter class to the index
                                     * that owns it (single-core build: every class on index 0). R: [3:0] the per-index
                                     * toggles, [8] 1 = present (images built with WDTCORE=1; 0 elsewhere) */
#define   MG_X_SYS_WDT_PRESENT  (1u << 8)

/* ---- timer --------------------------------------------------------------------------------------------- */
#define MG_TMR_US           0x1000  /* R: us counter; reading it latches SUB and NOW of the same strobe */
#define MG_TMR_SUB          0x1004  /* R: [5:0] strobes since the last us increment (0..59), latched */
#define MG_TMR_NOW          0x1008  /* R: [23:0] stamp, latched with US */
#define MG_TMR_CMP          0x100C  /* RW: mip.MTIP = CMP_EN && (int32)(US - CMP) >= 0 */
#define MG_TMR_CMP_EN       0x1010  /* RW: [0] */

/* ---- HCI mailbox (bytes, H4 framing; the host side is a radio command opcode and a packet-word source) ---- */
#define MG_MBX_RX           0x2000  /* R: [8] valid, [7:0] byte (reading pops when valid) */
#define MG_MBX_RX_LEVEL     0x2004  /* R: bytes waiting */
#define MG_MBX_TX           0x2008  /* W: [7:0] byte */
#define MG_MBX_TX_SPACE     0x200C  /* R: free bytes */
#define MG_X_MBX_TX_EOP     0x2010  /* W: end of packet: the SoC emits a source-54 kind-2 word with the byte count */

/* ---- radio command port: words into the radio's command bus (merged with the host's commands) ------------ */
#define MG_CMD              0x3000  /* W: one 32-bit command word ([31:24] opcode); a FIFO paces PUSH3 spacing */
#define MG_CMD_SPACE        0x3004  /* R: free FIFO entries */

/* ---- BLE receive capture: one slot's frames into CPU-readable memory, with an optional time window ---------- */
#define MG_RXC_CTRL         0x4000  /* RW: [0] enable, [12:8] slot (BLE position = RF channel n), [16] windowed */
#define MG_RXC_OPEN         0x4004  /* RW: [23:0] stamp: first SOF stamp accepted (windowed mode) */
#define MG_RXC_CLOSE        0x4008  /* RW: [23:0] stamp: no SOF at or after this; at CLOSE with none -> RX_WFR */
#define MG_RXC_ARM          0x400C  /* W: [0] arm (take the next matching frame), [1] disarm */
#define MG_RXC_STATUS       0x4010  /* R: [1:0] state 0 idle 1 armed 2 receiving 3 done, [3] bit 8 of the byte count,
                                     *    [4] crc_ok, [5] wfr, [15:8] bytes in BUF (low 8 bits; up to 264 with [3]),
                                     *    [31:16] dropped (frames that ended while not armed) */
#define MG_RXC_STATUS_COUNT(st) ((((st) >> 8) & 0xFFu) | (((st) >> 3) & 1u) << 8)
#define MG_RXC_SOF          0x4014  /* R: [23:0] SOF stamp of the captured frame */
#define MG_RXC_EOF          0x4018  /* R: [23:0] EOF stamp (the `now` BleTimedTx's BLE_IFS would use) */
#define MG_RXC_RSSI         0x401C  /* R: [15:0] BleRx rssi (log code, as in the SOF word) */
#define MG_RXC_BUF          0x4400  /* R: 264 bytes: PDU header, length, payload [, MIC], as dewhitened bytes */
#define MG_RXC_BUF_LEN      264

/* ---- BleTimedTx results (source 55 kind 3 + kind 2 word pairs, taken off the packet stream into a FIFO) ------ */
#define MG_TXR_POP          0x5000  /* R: [31] valid, [23:16] status (MG_ST_*), [15:8] arm seq; pops */
#define MG_TXR_T            0x5004  /* R: [23:0] T of the popped result */

/* ---- random bits: ring-oscillator TRNG in the fabric ------------------------------------------------------- */
#define MG_RNG              0x6000  /* R: [31] valid, [7:0] byte; pops (von Neumann debiased ring-oscillator bits) */
#define MG_RNG_STAT         0x6004  /* R: [0] RCT fail [1] APT fail (sticky) [2] rings on [3] raw mode [4] raw word ready
                                       [5] a raw word was dropped (FIFO full) since the last MG_RNG_STAT write
                                       [6] settling: rings off, or still discarding after the last enable
                                       [15:8] byte FIFO level [31:16] ones in the last 65536 raw bits;
                                       W: [0] clear the health flags, [1] rings on, [2] raw mode (MG_RNG bytes = raw bits) */
#define MG_RNG_RAW          0x6008  /* R: pops one 32-bit word of raw (undebiased) bits; check MG_RNG_STAT[4] first */
#define MG_RNG_DEC          0x600C  /* RW: [3:0] log2 raw-bit decimation: one raw bit per 2^n clocks (reset 6) */
#define MG_RNG_SETTLE       0x6010  /* RW: [11:0] raw-bit sample instants discarded after each enable (reset 128;
                                       the first kept bit is the ring state (n+1) * 2^dec clocks after the enable) */
#define MG_RNG_MASK         0x6014  /* RW: [7:0] per-ring enables (reset 0xFF), frequency counter: [10:8] ring,
                                       [11] on (reset 0), [15:12] window = 2^(10 + n) clocks (reset 8) */
#define MG_RNG_FREQ         0x6018  /* R: [31] valid, [23:0] (ring / 32) rising edges in the last window:
                                       f_ring = count * 32 * 120 MHz / window */
#define MG_RNG_DEC_DEFAULT  6       /* the first setting whose raw bits passed SP 800-90B's IID tests */

/* ---- AES-128 encryption block (Aes128, built on the secworks AES core) -------------------------------------
 * Word i of KEY/BLOCK/RESULT = bytes 4i..4i+3 of the 16-byte value, byte 4i in bits [7:0]: four 32-bit stores of a
 * buffer in memory order. Write KEY only while READY. CTRL requests queue until the core is idle (INIT before
 * NEXT), so KEY, BLOCK, CTRL = INIT|NEXT, then one VALID poll is a complete one-block encryption.
 * Measured (Icarus): INIT -> READY 15 clocks, NEXT -> VALID 53 clocks. */
#define MG_AES_KEY0         0x7000  /* W: KEY0..3 at 0x7000..0x700C (reads 0) */
#define MG_AES_BLOCK0       0x7010  /* RW: BLOCK0..3 at 0x7010..0x701C */
#define MG_AES_CTRL         0x7020  /* W: [0] INIT (expand KEY), [1] NEXT (encrypt BLOCK) */
#define   MG_AES_CTRL_INIT    (1u << 0)
#define   MG_AES_CTRL_NEXT    (1u << 1)
#define MG_AES_STATUS       0x7024  /* R: [0] READY (idle, nothing queued), [1] VALID (RESULT = E(KEY, BLOCK)) */
#define   MG_AES_ST_READY     (1u << 0)
#define   MG_AES_ST_VALID     (1u << 1)
#define MG_AES_ID           0x7028  /* R: 0x41455331 "AES1" */
#define MG_AES_RESULT0      0x7030  /* R: RESULT0..3 at 0x7030..0x703C (0 while not VALID) */
#define MG_AES_SIZE         0x40

/* ---- AES-CCM engine on the same page (AesCcm, a build option of the SoC). AesCcm keeps the 16 MG_AES_* registers above (ID "AES1"; CTRL INIT is
 * accepted and does nothing) and adds a whole-PDU BLE CCM engine. On Aes128 images CAPS and everything below read 0:
 * test CAPS == MG_CCM_ID_CCM1 before use. BUF holds {header, length, payload, [MIC]} as 32-bit words (byte 4i+j in
 * bits [8j+7:8j]), the layout of MG_RXC_BUF and of ble_phy.c's txbuf; writes while BUSY are dropped. ---------- */
#define MG_CCM_KEY0         0x7000  /* W: KEY0..3 (= MG_AES_KEY0): the CCM key (SK) and the ECB key */
#define MG_CCM_ECB_BLOCK0   0x7010  /* RW: ECB input (= MG_AES_BLOCK0) */
#define MG_CCM_ECB_CTRL     0x7020  /* W: [1] NEXT (= MG_AES_CTRL) */
#define MG_CCM_ECB_STATUS   0x7024  /* R: [0] READY, [1] VALID (= MG_AES_STATUS) */
#define MG_CCM_ID           0x7028  /* R: 0x41455331 "AES1" (= MG_AES_ID) */
#define MG_CCM_CAPS         0x702C  /* R: 0x43434D31 "CCM1" when the CCM engine is there, else 0 */
#define MG_CCM_ECB_RESULT0  0x7030  /* R: RESULT0..3 (= MG_AES_RESULT0) */
#define MG_CCM_CNT0         0x7040  /* RW: packetCounter[31:0] */
#define MG_CCM_CNT1         0x7044  /* RW: [6:0] packetCounter[38:32], [7] directionBit */
#define MG_CCM_IV0          0x7048  /* RW: IV octets 0..3 (octet 0 in [7:0]) */
#define MG_CCM_IV1          0x704C  /* RW: IV octets 4..7 */
#define MG_CCM_CTRL         0x7050  /* W: [0] START, [1] DECRYPT, [2] LENUPD (ignored while busy) */
#define   MG_CCM_CTRL_START   (1u << 0)
#define   MG_CCM_CTRL_DECRYPT (1u << 1)
#define   MG_CCM_CTRL_LENUPD  (1u << 2)
#define MG_CCM_STATUS       0x7054  /* R: [0] BUSY [1] DONE [2] MIC_OK [3] MIC_FAIL [4] LEN_ERR, [31:16] clocks */
#define   MG_CCM_ST_BUSY      (1u << 0)
#define   MG_CCM_ST_DONE      (1u << 1)
#define   MG_CCM_ST_MIC_OK    (1u << 2)
#define   MG_CCM_ST_MIC_FAIL  (1u << 3)
#define   MG_CCM_ST_LEN_ERR   (1u << 4)
#define   MG_CCM_ST_CLOCKS(s) ((s) >> 16)
#define MG_CCM_HMASK        0x7058  /* RW: [7:0] AAD mask of the header octet (reset 0xE3) */
#define MG_CCM_IRQ_EN       0x705C  /* RW: [0] irq = DONE & IRQ_EN (the line is not routed to the CPU: poll) */
#define MG_CCM_BUF          0x7400  /* RW: PDU buffer, 128 words (0x7400..0x75FC) */
#define MG_CCM_BUF_WORDS    128
#define MG_CCM_ID_AES1      0x41455331u
#define MG_CCM_ID_CCM1      0x43434D31u
#define MG_CCM_MAX_ENC_LEN  251

/* ---- SocFrames: the SoC's frame path to the board's USB network interface (CDC-NCM), on images built with it.
 * Frames in both directions are words of "2 zero bytes, then the Ethernet frame". The page reads 0
 * on SoCs without it (test MG_X_NET_ID). ------------------------------------------------------------------------ */
#define MG_X_NET_ID         0x8000  /* R: 0x6D674E31 "mgN1" */
#define   MG_X_NET_ID_VALUE   0x6D674E31u
#define MG_X_NET_RX_STAT    0x8004  /* R: [31] frame ready, [30] discarding a released frame's rest, [15:0] length */
#define MG_X_NET_RX_DATA    0x8008  /* R: next word of the ready frame (pops; 0 past its end) */
#define MG_X_NET_RX_DONE    0x800C  /* W: release the ready frame (unread words are discarded) */
#define MG_X_NET_RX_OVF     0x8010  /* R: [15:0] frames dropped for room, as counted when the ready one was stored */
#define MG_X_NET_TX_DATA    0x8014  /* W: one word of the outgoing frame */
#define MG_X_NET_TX_SPACE   0x8018  /* R: [31] a commit is possible, [15:0] free words */
#define MG_X_NET_TX_COMMIT  0x801C  /* W: [15:0] length: the words since the last commit become a frame (checked) */
#define MG_X_NET_COUNT      0x8020  /* R: [15:0] frames released, [31:16] frames committed (accepted) */
#define MG_X_NET_TX_REJ     0x8024  /* R: [15:0] commits rejected */
#define   MG_X_IRQ_NET_RX     (1u << 7)   /* MG_IRQ_PEND: level, a frame is ready */

/* ---- radio gateware constants mirrored here ------------------------------------------------------------- */
#define MG_OP_BLE_SLOT      0x12
#define MG_OP_BLE_PUSH3     0x15
#define MG_OP_BLE_PUSH1     0x16
#define MG_OP_BLE_SET       0x17    /* [5:0] slot, [8] slot AA/CRC, [9] guard off, [21:16] attenuation dB (0..63) */
#define MG_OP_BLE_AT        0x18
#define MG_OP_BLE_IFS       0x19
#define MG_OP_BLE_CTL       0x1A
#define MG_ST_SENT          0
#define MG_ST_BUSY          1
#define MG_ST_GUARD         2
#define MG_ST_LATE          3
#define MG_ST_PREEMPTED     4
#define MG_ST_CANCELLED     5
#define MG_ST_ARMED         6
#define MG_ST_DONE          7
#define MG_SRC_BLE0         11      /* packet-word source / CMD_GO slot of BLE RF channel 0 (2402 MHz) */
#define MG_BLE_RF_SLOTS     29      /* RF channels 0..28 (2402..2458 MHz) have a receiver and can transmit */

/* Latencies in stamps (60 MS/s samples), measured on the board */
#define MG_TX_LATENCY       7       /* BLE_AT T -> first preamble sample at the radio's TX port */
#define MG_RX_SOF_LATENCY   2666    /* first sample at the radio's RX port -> SOF stamp (channeliser front end) */
#define MG_RADIO_EXTRA      87      /* AD9361 + wrapper, TX + RX together (board loopback) */
#define MG_IFS_PORT_LAT     245     /* receive path EOF + TX_LATENCY, channeliser */
#define MG_T_IFS            9000    /* 150 us */

#endif
