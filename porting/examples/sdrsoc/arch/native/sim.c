/* SPDX-License-Identifier: MIT */
/* Host-process stand-in for the SDR's SoC, for the native build: the register map of include/sdrsoc/regs.h over
 * a simulated machine. Time is the host's monotonic clock. The mailbox is stdin (H4 bytes from the host) and
 * stdout (H4 bytes to the host). The radio model records every command word (trace on stderr with MG_TRACE=1),
 * completes timed frames (BLE_AT) with SENT + DONE results at the right time, and closes receive windows with
 * RX_WFR. It receives frames a test injects (MG_RX_INJECT below), or, in air mode (MG_AIR_FD below), the frames
 * other simulated controllers transmit.
 *
 * Air mode (MG_AIR_FD = a connected stream socket, test/airsim.py at the other end): time is virtual and shared by
 * every controller on the air. The process runs until it would wait (mg_wfi), then reports IDLE with its next
 * deadline and blocks; the coordinator advances the common clock to the earliest deadline of all (paced to wall
 * time) and wakes everyone. CPU work takes no virtual time unless the cost model below is on; then T_IFS replies
 * can be late here as they can on the core, but the authority for the real path's timing stays the SoC
 * (Verilator benches, 0xFFF2 on the board). HCI moves over the same socket. Every BLE_AT
 * that is accepted is announced as a frame (air start, RF channel, access address, CRC init, bytes); a receiver
 * captures it as the gateware would: armed on that RF channel with that access address, SOF inside the window
 * (or after the arm when free running), delivered at EOF with SOF / EOF stamps on the latencies the driver assumes
 * (regs.h), so the driver's T_IFS arithmetic lands the reply exactly 150 us after the frame. No collisions, no
 * noise; a CRC init that differs gives a frame with a bad CRC. Messages: u8 type, u32 length LE, payload:
 *   to the coordinator   'I' u64 deadline (samples)   'T' frame (below)   'X' u64 air start (cancelled)   'H' bytes
 *   from it              'R' u64 now (samples)        'A' frame           'X' u64 air start               'H' bytes
 *   frame = u64 air start (samples), u8 RF channel, u32 AA, u32 CRC init, then header, length, payload
 *
 * CPU-time cost model (air mode only; MG_SIM_COST=1 turns it on with the defaults below, each one can be set on its
 * own in ns): the process's clock moves ahead by what the core would spend, at the points where the core spends it,
 * so the driver's own counters (0xFFF2 enc_max, dec_max, ifs_max_used_enc, ifs_min_lead_enc, ifs_late_enc) read
 * what the arithmetic of the measured figures gives, and a reply that the core could not arm in time is late here
 * too. It is a model of three measured numbers, not of the code that runs:
 *   MG_SIM_COST_RX_NS     each received frame, at the RX_END interrupt: interrupt entry, the capture read, the LL's
 *                         receive processing and the next frame's push; default 34200 (end of the central's frame
 *                         to the peripheral's empty reply armed, 34.2 us mean, Verilator, README "Timing budget")
 *   MG_SIM_COST_CCM_NS    "base,per_byte": one whole-PDU CCM call on the AesCcm engine (mg_ccm_pdu, copies
 *                         included); default "4000,100" (27 / 183 / 251 bytes = 6.7 / 22.3 / 29.1 us; measured
 *                         6.7 / 22.7 / 29.2 on the core)
 *   MG_SIM_COST_AES_NS    one AES block (Aes128 NEXT) as the C CCM path uses it, 2 n + 3 blocks for an n-block
 *                         payload; default 2410 (27 / 183 / 251 bytes = 16.9 / 65.1 / 84.4 us; measured 19.4 / 64.5 /
 *                         84.3), also what LE Encrypt and RPA resolution pay per block */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "sdrsoc/arch.h"
#include "aes_model.h"
#ifdef MG_OTRCP
#include "ieee802154_model.h"
#endif

static int irq_on;                   /* mstatus.MIE */
static int in_isr;
static uint32_t irq_en, irq_latch, cmp, cmp_en, scratch;
static uint32_t l_us, l_sub, l_now;
static uint8_t rxq[4096]; static int rxh, rxt;
static int stdin_eof;
static int trace;
static int hci_rfd = 0, hci_wfd = 1;  /* the HCI mailbox's host side; -1 = no host (Spinel on stdio) */

/* radio model */
static uint32_t rxc_ctrl, rxc_open, rxc_close, rxc_state;
static struct { uint32_t T, end_us; int pend; unsigned bytes; uint64_t start, end_s; } tx;
static unsigned push_bytes;
static uint32_t txr_fifo[16][2]; static int txr_h, txr_t;
static uint32_t ncmd;

/* injected receptions, for tests: MG_RX_INJECT = comma-separated hex PDUs (header byte, length byte, payload), each
 * captured with a good CRC, one every MG_RX_INJECT_MS (default 10) in turn, whenever the capture block is armed free
 * running (scanning) on an advertising-channel slot (RF 0 or 12). Windowed captures (a reply after our own TX) get
 * nothing, so a test only drives the LL's scanner. */
#define INJ_MAX 8
static uint8_t inj[INJ_MAX][MG_RXC_BUF_LEN];
static unsigned inj_len[INJ_MAX], inj_n, inj_k;
static uint32_t inj_next_us, inj_period_us;
static uint8_t rxc_buf[MG_RXC_BUF_LEN];
static unsigned rxc_n;
static uint32_t rxc_sof, rxc_eof;
static int rxc_crc_ok = 1;

/* air mode */
#define AIR_TXA (MG_TX_LATENCY + MG_RADIO_EXTRA / 2)                 /* BLE_AT T -> first sample on air (ble_phy.c TXA) */
#define AIR_RXA (MG_RX_SOF_LATENCY + (MG_RADIO_EXTRA - MG_RADIO_EXTRA / 2))   /* first sample on air -> SOF stamp */
#define AIR_EOFD (MG_IFS_PORT_LAT + MG_RADIO_EXTRA - AIR_TXA)        /* last sample on air -> EOF stamp: the driver's
                                                                      * T_IFS arm (EOF + 9000 - 245 - 87) then starts
                                                                      * the reply 150 us after the frame on air */
#define AIR_MAX 16
static struct air_frame { uint64_t start, sof, eof; uint8_t rf; uint32_t aa, crc; unsigned n; uint8_t b[MG_RXC_BUF_LEN]; }
    airq[AIR_MAX];
static int air_n;
static uint32_t slot_aa[MG_BLE_RF_SLOTS], slot_crc[MG_BLE_RF_SLOTS];
static uint8_t pushbuf[MG_RXC_BUF_LEN];
static unsigned set_slot, set_own;
static uint64_t rxc_arm_s;
static uint8_t hci_out[4096]; static unsigned hci_out_n;
#ifdef MG_WDT_FEED
static uint32_t wdt_tog;             /* MG_X_SYS_WDT_FEED writes (the gateware's toggle; MG_NO_WDT_FEED = image without it) */
#endif
static uint32_t air_stats[6];        /* frames sent, captured, missed (not armed / wrong channel or AA / window), cancelled */
static uint64_t cost_rx_ns;          /* the cost model (above); the CCM / AES figures live in aes_model.c */
static int rx_cost_due;              /* a captured frame's RX_END cost not yet paid */

#ifndef Z_MAX_FDS
#define Z_MAX_FDS 0
#endif
static uint64_t ns_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + ts.tv_nsec;
}
static uint64_t t0;
static int air_fd = -1;              /* air mode: the coordinator's socket */
static uint64_t vsamp;               /* air mode: the common virtual clock, samples */
static uint64_t samples(void) { return air_fd >= 0 ? vsamp : (ns_now() - t0) * 60 / 1000; }
static uint32_t us_now(void) { return (uint32_t)(samples() / 60); }
static uint32_t stamp_of_samples(uint64_t s) { return (uint32_t)s & 0xFFFFFF; }

/* the cost model: the core is busy for ns; only the air-mode clock moves (wall-clock mode ignores it) */
static uint64_t cost_rem_ps;
void mg_sim_spend_ns(uint64_t ns)
{
    if (air_fd >= 0 && ns) {
        uint64_t ps = ns * 60 + cost_rem_ps;  /* samples x 1000 */
        vsamp += ps / 1000;
        cost_rem_ps = ps % 1000;
    }
}

static uint64_t env_ns(const char *name, uint64_t def)
{
    const char *e = getenv(name);
    return e ? strtoull(e, NULL, 0) : def;
}

static void cost_init(void)
{
    int on = getenv("MG_SIM_COST") && atoi(getenv("MG_SIM_COST"));
    const char *c = getenv("MG_SIM_COST_CCM_NS");
    cost_rx_ns = env_ns("MG_SIM_COST_RX_NS", on ? 34200 : 0);
    mg_sim_cost_aes_next_ns = env_ns("MG_SIM_COST_AES_NS", on ? 2410 : 0);
    mg_sim_cost_ccm_base_ns = on ? 4000 : 0;
    mg_sim_cost_ccm_byte_ns = on ? 100 : 0;
    if (c) {
        char *end;
        mg_sim_cost_ccm_base_ns = strtoull(c, &end, 0);
        mg_sim_cost_ccm_byte_ns = *end == ',' ? strtoull(end + 1, NULL, 0) : 0;
    }
}

static void txr_push(uint32_t T, uint32_t st)
{
    txr_fifo[txr_t & 15][0] = T;
    txr_fifo[txr_t & 15][1] = st;
    txr_t++;
}

static void inj_init(void)
{
    const char *e = getenv("MG_RX_INJECT");
    inj_period_us = (getenv("MG_RX_INJECT_MS") ? (uint32_t)atoi(getenv("MG_RX_INJECT_MS")) : 10u) * 1000u;
    for (; e && *e && inj_n < INJ_MAX; inj_n++) {
        unsigned n = 0, v;
        while (n < MG_RXC_BUF_LEN && e[0] && e[0] != ',' && sscanf(e, "%2x", &v) == 1) {
            inj[inj_n][n++] = (uint8_t)v;
            e += 2;
        }
        inj_len[inj_n] = n;
        e += strcspn(e, ",");
        if (*e == ',') e++;
    }
}

static int inj_due(void)
{
    unsigned slot = (rxc_ctrl >> 8) & 31;
    return inj_n && rxc_state == 1 && !(rxc_ctrl & (1u << 16)) && (slot == 0 || slot == 12) &&
           (int32_t)(us_now() - inj_next_us) >= 0;
}

static void inj_deliver(void)
{
    unsigned k = inj_k++ % inj_n;
    memcpy(rxc_buf, inj[k], inj_len[k]);
    rxc_n = inj_len[k];
    rxc_eof = stamp_of_samples(samples());
    rxc_sof = (rxc_eof - (rxc_n + 3) * 8 * 60) & 0xFFFFFF;    /* SOF after preamble + AA; EOF after the CRC */
    rxc_state = 3;
    rxc_crc_ok = 1;
    irq_latch |= MG_IRQ_RX_HDR | MG_IRQ_RX_END;
    inj_next_us = us_now() + inj_period_us;
    if (trace) {
        fprintf(stderr, "[%10u us] rx inject %u: %u bytes\n", us_now(), k, rxc_n);
    }
}

static void air_put(uint8_t type, const void *a, unsigned na, const void *b, unsigned nb)
{
    uint8_t h[5] = {type, (uint8_t)(na + nb), (uint8_t)((na + nb) >> 8), (uint8_t)((na + nb) >> 16), 0};
    const uint8_t *parts[3] = {h, a, b};
    unsigned lens[3] = {5, na, nb};
    for (int k = 0; k < 3; k++) {
        for (unsigned off = 0; off < lens[k];) {
            ssize_t r = write(air_fd, parts[k] + off, lens[k] - off);
            if (r <= 0) {
                exit(0);                     /* the coordinator went away */
            }
            off += (unsigned)r;
        }
    }
}

static void air_get(void *d, unsigned n)
{
    for (unsigned off = 0; off < n;) {
        ssize_t r = read(air_fd, (uint8_t *)d + off, n - off);
        if (r <= 0) {
            exit(0);
        }
        off += (unsigned)r;
    }
}

static void hci_flush(void)
{
    if (air_fd >= 0 && hci_out_n) {
        air_put('H', hci_out, hci_out_n, NULL, 0);
        hci_out_n = 0;
    }
}

static uint64_t s64(uint32_t stamp)  /* a 24-bit stamp within +-2^23 of now -> the 64-bit sample count */
{
    uint64_t now = samples();
    int32_t d = (int32_t)(((stamp - (uint32_t)now) & 0xFFFFFF) << 8) >> 8;
    return now + (int64_t)d;
}

static void air_frame_in(const uint8_t *m, unsigned len)
{
    struct air_frame *f;
    if (len < 17 || air_n == AIR_MAX) {
        return;
    }
    f = &airq[air_n++];
    memcpy(&f->start, m, 8);
    f->rf = m[8];
    memcpy(&f->aa, m + 9, 4);
    memcpy(&f->crc, m + 13, 4);
    f->n = len - 17 < MG_RXC_BUF_LEN ? len - 17 : MG_RXC_BUF_LEN;
    memcpy(f->b, m + 17, f->n);
    f->sof = f->start + AIR_RXA;
    f->eof = f->start + (uint64_t)(1 + 4 + f->n + 3) * 8 * 60 + AIR_EOFD;
}

static void air_drop(int k)
{
    airq[k] = airq[--air_n];
}

/* the capture block on air mode: would it take frame f (armed, its channel, its AA, SOF inside the window)? */
static int air_match(const struct air_frame *f)
{
    unsigned slot = (rxc_ctrl >> 8) & 31;
    if (rxc_state != 1 || slot >= MG_BLE_RF_SLOTS || f->rf != slot || f->aa != slot_aa[slot]) {
        return 0;
    }
    if (rxc_ctrl & (1u << 16)) {
        uint32_t sof = (uint32_t)f->sof & 0xFFFFFF;
        return ((sof - rxc_open) & 0xFFFFFF) < ((rxc_close - rxc_open) & 0xFFFFFF);
    }
    return f->sof >= rxc_arm_s;
}

/* frames whose EOF has passed: captured if the capture block takes them, else gone */
static void air_rx(void)
{
    uint64_t now = samples();
    for (int k = 0; k < air_n;) {
        struct air_frame *f = &airq[k];
        if (now < f->eof) {
            k++;
            continue;
        }
        if (air_match(f)) {
            memcpy(rxc_buf, f->b, f->n);
            rxc_n = f->n;
            rxc_sof = (uint32_t)f->sof & 0xFFFFFF;
            rxc_eof = (uint32_t)f->eof & 0xFFFFFF;
            rxc_crc_ok = f->crc == slot_crc[f->rf];
            rxc_state = 3;
            irq_latch |= MG_IRQ_RX_HDR | MG_IRQ_RX_END;
            rx_cost_due = 1;
            air_stats[1]++;
            if (trace) {
                fprintf(stderr, "[%10u us] rx air rf %u: %u bytes%s\n", us_now(), f->rf, f->n, rxc_crc_ok ? "" : " (bad CRC)");
            }
        } else {
            air_stats[2]++;
        }
        air_drop(k);
    }
}

/* a windowed capture with no frame by CLOSE ends in RX_WFR, unless a frame that started inside the window is on air */
static int air_receiving(void)
{
    for (int k = 0; k < air_n; k++) {
        if (air_match(&airq[k]) && airq[k].sof <= samples()) {
            return 1;
        }
    }
    return 0;
}

#ifdef MG_RFCAT
#include "net_model.h"
static FILE *cmd_log;
#endif

static void radio_cmd(uint32_t w)
{
    uint32_t op = w >> 24;
    ncmd++;
#ifdef MG_RFCAT
    if (cmd_log) {                      /* MG_CMD_LOG=<file>: every command word, for bit-for-bit comparisons */
        fprintf(cmd_log, "%08x\n", w);
        fflush(cmd_log);
    }
#endif
    if (trace) {
        fprintf(stderr, "[%10u us] cmd %08x\n", us_now(), w);
    }
#ifdef MG_OTRCP
    z_cmd(w, samples());
#endif
    switch (op) {
    case MG_OP_BLE_PUSH3:
        for (int j = 0; j < 3 && push_bytes < MG_RXC_BUF_LEN; j++) pushbuf[push_bytes++] = (uint8_t)(w >> (8 * j));
        break;
    case MG_OP_BLE_PUSH1:
        if (push_bytes < MG_RXC_BUF_LEN) pushbuf[push_bytes++] = (uint8_t)w;
        break;
    case MG_OP_BLE_SLOT: {
        unsigned sel = (w >> 21) & 7, sl = (w >> 16) & 31;
        if (sel == 7) {
            for (unsigned j = 0; j < MG_BLE_RF_SLOTS; j++) {
                if (sl == 31 || sl == j) { slot_aa[j] = 0x8E89BED6u; slot_crc[j] = 0x555555u; }
            }
        } else if (sl < MG_BLE_RF_SLOTS) {
            if (sel == 0) slot_aa[sl] = (slot_aa[sl] & 0xFFFF0000u) | (w & 0xFFFF);
            if (sel == 1) slot_aa[sl] = (slot_aa[sl] & 0xFFFFu) | (w & 0xFFFF) << 16;
            if (sel == 2) slot_crc[sl] = (slot_crc[sl] & 0xFF0000u) | (w & 0xFFFF);
            if (sel == 3) slot_crc[sl] = (slot_crc[sl] & 0xFFFFu) | (w & 0xFF) << 16;
        }
        break;
    }
    case MG_OP_BLE_SET:
        set_slot = (w & 0x3F) - MG_SRC_BLE0;
        set_own = (w >> 8) & 1;
        break;
    case MG_OP_BLE_AT: {
        uint32_t T = w & 0xFFFFFF, now = stamp_of_samples(samples());
        uint32_t lead = (T - now) & 0xFFFFFF;
        if (tx.pend) {
            txr_push(T, MG_ST_ARMED << 16);
        } else if (lead < 2 || lead >= (1u << 23)) {
            txr_push(T, MG_ST_LATE << 16);
        } else {
            tx.T = T;
            tx.pend = 1;
            tx.bytes = push_bytes;
            /* air end: T + 7 + (1 + 4 + n + 3) * 8 us */
            tx.end_us = us_now() + (lead + MG_TX_LATENCY) / 60 + (8 + push_bytes) * 8;
            if (air_fd >= 0) {
                uint8_t m[17];
                uint32_t aa = 0x8E89BED6u, crc = 0x555555u;
                if (set_own && set_slot < MG_BLE_RF_SLOTS) {
                    aa = slot_aa[set_slot];
                    crc = slot_crc[set_slot];
                }
                tx.start = samples() + lead + AIR_TXA;
                tx.end_s = tx.start + (uint64_t)(8 + push_bytes) * 8 * 60;
                memcpy(m, &tx.start, 8);
                m[8] = (uint8_t)set_slot;
                memcpy(m + 9, &aa, 4);
                memcpy(m + 13, &crc, 4);
                air_put('T', m, 17, pushbuf, push_bytes);
                air_stats[0]++;
            }
            if (trace) {
                fprintf(stderr, "[%10u us] BLE_AT T=%06x lead %u samples (%.1f us), %u bytes\n", us_now(), T, lead,
                        lead / 60.0, push_bytes);
            }
        }
        push_bytes = 0;
        break;
    }
    case MG_OP_BLE_CTL:
        if ((w & 1) && tx.pend) {
            tx.pend = 0;
            if (air_fd >= 0) {
                air_put('X', &tx.start, 8, NULL, 0);
                air_stats[3]++;
            }
            txr_push(tx.T, MG_ST_CANCELLED << 16);
        }
        break;
    default:
        break;
    }
}

static uint32_t pending(void)
{
    uint32_t p = irq_latch;
#ifdef MG_RFCAT
    p |= n_pending();
#endif
    uint32_t now_us = us_now();
    if (tx.pend && (air_fd >= 0 ? samples() >= tx.end_s : (int32_t)(now_us - tx.end_us) >= 0)) {
        tx.pend = 0;
        txr_push(tx.T, MG_ST_SENT << 16);
        txr_push(tx.T, MG_ST_DONE << 16);
    }
    if (txr_h != txr_t) p |= MG_IRQ_TX_RES;
    if (air_fd >= 0) {
        air_rx();
        p |= irq_latch & (MG_IRQ_RX_HDR | MG_IRQ_RX_END);
    }
    if (inj_due()) {
        inj_deliver();
        p |= irq_latch & (MG_IRQ_RX_HDR | MG_IRQ_RX_END);
    }
    if (rxc_state == 1 && (rxc_ctrl & (1u << 16))) {
        uint32_t now = stamp_of_samples(samples());
        if (((now - rxc_close) & 0xFFFFFF) < (1u << 23) && !(air_fd >= 0 && air_receiving())) {
            rxc_state = 0;
            irq_latch |= MG_IRQ_RX_WFR;
            p |= MG_IRQ_RX_WFR;
        }
    }
    if (rxh != rxt) p |= MG_IRQ_MBOX_RX;
    p |= MG_IRQ_MBOX_TX;
#ifdef MG_OTRCP
    p |= z_pending(samples());
#endif
    return p;
}

static void poll_stdin(int64_t timeout_us)
{
    struct pollfd pfd[1 + Z_MAX_FDS + 4];
    struct timespec ts = {timeout_us / 1000000, (timeout_us % 1000000) * 1000};
    int n = 0, nz = 0;
    if (!stdin_eof && hci_rfd >= 0) {
        pfd[n++] = (struct pollfd){hci_rfd, POLLIN, 0};
    }
#ifdef MG_OTRCP
    nz = z_pollfds(&pfd[n], Z_MAX_FDS);
#endif
#ifdef MG_RFCAT
    int nn = n_pollfds(&pfd[n + nz], 4);
    nz += nn;
#endif
    if (n + nz == 0) {
        if (timeout_us > 0) {
            nanosleep(&ts, NULL);
        }
        return;
    }
    if (ppoll(pfd, n + nz, &ts, NULL) <= 0) {
        return;
    }
#ifdef MG_OTRCP
    z_pollin(&pfd[n], nz
#ifdef MG_RFCAT
             - nn
#endif
             , samples());
#endif
#ifdef MG_RFCAT
    n_pollin();
#endif
    if (n && (pfd[0].revents & (POLLIN | POLLHUP))) {
        uint8_t b[256];
        ssize_t k = read(hci_rfd, b, sizeof(b));
        if (k <= 0) {
            stdin_eof = 1;
            return;
        }
        for (ssize_t i = 0; i < k; i++) {
            rxq[rxt++ & 4095] = b[i];
        }
    }
}

static void run_isrs(void)
{
    if (!irq_on || in_isr) {
        return;
    }
    for (;;) {
        int any = 0;
        in_isr = 1;
        irq_on = 0;
        if (cmp_en && (int32_t)(us_now() - cmp) >= 0) {
            mg_timer_isr();
            any = 1;
        }
        if (pending() & irq_en) {
            if (rx_cost_due && (irq_latch & irq_en & MG_IRQ_RX_END)) {
                rx_cost_due = 0;
                mg_sim_spend_ns(cost_rx_ns);  /* before the handler: it reads the clock */
            }
            mg_ext_isr();
            any = 1;
        }
        irq_on = 1;
        in_isr = 0;
        if (!any) {
            break;
        }
    }
}

uint32_t mg_rd(uint32_t off)
{
    if (mg_aes_owns(off)) return mg_aes_rd(off);
#ifdef MG_RFCAT
    if (n_owns(off)) return n_rd(off);
#endif
#ifdef MG_OTRCP
    if (z_owns(off)) return z_rd(off, samples());
#endif
    switch (off) {
    case MG_IRQ_PEND: return pending();
    case MG_IRQ_EN: return irq_en;
    case MG_SYS_ID: return 0x6D675343;
    case MG_SYS_SCRATCH: return scratch;
    case MG_X_SYS_STATUS: return getenv("MG_NO_TXSCALE") ? 0 : MG_X_SYS_ST_BLE_TXSCALE;   /* an image without the scale */
#ifdef MG_WDT_FEED
    case MG_X_SYS_WDT_FEED: return getenv("MG_NO_WDT_FEED") ? 0 : (wdt_tog & 1u) | MG_X_SYS_WDT_PRESENT;   /* index 0 */
#endif
    case MG_TMR_US: { uint64_t s = samples(); l_us = (uint32_t)(s / 60); l_sub = s % 60; l_now = s & 0xFFFFFF; return l_us; }
    case MG_TMR_SUB: return l_sub;
    case MG_TMR_NOW: return l_now;
    case MG_TMR_CMP: return cmp;
    case MG_TMR_CMP_EN: return cmp_en;
    case MG_MBX_RX:
        if (rxh == rxt && air_fd < 0 && !stdin_eof) poll_stdin(0);
        if (rxh != rxt) return (1u << 8) | rxq[rxh++ & 4095];
        return 0;
    case MG_MBX_RX_LEVEL: return (uint32_t)(rxt - rxh);
    case MG_MBX_TX_SPACE: return 1024;
    case MG_CMD_SPACE: return 16;
    case MG_RXC_STATUS: return rxc_state | (rxc_state == 3 && rxc_crc_ok ? 1u << 4 : 0) | (rxc_n & 0xFFu) << 8 | (rxc_n >> 8 & 1u) << 3;
    case MG_RXC_SOF: return rxc_sof;
    case MG_RXC_EOF: return rxc_eof;
    case MG_RXC_RSSI: return 100;
    case MG_TXR_POP:
        if (txr_h == txr_t) return 0;
        { uint32_t v = (1u << 31) | txr_fifo[txr_h & 15][1]; return v; }
    case MG_TXR_T: { uint32_t T = txr_fifo[txr_h & 15][0]; txr_h++; return T; }
    case MG_RNG: return (1u << 31) | (uint32_t)(rand() & 0xFF);
    default:
        if (off >= MG_RXC_BUF && off < MG_RXC_BUF + MG_RXC_BUF_LEN) {     /* little-endian bytes from off */
            uint32_t v = 0;
            for (unsigned j = 0; j < 4 && off - MG_RXC_BUF + j < MG_RXC_BUF_LEN; j++) {
                v |= (uint32_t)rxc_buf[off - MG_RXC_BUF + j] << (8 * j);
            }
            return v;
        }
        return 0;
    }
}

void mg_wr(uint32_t off, uint32_t v)
{
    if (mg_aes_owns(off)) { mg_aes_wr(off, v); return; }
#ifdef MG_RFCAT
    if (n_owns(off)) { n_wr(off, v); return; }
#endif
#ifdef MG_OTRCP
    if (z_owns(off)) { z_wr(off, v, samples()); return; }
#endif
    switch (off) {
    case MG_IRQ_EN: irq_en = v; break;
    case MG_IRQ_ACK: irq_latch &= ~v;
#ifdef MG_OTRCP
        z_irq_ack(v);
#endif
        break;
    case MG_SYS_SCRATCH: scratch = v; break;
    case MG_TMR_CMP: cmp = v; break;
    case MG_TMR_CMP_EN: cmp_en = v & 1; break;
    case MG_MBX_TX:
        if (air_fd >= 0) {
            if (hci_out_n == sizeof(hci_out)) hci_flush();
            hci_out[hci_out_n++] = (uint8_t)v;
        } else {
            uint8_t b = (uint8_t)v;
            if (hci_wfd >= 0 && write(hci_wfd, &b, 1) != 1) exit(3);
        }
        break;
#ifdef MG_WDT_FEED
    case MG_X_SYS_WDT_FEED: if (v & 1u) wdt_tog++; if (trace) fprintf(stderr, "[%10u us] wdt kick %u\n", us_now(), wdt_tog); break;
#endif
    case MG_X_MBX_TX_EOP: hci_flush(); break;   /* packet boundary: the byte stream on stdout is self-delimiting */
    case MG_CMD: radio_cmd(v); break;
    case MG_RXC_CTRL: rxc_ctrl = v; if (!(v & 1)) rxc_state = 0; break;
    case MG_RXC_OPEN: rxc_open = v; break;
    case MG_RXC_CLOSE: rxc_close = v; break;
    case MG_RXC_ARM:
        if (v & 1) { rxc_state = 1; rxc_arm_s = samples(); if (trace) fprintf(stderr, "[%10u us] rx arm slot %u %s open %06x close %06x\n",
                                                        us_now(), (rxc_ctrl >> 8) & 31, (rxc_ctrl >> 16) & 1 ? "window" : "free",
                                                        rxc_open, rxc_close); }
        if (v & 2) rxc_state = 0;
        break;
    default: break;
    }
}

uint32_t mg_irq_save(void) { uint32_t s = (uint32_t)irq_on; irq_on = 0; return s; }
void mg_irq_restore(uint32_t s) { irq_on = (int)s; if (s) run_isrs(); }
int mg_irq_enabled(void) { return irq_on; }

/* air mode: report the next deadline, block until the coordinator wakes us (time, a frame, HCI bytes) */
static void air_wfi(void)
{
    uint64_t now = samples(), dl = now + 20000 * 60;
    if (pending() & irq_en & ~MG_IRQ_MBOX_TX) {
        return;
    }
    if (cmp_en) {
        int32_t d = (int32_t)(cmp - us_now());
        if (d <= 0) return;
        if ((now / 60 + (uint64_t)d) * 60 < dl) dl = (now / 60 + (uint64_t)d) * 60;
    }
    if (tx.pend && tx.end_s < dl) dl = tx.end_s;
    if (rxc_state == 1 && (rxc_ctrl & (1u << 16))) {
        uint64_t c = s64(rxc_close);
        if (c > now && c < dl) dl = c;      /* past CLOSE with a frame on air: its EOF is the deadline */
    }
    for (int k = 0; k < air_n; k++) {
        if (airq[k].eof < dl) dl = airq[k].eof;
    }
    if (dl <= now) dl = now + 1;
    hci_flush();
    air_put('I', &dl, 8, NULL, 0);
    air_stats[4]++;
    uint8_t h[5];
    air_get(h, 5);
    air_stats[5]++;
    unsigned len = h[1] | h[2] << 8 | (unsigned)h[3] << 16;
    static uint8_t m[8 + 17 + MG_RXC_BUF_LEN + 4096];
    if (len > sizeof(m)) {
        exit(4);
    }
    air_get(m, len);
    switch (h[0]) {
    case 'R': { uint64_t t; memcpy(&t, m, 8); if (t > vsamp) vsamp = t; break; }
    case 'A': air_frame_in(m, len); break;
    case 'X': {
        uint64_t st; memcpy(&st, m, 8);
        for (int k = 0; k < air_n; k++) if (airq[k].start == st) { air_drop(k); break; }
        break;
    }
    case 'H': for (unsigned i = 0; i < len; i++) rxq[rxt++ & 4095] = m[i]; break;
    case 'S': {                          /* stats request: answered as 'S' with the air counters */
        air_put('S', air_stats, sizeof(air_stats), NULL, 0);
        break;
    }
    default: exit(0);
    }
}

void mg_wfi(void)
{
    if (air_fd >= 0) {
        air_wfi();
        return;
    }
    {
    /* sleep until the timer compare, a radio deadline, or stdin */
    int64_t wait_us = 20000;
    uint32_t now = us_now();
    if (cmp_en) {
        int32_t d = (int32_t)(cmp - now);
        if (d < wait_us) wait_us = d < 0 ? 0 : d;
    }
    if (tx.pend) {
        int32_t d = (int32_t)(tx.end_us - now);
        if (d < wait_us) wait_us = d < 0 ? 0 : d;
    }
    if (rxc_state == 1 && (rxc_ctrl & (1u << 16))) {
        int32_t d = (int32_t)(((rxc_close - stamp_of_samples(samples())) & 0xFFFFFF) << 8) >> 8;
        d = d / 60 + 1;
        if (d < wait_us) wait_us = d < 0 ? 0 : d;
    }
    if (inj_n && rxc_state == 1) {
        int32_t d = (int32_t)(inj_next_us - now);
        if (d < wait_us) wait_us = d < 0 ? 0 : d;
    }
#ifdef MG_OTRCP
    {
        int64_t d = z_wait_us(samples());
        if (d < wait_us) wait_us = d < 0 ? 0 : d;
    }
    if (pending() & irq_en & ~(MG_IRQ_MBOX_TX | Z_IRQ_ALWAYS)) {
        return;
    }
#else
    if (pending() & irq_en & ~MG_IRQ_MBOX_TX) {
        return;
    }
#endif
    poll_stdin(wait_us);
    if (stdin_eof && getenv("MG_EXIT_ON_EOF")) {
        static uint32_t eof_at;
        if (!eof_at) eof_at = us_now();
        if (us_now() - eof_at > (uint32_t)atoi(getenv("MG_EXIT_ON_EOF")) * 1000u) {
            fprintf(stderr, "sim: %u command words to the radio\n", ncmd);
            exit(0);
        }
    }
    }
}


void mg_arch_init(void)
{
    t0 = ns_now();
    trace = getenv("MG_TRACE") != NULL;
    if (getenv("MG_AIR_FD")) {
        air_fd = atoi(getenv("MG_AIR_FD"));
        for (unsigned j = 0; j < MG_BLE_RF_SLOTS; j++) { slot_aa[j] = 0x8E89BED6u; slot_crc[j] = 0x555555u; }
    }
    cost_init();
    if (getenv("MG_SEED")) {
        srand((unsigned)atoi(getenv("MG_SEED")));
    }
    inj_init();
#ifdef MG_RFCAT
    n_init();
    if (getenv("MG_CMD_LOG")) cmd_log = fopen(getenv("MG_CMD_LOG"), "w");
#endif
#ifdef MG_OTRCP
    if (z_init(trace, samples()) == Z_SPINEL_STDIO) {
        hci_rfd = hci_wfd = -1;              /* stdin/stdout carry Spinel: the HCI mailbox has no host */
        stdin_eof = 1;
    }
#endif
    irq_on = 1;
}

void mg_panic(const char *what, uint32_t a, uint32_t b)
{
    fprintf(stderr, "panic: %s %08x %08x\n", what, a, b);
    abort();
}
