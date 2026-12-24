/* SPDX-License-Identifier: MIT */
/* Host-process stand-in for the SDR's SoC, for the native build: the register map of include/sdrsoc/regs.h over
 * a simulated machine. Time is the host's monotonic clock. The mailbox is stdin (H4 bytes from the host) and
 * stdout (H4 bytes to the host). The radio model records every command word (trace on stderr with MG_TRACE=1),
 * completes timed frames (BLE_AT) with SENT + DONE results at the right time, and closes receive windows with
 * RX_WFR. It receives only frames a test injects (MG_RX_INJECT below); an air model is a Verilator SoC
 * simulation's job. */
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

static int irq_on;                   /* mstatus.MIE */
static int in_isr;
static uint32_t irq_en, irq_latch, cmp, cmp_en, scratch;
static uint32_t l_us, l_sub, l_now;
static uint8_t rxq[4096]; static int rxh, rxt;
static int stdin_eof;
static int trace;

/* radio model */
static uint32_t rxc_ctrl, rxc_open, rxc_close, rxc_state;
static struct { uint32_t T, end_us; int pend; unsigned bytes; } tx;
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

static uint64_t ns_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + ts.tv_nsec;
}
static uint64_t t0;
static uint64_t samples(void) { return (ns_now() - t0) * 60 / 1000; }
static uint32_t us_now(void) { return (uint32_t)(samples() / 60); }
static uint32_t stamp_of_samples(uint64_t s) { return (uint32_t)s & 0xFFFFFF; }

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
    irq_latch |= MG_IRQ_RX_HDR | MG_IRQ_RX_END;
    inj_next_us = us_now() + inj_period_us;
    if (trace) {
        fprintf(stderr, "[%10u us] rx inject %u: %u bytes\n", us_now(), k, rxc_n);
    }
}

static void radio_cmd(uint32_t w)
{
    uint32_t op = w >> 24;
    ncmd++;
    if (trace) {
        fprintf(stderr, "[%10u us] cmd %08x\n", us_now(), w);
    }
    switch (op) {
    case MG_OP_BLE_PUSH3: push_bytes += 3; break;
    case MG_OP_BLE_PUSH1: push_bytes += 1; break;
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
    uint32_t now_us = us_now();
    if (tx.pend && (int32_t)(now_us - tx.end_us) >= 0) {
        tx.pend = 0;
        txr_push(tx.T, MG_ST_SENT << 16);
        txr_push(tx.T, MG_ST_DONE << 16);
    }
    if (txr_h != txr_t) p |= MG_IRQ_TX_RES;
    if (inj_due()) {
        inj_deliver();
        p |= irq_latch & (MG_IRQ_RX_HDR | MG_IRQ_RX_END);
    }
    if (rxc_state == 1 && (rxc_ctrl & (1u << 16))) {
        uint32_t now = stamp_of_samples(samples());
        if (((now - rxc_close) & 0xFFFFFF) < (1u << 23)) {
            rxc_state = 0;
            irq_latch |= MG_IRQ_RX_WFR;
            p |= MG_IRQ_RX_WFR;
        }
    }
    if (rxh != rxt) p |= MG_IRQ_MBOX_RX;
    p |= MG_IRQ_MBOX_TX;
    return p;
}

static void poll_stdin(int64_t timeout_us)
{
    struct pollfd pfd = {0, POLLIN, 0};
    struct timespec ts = {timeout_us / 1000000, (timeout_us % 1000000) * 1000};
    if (stdin_eof) {
        if (timeout_us > 0) {
            nanosleep(&ts, NULL);
        }
        return;
    }
    if (ppoll(&pfd, 1, &ts, NULL) > 0) {
        uint8_t b[256];
        ssize_t n = read(0, b, sizeof(b));
        if (n <= 0) {
            stdin_eof = 1;
            return;
        }
        for (ssize_t i = 0; i < n; i++) {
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
    switch (off) {
    case MG_IRQ_PEND: return pending();
    case MG_IRQ_EN: return irq_en;
    case MG_SYS_ID: return 0x6D675343;
    case MG_SYS_SCRATCH: return scratch;
    case MG_X_SYS_STATUS: return getenv("MG_NO_TXSCALE") ? 0 : MG_X_SYS_ST_BLE_TXSCALE;   /* an image without the scale */
    case MG_TMR_US: { uint64_t s = samples(); l_us = (uint32_t)(s / 60); l_sub = s % 60; l_now = s & 0xFFFFFF; return l_us; }
    case MG_TMR_SUB: return l_sub;
    case MG_TMR_NOW: return l_now;
    case MG_TMR_CMP: return cmp;
    case MG_TMR_CMP_EN: return cmp_en;
    case MG_MBX_RX:
        if (rxh == rxt) poll_stdin(0);
        if (rxh != rxt) return (1u << 8) | rxq[rxh++ & 4095];
        return 0;
    case MG_MBX_RX_LEVEL: return (uint32_t)(rxt - rxh);
    case MG_MBX_TX_SPACE: return 1024;
    case MG_CMD_SPACE: return 16;
    case MG_RXC_STATUS: return rxc_state | (rxc_state == 3 ? 1u << 4 : 0) | rxc_n << 8;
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
    switch (off) {
    case MG_IRQ_EN: irq_en = v; break;
    case MG_IRQ_ACK: irq_latch &= ~v; break;
    case MG_SYS_SCRATCH: scratch = v; break;
    case MG_TMR_CMP: cmp = v; break;
    case MG_TMR_CMP_EN: cmp_en = v & 1; break;
    case MG_MBX_TX: { uint8_t b = (uint8_t)v; if (write(1, &b, 1) != 1) exit(3); break; }
    case MG_X_MBX_TX_EOP: break;             /* packet boundary: the byte stream on stdout is self-delimiting */
    case MG_CMD: radio_cmd(v); break;
    case MG_RXC_CTRL: rxc_ctrl = v; if (!(v & 1)) rxc_state = 0; break;
    case MG_RXC_OPEN: rxc_open = v; break;
    case MG_RXC_CLOSE: rxc_close = v; break;
    case MG_RXC_ARM:
        if (v & 1) { rxc_state = 1; if (trace) fprintf(stderr, "[%10u us] rx arm slot %u %s open %06x close %06x\n",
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

void mg_wfi(void)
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
    if (pending() & irq_en & ~MG_IRQ_MBOX_TX) {
        return;
    }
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

void mg_arch_init(void)
{
    t0 = ns_now();
    trace = getenv("MG_TRACE") != NULL;
    inj_init();
    irq_on = 1;
}

void mg_panic(const char *what, uint32_t a, uint32_t b)
{
    fprintf(stderr, "panic: %s %08x %08x\n", what, a, b);
    abort();
}
