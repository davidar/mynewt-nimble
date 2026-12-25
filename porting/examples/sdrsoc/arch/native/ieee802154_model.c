/* SPDX-License-Identifier: MIT */
/* Native model of the 802.15.4 side of the SoC for the native build with OpenThread's RCP (make native-otrcp):
 * the IO page 9 registers of otrcp_regs.h (RX capture ring, MAC event FIFO, energy, TX-buffer owner, LO bit, free
 * radio clock, Spinel mailbox) and, behind the command words, a model of the gateware MAC: CFG fields (PAN, short,
 * extended address, auto-ACK, CSMA, pend-all), the source-match table, the TX buffer, GO with a CSMA-like delay,
 * the automatic ACK with the frame-pending decision, the ACK wait and the source-60 result.
 *
 * The air (environment):
 *   MG_Z_AIR=base:n:id   n nodes on UDP 127.0.0.1 ports base..base+n-1; this node is id. Every frame a node puts on
 *                        air goes to the others as [channel, RSSI code, PSDU incl. FCS]. Two firmwares + two OpenThread
 *                        hosts form a real Thread network over it.
 *   MG_Z_PCAP=file       replay an 802.15.4 capture (LINKTYPE 195, with FCS) as received frames, MG_Z_PCAP_CH
 *                        (default 13) the channel, MG_Z_PCAP_GAP_MS (default: the capture's own gaps, at most 1 s),
 *                        MG_Z_PCAP_SKIP frames skipped first, MG_Z_PCAP_LOOP=1 to loop, MG_Z_PCAP_START_MS
 *                        (default 2000) the ms from start to the first frame.
 *   MG_Z_PCAP_OUT=file   every frame this node transmits (data frames and its automatic ACKs), LINKTYPE 195.
 *   MG_Z_ECHO=0          no self-reception (default: our own frames come back through the capture with the
 *                        own-TX tag, as on the hardware).
 *   MG_Z_LOAWAY_MS=a,b   the LO is away from a to b ms after start (IRQ 20 at both edges).
 *   MG_Z_CLAIM_REFUSE=n  the first n TX-buffer claims are refused (the host was using it).
 *   MG_Z_DROP_RESULT=k   drop every k-th source-60 result (the firmware's lost-result path).
 *   MG_Z_RXGAIN=g[,ms,g2] the gateware's receive gain register (X_OTR_RXGAIN) reads valid with gain index g, and g2
 *                        from ms after start (a gain change while running); unset: the register reads 0 (no snoop).
 *   MG_Z_FLAGS2=word     the image's FLAGS2 word (X_OTR_FLAGS2; default 0). With MG_OTR_FLAGS2_ZFOLD set the receiver
 *                        is the folded one: SOF stamps come MG_OTR_SOF_LATENCY_ZFOLD samples after the end of the SFD
 *                        in place of MG_OTR_SOF_LATENCY_CHAN. At exit the model prints the last captured frame's end of
 *                        SFD on the core's timer and on the radio clock, to compare with the firmware's stamp.
 * Spinel: MG_SPINEL=stdio puts the Spinel mailbox on stdin/stdout (for OpenThread's spinel+hdlc+forkpty:// URL;
 * the HCI mailbox then has no host and stderr should be redirected with MG_LOG=file); otherwise the mailbox is a pty
 * whose slave path is printed on stderr and, with MG_SPINEL_PTY=path, made a symlink there. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <signal.h>
#include <termios.h>
#include <unistd.h>
#include "sdrsoc/arch.h"
#include "otrcp_regs.h"
#include "ieee802154_model.h"

#define US(s) ((s) / 60u)
#define SMP_PER_US 60u
#define SYM_US 16u
#define OCTET_US 32u
#define N_SLOTS 11
#define CH0 11
#define TURNAROUND_US 192u
#define ACK_WAIT_US 864u                 /* macAckWaitDuration, 54 symbols */
#define LAPSE_US 8738u                   /* 2^20 clocks at 120 MHz */
#define CLK_OFFSET 0xFFF00000ull         /* the free clock starts just below a 32-bit wrap: the wrap is exercised */

static int trace;
static int rxgain = -1, rxgain2 = -1;    /* MG_Z_RXGAIN */
static unsigned long long rxgain_ms;
static uint32_t flags2;                  /* MG_Z_FLAGS2 */
static uint32_t sof_lat = MG_OTR_SOF_LATENCY_CHAN;   /* samples from the end of the SFD to the SOF stamp */
static uint64_t last_eosfd;              /* the last captured frame's end of SFD (samples) */
static uint8_t cfg[32];
static uint16_t slots_on = 0x7FF;

/* source match */
static uint16_t sm_short[8];
static uint64_t sm_ext[8];
static uint8_t sm_short_v, sm_ext_v;
static uint16_t ext_part[8][4];

/* TX buffer and transmitter */
static uint8_t txb[200];
static unsigned txn;
static int owned;
static uint32_t refused_core, refused_host, lapses;
static uint64_t own_idle_since;
static uint64_t raw_until;               /* a raw frame (CMD_GO_RAW) on air until this sample */
unsigned z_raw_frames;
static unsigned claim_refuse;
static int claim_refused_last;
static struct {
    int st;                              /* 0 idle, 1 delay (CSMA/turnaround), 2 on air, 3 waiting for ACK */
    uint64_t t;                          /* end of the current phase, samples */
    uint8_t psdu[128];
    unsigned n, slot, seq, ar;
} tx;
static unsigned results, drop_every;

/* automatic ACK pending */
static struct { int on; uint64_t t; uint8_t psdu[5]; unsigned slot; } ackq;

/* capture ring */
#define RING 16
static struct { uint8_t b[128]; uint32_t desc, sof, sof_us; } ring[RING];
static unsigned rh, rt;
static uint32_t rx_ctrl, rx_dropped;

/* event FIFO */
static uint32_t evq[32];
static unsigned eh, et;
static uint32_t ev_dropped, otr_ctrl;

/* energy */
static uint8_t ed_peak[N_SLOTS];
static struct { uint64_t until; uint8_t code; } ed_busy[N_SLOTS];
#define ED_NOISE 10

/* LO */
static uint64_t lo_a = ~0ull, lo_b = ~0ull;
static int lo_was, lo_sticky;
static uint32_t irq_latch;               /* bits 20, 21 */

/* clock latch */
static uint32_t clk_hi_l, clk_now_l;

/* Spinel */
static int sp_in = -1, sp_out = -1, sp_pty = -1;
static uint8_t spq[4096];
static unsigned sph, spt, sp_dropped;

/* air */
static int air_fd = -1, air_base, air_n, air_id;
static FILE *pcap_in, *pcap_out;
static int pcap_ch = 13, pcap_loop, pcap_gap_ms = -1;
static long pcap_data_off;
static uint64_t pcap_next;
static uint8_t pcap_frame[256];
static unsigned pcap_len;
static double pcap_prev_t = -1;
static uint32_t n_air_tx, n_air_rx, n_pcap;

static uint16_t fcs16(const uint8_t *p, unsigned n)
{
    uint16_t c = 0;
    for (unsigned i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) {
            c = (c & 1) ? (c >> 1) ^ 0x8408 : c >> 1;
        }
    }
    return c;
}

static void ev_push(uint32_t w)
{
    if (!(otr_ctrl & MG_OTR_CTRL_EVENTS)) {
        return;
    }
    if (et - eh >= 32) {
        ev_dropped++;
        return;
    }
    evq[et++ & 31] = w;
}

static void result(unsigned st, unsigned seq, unsigned fp)
{
    results++;
    if (drop_every && results % drop_every == 0) {
        if (trace) fprintf(stderr, "z: result %u dropped (MG_Z_DROP_RESULT)\n", st);
        return;
    }
    ev_push((60u << 26) | (2u << 24) | (st << 16) | ((seq & 0xFF) << 8) | ((fp & 1) << 7));
    if (trace) fprintf(stderr, "z: result status %u seq %u fp %u\n", st, seq, fp);
}

static void pcap_write(const uint8_t *p, unsigned n, uint64_t smp)
{
    if (!pcap_out) {
        return;
    }
    uint64_t us = US(smp);
    uint32_t h[4] = {(uint32_t)(us / 1000000u), (uint32_t)(us % 1000000u), n, n};
    fwrite(h, 4, 4, pcap_out);
    fwrite(p, 1, n, pcap_out);
    fflush(pcap_out);
}

/* ---- frame parsing: destination, source, data request --------------------------------------------------------- */
struct mhr { unsigned ftype, sec, ar, seq, dmode, smode, dreq; int dpan; uint16_t dpanid; uint64_t dst, src; };

static unsigned alen(unsigned m) { return m == 2 ? 2 : m == 3 ? 8 : 0; }
static uint64_t le(const uint8_t *p, unsigned n) { uint64_t v = 0; for (unsigned i = 0; i < n; i++) v |= (uint64_t)p[i] << (8 * i); return v; }

static void parse(const uint8_t *f, unsigned n, struct mhr *h)
{
    uint8_t g[200] = {0};
    memcpy(g, f, n < 160 ? n : 160);
    unsigned fc = g[0] | g[1] << 8, comp = (fc >> 6) & 1, seqsup = (fc >> 8) & 1, iep = (fc >> 9) & 1,
             ver = (fc >> 12) & 3, v2 = ver == 2;
    h->ftype = fc & 7;
    h->sec = (fc >> 3) & 1;
    h->ar = (fc >> 5) & 1;
    h->dmode = (fc >> 10) & 3;
    h->smode = (fc >> 14) & 3;
    int dp = h->dmode >= 2, sp = h->smode >= 2, span;
    if (v2) {
        int both = h->dmode == 3 && h->smode == 3;
        if (dp && sp) h->dpan = both ? !comp : 1;
        else if (dp) h->dpan = !comp;
        else if (sp) h->dpan = 0;
        else h->dpan = comp;
        span = sp && !comp && !(dp && both);
    } else {
        h->dpan = dp;
        span = sp && !comp;
    }
    unsigned o = 2 + ((v2 && seqsup) ? 0 : 1);
    h->seq = (v2 && seqsup) ? 0 : g[2];
    h->dpanid = h->dpan ? (uint16_t)le(&g[o], 2) : 0xFFFF;
    o += h->dpan ? 2 : 0;
    h->dst = le(&g[o], alen(h->dmode));
    o += alen(h->dmode);
    o += span ? 2 : 0;
    h->src = le(&g[o], alen(h->smode));
    o += alen(h->smode);
    if (h->sec) {
        unsigned sc = g[o];
        o += 1 + ((v2 && (sc >> 5) & 1) ? 0 : 4) + (unsigned[]){0, 1, 5, 9}[(sc >> 3) & 3];
    }
    h->dreq = h->ftype == 3 && !iep && o < n && g[o] == 0x04;
}

static int for_us(const struct mhr *h)
{
    uint16_t pan = cfg[0] | cfg[1] << 8, sh = cfg[2] | cfg[3] << 8;
    uint64_t ext = le(&cfg[4], 8);
    if (h->dmode == 0) {
        return 0;                        /* no destination: never acknowledged */
    }
    if (h->dpan && h->dpanid != pan && h->dpanid != 0xFFFF) {
        return 0;
    }
    if (h->dmode == 2) {
        return h->dst == sh && sh != 0xFFFF;   /* broadcast frames are not acknowledged */
    }
    return h->dmode == 3 && h->dst == ext;
}

static int src_pending(const struct mhr *h)
{
    if (cfg[24] & 2) {
        return 1;
    }
    for (int k = 0; k < 8; k++) {
        if (h->smode == 2 && (sm_short_v >> k & 1) && sm_short[k] == (uint16_t)h->src) return 1;
        if (h->smode == 3 && (sm_ext_v >> k & 1) && sm_ext[k] == h->src) return 1;
    }
    return 0;
}

/* ---- capture -------------------------------------------------------------------------------------------------- */
static void capture(unsigned slot, const uint8_t *psdu, unsigned n, uint8_t rssi, uint64_t end, uint32_t flags)
{
    /* the frame occupied the air for (6 + n) octets ending at `end` (samples); SOF = end of SFD + latency */
    uint64_t start = end - (uint64_t)(6 + n) * OCTET_US * SMP_PER_US;
    uint64_t eosfd = start + 5ull * OCTET_US * SMP_PER_US;
    uint64_t sof = eosfd + sof_lat;
    ed_busy[slot].until = end;
    ed_busy[slot].code = rssi;
    if (rssi > ed_peak[slot]) ed_peak[slot] = rssi;
    if (!(rx_ctrl & MG_OTR_RXC_ENABLE) || ((rx_ctrl >> MG_OTR_RXC_SLOT_SHIFT) & 0xF) != slot || !(slots_on >> slot & 1)) {
        return;
    }
    int ok = n >= 2 && fcs16(psdu, n - 2) == (uint16_t)(psdu[n - 2] | psdu[n - 1] << 8);
    if (!ok && !(rx_ctrl & MG_OTR_RXC_KEEP_BAD)) {
        return;
    }
    if (rt - rh >= RING || n > 127) {
        rx_dropped++;
        return;
    }
    unsigned k = rt++ % RING;
    memcpy(ring[k].b, psdu, n);
    ring[k].desc = n | (ok ? MG_OTR_DESC_FCS_OK : 0) | (uint32_t)rssi << MG_OTR_DESC_RSSI_SHIFT | flags |
                   slot << MG_OTR_DESC_SLOT_SHIFT | (uint32_t)(sof % 60) << MG_OTR_DESC_SUB_SHIFT;
    ring[k].sof = (uint32_t)sof & 0xFFFFFF;
    ring[k].sof_us = (uint32_t)(sof / 60);
    last_eosfd = eosfd;
}

/* a frame heard on channel ch (from the air or the replay), its last sample at `end` */
static void heard(unsigned ch, const uint8_t *psdu, unsigned n, uint8_t rssi, uint64_t end)
{
    if (ch < CH0 || ch >= CH0 + N_SLOTS || n < 5 || n > 127) {
        return;
    }
    unsigned slot = ch - CH0;
    struct mhr h;
    parse(psdu, n - 2, &h);
    int ok = fcs16(psdu, n - 2) == (uint16_t)(psdu[n - 2] | psdu[n - 1] << 8);
    uint32_t flags = h.ar ? MG_OTR_DESC_AR : 0;
    if (ok && h.ftype == 2 && tx.st == 3 && slot == tx.slot && h.seq == tx.seq) {
        tx.st = 0;                       /* the ACK we waited for */
        result(0, tx.seq, (psdu[0] >> 4) & 1);
    } else if (ok && h.ftype != 2 && h.ar && (cfg[12] & 1) && (slots_on >> slot & 1) && for_us(&h) && !ackq.on) {
        int fp = h.dreq && src_pending(&h);
        ackq.on = 1;
        ackq.t = end + TURNAROUND_US * SMP_PER_US;
        ackq.slot = slot;
        ackq.psdu[0] = 0x02 | (fp ? 0x10 : 0);
        ackq.psdu[1] = 0;
        ackq.psdu[2] = (uint8_t)h.seq;
        uint16_t c = fcs16(ackq.psdu, 3);
        ackq.psdu[3] = c & 0xFF;
        ackq.psdu[4] = c >> 8;
        flags |= MG_OTR_DESC_ACKED | (fp ? MG_OTR_DESC_ACK_FP : 0);
    }
    capture(slot, psdu, n, rssi, end, flags);
}

static void air_send(unsigned slot, const uint8_t *psdu, unsigned n, uint64_t smp)
{
    uint8_t d[2 + 128];
    d[0] = (uint8_t)(CH0 + slot);
    d[1] = 60;                           /* RSSI code the peers see (about -44 dBm on the receiver's scale) */
    memcpy(&d[2], psdu, n);
    n_air_tx++;
    pcap_write(psdu, n, smp);
    if (getenv("MG_Z_ECHO") == NULL || atoi(getenv("MG_Z_ECHO"))) {
        capture(slot, psdu, n, 120, smp, MG_OTR_DESC_OWN_TX);   /* our own frame, railing our receiver */
    }
    if (air_fd < 0) {
        return;
    }
    for (int i = 0; i < air_n; i++) {
        if (i == air_id) continue;
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(air_base + i),
                                .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        sendto(air_fd, d, 2 + n, 0, (struct sockaddr *)&a, sizeof(a));
    }
}

/* ---- the model's clocked events ------------------------------------------------------------------------------- */
static int lo_away(uint64_t smp) { uint64_t ms = US(smp) / 1000; return ms >= lo_a && ms < lo_b; }

static int pcap_read_next(void)
{
    uint32_t h[4];
    for (;;) {
        if (fread(h, 4, 4, pcap_in) != 4) {
            if (!pcap_loop) return 0;
            fseek(pcap_in, pcap_data_off, SEEK_SET);
            pcap_prev_t = -1;
            continue;
        }
        if (h[2] > sizeof(pcap_frame) || fread(pcap_frame, 1, h[2], pcap_in) != h[2]) return 0;
        pcap_len = h[2];
        double t = h[0] + h[1] * 1e-6;
        double gap = pcap_gap_ms >= 0 ? pcap_gap_ms * 1e-3 : (pcap_prev_t < 0 ? 0.001 : t - pcap_prev_t);
        if (gap < 0.0002) gap = 0.0002;  /* duplicate copies (two receive chains) in the capture: spaced out */
        if (gap > 1.0) gap = 1.0;
        pcap_prev_t = t;
        pcap_next += (uint64_t)(gap * 60e6);
        return 1;
    }
}

static void advance(uint64_t smp)
{
    /* transmitter */
    if (tx.st == 1 && smp >= tx.t) {
        tx.st = 2;
        tx.t = smp + (uint64_t)(6 + tx.n) * OCTET_US * SMP_PER_US;
    }
    if (tx.st == 2 && smp >= tx.t) {
        air_send(tx.slot, tx.psdu, tx.n, tx.t);
        if (tx.ar) {
            tx.st = 3;
            tx.t += (uint64_t)ACK_WAIT_US * SMP_PER_US;
        } else {
            tx.st = 0;
            result(3, tx.seq, 0);
        }
    }
    if (tx.st == 3 && smp >= tx.t) {
        tx.st = 0;
        result(1, tx.seq, 0);
    }
    if (ackq.on && smp >= ackq.t) {
        ackq.on = 0;
        air_send(ackq.slot, ackq.psdu, 5, ackq.t + 11ull * OCTET_US * SMP_PER_US);
    }
    /* replay */
    while (pcap_in && pcap_len && smp >= pcap_next) {
        n_pcap++;
        heard((unsigned)pcap_ch, pcap_frame, pcap_len, 40, pcap_next);
        if (!pcap_read_next()) {
            pcap_len = 0;
        }
    }
    /* LO */
    int a = lo_away(smp);
    if (a != lo_was) {
        lo_was = a;
        lo_sticky = 1;
        irq_latch |= 1u << MG_X_IRQ_OTR_LO;
        if (trace) fprintf(stderr, "z: LO %s\n", a ? "away" : "home");
    }
    /* ownership lapse */
    if (owned && tx.st == 0 && txn == 0 && smp >= raw_until && smp - own_idle_since > (uint64_t)LAPSE_US * SMP_PER_US) {
        owned = 0;
        lapses++;
        irq_latch |= 1u << MG_X_IRQ_OTR_LAPSE;
    }
}

int64_t z_wait_us(uint64_t smp)
{
    int64_t w = 20000;
    uint64_t t[4] = {tx.st ? tx.t : ~0ull, ackq.on ? ackq.t : ~0ull, (pcap_in && pcap_len) ? pcap_next : ~0ull, ~0ull};
    for (int i = 0; i < 4; i++) {
        if (t[i] != ~0ull) {
            int64_t d = t[i] > smp ? (int64_t)((t[i] - smp) / 60) : 0;
            if (d < w) w = d;
        }
    }
    return w;
}

uint32_t z_pending(uint64_t smp)
{
    advance(smp);
    uint32_t p = irq_latch;
    if (rt != rh) p |= 1u << MG_X_IRQ_OTR_RX;
    if (et != eh) p |= 1u << MG_X_IRQ_OTR_EV;
    if (spt != sph) p |= 1u << MG_X_IRQ_SMBX_RX;
    p |= 1u << MG_X_IRQ_SMBX_TX;
    return p;
}

void z_irq_ack(uint32_t v) { irq_latch &= ~v; }

/* ---- command words -------------------------------------------------------------------------------------------- */
void z_cmd(uint32_t w, uint64_t smp)
{
    unsigned op = w >> 24;
    advance(smp);
    switch (op) {
    case 0x10: cfg[(w >> 16) & 31] = (uint8_t)w; break;
    case 0x11: if (w & 0x100) slots_on |= 1u << (w & 15); else slots_on &= ~(1u << (w & 15)); break;
    case 0x20: case 0x23: case 0x21: case 0x22:
        if (!owned) {
            refused_core++;
            break;
        }
        own_idle_since = smp;
        if (op == 0x20 && txn < sizeof(txb)) {
            txb[txn++] = (uint8_t)w;
        } else if (op == 0x23 && txn + 3 <= sizeof(txb)) {
            txb[txn++] = (uint8_t)w;
            txb[txn++] = (uint8_t)(w >> 8);
            txb[txn++] = (uint8_t)(w >> 16);
        } else if (op == 0x22) {
            /* GO_RAW: the buffer's bytes as one raw frame, lead + 8 bits per byte at the frame's rate; busy until then */
            static const unsigned kbps[4] = {1000, 2000, 500, 250};
            unsigned lead = (w >> 8) & 0xFF, rate = (w >> 6) & 3;
            if (tx.st || smp < raw_until) break;
            if (txn == 0) { result(4, 0, 0); break; }
            raw_until = smp + (uint64_t)(lead + 8u * txn) * 1000u * SMP_PER_US / kbps[rate];
            z_raw_frames++;
            if (trace) fprintf(stderr, "z: GO_RAW %u bytes, step %u, rate %u, lead %u, dev %u\n", txn, w & 0x3F, rate,
                               lead, (w >> 16) & 0xFF);
            txn = 0;
        } else if (op == 0x21) {
            unsigned slot = w & 0x3F;
            if (tx.st) {
                break;                   /* the gateware drops a GO while busy (the firmware times out) */
            }
            if (txn == 0) {
                result(4, 0, 0);
                break;
            }
            if (lo_away(smp)) {
                txn = 0;
                result(8, 0, 0);
                break;
            }
            unsigned phr = txb[0], m = txn - 1;
            if (phr != m + 2 || m < 3 || slot >= N_SLOTS) {
                fprintf(stderr, "z: bad frame in TX buffer: PHR %u, %u bytes, slot %u\n", phr, m, slot);
                txn = 0;
                result(2, 0, 0);
                break;
            }
            memcpy(tx.psdu, &txb[1], m);
            uint16_t c = fcs16(tx.psdu, m);
            tx.psdu[m] = c & 0xFF;
            tx.psdu[m + 1] = c >> 8;
            tx.n = m + 2;
            tx.slot = slot;
            struct mhr h;
            parse(tx.psdu, m, &h);
            tx.seq = h.seq;
            tx.ar = h.ar && !(h.dmode == 2 && h.dst == 0xFFFF) && h.dmode != 0;
            unsigned delay_us = TURNAROUND_US;
            if (cfg[24] & 1) {
                delay_us += (unsigned)(rand() % 8) * 320u + 128u;   /* one random backoff + CCA */
            }
            tx.st = 1;
            tx.t = smp + (uint64_t)delay_us * SMP_PER_US;
            txn = 0;
            if (trace) fprintf(stderr, "z: GO slot %u (ch %u), %u bytes, seq %u%s\n", slot, CH0 + slot, tx.n, tx.seq,
                               tx.ar ? ", AR" : "");
        }
        break;
    case 0x24: {
        unsigned k = (w >> 16) & 7;
        sm_short[k] = (uint16_t)w;
        if (w & (1u << 23)) sm_short_v |= 1u << k; else sm_short_v &= ~(1u << k);
        break;
    }
    case 0x25: {
        unsigned k = (w >> 18) & 7, q = (w >> 16) & 3;
        ext_part[k][q] = (uint16_t)w;
        if (q == 3) {
            sm_ext[k] = (uint64_t)ext_part[k][0] | (uint64_t)ext_part[k][1] << 16 | (uint64_t)ext_part[k][2] << 32 |
                        (uint64_t)ext_part[k][3] << 48;
            if (w & (1u << 23)) sm_ext_v |= 1u << k; else sm_ext_v &= ~(1u << k);
        }
        break;
    }
    case 0x26:
        if (w & 1) sm_short_v = 0;
        if (w & 2) sm_ext_v = 0;
        break;
    case 0x27:
        if (w & 1) txn = 0;
        if (w & 2) {
            if (tx.st) result(7, 0, 0);
            tx.st = 0;
        }
        break;
    default:
        break;
    }
}

/* ---- registers ------------------------------------------------------------------------------------------------ */
int z_owns(uint32_t off) { return off >= 0x9000 && off < 0xA000; }

uint32_t z_rd(uint32_t off, uint64_t smp)
{
    advance(smp);
    if (off >= MG_X_OTR_RX_BUF && off < MG_X_OTR_RX_BUF + 128) {
        if (rt == rh) return 0;
        uint8_t *b = ring[rh % RING].b;
        unsigned i = off - MG_X_OTR_RX_BUF;
        return b[i] | b[i + 1] << 8 | b[i + 2] << 16 | (uint32_t)b[i + 3] << 24;
    }
    switch (off) {
    case MG_X_OTR_ID: return MG_OTR_ID_VALUE;
    case MG_X_OTR_CAPS:
        return MG_OTR_CAP_RX | MG_OTR_CAP_EV | MG_OTR_CAP_ED | MG_OTR_CAP_OWN | MG_OTR_CAP_LO | MG_OTR_CAP_SMBX |
               MG_OTR_CAP_GUARD | N_SLOTS << 8 | RING << 16 | MG_OTR_CONTRACT_VERSION << 24;
    case MG_X_OTR_CTRL: return otr_ctrl;
    case MG_X_OTR_RX_CTRL: return rx_ctrl;
    case MG_X_OTR_RX_STAT: return (rt != rh ? MG_OTR_RXS_READY : 0) | (rt - rh) << 16 | (rx_dropped & 0xFFFF);
    case MG_X_OTR_RX_DESC: return rt != rh ? ring[rh % RING].desc : 0;
    case MG_X_OTR_RX_SOF: return rt != rh ? ring[rh % RING].sof : 0;
    case MG_X_OTR_RX_SOF_US: return rt != rh ? ring[rh % RING].sof_us : 0;
    case MG_X_OTR_EV_POP: return et != eh ? evq[eh++ & 31] : 0;
    case MG_X_OTR_EV_STAT: return (et != eh ? MG_OTR_EVS_NONEMPTY : 0) | (et - eh) << 16 | (ev_dropped & 0xFFFF);
    case MG_X_OTR_CLK_LO: {
        uint64_t c = US(smp) + CLK_OFFSET;
        clk_hi_l = (uint32_t)(c >> 32);
        clk_now_l = ((uint32_t)smp & 0xFFFFFF) | MG_OTR_CLKN_RUNNING;
        return (uint32_t)c;
    }
    case MG_X_OTR_CLK_HI: return clk_hi_l;
    case MG_X_OTR_CLK_NOW: return clk_now_l;
    case MG_X_OTR_ED_LIVE0: case MG_X_OTR_ED_LIVE1: case MG_X_OTR_ED_LIVE2:
    case MG_X_OTR_ED_PEAK0: case MG_X_OTR_ED_PEAK1: case MG_X_OTR_ED_PEAK2: {
        int peak = off >= MG_X_OTR_ED_PEAK0;
        unsigned k = (off - (peak ? MG_X_OTR_ED_PEAK0 : MG_X_OTR_ED_LIVE0)) / 4;
        uint32_t v = 0;
        for (unsigned i = 0; i < 4 && 4 * k + i < N_SLOTS; i++) {
            unsigned s = 4 * k + i;
            uint8_t live = !(slots_on >> s & 1) ? 0 : (smp < ed_busy[s].until ? ed_busy[s].code : ED_NOISE);
            if (live > ed_peak[s]) ed_peak[s] = live;
            v |= (uint32_t)(peak ? ed_peak[s] : live) << (8 * i);
        }
        return v;
    }
    case MG_X_OTR_TX_OWN: return (owned ? MG_OTR_OWN_OWNED : 0) | (claim_refused_last ? MG_OTR_OWN_REFUSED : 0) |
                                 (tx.st || txn || smp < raw_until ? MG_OTR_OWN_BUSY : 0) | (lapses & 0xFF) << 8;
    case MG_X_OTR_TX_REFUSED: return (refused_host & 0xFFFF) | refused_core << 16;
    case MG_X_OTR_RXGAIN: {
        int g = (rxgain2 >= 0 && US(smp) / 1000 >= rxgain_ms) ? rxgain2 : rxgain;
        return g >= 0 ? MG_OTR_RXGAIN_VALID | ((uint32_t)g & MG_OTR_RXGAIN_MASK) : 0;
    }
    case MG_X_OTR_FLAGS2: return flags2;
    case MG_X_OTR_LO: return (lo_was ? MG_OTR_LO_AWAY : 0) | (lo_sticky ? MG_OTR_LO_MOVED : 0) | (lo_was ? MG_OTR_LO_HW : 0);
    case MG_X_SMBX_RX:
        if (spt == sph) return 0;
        return MG_OTR_SMBX_VALID | spq[sph++ % sizeof(spq)];
    case MG_X_SMBX_RX_LEVEL: return spt - sph;
    case MG_X_SMBX_TX_SPACE: return 512;
    case MG_X_SMBX_RX_DROPPED: return sp_dropped;
    default: return 0;
    }
}



void z_wr(uint32_t off, uint32_t v, uint64_t smp)
{
    advance(smp);
    switch (off) {
    case MG_X_OTR_CTRL: otr_ctrl = v & 3; break;
    case MG_X_OTR_RX_CTRL:
        if (((v ^ rx_ctrl) >> MG_OTR_RXC_SLOT_SHIFT) & 0xF) {
            /* the slot changed: frames of the old slot still in the ring stay (they were whole) */
        }
        rx_ctrl = v;
        break;
    case MG_X_OTR_RX_POP: if (rt != rh) rh++; break;
    case MG_X_OTR_ED_CLR:
        for (unsigned s = 0; s < N_SLOTS; s++) if (v >> s & 1) ed_peak[s] = 0;
        break;
    case MG_X_OTR_TX_OWN:
        if (v & 1) {
            if (claim_refuse) {
                claim_refuse--;
                claim_refused_last = 1;
            } else if (!owned && (txn || tx.st)) {
                claim_refused_last = 1;
            } else {
                owned = 1;
                claim_refused_last = 0;
                own_idle_since = smp;
            }
        } else {
            owned = 0;
        }
        break;
    case MG_X_OTR_LO: if (v & MG_OTR_LO_MOVED) lo_sticky = 0; break;
    case MG_X_SMBX_TX: {
        uint8_t b = (uint8_t)v;
        if (sp_out >= 0 && write(sp_out, &b, 1) != 1 && errno != EAGAIN) {
            /* the host side went away: bytes are dropped */
        }
        break;
    }
    case MG_X_SMBX_TX_EOP: break;        /* datagram boundary: the byte stream on the pty is self-delimiting */
    default: break;
    }
}

/* ---- file descriptors ----------------------------------------------------------------------------------------- */
int z_pollfds(struct pollfd *p, int max)
{
    int n = 0;
    if (sp_in >= 0 && n < max) p[n++] = (struct pollfd){sp_in, POLLIN, 0};
    if (air_fd >= 0 && n < max) p[n++] = (struct pollfd){air_fd, POLLIN, 0};
    return n;
}

void z_pollin(struct pollfd *p, int n, uint64_t smp)
{
    for (int i = 0; i < n; i++) {
        if (!(p[i].revents & (POLLIN | POLLHUP | POLLERR))) {
            continue;
        }
        if (p[i].fd == sp_in) {
            uint8_t b[512];
            ssize_t k = read(sp_in, b, sizeof(b));
            if (k <= 0) {
                if (sp_pty < 0) {
                    fprintf(stderr, "z: Spinel host closed stdin: exit\n");
                    exit(0);
                }
                continue;                /* pty without a peer: EIO until one opens it */
            }
            for (ssize_t j = 0; j < k; j++) {
                if (spt - sph >= 1024) sp_dropped++;
                else spq[spt++ % sizeof(spq)] = b[j];
            }
        } else if (p[i].fd == air_fd) {
            uint8_t d[256];
            ssize_t k = recv(air_fd, d, sizeof(d), 0);
            if (k > 2) {
                n_air_rx++;
                heard(d[0], &d[2], (unsigned)(k - 2), d[1], smp);
            }
        }
    }
}

static void z_signal(int sig) { (void)sig; exit(0); }

static void z_at_exit(void)
{
    fprintf(stderr, "model: air tx %u rx %u, replayed %u, capture dropped %u, events dropped %u, results %u, core words "
            "refused %u, lapses %u, spinel bytes dropped %u\n", n_air_tx, n_air_rx, n_pcap, rx_dropped, ev_dropped, results,
            refused_core, lapses, sp_dropped);
    fprintf(stderr, "model: SOF latency %u samples, last captured frame's end of SFD at timer %u us, radio clock %llu us\n",
            sof_lat, (uint32_t)US(last_eosfd), (unsigned long long)(US(last_eosfd) + CLK_OFFSET));
}

/* ---- set-up --------------------------------------------------------------------------------------------------- */
int z_init(int tr, uint64_t smp)
{
    const char *e;
    trace = tr;
    srand((unsigned)getpid() ^ (unsigned)smp);
    atexit(z_at_exit);
    signal(SIGHUP, z_signal);
    signal(SIGTERM, z_signal);
    if ((e = getenv("MG_LOG"))) {
        if (!freopen(e, "a", stderr)) exit(2);
        setvbuf(stderr, NULL, _IOLBF, 0);
    }
    if ((e = getenv("MG_Z_AIR")) && sscanf(e, "%d:%d:%d", &air_base, &air_n, &air_id) == 3) {
        air_fd = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(air_base + air_id),
                                .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        if (bind(air_fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
            perror("z: air bind");
            exit(2);
        }
        fcntl(air_fd, F_SETFL, O_NONBLOCK);
    }
    if ((e = getenv("MG_Z_PCAP"))) {
        uint32_t gh[6];
        pcap_in = fopen(e, "rb");
        if (!pcap_in || fread(gh, 4, 6, pcap_in) != 6 || gh[0] != 0xA1B2C3D4u || gh[5] != 195) {
            fprintf(stderr, "z: %s is not a LINKTYPE 195 pcap\n", e);
            exit(2);
        }
        pcap_data_off = ftell(pcap_in);
        if (getenv("MG_Z_PCAP_CH")) pcap_ch = atoi(getenv("MG_Z_PCAP_CH"));
        if (getenv("MG_Z_PCAP_GAP_MS")) pcap_gap_ms = atoi(getenv("MG_Z_PCAP_GAP_MS"));
        pcap_loop = getenv("MG_Z_PCAP_LOOP") != NULL;
        int skip = getenv("MG_Z_PCAP_SKIP") ? atoi(getenv("MG_Z_PCAP_SKIP")) : 0;
        int start_ms = getenv("MG_Z_PCAP_START_MS") ? atoi(getenv("MG_Z_PCAP_START_MS")) : 2000;
        pcap_next = smp + (uint64_t)start_ms * 60000u;
        do {
            if (!pcap_read_next()) { pcap_len = 0; break; }
        } while (skip-- > 0);
    }
    if ((e = getenv("MG_Z_PCAP_OUT"))) {
        uint32_t gh[6] = {0xA1B2C3D4u, 0x00040002u, 0, 0, 65535, 195};
        pcap_out = fopen(e, "wb");
        if (pcap_out) fwrite(gh, 4, 6, pcap_out);
    }
    if ((e = getenv("MG_Z_RXGAIN"))) {
        int g = -1, g2 = -1;
        unsigned long long ms = 0;
        if (sscanf(e, "%d,%llu,%d", &g, &ms, &g2) >= 1 && g >= 0 && g <= 127 && g2 <= 127) {
            rxgain = g; rxgain2 = g2; rxgain_ms = ms;
        }
    }
    if ((e = getenv("MG_Z_FLAGS2"))) {
        flags2 = (uint32_t)strtoul(e, NULL, 0);
        sof_lat = (flags2 & MG_OTR_FLAGS2_ZFOLD) ? MG_OTR_SOF_LATENCY_ZFOLD : MG_OTR_SOF_LATENCY_CHAN;
    }
    if ((e = getenv("MG_Z_LOAWAY_MS"))) {
        unsigned long long a, b;
        if (sscanf(e, "%llu,%llu", &a, &b) == 2) { lo_a = a; lo_b = b; }
    }
    if ((e = getenv("MG_Z_CLAIM_REFUSE"))) claim_refuse = (unsigned)atoi(e);
    if ((e = getenv("MG_Z_DROP_RESULT"))) drop_every = (unsigned)atoi(e);
    if ((e = getenv("MG_SPINEL")) && !strcmp(e, "stdio")) {
        sp_in = 0;
        sp_out = 1;
        struct termios t;
        if (tcgetattr(0, &t) == 0) {     /* a pty from forkpty: raw already; make sure */
            cfmakeraw(&t);
            tcsetattr(0, TCSANOW, &t);
        }
        return Z_SPINEL_STDIO;
    }
    sp_pty = posix_openpt(O_RDWR | O_NOCTTY);
    if (sp_pty < 0 || grantpt(sp_pty) || unlockpt(sp_pty)) {
        perror("z: pty");
        exit(2);
    }
    struct termios t;
    int sl = open(ptsname(sp_pty), O_RDWR | O_NOCTTY);   /* raw from the start; kept open so EIO never comes */
    if (sl >= 0 && tcgetattr(sl, &t) == 0) {
        cfmakeraw(&t);
        tcsetattr(sl, TCSANOW, &t);
    }
    fcntl(sp_pty, F_SETFL, O_NONBLOCK);
    sp_in = sp_out = sp_pty;
    fprintf(stderr, "z: Spinel on pty %s\n", ptsname(sp_pty));
    if ((e = getenv("MG_SPINEL_PTY"))) {
        unlink(e);
        if (symlink(ptsname(sp_pty), e)) perror("z: symlink");
    }
    return Z_SPINEL_PTY;
}
