/* SPDX-License-Identifier: MIT */
/* The RfCat endpoint (include/sdrsoc/rfcat.h): RfCat messages on UDP RFC_PORT_MSG, bare frames on RFC_PORT_PDU, sent
 * through the raw GFSK path (CMD_PUSH bytes + CMD_GO_RAW) while the core owns the transmit buffer (IO page 9's owner
 * flag; with OpenThread's RCP in the same firmware the claim goes through otrcp/src/radio.c, which serialises it with
 * OpenThread's own frames). The fabric's RF permit and TxGuard still judge every frame; this file refuses early what
 * they would cut (and says why), it is not the safety mechanism.
 *
 * Everything runs in the LL task (events); the timers only post events. One frame on air at a time, RFC_Q deep queue. */
#include <stdint.h>
#include <string.h>
#include "syscfg/syscfg.h"
#include "os/os.h"
#include "controller/ble_ll.h"
#include "controller/ble_ll_tmr.h"
#include "sdrsoc/arch.h"
#include "sdrsoc/regs.h"
#include "sdrsoc/rfcat.h"
#include "otrcp_regs.h"

#ifndef MG_FW_TAG
#define MG_FW_TAG "sdrsoc-ll"
#endif
#ifndef MG_FW_GIT
#define MG_FW_GIT "nogit"
#endif

#define CMD_PUSH 0x20u
#define SRC_TX_RESULT 60u
#define RFC_Q 4u
#define CLAIM_RETRY_US 1000u
#define CLAIM_TRIES 20u
#define DONE_POLL_US 250u
#define DONE_LIMIT_US 6000u        /* longest frame 2.5 ms + the transmitter's own start-up: then lost */
#define TXTIME_MIN_US 1000u
#define TXTIME_MAX_US 2000000u

struct rfc_stats rfc_stats;

/* the external-client hooks of otrcp/src/radio.c (joint firmware); the weak ones below claim the owner flag directly
 * (a firmware without OpenThread on an image with IO page 9) */
int otrcp_ext_tx_claim(void (*result)(uint32_t w));
void otrcp_ext_tx_release(void);

static void (*weak_cb)(uint32_t);
__attribute__((weak)) int otrcp_ext_tx_claim(void (*result)(uint32_t w))
{
    mg_wr(MG_X_OTR_TX_OWN, MG_OTR_OWN_CLAIM);
    if (!(mg_rd(MG_X_OTR_TX_OWN) & MG_OTR_OWN_OWNED)) {
        return 0;
    }
    weak_cb = result;
    return 1;
}
__attribute__((weak)) void otrcp_ext_tx_release(void)
{
    mg_wr(MG_X_OTR_TX_OWN, 0);
    weak_cb = NULL;
}
/* without OpenThread nobody else pops the event FIFO: we do, while we own the buffer */
static void weak_pop(void)
{
    uint32_t w;
    if (!weak_cb) return;
    while ((w = mg_rd(MG_X_OTR_EV_POP)) != 0) {
        if ((w >> 26) == SRC_TX_RESULT && ((w >> 24) & 3) == 2) weak_cb(w & 0xFFFFFF);
    }
}

/* ---- state ---------------------------------------------------------------------------------------------------- */
static uint8_t img[RFC_IMG_LEN];
static struct rfc_ext ext;
static uint8_t x_status, x_seq, x_cw, x_result = 0xFF, x_nbytes;
static uint16_t x_refused, x_sent, x_air;
static uint32_t x_txclk, x_txtime;
static int page9;

struct req {
    struct rfc_frame f;
    struct mg_udp_peer peer;
    uint8_t msg;                   /* 1: answer with an XMIT reply; 0: a bare PDU (no reply) */
    uint32_t at;                   /* timed transmit: radio clock for the GO (0 = at once) */
};
static struct req q[RFC_Q];
static unsigned q_head, q_n;
static enum { S_IDLE, S_CLAIM, S_AT, S_AIR } st;
static unsigned claims;
static uint32_t go_us;             /* MG_TMR_US at the GO */
static int guard_hit;
static struct mg_udp_peer last_msg_peer;
static int have_msg_peer;

static struct ble_ll_tmr tmr;
static struct ble_npl_event tmr_ev, res_ev;
static volatile uint32_t res_word;
static volatile int res_pending;

static uint32_t clk(void) { return mg_rd(MG_X_OTR_CLK_LO); }
static void cmd(uint32_t w)
{
    while (mg_rd(MG_CMD_SPACE) == 0) {
    }
    mg_wr(MG_CMD, w);
}

/* ---- replies -------------------------------------------------------------------------------------------------- */
static uint8_t out[8 + 520];
static void reply(const struct mg_udp_peer *peer, uint8_t app, uint8_t c, const uint8_t *p, uint32_t n)
{
    if (n > sizeof out - 5) n = sizeof out - 5;
    out[0] = '@';
    out[1] = app;
    out[2] = c;
    out[3] = (uint8_t)n;
    out[4] = (uint8_t)(n >> 8);
    if (n) memcpy(out + 5, p, n);
    if (mg_udp_send(peer, out, 5 + n)) rfc_stats.replies++;
}

static uint32_t s_cpy(char *d, uint32_t o, uint32_t cap, const char *s)
{
    while (*s && o + 1 < cap) d[o++] = *s++;
    d[o] = 0;
    return o;
}
static uint32_t s_num(char *d, uint32_t o, uint32_t cap, uint32_t v)
{
    char t[11];
    int n = 0;
    do { t[n++] = (char)('0' + v % 10); v /= 10; } while (v && n < 10);
    while (n && o + 1 < cap) d[o++] = t[--n];
    d[o] = 0;
    return o;
}

/* a refusal is also told as an RfCat debug string to the client that last used the message port (rflib prints it) */
static void event(int reason, const char *what)
{
    if (!have_msg_peer) return;
    char t[96];
    uint32_t o = s_cpy(t, 0, sizeof t, "rfcat endpoint: ");
    o = s_cpy(t, o, sizeof t, what);
    o = s_cpy(t, o, sizeof t, " refused: ");
    o = s_cpy(t, o, sizeof t, rfc_reason_name(reason));
    o = s_cpy(t, o, sizeof t, " (reason ");
    o = s_num(t, o, sizeof t, (uint32_t)reason);
    o = s_cpy(t, o, sizeof t, ")");
    rfc_stats.events++;
    reply(&last_msg_peer, RFC_APP_DEBUG, RFC_DEBUG_CMD_STRING, (const uint8_t *)t, o + 1);
}

static void note(int reason)
{
    x_status = (uint8_t)reason;
    if (reason < RFC_R_N) rfc_stats.reasons[reason]++;
    if (reason != RFC_OK) {
        x_refused++;
        rfc_stats.refused++;
    }
}

static void xmit_reply(const struct req *r, int reason)
{
    if (!r->msg) return;
    /* [0] 1 = sent, else an RfCat code; [1] our reason; [2..5] radio clock of the GO (us) */
    uint8_t p[6];
    p[0] = reason == RFC_OK ? 1 : reason == RFC_R_BUSY || reason == RFC_R_LO_AWAY ? RFC_RC_BUF_NA
                          : reason == RFC_R_BIG || reason == RFC_R_AIRTIME ? RFC_RC_BUF_SIZE
                          : reason == RFC_R_GUARD || reason == RFC_R_LOST ? RFC_RC_TX_ERROR : RFC_RC_MODE;
    p[1] = (uint8_t)reason;
    uint32_t t = reason == RFC_OK ? x_txclk : 0;
    for (int k = 0; k < 4; k++) p[2 + k] = (uint8_t)(t >> (8 * k));
    reply(&r->peer, RFC_APP_NIC, RFC_NIC_XMIT, p, sizeof p);
}

/* ---- the transmitter ------------------------------------------------------------------------------------------ */
static void timer_us(uint32_t us)
{
    ble_ll_tmr_stop(&tmr);
    ble_ll_tmr_start(&tmr, ble_ll_tmr_get() + ble_ll_tmr_u2t_up(us));
}

static void next(void);

static void finish(int reason)
{
    struct req *r = &q[q_head];
    ble_ll_tmr_stop(&tmr);
    if (st == S_AIR || st == S_AT) {
        otrcp_ext_tx_release();
    }
    st = S_IDLE;
    note(reason);
    if (reason == RFC_OK) {
        x_sent++;
        rfc_stats.sent++;
    } else if (!r->msg) {
        event(reason, "frame from the PDU port");
    } else {
        event(reason, "XMIT");
    }
    xmit_reply(r, reason);
    q_head = (q_head + 1) % RFC_Q;
    q_n--;
    next();
}

static void go(void)
{
    struct req *r = &q[q_head];
    if (mg_rd(MG_X_OTR_LO) & MG_OTR_LO_AWAY) {
        finish(RFC_R_LO_AWAY);
        return;
    }
    for (unsigned k = 0; k < r->f.n; k++) {
        cmd((CMD_PUSH << 24) | r->f.bytes[k]);
    }
    cmd(r->f.go);
    go_us = mg_rd(MG_TMR_US);
    x_txclk = clk();
    x_air = (uint16_t)r->f.air_us;
    x_nbytes = (uint8_t)r->f.n;
    x_result = 0xFF;
    guard_hit = 0;
    st = S_AIR;
    timer_us(r->f.air_us + DONE_POLL_US);
}

static void result_cb(uint32_t w)
{
    /* a source-60 word while we own the buffer: raw frames get none unless a guard cut it (or a host GO was refused
     * because we own the buffer: ST_OWNED, not ours). Called from OpenThread's event (LL task): post to ours. */
    unsigned stt = (w >> 16) & 0xF;
    if (stt == 10 || stt == 4) return;   /* ST_OWNED (the host's GO), ST_EMPTY */
    res_word = w;
    res_pending = 1;
    ble_ll_event_add(&res_ev);
}

static void try_claim(void)
{
    if (!otrcp_ext_tx_claim(result_cb)) {
        rfc_stats.busy_retries++;
        if (++claims >= CLAIM_TRIES) {
            finish(RFC_R_BUSY);
            return;
        }
        st = S_CLAIM;
        timer_us(CLAIM_RETRY_US);
        return;
    }
    struct req *r = &q[q_head];
    if (r->at) {
        int32_t ahead = (int32_t)(r->at - clk());
        if (ahead > 50) {
            /* the claim is held only from ~1 ms before (an idle owned buffer lapses after 8.7 ms) */
            st = S_AT;
            timer_us((uint32_t)ahead);
            return;
        }
    }
    go();
}

static void next(void)
{
    if (st != S_IDLE || q_n == 0) return;
    struct req *r = &q[q_head];
    claims = 0;
    if (!page9) {
        finish(RFC_R_NO_OWNER);
        return;
    }
    if (r->at) {
        int32_t ahead = (int32_t)(r->at - clk());
        if (ahead < (int32_t)TXTIME_MIN_US / 2 || ahead > (int32_t)TXTIME_MAX_US) {
            finish(RFC_R_TIME);
            return;
        }
        if (ahead > 1500) {
            st = S_CLAIM;          /* wait without the buffer, claim ~1 ms ahead */
            claims = 0;
            timer_us((uint32_t)ahead - 1000u);
            return;
        }
    }
    try_claim();
}

static void tmr_cb(void *arg)
{
    (void)arg;
    ble_ll_event_add(&tmr_ev);
}

static void tmr_event(struct ble_npl_event *ev)
{
    (void)ev;
    weak_pop();
    switch (st) {
    case S_CLAIM:
        try_claim();
        break;
    case S_AT:
        go();
        break;
    case S_AIR:
        if (guard_hit) {
            finish(RFC_R_GUARD);
        } else if (!(mg_rd(MG_X_OTR_TX_OWN) & MG_OTR_OWN_BUSY)) {
            finish(RFC_OK);
        } else if ((uint32_t)(mg_rd(MG_TMR_US) - go_us) > DONE_LIMIT_US) {
            rfc_stats.lost++;
            finish(RFC_R_LOST);
        } else {
            timer_us(DONE_POLL_US);
        }
        break;
    default:
        break;
    }
}

static void res_event(struct ble_npl_event *ev)
{
    (void)ev;
    if (!res_pending) return;
    res_pending = 0;
    x_result = (uint8_t)((res_word >> 16) & 0xF);
    if (st == S_AIR) {
        rfc_stats.guard++;
        guard_hit = 1;
        finish(RFC_R_GUARD);
    }
}

/* build + queue; returns the reason (RFC_OK = queued) */
static int submit(const struct mg_udp_peer *peer, int msg, const uint8_t *data, uint32_t dlen, uint32_t len,
                  uint32_t repeat, uint32_t offset)
{
    x_seq++;
    rfc_stats.xmit++;
    if (q_n >= RFC_Q) return RFC_R_BUSY;
    struct req *r = &q[(q_head + q_n) % RFC_Q];
    int reason = rfc_build(img, &ext, RFC_LO_MHZ, data, dlen, len, repeat, offset, &r->f);
    x_cw = r->f.cw;
    if (reason != RFC_OK) return reason;
    r->peer = *peer;
    r->msg = (uint8_t)msg;
    r->at = x_txtime;
    x_txtime = 0;                  /* one shot */
    q_n++;
    next();
    return RFC_OK;
}

/* ---- the register space --------------------------------------------------------------------------------------- */
static uint8_t peek1(uint16_t a)
{
    if (a >= RFC_IMG_BASE && a < RFC_IMG_BASE + RFC_IMG_LEN) return img[a - RFC_IMG_BASE];
    switch (a) {
    case RFC_X_MAGIC: return 'r';
    case RFC_X_MAGIC + 1: return 'f';
    case RFC_X_MAGIC + 2: return 'X';
    case RFC_X_MAGIC + 3: return '1';
    case RFC_X_LEAD: return ext.lead;
    case RFC_X_RATE: return ext.rate;
    case RFC_X_DEV: return ext.dev;
    case RFC_X_FLAGS: return ext.flags;
    case RFC_X_STATUS: return x_status;
    case RFC_X_SEQ: return x_seq;
    case RFC_X_REFUSED: return (uint8_t)x_refused;
    case RFC_X_REFUSED + 1: return (uint8_t)(x_refused >> 8);
    case RFC_X_LO: return (uint8_t)RFC_LO_MHZ;
    case RFC_X_LO + 1: return (uint8_t)(RFC_LO_MHZ >> 8);
    case RFC_X_CW: return x_cw;
    case RFC_X_RESULT: return x_result;
    case RFC_X_SENT: return (uint8_t)x_sent;
    case RFC_X_SENT + 1: return (uint8_t)(x_sent >> 8);
    case RFC_X_AIR_US: return (uint8_t)x_air;
    case RFC_X_AIR_US + 1: return (uint8_t)(x_air >> 8);
    case RFC_X_NBYTES: return x_nbytes;
    default: break;
    }
    if (a >= RFC_X_TXCLK && a < RFC_X_TXCLK + 4) return (uint8_t)(x_txclk >> (8 * (a - RFC_X_TXCLK)));
    if (a >= RFC_X_TXTIME && a < RFC_X_TXTIME + 4) return (uint8_t)(x_txtime >> (8 * (a - RFC_X_TXTIME)));
    return 0;
}

static void poke1(uint16_t a, uint8_t v)
{
    if (a >= RFC_IMG_BASE && a < RFC_IMG_BASE + RFC_PARTNUM) {
        img[a - RFC_IMG_BASE] = v;   /* the read-only status registers (PARTNUM and up) keep their values */
        return;
    }
    switch (a) {
    case RFC_X_LEAD: {
        /* bounded: carrier reaching RFC_CW_RUN_US at the configured rate (1 Mbit/s when none fits yet) is CW-like */
        int r = rfc_rate_code(img, &ext);
        if (!rfc_lead_ok(v < 2 ? 2 : v, r < 0 ? 0 : (unsigned)r)) {
            note(RFC_R_CW);
            event(RFC_R_CW, "LEAD");
            return;
        }
        ext.lead = v;
        return;
    }
    case RFC_X_RATE: ext.rate = v; return;
    case RFC_X_DEV: ext.dev = v; return;
    case RFC_X_FLAGS: ext.flags = v & (RFC_XF_MANCH_01 | RFC_XF_STRICT); return;
    case RFC_RFST:
        /* strobes: the state a client polls (MARCSTATE). TX is per XMIT, RX raw mode is not built: SRX reads as RX */
        img[RFC_MARCSTATE] = v == RFC_ST_SRX ? RFC_MARC_RX : RFC_MARC_IDLE;
        return;
    default: break;
    }
    if (a >= RFC_X_TXTIME && a < RFC_X_TXTIME + 4) {
        unsigned s = 8u * (a - RFC_X_TXTIME);
        x_txtime = (x_txtime & ~(0xFFu << s)) | (uint32_t)v << s;
    }
}

/* ---- messages ------------------------------------------------------------------------------------------------- */
static void sys_msg(const struct mg_udp_peer *peer, uint8_t c, const uint8_t *p, uint32_t n)
{
    uint8_t t[64];
    switch (c) {
    case RFC_SYS_PEEK: {
        if (n < 4) break;
        uint32_t cnt = p[0] | (uint32_t)p[1] << 8, a = p[2] | (uint32_t)p[3] << 8;
        static uint8_t buf[512];
        if (cnt > sizeof buf) cnt = sizeof buf;
        for (uint32_t k = 0; k < cnt; k++) buf[k] = peek1((uint16_t)(a + k));
        reply(peer, RFC_APP_SYSTEM, c, buf, cnt);
        return;
    }
    case RFC_SYS_POKE:
    case RFC_SYS_POKE_REG: {
        if (n < 2) break;
        uint32_t a = p[0] | (uint32_t)p[1] << 8;
        for (uint32_t k = 2; k < n; k++) poke1((uint16_t)(a + k - 2), p[k]);
        t[0] = t[1] = 0;
        reply(peer, RFC_APP_SYSTEM, c, t, 2);
        return;
    }
    case RFC_SYS_BUILDTYPE: {
        /* "<dongle> r<revision>": rflib prints the word before the first space and the text after the first 'r' */
        uint32_t o = s_cpy((char *)t, 0, sizeof t, "SDRSOC-RFCAT r1 " MG_FW_GIT);
        reply(peer, RFC_APP_SYSTEM, c, t, o + 1);
        return;
    }
    case RFC_SYS_COMPILER: {
        uint32_t o = s_cpy((char *)t, 0, sizeof t, "GCC " __VERSION__);
        reply(peer, RFC_APP_SYSTEM, c, t, o + 1);
        return;
    }
    case RFC_SYS_PARTNUM:
        t[0] = RFC_PARTNUM_CC2511;
        reply(peer, RFC_APP_SYSTEM, c, t, 1);
        return;
    case RFC_SYS_GET_CLOCK: {
        uint32_t v = page9 ? clk() : mg_rd(MG_TMR_US);
        for (int k = 0; k < 4; k++) t[k] = (uint8_t)(v >> (8 * k));
        reply(peer, RFC_APP_SYSTEM, c, t, 4);
        return;
    }
    case RFC_SYS_RFMODE:
        if (n >= 1) img[RFC_MARCSTATE] = p[0] == RFC_ST_SRX ? RFC_MARC_RX : RFC_MARC_IDLE;
        reply(peer, RFC_APP_SYSTEM, c, p, n);
        return;
    case RFC_SYS_RESET:
        rfc_image_reset(img);
        memset(&ext, 0, sizeof ext);
        ext.lead = 2;
        x_txtime = 0;
        reply(peer, RFC_APP_SYSTEM, c, p, n);
        return;
    case RFC_SYS_SERIAL: {
        static const char hx[] = "0123456789abcdef";
        for (int k = 0; k < 8; k++) {   /* the firmware's git id, padded: no board identity here */
            t[k] = (uint8_t)MG_FW_GIT[k < (int)sizeof MG_FW_GIT - 1 ? k : 0];
        }
        for (int k = 0; k < 8; k++) t[8 + k] = (uint8_t)hx[(RFC_LO_MHZ >> (4 * (7 - k))) & 15];
        reply(peer, RFC_APP_SYSTEM, c, t, 16);
        return;
    }
    case RFC_SYS_BOOTLOADER:
        rfc_stats.reasons[RFC_R_UNSUPPORTED]++;
        event(RFC_R_UNSUPPORTED, "BOOTLOADER");
        return;
    default:
        break;                      /* PING, STATUS, LED, CLEAR_CODES and the rest: echoed, as the dongle firmware does */
    }
    reply(peer, RFC_APP_SYSTEM, c, p, n);
}

static void nic_msg(const struct mg_udp_peer *peer, uint8_t c, const uint8_t *p, uint32_t n)
{
    if (c == RFC_NIC_XMIT) {
        if (n < 6) {
            note(RFC_R_LENGTH);
            struct req r = {.peer = *peer, .msg = 1};
            xmit_reply(&r, RFC_R_LENGTH);
            return;
        }
        uint32_t len = p[0] | (uint32_t)p[1] << 8, rep = p[2] | (uint32_t)p[3] << 8, off = p[4] | (uint32_t)p[5] << 8;
        int reason = submit(peer, 1, p + 6, n - 6, len, rep, off);
        if (reason != RFC_OK) {
            note(reason);
            event(reason, "XMIT");
            struct req r = {.peer = *peer, .msg = 1};
            xmit_reply(&r, reason);
        }
        return;
    }
    if (c == RFC_NIC_LONG_XMIT || c == RFC_NIC_LONG_XMIT_MORE) {
        uint8_t rc = RFC_RC_BUF_SIZE;   /* longer than one transmitter buffer: not possible on the raw path */
        note(RFC_R_BIG);
        event(RFC_R_BIG, "LONG_XMIT");
        reply(peer, RFC_APP_NIC, c, &rc, 1);
        return;
    }
    if (c == RFC_NIC_RECV) {
        return;                     /* no receive path yet: the client's RFrecv times out */
    }
    reply(peer, RFC_APP_NIC, c, p, n);
}

void rfcat_udp_input(const struct mg_udp_peer *peer, const uint8_t *p, uint32_t n)
{
    if (peer->local_port == RFC_PORT_PDU) {
        rfc_stats.pdus++;
        int reason = submit(peer, 0, p, n, n, 0, 0);
        if (reason != RFC_OK) {
            note(reason);
            event(reason, "frame from the PDU port");
        }
        return;
    }
    rfc_stats.msgs++;
    if (n < 4 || (uint32_t)(p[2] | p[3] << 8) != n - 4) {
        rfc_stats.bad_msgs++;
        return;
    }
    last_msg_peer = *peer;
    have_msg_peer = 1;
    if (p[0] == RFC_APP_SYSTEM) {
        sys_msg(peer, p[1], p + 4, n - 4);
    } else if (p[0] == RFC_APP_NIC) {
        nic_msg(peer, p[1], p + 4, n - 4);
    } else {
        reply(peer, p[0], p[1], p + 4, n - 4);   /* other applications: echoed */
    }
}

void rfcat_init(void)
{
    rfc_image_reset(img);
    ext.lead = 2;
    page9 = mg_rd(MG_X_OTR_ID) == MG_OTR_ID_VALUE;
    ble_ll_tmr_init(&tmr, tmr_cb, NULL);
    ble_npl_event_init(&tmr_ev, tmr_event, NULL);
    ble_npl_event_init(&res_ev, res_event, NULL);
}
