/* SPDX-License-Identifier: MIT */
/* Unit test of the per-connection transmit power policy in nimble/drivers/sdrsoc/src/ble_phy.c (README.md "Transmit
 * power"): the driver is compiled into this file with the LL, the timer and the MMIO stubbed, then driven through its
 * real entry points and ISRs (ble_phy_tx -> ble_phy_isr_tx_res -> ble_phy_isr_rx_hdr / _rx_end / _rx_wfr) as
 * connection events would drive it: the RSSI rule with the full-scale term, and the miss rule (no penalty for an
 * isolated miss, a step per missed event from MISS_RUN in a row, full power after N in a row, decay, a reply with a bad
 * CRC not a miss, deaf channels / refused frames / peripheral latency not counted, NESN acks for the peripheral), the
 * telemetry counters (misses by cause, connection frames and their attenuation), cases T1-T9; and the RSSI line
 * following the receive calibration block's gain motion (sdrsoc/rxcal.h, vendor command 0xFFF4), T10. AES / CCM
 * are the real sources, never called. Build and run: make txpwr-test OUT=<dir> (native syscfg). */
#include <stdio.h>
#include <stdlib.h>
#include "../../../../nimble/drivers/sdrsoc/src/ble_phy.c"
#include "otrcp_regs.h"

/* ---- stubs: what ble_phy.c calls outside the policy, and the state the policy reads ---- */
static uint8_t ll_state = BLE_LL_STATE_CONNECTION;
static uint32_t last_set;                       /* the last BLE_SET word written */
struct ble_ll_conn_sm *g_ble_ll_conn_cur_sm;
static uint32_t sys_status = MG_X_SYS_ST_BLE_TXSCALE;
static uint32_t txr_pop;                        /* the next MG_TXR_POP word (consumed once) */
static uint32_t rxc_status;                     /* MG_RXC_STATUS for the frame being received */
static uint8_t rx_hdr_byte;                     /* its PDU header byte */
static int rx_rssi;                             /* its RSSI, dBm */
static int rx_code = -1;                        /* or its raw BleRx code, when >= 0 */
static uint32_t otr_rxgain;                     /* the gateware's gain register (page 9 is present; 0 = not valid) */
/* the BleRx code that reads dbm on the driver's current RSSI line (0.75 dB per code: every dBm in range has one) */
static uint32_t code_for(int dbm)
{
    int best = 0;
    for (int c = 0; c < 256; c++) {
        if (rssi_dbm((uint32_t)c, p.rf) == dbm) return (uint32_t)c;
        if (abs(rssi_dbm((uint32_t)c, p.rf) - dbm) < abs(rssi_dbm((uint32_t)best, p.rf) - dbm)) best = c;
    }
    return (uint32_t)best;
}
/* the line's dBm for a code, computed here independently of the driver */
static int line_dbm(int code, int slope, long off)
{
    long v = (long)code * slope + off + 128;
    return (int)(v >= 0 ? v / 256 : -((-v + 255) / 256));
}
uint8_t ble_ll_state_get(void) { return ll_state; }
uint32_t os_cputime_get32(void) { return 1000000; }
uint32_t mg_rd(uint32_t off)
{
    uint32_t v;
    switch (off) {
    case MG_CMD_SPACE: return 1;
    case MG_X_SYS_STATUS: return sys_status;
    case MG_TXR_POP: v = txr_pop; txr_pop = 0; return v;
    case MG_TXR_T: return p.tx_T;
    case MG_RXC_STATUS: return rxc_status;
    case MG_RXC_BUF: return rx_hdr_byte;        /* header, length 0 */
    case MG_RXC_RSSI: return rx_code >= 0 ? (uint32_t)rx_code : code_for(rx_rssi);
    case MG_X_OTR_ID: return MG_OTR_ID_VALUE;
    case MG_X_OTR_RXGAIN: return otr_rxgain;
    default: return 0;
    }
}
void mg_wr(uint32_t off, uint32_t v)
{
    if (off == MG_CMD && (v >> 24) == MG_OP_BLE_SET) last_set = v;
}
int ble_ll_rx_start(uint8_t *rxbuf, uint8_t chan, struct ble_mbuf_hdr *hdr) { return 0; }
int ble_ll_rx_end(uint8_t *rxbuf, struct ble_mbuf_hdr *rxhdr)
{
    /* what the LL does with a good frame in a connection that matters here: it stores the RSSI */
    if (g_ble_ll_conn_cur_sm && (rxhdr->rxinfo.flags & BLE_MBUF_HDR_F_CRC_OK)) {
        g_ble_ll_conn_cur_sm->conn_rssi = rxhdr->rxinfo.rssi;
    }
    return 0;
}
void ble_ll_rx_early_end(uint8_t *rxbuf, struct ble_mbuf_hdr *rxhdr) {}
void ble_ll_wfr_timer_exp(void *arg) {}
int hal_timer_set_cb(int t, struct hal_timer *tmr, hal_timer_cb cb, void *arg) { return 0; }
int hal_timer_start_at(struct hal_timer *tmr, uint32_t tick) { return 0; }
int hal_timer_stop(struct hal_timer *tmr) { return 0; }
uint32_t mg_irq_save(void) { return 0; }
void mg_irq_restore(uint32_t st) { (void)st; }
void mg_panic(const char *what, uint32_t a, uint32_t b) { printf("panic %s\n", what); exit(2); }

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static struct ble_ll_conn_sm sm1, sm2;
static uint8_t sn_of[2];                        /* our SN per connection (toggles when the peer acknowledges) */
static uint8_t *sn(struct ble_ll_conn_sm *sm) { return &sn_of[sm == &sm2]; }

static uint8_t tx_hdr;
static uint8_t pducb(uint8_t *dptr, void *arg, uint8_t *hdr) { *hdr = tx_hdr; return 0; }

/* send a data frame on sm now (to_rx: a reply window follows); returns its attenuation (the BLE_SET word) */
static int tx_frame(struct ble_ll_conn_sm *sm, int to_rx)
{
    g_ble_ll_conn_cur_sm = sm;
    p.slot = 12;
    p.rf = 12;                                  /* RF channel 12: correction 0 in the default table */
    p.tx_at_valid = 1;
    p.tx_at = 0x7FFFFF;                         /* lead() is computed against stamp_now() = 0: far enough ahead */
    tx_hdr = (uint8_t)(1 | *sn(sm) << 3);       /* LLID 1, SN */
    ble_phy_transition_set(to_rx ? BLE_PHY_TRANSITION_TO_RX : BLE_PHY_TRANSITION_NONE, 150);
    last_set = 0;
    if (ble_phy_tx(pducb, NULL) != 0) {
        fails++;
        printf("FAIL ble_phy_tx refused\n");
    }
    return (int)((last_set >> 16) & 0x3F);
}

/* the gateware's result for the armed frame */
static void tx_result(uint8_t st)
{
    txr_pop = 1u << 31 | (uint32_t)st << 16;
    ble_phy_isr_tx_res();
}

/* a frame received in the open window: CRC good or bad, header with the given NESN */
static void rx_frame(int crc_ok, int nesn, int rssi)
{
    rx_hdr_byte = (uint8_t)(1 | nesn << 2);
    rx_rssi = rssi;
    rxc_status = 2u << 8 | (crc_ok ? 1u << 4 : 0) | 3;
    ble_phy_isr_rx_hdr();
    ble_phy_isr_rx_end();
}

/* the attenuation of the next frame on sm, without changing anything the policy sees */
static int att_now(struct ble_ll_conn_sm *sm)
{
    g_ble_ll_conn_cur_sm = sm;
    return txpwr_frame_att();
}

enum { ACK, NACK, BADCRC, WFR, REFUSED };

/* one central connection event on sm: our frame, then what came back; returns the frame's attenuation */
static int event(struct ble_ll_conn_sm *sm, int what, int rssi)
{
    sm->event_cntr++;
    int att = tx_frame(sm, 1);
    if (what == REFUSED) {
        tx_result(MG_ST_BUSY);
        ble_phy_isr_rx_wfr();                   /* the LL's window still times out */
        return att;
    }
    tx_result(MG_ST_DONE);
    switch (what) {
    case ACK: rx_frame(1, *sn(sm) ^ 1, rssi); *sn(sm) ^= 1; break;
    case NACK: rx_frame(1, *sn(sm), rssi); break;
    case BADCRC: rx_frame(0, 0, rssi); break;
    case WFR: ble_phy_isr_rx_wfr(); break;
    }
    return att;
}

static void events(struct ble_ll_conn_sm *sm, int what, int rssi, int n)
{
    for (int k = 0; k < n; k++) {
        event(sm, what, rssi);
    }
}

static void new_conn(struct ble_ll_conn_sm *sm)
{
    memset(sm, 0, sizeof(*sm));
    sm->conn_rssi = BLE_LL_CONN_UNKNOWN_RSSI;
    sm->conn_itvl = 24;                         /* 30 ms */
    sm->conn_itvl_ticks = 30000;
    sm->supervision_tmo = 400;                  /* 4 s: 133 events */
    sn_of[sm == &sm2] = 0;
}

static int r16u(const uint8_t *b) { return b[0] | b[1] << 8; }
static uint32_t r32(const uint8_t *b) { return (uint32_t)(b[0] | b[1] << 8 | b[2] << 16 | (uint32_t)b[3] << 24); }

/* 0xFFF1, 10-byte form: policy, target, peer, floor, RSSI slope x 256, RSSI offset x 256 */
static uint8_t txpwr_cmd10(int policy, int target, int peer, int floor, int slope, long off, uint8_t *out, uint8_t *n)
{
    uint32_t o = (uint32_t)off;
    uint8_t in[10] = {(uint8_t)policy, (uint8_t)target, (uint8_t)peer, (uint8_t)floor, (uint8_t)(slope & 0xFF),
                      (uint8_t)(slope >> 8), (uint8_t)o, (uint8_t)(o >> 8), (uint8_t)(o >> 16), (uint8_t)(o >> 24)};
    return mg_txpwr_vs_cmd(in, 10, out, n);
}

/* 0xFFF1, 5-byte form: policy, target, peer, floor, full-scale dBm */
static uint8_t txpwr_cmd5(int policy, int target, int peer, int floor, int full, uint8_t *out, uint8_t *n)
{
    uint8_t in[5] = {(uint8_t)policy, (uint8_t)target, (uint8_t)peer, (uint8_t)floor, (uint8_t)full};
    return mg_txpwr_vs_cmd(in, 5, out, n);
}

#define STEP MYNEWT_VAL(MG_BLE_TXPWR_MISS_STEP)
#define NFULL MYNEWT_VAL(MG_BLE_TXPWR_MISS_FULL)
#define DECAY MYNEWT_VAL(MG_BLE_TXPWR_MISS_DECAY)
#define RUN MYNEWT_VAL(MG_BLE_TXPWR_MISS_RUN)

int main(void)
{
    uint32_t c0;
    ble_phy_init();
    CHECK(g_mg_txpwr.hw == 1, "hw %d", g_mg_txpwr.hw);
    CHECK(g_mg_txpwr.policy == 1, "policy on by default");
    CHECK(STEP == 6 && NFULL == 3 && DECAY == 4 && RUN == 2, "defaults step %d full %d decay %d run %d", STEP, NFULL,
          DECAY, RUN);
    CHECK(g_mg_txpwr.target_dbm == -70 && g_mg_txpwr.peer_dbm == 0 && g_mg_txpwr.full_dbm == 20 && g_mg_txpwr.max_att == 24,
          "policy defaults target %d peer %d full %d floor %d (want -70 0 20 24)", g_mg_txpwr.target_dbm,
          g_mg_txpwr.peer_dbm, g_mg_txpwr.full_dbm, g_mg_txpwr.max_att);
    new_conn(&sm1);
    new_conn(&sm2);
    /* the sections up to "defaults" below run with full scale taken as 0 dBm and a 30 dB floor (the rule's arithmetic
     * as first written: att = rssi - target - peer), so their numbers read directly */
    {
        uint8_t o[MG_TXPWR_REPLY_LEN], nn;
        CHECK(txpwr_cmd5(1, -70, 0, 30, 0, o, &nn) == 0 && g_mg_txpwr.full_dbm == 0 && g_mg_txpwr.max_att == 30 &&
              (int8_t)o[66] == 0, "5-byte form: full 0, floor 30");
    }

    /* ---- RSSI rule ---- */
    /* nothing heard yet: full power; misses before the first frame heard do not count */
    CHECK(event(&sm1, WFR, -30) == 0, "unknown RSSI -> full");
    CHECK(event(&sm1, WFR, -30) == 0 && g_mg_txpwr.n_miss == 0, "no misses counted before the peer is heard");
    /* fewer than MIN_FRAMES: still full */
    events(&sm1, ACK, -30, MYNEWT_VAL(MG_BLE_TXPWR_MIN_FRAMES) - 1);
    CHECK(att_now(&sm1) == 0, "3 frames -> %d", att_now(&sm1));
    /* a strong peer at -30 dBm: path loss 30 dB, it needs -70 + 30 = -40 dBm -> 40 dB, capped at the 30 dB floor;
     * the policy climbs 1 dB per frame heard */
    events(&sm1, ACK, -30, 1);
    CHECK(att_now(&sm1) == 1, "first step -> %d", att_now(&sm1));
    events(&sm1, ACK, -30, 100);
    CHECK(event(&sm1, ACK, -30) == 30, "strong peer -> %d (want the 30 dB floor)", g_mg_txpwr.last_att);
    CHECK(g_mg_txpwr.last_att == 30 && g_mg_txpwr.conn_att == 30, "readback %d %d", g_mg_txpwr.last_att, g_mg_txpwr.conn_att);
    /* a second connection, weaker peer at -60: needs -10 dBm -> 10 dB; independent of the first */
    events(&sm2, ACK, -60, 100);
    CHECK(att_now(&sm2) == 10, "peer at -60 -> %d", att_now(&sm2));
    CHECK(att_now(&sm1) == 30, "first connection unchanged -> %d", att_now(&sm1));
    /* the second peer fades to -75: more power at once (the average needs a few frames to follow) */
    events(&sm2, ACK, -75, 40);
    CHECK(att_now(&sm2) == 0, "peer at -75 -> %d (needs +5 dBm, more than full scale)", att_now(&sm2));
    /* the LL's level is a ceiling: at -20 dBm, a peer needing only 10 dB still gets 20 */
    ble_phy_tx_power_set(-20);
    events(&sm2, ACK, -60, 100);
    CHECK(att_now(&sm2) == 20, "LL -20 dBm, policy 10 -> %d", att_now(&sm2));
    ble_phy_tx_power_set(0);
    CHECK(att_now(&sm2) == 10, "LL 0 dBm, policy 10 -> %d", att_now(&sm2));
    /* time alone gives nothing back: a quiet link (no events) keeps its level */
    CHECK(att_now(&sm1) == 30, "no time-based fade -> %d", att_now(&sm1));

    /* ---- miss rule ---- */
    /* an isolated missed event (empty reply window): counted, but no power back */
    c0 = g_mg_txpwr.n_miss;
    uint32_t w0 = g_mg_txpwr.n_miss_wfr, k0 = g_mg_txpwr.n_miss_nack, b0 = g_mg_txpwr.n_miss_crc;
    event(&sm1, WFR, -30);
    CHECK(att_now(&sm1) == 30, "1 miss -> %d (isolated: no penalty)", att_now(&sm1));
    CHECK(g_mg_txpwr.n_miss == c0 + 1 && g_mg_txpwr.n_miss_wfr == w0 + 1, "n_miss %u wfr %u",
          (unsigned)(g_mg_txpwr.n_miss - c0), (unsigned)(g_mg_txpwr.n_miss_wfr - w0));
    /* a reply with a bad CRC in the same event (after a retry): not a miss, counted apart */
    tx_frame(&sm1, 1); tx_result(MG_ST_DONE); rx_frame(0, 0, -30);
    CHECK(att_now(&sm1) == 30 && g_mg_txpwr.n_miss == c0 + 1 && g_mg_txpwr.n_miss_crc == b0 + 1, "same event bad CRC -> %d",
          att_now(&sm1));
    /* miss, hit, miss, hit ...: never any penalty, whatever the cause */
    for (int k = 0; k < 20; k++) {
        event(&sm1, ACK, -30);
        event(&sm1, k & 1 ? NACK : WFR, -30);
    }
    CHECK(att_now(&sm1) == 30 && g_mg_txpwr.n_miss == c0 + 21 && g_mg_txpwr.n_miss_nack == k0 + 10 &&
          g_mg_txpwr.n_miss_wfr == w0 + 11, "alternating misses -> %d, n_miss +%u (nack +%u)", att_now(&sm1),
          (unsigned)(g_mg_txpwr.n_miss - c0), (unsigned)(g_mg_txpwr.n_miss_nack - k0));
    CHECK(g_mg_txpwr.n_miss == g_mg_txpwr.n_miss_wfr + g_mg_txpwr.n_miss_nack, "n_miss = wfr + nack");
    /* bad CRC replies alone: never a miss, however many */
    event(&sm1, ACK, -30);
    b0 = g_mg_txpwr.n_miss_crc; c0 = g_mg_txpwr.n_miss;
    events(&sm1, BADCRC, -30, 10);
    CHECK(att_now(&sm1) == 30 && g_mg_txpwr.n_miss == c0 && g_mg_txpwr.n_miss_crc == b0 + 10,
          "10 bad-CRC replies -> %d, misses %u, crc %u", att_now(&sm1), (unsigned)(g_mg_txpwr.n_miss - c0),
          (unsigned)(g_mg_txpwr.n_miss_crc - b0));
    event(&sm1, ACK, -30);
    /* empty windows alone: counted by cause, but no penalty, however many in a row short of the silence guard */
    c0 = g_mg_txpwr.n_miss; w0 = g_mg_txpwr.n_miss_wfr;
    events(&sm1, WFR, -30, MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN) - 1);
    CHECK(att_now(&sm1) == 30 && g_mg_txpwr.n_miss == c0 + MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN) - 1 &&
          g_mg_txpwr.n_miss_wfr == w0 + MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN) - 1,
          "%d empty windows in a row -> %d (no penalty), counted %u", MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN) - 1,
          att_now(&sm1), (unsigned)(g_mg_txpwr.n_miss_wfr - w0));
    event(&sm1, ACK, -30);
    /* MISS_RUN NACKs in a row: STEP dB back; the decay brings it back 1 dB per DECAY clean events */
    events(&sm1, NACK, -30, RUN);
    CHECK(att_now(&sm1) == 30 - STEP, "%d misses in a row -> %d", RUN, att_now(&sm1));
    events(&sm1, ACK, -30, DECAY - 1);
    CHECK(att_now(&sm1) == 30 - STEP, "decay not yet -> %d", att_now(&sm1));
    events(&sm1, ACK, -30, 1);
    CHECK(att_now(&sm1) == 30 - STEP + 1, "decay 1 dB -> %d", att_now(&sm1));
    events(&sm1, ACK, -30, DECAY * STEP);
    CHECK(att_now(&sm1) == 30, "decayed back to the floor -> %d", att_now(&sm1));
    /* an empty window does not make a NACK a run; between two NACKs it neither breaks nor extends the run; nor does a
     * bad-CRC reply */
    event(&sm1, WFR, -30);
    event(&sm1, NACK, -30);
    CHECK(att_now(&sm1) == 30, "WFR + NACK -> %d (one miss: isolated)", att_now(&sm1));
    event(&sm1, WFR, -30);
    event(&sm1, NACK, -30);
    CHECK(att_now(&sm1) == 30 - STEP, "NACK + WFR + NACK -> %d (a run of 2)", att_now(&sm1));
    events(&sm1, ACK, -30, DECAY * STEP);
    CHECK(att_now(&sm1) == 30, "recovered -> %d", att_now(&sm1));
    event(&sm1, NACK, -30);
    event(&sm1, BADCRC, -30);
    CHECK(att_now(&sm1) == 30, "NACK + bad CRC -> %d (one miss)", att_now(&sm1));
    event(&sm1, NACK, -30);
    CHECK(att_now(&sm1) == 30 - STEP, "NACK + bad CRC + NACK -> %d (a run of 2)", att_now(&sm1));
    /* empty windows during the decay neither reset the clean count nor count as clean */
    for (int k = 0; k < DECAY * STEP; k++) {
        event(&sm1, ACK, -30);
        if (k % 3 == 2) event(&sm1, WFR, -30);
    }
    CHECK(att_now(&sm1) == 30, "decay through empty windows -> %d", att_now(&sm1));
    /* N consecutive NACKed events: full power, n_fade counted once; the way back is the penalty's decay, not the RSSI
     * rule's 1 dB per frame */
    c0 = g_mg_txpwr.n_fade;
    events(&sm1, NACK, -30, NFULL - 1);
    CHECK(att_now(&sm1) == 30 - (NFULL - RUN) * STEP, "%d misses -> %d", NFULL - 1, att_now(&sm1));
    CHECK(g_mg_txpwr.n_fade == c0, "no fade yet");
    events(&sm1, NACK, -30, 1);
    CHECK(att_now(&sm1) == 0 && g_mg_txpwr.n_fade == c0 + 1, "%d misses -> %d (full), fades %u", NFULL,
          att_now(&sm1), (unsigned)(g_mg_txpwr.n_fade - c0));
    events(&sm1, NACK, -30, 5);
    CHECK(att_now(&sm1) == 0 && g_mg_txpwr.n_fade == c0 + 1, "still full, one fade");
    CHECK(event(&sm1, ACK, -30) == 0 && att_now(&sm1) == 0, "after the fade, one clean event -> %d", att_now(&sm1));
    events(&sm1, ACK, -30, DECAY - 1);
    CHECK(att_now(&sm1) == 1, "after the fade, DECAY clean events -> %d", att_now(&sm1));
    events(&sm1, ACK, -30, DECAY * 29);
    CHECK(att_now(&sm1) == 30, "back at the floor -> %d", att_now(&sm1));
    /* the penalty never exceeds full power (a weak link at 10 dB: one step leaves 4 dB, the run's end takes the rest) */
    events(&sm2, NACK, -60, RUN);
    CHECK(att_now(&sm2) == 10 - STEP, "weak link, %d misses -> %d", RUN, att_now(&sm2));
    events(&sm2, NACK, -60, 1);
    CHECK(att_now(&sm2) == 0, "penalty capped -> %d", att_now(&sm2));
    events(&sm2, ACK, -60, DECAY);
    CHECK(att_now(&sm2) == 1, "one decay step after the cap -> %d", att_now(&sm2));
    events(&sm2, ACK, -60, DECAY * 20);
    CHECK(att_now(&sm2) == 10, "second connection recovers -> %d", att_now(&sm2));
    CHECK(att_now(&sm1) == 30, "first connection untouched by the second's misses -> %d", att_now(&sm1));

    /* ---- not the link's fault ---- */
    c0 = g_mg_txpwr.n_miss;
    /* the arbiter refused our frame: the empty window after it does not count */
    events(&sm1, REFUSED, -30, 10);
    CHECK(att_now(&sm1) == 30 && g_mg_txpwr.n_miss == c0, "refused frames -> %d, misses %u", att_now(&sm1),
          (unsigned)(g_mg_txpwr.n_miss - c0));
    /* a cancelled frame (ble_phy_disable with the frame armed) */
    sm1.event_cntr++; tx_frame(&sm1, 1); ble_phy_disable(); ble_phy_isr_rx_wfr();
    CHECK(att_now(&sm1) == 30 && g_mg_txpwr.n_miss == c0, "cancelled frame not counted");
    /* a deaf channel (no receiver slot): the software window timeout says nothing about the link */
    sm1.event_cntr++; tx_frame(&sm1, 1); tx_result(MG_ST_DONE); p.slot = -1; p.state = BLE_PHY_STATE_RX;
    deaf_wfr_cb(NULL);
    p.slot = 12;
    p.state = BLE_PHY_STATE_RX;                 /* a stray bad frame later in the event must not count either */
    rx_frame(0, 0, -30);
    CHECK(att_now(&sm1) == 30 && g_mg_txpwr.n_miss == c0, "deaf window not counted");
    /* a frame without a reply window (the LL ends the event after it) and a frame outside a connection */
    sm1.event_cntr++; tx_frame(&sm1, 0); tx_result(MG_ST_DONE); ble_phy_isr_rx_wfr();
    CHECK(g_mg_txpwr.n_miss == c0, "no window, no miss");
    event(&sm1, ACK, -30);                      /* (that frame's ack arrives here) */
    ll_state = BLE_LL_STATE_ADV;
    tx_frame(&sm1, 1); tx_result(MG_ST_DONE); ble_phy_isr_rx_wfr();
    ll_state = BLE_LL_STATE_CONNECTION;
    CHECK(att_now(&sm1) == 30 && g_mg_txpwr.n_miss == c0, "advertising window not counted -> %d", att_now(&sm1));

    /* ---- peripheral latency: the peer may skip that many events ---- */
    sm1.periph_latency = 4;
    events(&sm1, WFR, -30, 4);
    CHECK(att_now(&sm1) == 30 && g_mg_txpwr.n_miss == c0, "latency 4, 4 empty windows -> %d", att_now(&sm1));
    events(&sm1, WFR, -30, 1);
    CHECK(att_now(&sm1) == 30 && g_mg_txpwr.n_miss == c0 + 1, "latency 4, 5th empty window is counted, no penalty -> %d",
          att_now(&sm1));
    /* the silence guard counts from the first event latency does not excuse: 4 + SILENT_RUN in a row trip it */
    events(&sm1, WFR, -30, MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN) - 2);
    CHECK(att_now(&sm1) == 30, "latency 4, %d empty windows -> %d", 4 + MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN) - 1,
          att_now(&sm1));
    events(&sm1, WFR, -30, 1);
    CHECK(att_now(&sm1) == 0, "latency 4, %d empty windows -> %d (silence guard)", 4 + MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN),
          att_now(&sm1));
    events(&sm1, ACK, -30, 30 / MYNEWT_VAL(MG_BLE_TXPWR_SILENT_BACK));
    CHECK(att_now(&sm1) == 30, "recovered fast -> %d", att_now(&sm1));
    /* a NACK is never excused by latency (the peer was listening) */
    events(&sm1, NACK, -30, 2);
    CHECK(att_now(&sm1) == 30 - STEP, "latency does not excuse NACKs -> %d", att_now(&sm1));
    sm1.periph_latency = 0;
    events(&sm1, ACK, -30, DECAY * STEP);
    CHECK(att_now(&sm1) == 30, "recovered -> %d", att_now(&sm1));

    /* ---- supervision timeout: a short one brings full power in fewer events, both rules ---- */
    sm1.supervision_tmo = 10;                   /* 100 ms = 3 events at 30 ms: full power after 1 */
    CHECK(txpwr_nfull(&sm1) == 1 && txpwr_nsilent(&sm1) == 1, "nfull %u nsilent %u", txpwr_nfull(&sm1), txpwr_nsilent(&sm1));
    event(&sm1, WFR, -30);
    CHECK(att_now(&sm1) == 0, "short supervision timeout: 1 empty window -> full (%d)", att_now(&sm1));
    c0 = g_mg_txpwr.n_fade;
    event(&sm1, WFR, -30);
    CHECK(g_mg_txpwr.n_fade == c0, "already at full power: no second fade");
    events(&sm1, ACK, -30, 30 / MYNEWT_VAL(MG_BLE_TXPWR_SILENT_BACK));
    CHECK(att_now(&sm1) == 30, "short timeout, guard recovered -> %d", att_now(&sm1));
    event(&sm1, NACK, -30);
    CHECK(att_now(&sm1) == 0 && g_mg_txpwr.n_fade == c0 + 1, "short supervision timeout: 1 NACK -> full (%d)", att_now(&sm1));
    sm1.supervision_tmo = 32;                   /* 320 ms = 10 events, latency 3: 5 - 3 = 2 */
    sm1.periph_latency = 3;
    CHECK(txpwr_nfull(&sm1) == 2 && txpwr_nsilent(&sm1) == 2, "nfull / nsilent with latency %u %u", txpwr_nfull(&sm1),
          txpwr_nsilent(&sm1));
    sm1.supervision_tmo = 400;
    sm1.periph_latency = 0;
    CHECK(txpwr_nfull(&sm1) == NFULL && txpwr_nsilent(&sm1) == MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN),
          "nfull / nsilent long timeout %u %u", txpwr_nfull(&sm1), txpwr_nsilent(&sm1));
    events(&sm1, ACK, -30, DECAY * 30);
    CHECK(att_now(&sm1) == 30, "recovered after the short-timeout fade -> %d", att_now(&sm1));

    /* ---- peripheral role: our frame ends the event; the central's NESN in the next event answers it ---- */
    new_conn(&sm2);
    for (int k = 0; k < 40; k++) {              /* learn: central frame (acks ours), our reply, no window */
        sm2.event_cntr++;
        g_ble_ll_conn_cur_sm = &sm2;
        ble_phy_rx_set_start_time(0, 0);
        rx_frame(1, *sn(&sm2) ^ 1, -30);
        if (k) *sn(&sm2) ^= 1;                  /* (the first frame acks nothing of ours) */
        tx_frame(&sm2, 0); tx_result(MG_ST_DONE);
    }
    CHECK(att_now(&sm2) == 30, "peripheral learns -> %d", att_now(&sm2));
    c0 = g_mg_txpwr.n_miss;
    /* the central's frame missed, or failed CRC, at the start of an event (not a reply to ours): not counted */
    sm2.event_cntr++;
    ble_phy_rx_set_start_time(0, 0);
    ble_phy_isr_rx_wfr();
    sm2.event_cntr++;
    ble_phy_rx_set_start_time(0, 0);
    rx_frame(0, 0, -30);
    CHECK(att_now(&sm2) == 30 && g_mg_txpwr.n_miss == c0, "peripheral's empty / bad first window not counted");
    sm2.event_cntr++;
    ble_phy_rx_set_start_time(0, 0);
    rx_frame(1, *sn(&sm2), -30);                /* the central asks for our last frame again */
    CHECK(att_now(&sm2) == 30 && g_mg_txpwr.n_miss == c0 + 1, "peripheral NACK (isolated) -> %d", att_now(&sm2));
    tx_frame(&sm2, 0); tx_result(MG_ST_DONE);   /* our retransmission ... */
    sm2.event_cntr++;
    ble_phy_rx_set_start_time(0, 0);
    rx_frame(1, *sn(&sm2), -30);                /* ... asked for again in the next event: a run of 2 */
    CHECK(att_now(&sm2) == 30 - STEP && g_mg_txpwr.n_miss == c0 + 2, "peripheral NACK twice -> %d", att_now(&sm2));

    /* ---- outside a connection event: the LL's level only ---- */
    ll_state = BLE_LL_STATE_ADV;
    CHECK(tx_frame(&sm1, 0) == 0, "advertising -> %d", g_mg_txpwr.last_att);
    ble_phy_tx_power_set(-12);
    CHECK(tx_frame(&sm1, 0) == 12, "advertising at the LL's -12 dBm -> %d", g_mg_txpwr.last_att);
    ll_state = BLE_LL_STATE_SCANNING;
    CHECK(tx_frame(&sm1, 0) == 12, "SCAN_REQ / CONNECT_IND at the LL's -12 dBm -> %d", g_mg_txpwr.last_att);
    ble_phy_tx_power_set(0);
    ll_state = BLE_LL_STATE_CONNECTION;

    /* ---- vendor command ---- */
    uint8_t out[MG_TXPWR_REPLY_LEN], n;
    uint8_t off[1] = {0}, on[1] = {1};
    CHECK(mg_txpwr_vs_cmd(off, 1, out, &n) == 0 && n == MG_TXPWR_REPLY_LEN && out[1] == 0, "policy off");
    CHECK(att_now(&sm1) == 0, "policy off -> %d", att_now(&sm1));
    CHECK(mg_txpwr_vs_cmd(on, 1, out, &n) == 0 && out[1] == 1, "policy on");
    events(&sm1, ACK, -30, 100);
    CHECK(att_now(&sm1) == 30, "policy on again -> %d", att_now(&sm1));
    CHECK(mg_txpwr_vs_cmd(NULL, 0, out, &n) == 0 && n == MG_TXPWR_REPLY_LEN &&
          (uint32_t)(out[8] | out[9] << 8 | out[10] << 16 | out[11] << 24) == g_mg_txpwr.n_fade, "n_fade readback");

    /* ---- 0xFFF1 telemetry (reply bytes 12..25) and the RSSI line (10-byte form) ---- */
    CHECK(n == MG_TXPWR_REPLY_LEN && n == 87, "reply length %d", n);
    CHECK(r16u(out + 12) == 192 && (int32_t)r32(out + 14) == -25449 && g_mg_rssi_slope_q8 == 192 &&
          g_mg_rssi_offset_q8 == -25449, "default line readback %d %d", r16u(out + 12), (int)(int32_t)r32(out + 14));
    CHECK((int8_t)out[18] == -30 && out[19] == 100 && out[20] == 0 && out[21] == 30,
          "conn telemetry rssi %d n %d pen %d rule %d", (int8_t)out[18], out[19], out[20], out[21]);
    CHECK(r32(out + 22) == g_mg_txpwr.n_miss, "n_miss readback %u vs %u", (unsigned)r32(out + 22), (unsigned)g_mg_txpwr.n_miss);
    /* the default line is the host calibration's fit at gain 40 (RF channel 13): spot values */
    CHECK(rssi_dbm(40, 13) == -69 && rssi_dbm(64, 13) == -51 && rssi_dbm(96, 13) == -27 && rssi_dbm(128, 13) == -3,
          "default line: code 40 %d, 64 %d, 96 %d, 128 %d (calibration: -69 -52 -28 -3)", rssi_dbm(40, 13), rssi_dbm(64, 13),
          rssi_dbm(96, 13), rssi_dbm(128, 13));
    CHECK(rssi_dbm(0, 13) == -99 && rssi_dbm(255, 13) == 20 && rssi_dbm(0x10000 | 40, 13) == -69, "line ends clamp, code [15:0]");
    /* per-channel corrections (defaults: the calibration's tilt at gain 40): it gives -60 at code 40 on RF 27 (2456 MHz) */
    CHECK(rssi_dbm(40, 27) == -60 && rssi_dbm(40, 6) == -70 && rssi_dbm(40, -1) == -69 && rssi_dbm(40, 40) == -69,
          "channel corrections: RF 27 %d, RF 6 %d, none %d", rssi_dbm(40, 27), rssi_dbm(40, 6), rssi_dbm(40, -1));
    for (int k = 0; k < 40; k++) {
        CHECK((int8_t)out[26 + k] == g_mg_rssi_chcorr[k], "table readback [%d]", k);
    }
    events(&sm1, ACK, -30, 200);
    mg_txpwr_vs_cmd(NULL, 0, out, &n);
    CHECK(out[19] == 255, "frame count saturates -> %d", out[19]);
    /* two missed events in a row: the penalty, n_miss and the split by cause show it */
    c0 = g_mg_txpwr.n_miss;
    events(&sm1, NACK, -30, 2);
    mg_txpwr_vs_cmd(NULL, 0, out, &n);
    CHECK(out[20] == STEP && out[21] == 30 && r32(out + 22) == c0 + 2 && att_now(&sm1) == 30 - STEP,
          "after 2 misses: pen %d rule %d n_miss %u", out[20], out[21], (unsigned)r32(out + 22));
    CHECK(r32(out + 67) == g_mg_txpwr.n_miss_wfr && r32(out + 71) == g_mg_txpwr.n_miss_nack &&
          r32(out + 75) == g_mg_txpwr.n_miss_crc && r32(out + 22) == r32(out + 67) + r32(out + 71) &&
          r32(out + 79) == g_mg_txpwr.n_conn_tx && r32(out + 83) == g_mg_txpwr.conn_att_sum && (int8_t)out[66] == 0,
          "tail readback: wfr %u nack %u crc %u conn_tx %u att_sum %u full %d", (unsigned)r32(out + 67),
          (unsigned)r32(out + 71), (unsigned)r32(out + 75), (unsigned)r32(out + 79), (unsigned)r32(out + 83),
          (int8_t)out[66]);
    events(&sm1, ACK, -30, 100);
    /* a new line moves the policy as the formula says: frames at one fixed BleRx code, floor 63 so nothing caps */
    CHECK(txpwr_cmd10(1, -70, 0, 63, 192, -25449, out, &n) == 0, "floor 63");
    events(&sm1, ACK, -30, 100);
    CHECK(att_now(&sm1) == 40, "-30 dBm, target -70, peer 0 -> %d (want 40)", att_now(&sm1));
    int code = (int)code_for(-30);
    /* slope 0.75 dB/code, offset 5 dB lower: the same code reads 5 dB weaker */
    CHECK(txpwr_cmd10(1, -70, 0, 63, 192, -25449 - 5 * 256, out, &n) == 0 && g_mg_rssi_offset_q8 == -25449 - 5 * 256 &&
          (int32_t)r32(out + 14) == -25449 - 5 * 256, "offset -5 dB set");
    int want = line_dbm(code, 192, -25449 - 5 * 256);
    CHECK(want == -35 && (int8_t)out[18] == -35 && out[21] == 40, "stored average remapped: %d dBm (want %d), rule %d",
          (int8_t)out[18], want, out[21]);
    CHECK(g_mg_txpwr.policy == 1 && g_mg_txpwr.target_dbm == -70 && g_mg_txpwr.peer_dbm == 0 && g_mg_txpwr.max_att == 63,
          "the 10-byte form sets the other fields too");
    rx_code = code;
    event(&sm1, ACK, 0);
    CHECK(att_now(&sm1) == 35, "same code at -35 dBm -> %d (want 35, at once)", att_now(&sm1));
    /* a steeper line, 1 dB per code, on which this code reads -25 dBm */
    long off2 = (long)(-25 - code) * 256;
    CHECK(txpwr_cmd10(1, -70, 0, 63, 256, off2, out, &n) == 0, "slope 1 dB/code set");
    want = line_dbm(code, 256, off2);
    /* the average is an integer EMA (steps of diff / 8, read as q4 / 16 truncated): it settles within 1 dB of the
     * frames' dBm, and the rule follows the average it holds */
    CHECK(want == -25 && abs((int8_t)out[18] - want) <= 1, "slope change remaps the average: %d (want %d)",
          (int8_t)out[18], want);
    event(&sm1, ACK, 0);
    CHECK(att_now(&sm1) == 36, "climbs 1 dB per frame -> %d", att_now(&sm1));
    events(&sm1, ACK, 0, 100);
    mg_txpwr_vs_cmd(NULL, 0, out, &n);
    CHECK(rssi_dbm((uint32_t)code, p.rf) == want && abs((int8_t)out[18] - want) <= 1 &&
          att_now(&sm1) == txpwr_policy_att((int8_t)out[18]) && abs(att_now(&sm1) - (want + 70)) <= 1 && out[21] == att_now(&sm1) &&
          out[20] == 0, "code %d on the new line: %d dBm, average %d -> att %d (want %d +-1)", code, want, (int8_t)out[18],
          att_now(&sm1), want + 70);
    rx_code = -1;
    /* range and length checks: refused, nothing changes */
    CHECK(txpwr_cmd10(1, -60, 0, 30, 192, -200 * 256 - 1, out, &n) == 0x12 && g_mg_rssi_offset_q8 == off2 &&
          g_mg_txpwr.target_dbm == -70, "offset below -200 dB refused");
    CHECK(txpwr_cmd10(1, -60, 0, 30, 192, 50 * 256 + 1, out, &n) == 0x12 && g_mg_rssi_offset_q8 == off2, "offset above +50 dB refused");
    CHECK(txpwr_cmd10(1, -60, 0, 30, 0, -25449, out, &n) == 0x12 && g_mg_rssi_slope_q8 == 256, "slope 0 refused");
    CHECK(txpwr_cmd10(1, -60, 0, 30, 1024, -25449, out, &n) == 0x12 && g_mg_rssi_slope_q8 == 256, "slope 1024 refused");
    CHECK(txpwr_cmd10(2, -70, 0, 30, 192, -25449, out, &n) == 0x12 && g_mg_rssi_slope_q8 == 256, "10 bytes, policy 2 refused");
    CHECK(txpwr_cmd10(1, -70, 0, 64, 192, -25449, out, &n) == 0x12 && g_mg_rssi_slope_q8 == 256 && g_mg_txpwr.max_att == 63,
          "10 bytes, floor 64 refused");
    {
        uint8_t six[6] = {1, (uint8_t)-70, 0, 30, 0x92, 0xFF}, eleven[11] = {1, (uint8_t)-70, 0, 30, 192, 0, 0x97, 0x9C, 0xFF, 0xFF, 0};
        CHECK(mg_txpwr_vs_cmd(six, 5, out, &n) == 0x12 && mg_txpwr_vs_cmd(six, 6, out, &n) == 0x12 &&
              mg_txpwr_vs_cmd(eleven, 9, out, &n) == 0x12 && mg_txpwr_vs_cmd(eleven, 11, out, &n) == 0x12 &&
              g_mg_rssi_slope_q8 == 256 && g_mg_txpwr.max_att == 63 && n == MG_TXPWR_REPLY_LEN,
              "length 5 with full -110 dBm, lengths 6, 9 and 11 refused");
    }
    CHECK(txpwr_cmd10(1, -70, 0, 30, 1, -200 * 256, out, &n) == 0 && g_mg_rssi_offset_q8 == -200 * 256, "edges accepted (low)");
    CHECK(txpwr_cmd10(1, -70, 0, 30, 1023, 50 * 256, out, &n) == 0 && g_mg_rssi_slope_q8 == 1023, "edges accepted (high)");
    CHECK(txpwr_cmd10(1, -70, 0, 30, 192, -25449, out, &n) == 0 && g_mg_rssi_offset_q8 == -25449 && g_mg_txpwr.max_att == 30,
          "back to the default line, floor 30");
    /* the 4-byte form leaves the line alone */
    {
        uint8_t four[4] = {1, (uint8_t)-70, 0, 30};
        g_mg_rssi_offset_q8 = -90 * 256;
        CHECK(mg_txpwr_vs_cmd(four, 4, out, &n) == 0 && g_mg_rssi_offset_q8 == -90 * 256 && g_mg_rssi_slope_q8 == 192,
              "4-byte form keeps the line");
        g_mg_rssi_offset_q8 = -25449;
    }
    /* the table form: 0x80 + 40 int8 corrections; refused out of range; changes nothing else */
    {
        uint8_t t[41], keep[40];
        memcpy(keep, g_mg_rssi_chcorr, 40);
        t[0] = 0x80;
        for (int k = 0; k < 40; k++) t[1 + k] = (uint8_t)(int8_t)(k - 20);
        t[1 + 12] = (uint8_t)(int8_t)-3;
        CHECK(mg_txpwr_vs_cmd(t, 41, out, &n) == 0 && n == MG_TXPWR_REPLY_LEN && (int8_t)out[26] == -20 && (int8_t)out[26 + 39] == 19 &&
              (int8_t)out[26 + 12] == -3 && g_mg_txpwr.policy == 1 && g_mg_rssi_slope_q8 == 192 && g_mg_txpwr.max_att == 30,
              "table set, read back, nothing else changed");
        CHECK(rssi_dbm(40, 12) == -72 && rssi_dbm(40, 39) == -50, "table applied: RF 12 %d, RF 39 %d", rssi_dbm(40, 12),
              rssi_dbm(40, 39));
        /* frames on RF 12 at a code that now reads -30 dBm: the average and the rule follow */
        int c12 = (int)code_for(-30);
        rx_code = c12;
        events(&sm1, ACK, 0, 100);
        CHECK(rssi_dbm((uint32_t)c12, 12) == -30 && att_now(&sm1) == 30,
              "RF 12 frames: %d dBm -> att %d", rssi_dbm((uint32_t)c12, 12), att_now(&sm1));
        rx_code = -1;
        t[1 + 5] = 33;
        CHECK(mg_txpwr_vs_cmd(t, 41, out, &n) == 0x12 && g_mg_rssi_chcorr[5] == -15, "correction +33 refused, table kept");
        t[1 + 5] = (uint8_t)(int8_t)-33;
        CHECK(mg_txpwr_vs_cmd(t, 41, out, &n) == 0x12 && g_mg_rssi_chcorr[5] == -15, "correction -33 refused");
        t[0] = 0x81;
        CHECK(mg_txpwr_vs_cmd(t, 41, out, &n) == 0x12, "41 bytes without the 0x80 marker refused");
        t[0] = 0x80;
        CHECK(mg_txpwr_vs_cmd(t, 40, out, &n) == 0x12, "40 bytes refused");
        memcpy(t + 1, keep, 40);
        CHECK(mg_txpwr_vs_cmd(t, 41, out, &n) == 0 && memcmp(g_mg_rssi_chcorr, keep, 40) == 0, "default table back");
    }
    /* policy off clears the per-connection state: no connection in the reply */
    CHECK(mg_txpwr_vs_cmd(off, 1, out, &n) == 0 && out[18] == 0x7F && out[19] == 0 && out[20] == 0 && out[21] == 0,
          "policy off: sentinel %02x %d %d %d", out[18], out[19], out[20], out[21]);
    /* the RSSI average keeps running with the policy off (only the attenuation is not applied) */
    events(&sm1, ACK, -40, 50);
    mg_txpwr_vs_cmd(NULL, 0, out, &n);
    CHECK(out[1] == 0 && (int8_t)out[18] == -40 && out[19] == 50 && att_now(&sm1) == 0,
          "policy off: average %d n %d, att %d", (int8_t)out[18], out[19], att_now(&sm1));
    CHECK(mg_txpwr_vs_cmd(on, 1, out, &n) == 0 && out[1] == 1, "policy on (telemetry)");
    events(&sm1, ACK, -30, 100);
    /* telemetry follows the connection of the last frame sent or heard */
    events(&sm2, ACK, -60, 20);
    mg_txpwr_vs_cmd(NULL, 0, out, &n);
    CHECK((int8_t)out[18] == -60 && out[21] == 10, "sm2 telemetry %d dBm rule %d", (int8_t)out[18], out[21]);
    att_now(&sm1);
    mg_txpwr_vs_cmd(NULL, 0, out, &n);
    CHECK((int8_t)out[18] == -30 && out[21] == 30, "sm1 telemetry %d dBm rule %d", (int8_t)out[18], out[21]);
    /* a new connection on the same object (the LL resets conn_rssi): starts again from full power */
    sm1.conn_rssi = BLE_LL_CONN_UNKNOWN_RSSI;
    CHECK(att_now(&sm1) == 0, "new connection -> %d", att_now(&sm1));
    /* ---- the defaults: full 20 dBm, target -70, peer 0, floor 24; T1-T5 ---- */
    {
        /* the 5-byte form sets full scale; refused out of range; the 4- and 10-byte forms leave it */
        CHECK(txpwr_cmd5(1, -70, 0, 24, 41, out, &n) == 0x12 && txpwr_cmd5(1, -70, 0, 24, -41, out, &n) == 0x12 &&
              g_mg_txpwr.full_dbm == 0 && g_mg_txpwr.max_att == 30, "full +-41 refused, nothing changed");
        CHECK(txpwr_cmd5(2, -70, 0, 24, 20, out, &n) == 0x12 && txpwr_cmd5(1, -70, 0, 64, 20, out, &n) == 0x12 &&
              g_mg_txpwr.full_dbm == 0, "5 bytes: policy 2 / floor 64 refused");
        CHECK(txpwr_cmd5(1, MYNEWT_VAL(MG_BLE_TXPWR_TARGET_DBM), MYNEWT_VAL(MG_BLE_TXPWR_PEER_DBM),
                         MYNEWT_VAL(MG_BLE_TXPWR_MAX_ATT), MYNEWT_VAL(MG_BLE_TXPWR_FULL_DBM), out, &n) == 0 &&
              g_mg_txpwr.full_dbm == 20 && (int8_t)out[66] == 20 && out[4] == 24, "back to the syscfg defaults");
        uint8_t four[4] = {1, (uint8_t)-70, 0, 24};
        CHECK(mg_txpwr_vs_cmd(four, 4, out, &n) == 0 && g_mg_txpwr.full_dbm == 20, "4-byte form keeps full");
        CHECK(txpwr_cmd10(1, -70, 0, 24, 192, -25449, out, &n) == 0 && g_mg_txpwr.full_dbm == 20, "10-byte form keeps full");
        /* T5: the rule att = full + rssi - target - peer, clamped to 0..floor */
        CHECK(txpwr_policy_att(-55) == 24, "T5 rssi -55, floor 24 -> %d (35 clamped)", txpwr_policy_att(-55));
        g_mg_txpwr.max_att = 30;
        CHECK(txpwr_policy_att(-55) == 30, "T5 floor 30 -> %d", txpwr_policy_att(-55));
        g_mg_txpwr.max_att = 24;
        CHECK(txpwr_policy_att(-90) == 0 && txpwr_policy_att(-66) == 24 && txpwr_policy_att(-70) == 20 &&
              txpwr_policy_att(-80) == 10, "T5 rssi -90 %d, -66 %d, -70 %d, -80 %d", txpwr_policy_att(-90),
              txpwr_policy_att(-66), txpwr_policy_att(-70), txpwr_policy_att(-80));
        /* the workaround before the full-scale term (peer -20 = 0 dBm less our +19.5) on this firmware counts full scale twice */
        g_mg_txpwr.peer_dbm = -20;
        CHECK(txpwr_policy_att(-90) == 20, "peer -20 with full 20: a -90 dBm peer gets %d dB (double-counted)",
              txpwr_policy_att(-90));
        g_mg_txpwr.peer_dbm = 0;

        /* T1: a nearby peripheral, a peer at -55 dBm losing every 10th event (empty window), 2000 events: no penalty ever,
         * every connection frame after the ramp at the 24 dB floor; the connection counters see every frame */
        new_conn(&sm2);
        events(&sm2, ACK, -55, 40);
        CHECK(att_now(&sm2) == 24, "T1 ramp -> %d", att_now(&sm2));
        uint32_t tx0 = g_mg_txpwr.n_conn_tx, sum0 = g_mg_txpwr.conn_att_sum, m0 = g_mg_txpwr.n_miss, f0 = g_mg_txpwr.n_fade;
        int bad = 0;
        for (int k = 0; k < 2000; k++) {
            if (event(&sm2, k % 10 == 9 ? WFR : ACK, -55) != 24) bad++;
        }
        mg_txpwr_vs_cmd(NULL, 0, out, &n);
        CHECK(bad == 0 && out[20] == 0 && g_mg_txpwr.n_fade == f0 && g_mg_txpwr.n_miss == m0 + 200,
              "T1 frames off the floor %d, pen %d, fades %u, misses %u", bad, out[20], (unsigned)(g_mg_txpwr.n_fade - f0),
              (unsigned)(g_mg_txpwr.n_miss - m0));
        CHECK(g_mg_txpwr.n_conn_tx - tx0 == 2000 && g_mg_txpwr.conn_att_sum - sum0 == 2000 * 24,
              "T1 connection frames %u, attenuation sum %u (want 2000, 48000)", (unsigned)(g_mg_txpwr.n_conn_tx - tx0),
              (unsigned)(g_mg_txpwr.conn_att_sum - sum0));
        /* refused frames and frames outside a connection event are not connection frames */
        tx0 = g_mg_txpwr.n_conn_tx;
        events(&sm2, REFUSED, -55, 3);
        ll_state = BLE_LL_STATE_ADV;
        tx_frame(&sm2, 0); tx_result(MG_ST_DONE);
        ll_state = BLE_LL_STATE_CONNECTION;
        CHECK(g_mg_txpwr.n_conn_tx == tx0, "refused / advertising frames not counted: %u", (unsigned)(g_mg_txpwr.n_conn_tx - tx0));
        events(&sm2, ACK, -55, 2);
        /* T2: two NACKs in a row: 6 dB back after the 2nd, the floor again after 24 clean events */
        events(&sm2, NACK, -55, 1);
        CHECK(att_now(&sm2) == 24, "T2 after the 1st -> %d", att_now(&sm2));
        events(&sm2, NACK, -55, 1);
        CHECK(att_now(&sm2) == 18, "T2 after the 2nd -> %d", att_now(&sm2));
        events(&sm2, ACK, -55, 6 * DECAY - 1);
        CHECK(att_now(&sm2) == 23, "T2 23 clean -> %d", att_now(&sm2));
        events(&sm2, ACK, -55, 1);
        CHECK(att_now(&sm2) == 24, "T2 24 clean -> %d", att_now(&sm2));
        /* T3: three NACKs in a row: the frame after the 3rd at full power, one fade, the floor again after 96 clean
         * events */
        f0 = g_mg_txpwr.n_fade;
        events(&sm2, NACK, -55, 3);
        CHECK(event(&sm2, ACK, -55) == 0 && g_mg_txpwr.n_fade == f0 + 1, "T3 full power after 3, fades %u",
              (unsigned)(g_mg_txpwr.n_fade - f0));
        events(&sm2, ACK, -55, 24 * DECAY - 2);
        CHECK(att_now(&sm2) == 23, "T3 95 clean -> %d", att_now(&sm2));
        events(&sm2, ACK, -55, 1);
        CHECK(att_now(&sm2) == 24, "T3 96 clean -> %d", att_now(&sm2));
        /* T4: a bad-CRC reply, then the retransmission's reply acks: no miss; then a bad-CRC reply whose follow-up
         * NACKs: one miss, by NACK */
        m0 = g_mg_txpwr.n_miss;
        uint32_t nk0 = g_mg_txpwr.n_miss_nack, cr0 = g_mg_txpwr.n_miss_crc;
        event(&sm2, BADCRC, -55);
        event(&sm2, ACK, -55);
        CHECK(g_mg_txpwr.n_miss == m0 && g_mg_txpwr.n_miss_crc == cr0 + 1, "T4 bad CRC then ack: misses %u",
              (unsigned)(g_mg_txpwr.n_miss - m0));
        event(&sm2, BADCRC, -55);
        event(&sm2, NACK, -55);
        CHECK(g_mg_txpwr.n_miss == m0 + 1 && g_mg_txpwr.n_miss_nack == nk0 + 1 && g_mg_txpwr.n_miss_crc == cr0 + 2 &&
              att_now(&sm2) == 24, "T4 bad CRC then NACK: misses %u nack %u, att %d", (unsigned)(g_mg_txpwr.n_miss - m0),
              (unsigned)(g_mg_txpwr.n_miss_nack - nk0), att_now(&sm2));
        /* the bad-CRC reply kept our frame's SN pending: the NESN of the next good frame (no new frame of ours in
         * between, as a peripheral sees it) still decides */
        sm2.event_cntr++;
        tx_frame(&sm2, 1); tx_result(MG_ST_DONE); rx_frame(0, 0, -55);
        CHECK(tpc_of(&sm2, 0)->sn_pend == (SN_PEND | *sn(&sm2)), "T4 sn still pending after the bad CRC");
        sm2.event_cntr++;
        g_ble_ll_conn_cur_sm = &sm2;
        p.state = BLE_PHY_STATE_RX;
        rx_frame(1, *sn(&sm2) ^ 1, -55); *sn(&sm2) ^= 1;
        CHECK(g_mg_txpwr.n_miss == m0 + 1 && tpc_of(&sm2, 0)->sn_pend == 0, "T4 the next good frame's NESN acked it");
        /* T7: a test peripheral as measured on air: a peer at -55 dBm whose replies our receiver loses at random, 22 % empty
         * windows and 11 % bad-CRC replies, the peer never NACKing; the real connection parameters (30 ms, 720 ms
         * supervision timeout: the guard at 8 of 12). The floor holds: the mean attenuation of the connection frames
         * (the on-air metric, conn_att_sum / conn_tx) stays at 24 dB within the guard's rare trips (0.22^8 per event),
         * each of which is given back within a few answered events. The old rule (empty windows as misses, 2 in a row a
         * step, 3 full power) pinned this link near full power: 2.4-2.9 dB mean on air. */
        new_conn(&sm2);
        sm2.supervision_tmo = 72;
        CHECK(txpwr_nsilent(&sm2) == MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN) && txpwr_nfull(&sm2) == NFULL,
              "T7 720 ms / 30 ms: nsilent %u nfull %u", txpwr_nsilent(&sm2), txpwr_nfull(&sm2));
        events(&sm2, ACK, -55, 40);
        CHECK(att_now(&sm2) == 24, "T7 ramp -> %d", att_now(&sm2));
        {
            uint32_t rng = 0x2026122u, nw = 0, nb = 0, below = 0, worst_gap = 0, gap = 0;
            uint32_t t0 = g_mg_txpwr.n_conn_tx, s0 = g_mg_txpwr.conn_att_sum, fd0 = g_mg_txpwr.n_fade;
            uint32_t nk = g_mg_txpwr.n_miss_nack, wf = g_mg_txpwr.n_miss_wfr;
            const int N7 = 1000000;
            for (int k = 0; k < N7; k++) {
                rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;             /* xorshift32 */
                unsigned r = rng % 100;
                int what = r < 22 ? WFR : r < 33 ? BADCRC : ACK;
                nw += what == WFR; nb += what == BADCRC;
                int a = event(&sm2, what, -55);
                if (a != 24) {
                    below++;
                    if (++gap > worst_gap) worst_gap = gap;
                } else {
                    gap = 0;
                }
            }
            uint32_t ntx = g_mg_txpwr.n_conn_tx - t0, sum = g_mg_txpwr.conn_att_sum - s0, trips = g_mg_txpwr.n_fade - fd0;
            double mean = (double)sum / ntx;
            printf("T7: %d events, %.1f %% empty, %.1f %% bad CRC: mean %.3f dB, %u guard trips, %u frames below the "
                   "floor (longest stretch %u)\n", N7, 100.0 * nw / N7, 100.0 * nb / N7, mean, (unsigned)trips,
                   (unsigned)below, (unsigned)worst_gap);
            CHECK(ntx == (uint32_t)N7 && mean > 23.98, "T7 mean attenuation %.3f dB over %u frames (want 24)", mean,
                  (unsigned)ntx);
            CHECK(g_mg_txpwr.n_miss_nack == nk && g_mg_txpwr.n_miss_wfr - wf == nw && tpc_of(&sm2, 0)->pen == 0,
                  "T7 no NACK penalty: nack +%u, wfr +%u (want %u), pen %d", (unsigned)(g_mg_txpwr.n_miss_nack - nk),
                  (unsigned)(g_mg_txpwr.n_miss_wfr - wf), (unsigned)nw, tpc_of(&sm2, 0)->pen);
            CHECK(trips >= 1 && trips <= 20, "T7 the guard tripped %u times (0.22^8 x 1e6 ~ 5)", (unsigned)trips);
            CHECK(below <= trips * 40 && worst_gap <= 40, "T7 fast recovery: %u frames below the floor for %u trips, "
                  "longest %u", (unsigned)below, (unsigned)trips, (unsigned)worst_gap);
        }
        /* T8: a real fade seen by the peer (NACKs), over the same background of empty windows: three NACKed events
         * in a row (empty windows between them neither break nor extend the run) restore full power; the way back is
         * the miss penalty's decay, 1 dB per DECAY answered events, which the empty windows do not stall */
        events(&sm2, ACK, -55, 200);
        CHECK(att_now(&sm2) == 24, "T8 start -> %d", att_now(&sm2));
        {
            uint32_t fd0 = g_mg_txpwr.n_fade;
            event(&sm2, NACK, -55);
            event(&sm2, WFR, -55);
            event(&sm2, NACK, -55);
            CHECK(att_now(&sm2) == 24 - STEP, "T8 NACK WFR NACK -> %d", att_now(&sm2));
            event(&sm2, WFR, -55);
            event(&sm2, NACK, -55);
            CHECK(event(&sm2, ACK, -55) == 0 && g_mg_txpwr.n_fade == fd0 + 1, "T8 third NACK -> full, fades %u",
                  (unsigned)(g_mg_txpwr.n_fade - fd0));
            uint32_t rng = 0x5eed, hits = 1;
            while (hits < 24 * DECAY) {
                rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
                int what = rng % 100 < 22 ? WFR : ACK;
                event(&sm2, what, -55);
                hits += what == ACK;
            }
            CHECK(att_now(&sm2) == 24, "T8 back at the floor after %u answered events among empty windows -> %d",
                  (unsigned)hits, att_now(&sm2));
        }
        /* T9: the supervision guard: the peer goes silent (a deep fade: it cannot synchronise, so nothing comes back
         * and nothing is NACKed). Full power from the frame after the 8th empty window, inside half the 720 ms
         * timeout (12 events); then fast recovery once the peer answers again */
        {
            uint32_t fd0 = g_mg_txpwr.n_fade;
            int a = 0;
            for (int k = 0; k < MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN); k++) a |= event(&sm2, WFR, -55) != 24;
            CHECK(a == 0 && att_now(&sm2) == 0 && g_mg_txpwr.n_fade == fd0 + 1,
                  "T9 silent: 8 frames at the floor, then %d (full), fades %u", att_now(&sm2),
                  (unsigned)(g_mg_txpwr.n_fade - fd0));
            events(&sm2, WFR, -55, 20);
            CHECK(att_now(&sm2) == 0 && g_mg_txpwr.n_fade == fd0 + 1, "T9 still silent: full, one fade");
            events(&sm2, BADCRC, -55, 3);           /* the peer heard us again (bad CRC replies): it ends the run */
            CHECK(att_now(&sm2) == 0, "T9 bad-CRC replies give nothing back -> %d", att_now(&sm2));
            event(&sm2, ACK, -55);
            CHECK(att_now(&sm2) == MYNEWT_VAL(MG_BLE_TXPWR_SILENT_BACK), "T9 first answer -> %d", att_now(&sm2));
            events(&sm2, ACK, -55, 24 / MYNEWT_VAL(MG_BLE_TXPWR_SILENT_BACK) - 1);
            CHECK(att_now(&sm2) == 24, "T9 back at the floor after %d answers -> %d",
                  24 / MYNEWT_VAL(MG_BLE_TXPWR_SILENT_BACK), att_now(&sm2));
            /* the run counts whole events: a bad-CRC reply restarts it */
            events(&sm2, WFR, -55, MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN) - 1);
            event(&sm2, BADCRC, -55);
            events(&sm2, WFR, -55, MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN) - 1);
            CHECK(att_now(&sm2) == 24, "T9 7 + bad CRC + 7 empty windows -> %d", att_now(&sm2));
            event(&sm2, ACK, -55);
            /* peripheral latency 2 at 720 ms: 2 + 8 = 10 empty windows trip it, still within 12 events */
            sm2.periph_latency = 2;
            CHECK(txpwr_nsilent(&sm2) == MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN), "T9 nsilent with latency 2: %u",
                  txpwr_nsilent(&sm2));
            events(&sm2, WFR, -55, 2 + MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN) - 1);
            CHECK(att_now(&sm2) == 24, "T9 latency 2, 9 empty -> %d", att_now(&sm2));
            event(&sm2, WFR, -55);
            CHECK(att_now(&sm2) == 0, "T9 latency 2, 10 empty -> %d (full)", att_now(&sm2));
            events(&sm2, ACK, -55, 8);
            /* a 200 ms timeout (6 events): the guard comes after 3 */
            sm2.periph_latency = 0;
            sm2.supervision_tmo = 20;
            CHECK(txpwr_nsilent(&sm2) == 3, "T9 200 ms timeout: nsilent %u", txpwr_nsilent(&sm2));
            events(&sm2, WFR, -55, 3);
            CHECK(att_now(&sm2) == 0, "T9 200 ms timeout, 3 empty -> %d (full)", att_now(&sm2));
            events(&sm2, ACK, -55, 8);
            sm2.supervision_tmo = 72;
        }
        /* a peer weaker than -66 dBm gets less than the floor and is heard at the target */
        new_conn(&sm1);
        events(&sm1, ACK, -75, 40);
        CHECK(att_now(&sm1) == 15, "peer at -75 -> %d (want 15)", att_now(&sm1));
    }
    /* rounding: 1 dB steps to -63 dBm */
    CHECK(ble_phy_tx_power_round(5) == 0 && ble_phy_tx_power_round(-7) == -7 && ble_phy_tx_power_round(-80) == -63,
          "round");
    /* an image without the scale: only 0 dBm, the policy cannot be turned on, frames at full scale */
    sys_status = 0;
    ble_phy_init();
    CHECK(ble_phy_tx_power_round(-10) == 0, "round without scale");
    CHECK(ble_phy_tx_power_set(-10) != 0 && ble_phy_tx_power_get() == 0, "set without scale");
    CHECK(mg_txpwr_vs_cmd(on, 1, out, &n) == 0x11 && out[0] == 0 && out[1] == 0, "policy refused without scale");
    new_conn(&sm2);
    events(&sm2, ACK, -30, 100);
    CHECK(event(&sm2, ACK, -30) == 0, "no scale -> %d", g_mg_txpwr.last_att);
    /* ---- T10: the RSSI line follows the receive gain (sdrsoc/rxcal.h): the line holds at ref_gain 40 ---- */
    {
        uint8_t blk[MG_RXCAL_SET_LEN], r[MG_RXCAL_REPLY_LEN], rn;
        int base = rssi_dbm(64, 13);
        CHECK(base == -51, "register not valid: no motion -> %d", base);
        otr_rxgain = MG_OTR_RXGAIN_VALID | 45;
        CHECK(rssi_dbm(64, 13) == base - 5 && mg_rxcal_delta_q8() == -5 * 256, "gain 45: 5 dB weaker -> %d",
              rssi_dbm(64, 13));
        otr_rxgain = MG_OTR_RXGAIN_VALID | 35;
        CHECK(rssi_dbm(64, 13) == base + 5, "gain 35: 5 dB stronger -> %d", rssi_dbm(64, 13));
        otr_rxgain = MG_OTR_RXGAIN_VALID | 127;
        CHECK(rssi_dbm(64, 13) == base - 37, "gain 127: the motion clamps at -37 dB -> %d", rssi_dbm(64, 13));
        /* the host re-fitted the line at gain 45 and says so (ref_gain 45): no motion at 45, -1 dB per step from there */
        mg_rxcal_vs_cmd(NULL, 0, r, &rn);
        memcpy(blk, r + 1, sizeof(blk));
        blk[1] = 45;
        otr_rxgain = MG_OTR_RXGAIN_VALID | 45;
        CHECK(mg_rxcal_vs_cmd(blk, sizeof(blk), r, &rn) == 0 && rn == MG_RXCAL_REPLY_LEN && r[24] == (0x80 | 45) &&
              r[25] == 45 && r[26] == 0 && r[27] == 0, "0xFFF4 ref 45: hw %02x live %d", r[24], r[25]);
        CHECK(rssi_dbm(64, 13) == base, "gain 45 at ref 45 -> %d", rssi_dbm(64, 13));
        otr_rxgain = MG_OTR_RXGAIN_VALID | 47;
        CHECK(rssi_dbm(64, 13) == base - 2, "gain 47 at ref 45 -> %d", rssi_dbm(64, 13));
        blk[0] = 0;                             /* FOLLOW_HW off: the register is ignored */
        CHECK(mg_rxcal_vs_cmd(blk, sizeof(blk), r, &rn) == 0 && r[25] == 0xFF && rssi_dbm(64, 13) == base,
              "follow off -> live %d, %d dBm", r[25], rssi_dbm(64, 13));
        uint8_t dflt = MG_RXCAL_DEFAULTS;
        otr_rxgain = 0;
        CHECK(mg_rxcal_vs_cmd(&dflt, 1, r, &rn) == 0 && r[2] == 40 && rssi_dbm(64, 13) == base, "defaults again");
    }
    if (fails) {
        printf("txpwr_test: %d of %d checks failed\n", fails, checks);
        return 1;
    }
    printf("txpwr_test: %d checks passed\n", checks);
    return 0;
}
