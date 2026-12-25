/* SPDX-License-Identifier: MIT */
/* NimBLE PHY HAL (controller/ble_phy.h) for the SDR soft core's gateware. Design and the mapping table:
 * porting/examples/sdrsoc/README.md (PHY mapping). Summary:
 *
 * - The receivers never turn off: every BLE RF channel 0..28 (2402..2458 MHz) has a BleRx running all the time.
 *   "Set channel" selects which slot's frames the capture block (MG_RXC_*) hands to the CPU, and which slot BleTx
 *   transmits on. RF 29..39 (data channels 27..36, advertising 39) are outside the window: deaf and mute.
 * - Times: NimBLE's cputime is the SoC's 1 MHz counter, which counts every 60th radio sample strobe, so a cputime
 *   converts exactly into the gateware's 24-bit `now` stamp. TX at a cputime = BLE_AT at the stamp less the transmit
 *   latency. TX T_IFS after a received frame = BLE_AT at that frame's EOF stamp + D (the same arithmetic as
 *   BLE_IFS, armed late instead of early, because the PDU is only known after the frame's header).
 * - Receive windows (ble_phy_rx_set_start_time + ble_phy_wfr_enable, or the TO_RX transition after a TX) become
 *   the capture block's OPEN/CLOSE stamps on SOF; no SOF by CLOSE raises RX_WFR.
 * - AES-CCM is done here: encrypt in ble_phy_tx before pushing, decrypt + MIC check at RX_END before ble_ll_rx_end.
 *   On an AesCcm image (IO page 7 CAPS reads "CCM1") the whole PDU goes through the gateware engine
 *   (mg_ccm_pdu in ccm_hw.c: ~26 us per 251-byte direction); else CCM in C on the AES block (ccm_hw.c, ~84 us),
 *   or in software with AES=sw (ble_ccm.c). Without the engine the data length is capped so that a long encrypted
 *   frame can still be answered with a long one at T_IFS (ble_phy_max_data_pdu_pyld), a resent PDU reuses its
 *   ciphertext (ccm_cache) and a new PDU whose encryption would come too late waits while an empty PDU goes out
 *   (ble_phy_enc_tx_fits, BLE_PHY_ENC_TX_FIT); README.md "Encryption".
 * - Transmit power: a per-frame digital attenuation, BLE_SET [21:16] in dB, applied by the gateware to BleTx's samples
 *   (gateware FLAG_BLETXPWR; MG_X_SYS_STATUS [0] says the image has it). Full scale at the AD9361's TX gain
 *   is NimBLE's 0 dBm for the LL's level (ble_phy_tx_power_set, the ceiling); the per-connection policy knows what
 *   full scale really radiates (full_dbm, referred to our RX scale) and in a
 *   connection event attenuates further from the peer's RSSI, giving power back when the peer NACKs our frames in
 *   a row or nothing comes back for long (txpwr_* below, README.md "Transmit power"). An image without the scale
 *   offers 0 dBm only, so nothing reports a level the radio does not produce.
 */
#include <assert.h>
#include <string.h>
#include "syscfg/syscfg.h"
#include "os/os.h"
#include "os/os_cputime.h"
#include "nimble/ble.h"
#include "controller/ble_phy.h"
#include "controller/ble_ll.h"
#include "controller/ble_ll_conn.h"
#include "ble/mg_txpwr.h"
#include "ble/mg_rpa.h"
#include "ble/mg_phystat.h"
#include "sdrsoc/arch.h"
#include "sdrsoc/rxcal.h"
#include "ble_ccm.h"

/* stamp offsets: command T -> first preamble sample on air; first sample on air -> SOF stamp. The board measured
 * only their sum (2760 = 7 + 2666 + 87, the gateware's RADIO_EXTRA); how MG_RADIO_EXTRA splits between the two cannot
 * matter, because every TX-to-RX or RX-to-TX interval the LL asks for uses one of each. */
#define TXA (MG_TX_LATENCY + MG_RADIO_EXTRA / 2)
#define RXA (MG_RX_SOF_LATENCY + (MG_RADIO_EXTRA - MG_RADIO_EXTRA / 2))
#define US 60                                   /* stamps per microsecond */
#define GRID 15                                 /* BleRx decides on a 4 MS/s grid: +-15 stamps of SOF jitter */
#define STAMP_MASK 0xFFFFFFu
#define AA_ADV 0x8E89BED6u
#define CRC_ADV 0x555555u

struct mg_phy_stats {
    uint32_t tx_good, tx_late, tx_fail, tx_bytes, rx_hdr, rx_end, rx_crc_err, rx_mic_err, rx_aborts, wfr, deaf;
    uint32_t tx_att_frames;         /* frames sent with an attenuation > 0 */
    uint32_t txpwr_no_hw;           /* power requests below 0 dBm refused: the image has no TX scale */
} g_mg_phy_stats;

/* ---- transmit power ----------------------------------------------------------------------------------------- */
#define ATT_MAX 63                  /* BLE_SET [21:16] */
extern struct ble_ll_conn_sm *g_ble_ll_conn_cur_sm;     /* ble_ll_conn.c (ble_ll_conn_priv.h is not public) */

struct mg_txpwr g_mg_txpwr = {
    .policy = MYNEWT_VAL(MG_BLE_TXPWR_POLICY),
    .target_dbm = MYNEWT_VAL(MG_BLE_TXPWR_TARGET_DBM),
    .peer_dbm = MYNEWT_VAL(MG_BLE_TXPWR_PEER_DBM),
    .full_dbm = MYNEWT_VAL(MG_BLE_TXPWR_FULL_DBM),
    .max_att = MYNEWT_VAL(MG_BLE_TXPWR_MAX_ATT),
};

/* per connection. Two rules set the attenuation of its frames:
 * - RSSI rule: the peer's RSSI, smoothed, gives the attenuation at which it hears us at target_dbm (att: rises 1 dB
 *   per frame heard, falls at once).
 * - miss rule: a penalty subtracted from that, counted in connection events, never in time. A missed event is a frame
 *   of ours the peer's NESN asks for again (NACK): evidence that the PEER lost us, the only kind more power can fix.
 *   MISS_RUN consecutive missed events add MISS_STEP dB, each further one too; MISS_FULL in a row (fewer if the
 *   supervision timeout is short) send the connection back to full power (the penalty becomes the whole attenuation);
 *   the penalty falls 1 dB per MISS_DECAY clean events. A single miss between hits gives nothing back.
 * - silence guard: an empty reply window (WFR) is no evidence about the peer on its own. Against a test peripheral 23 % of
 *   windows read empty at every attenuation from 0 to 30 dB, while the peer NACKed 6 frames in 27,000: our receiver
 *   misses replies. But a peer that cannot synchronise on us at all sends
 *   nothing, so a deep fade is all WFR. Hence: SILENT_RUN consecutive events in which nothing came back (beyond the
 *   events peripheral latency excuses; fewer if the supervision timeout is short) send the connection to full power
 *   through a separate guard penalty, which falls SILENT_BACK dB per answered event, so a trip caused by our own
 *   receiver costs a few events, not the miss penalty's slow decay. Empty windows touch neither the miss run nor the
 *   clean count.
 *   Not misses at all: deaf channels, refused or cancelled frames, and a reply that fails CRC (the peer synchronised
 *   on our access address and answered at T_IFS, so it heard us; whether it got the payload is its next NESN's to
 *   say; it also ends a silent run). A peripheral's empty anchor window (the central's frame not heard) is our
 *   receiver's loss and does not count either; the central's NESN covers whether it got our last frame. */
#define EV_SEEN 1u
#define EV_HIT 2u
#define EV_MISS 4u
#define EV_WFR 8u
#define EV_CRC 16u
#define SN_PEND 2u                  /* sn_pend: bit 1 = an ack is outstanding for a frame of ours, bit 0 = its SN */
static struct txpwr_conn {
    const struct ble_ll_conn_sm *sm;
    int16_t rssi_q4;                /* RSSI x 16, exponential average (1/8 per frame) */
    uint8_t n;                      /* frames averaged (saturates) */
    uint8_t att;                    /* RSSI rule, dB */
    uint8_t pen;                    /* miss rule's penalty (NACK runs), dB */
    uint8_t gpen;                   /* silence guard's penalty, dB; frames go out at att - max(pen, gpen), >= 0 */
    uint8_t miss_run;               /* consecutive missed (NACKed) events; empty windows leave it alone (saturates) */
    uint8_t wfr_run;                /* consecutive events whose reply window stayed empty, nothing heard (saturates) */
    uint8_t clean;                  /* clean events since the miss penalty last fell */
    uint16_t ev;                    /* connection event the ev_flags are for */
    uint8_t ev_flags;               /* EV_* */
    uint8_t sn_pend;                /* SN_PEND | SN of the last frame of ours that went out, until the peer answers */
} tpc[MYNEWT_VAL(BLE_MAX_CONNECTIONS)];
static struct txpwr_conn *tpc_last;     /* the connection the last frame went to or came from (0xFFF1 telemetry) */

/* the connection frame in flight (ble_phy_tx -> ble_phy_isr_tx_res -> its reply window) */
static struct {
    struct ble_ll_conn_sm *sm;      /* its connection; NULL for a frame outside a connection event */
    uint8_t sn;                     /* its SN */
    uint8_t att;                    /* its attenuation, dB */
    uint8_t await;                  /* it went out and the reply window after it is open */
} txo;
static struct {
    uint8_t state;                  /* BLE_PHY_STATE_* */
    uint8_t chan;                   /* BLE channel index 0..39 */
    int8_t rf;                      /* RF channel 0..39 */
    int8_t slot;                    /* receiver slot = rf if rf < MG_BLE_RF_SLOTS, else -1 */
    uint32_t aa, crcinit;
    uint8_t trans;                  /* BLE_PHY_TRANSITION_* for the end of the current frame */
    uint16_t trans_us;
    ble_phy_tx_end_func txend_cb;
    void *txend_arg;
    /* TX */
    uint8_t tx_at_valid;            /* ble_phy_tx_set_start_time gave a time */
    uint32_t tx_at;                 /* command stamp T */
    uint8_t tx_armed;
    uint32_t tx_T;                  /* stamp of the armed frame */
    uint16_t tx_air_us;             /* its length on air */
    /* RX */
    uint8_t rx_started;
    uint8_t rx_eof_valid;
    uint32_t rx_eof;                /* EOF stamp of the last frame (for TO_TX) */
    uint32_t rx_open_air;           /* air stamp the current window opened for */
    uint8_t rx_maxlen;
    struct ble_mbuf_hdr rxhdr;
    /* encryption */
    uint8_t enc;
    uint8_t hdr_mask;
    uint8_t iv[8];
    uint64_t ctr;
    uint8_t dir;
    struct aes128 aes;
    uint8_t ccm_eng;                /* IO page 7 has AesCcm's whole-PDU engine (mg_ccm_engine, probed at init) */
    /* per-slot access address state written to the gateware (0x12), to skip redundant writes */
    uint32_t slot_aa[MG_BLE_RF_SLOTS], slot_crc[MG_BLE_RF_SLOTS];
    uint8_t slot_own[MG_BLE_RF_SLOTS];
    struct hal_timer deaf_wfr;      /* window on a channel without a receiver: time out in software */
    /* the peripheral's anchor window in flight (mg_role_stats) */
    uint8_t win;                    /* 0 none, 1 anchor window, 2 transmit window */
    uint32_t win_sof;               /* SOF stamp of the expected anchor */
} p;
struct mg_role_stats g_mg_role_stats;

/* the connection the LL is running an event of, if it is in a connection event of that role */
static struct ble_ll_conn_sm *conn_in_event(uint8_t role)
{
    struct ble_ll_conn_sm *sm = g_ble_ll_conn_cur_sm;
    return sm && ble_ll_state_get() == BLE_LL_STATE_CONNECTION && sm->conn_role == role ? sm : NULL;
}

static struct txpwr_conn *tpc_of(const struct ble_ll_conn_sm *sm, int create)
{
    struct txpwr_conn *free = NULL;
    for (unsigned k = 0; k < sizeof(tpc) / sizeof(tpc[0]); k++) {
        if (tpc[k].sm == sm) {
            return &tpc[k];
        }
        if (!free && !tpc[k].sm) {
            free = &tpc[k];
        }
    }
    if (!create) {
        return NULL;
    }
    if (!free) {
        free = &tpc[0];             /* more connection objects than slots cannot happen; reuse rather than fail */
    }
    memset(free, 0, sizeof(*free));
    free->sm = sm;
    return free;
}

/* the RSSI rule's attenuation for a peer heard at rssi_dbm: it should hear us at target_dbm, the path loss being
 * peer_dbm - rssi (the peer at its assumed power), our full scale full_dbm (referred to our RX scale, so the antenna
 * asymmetry is folded in): att = full + rssi - target - peer */
static int txpwr_policy_att(int rssi_dbm)
{
    int need = g_mg_txpwr.target_dbm + g_mg_txpwr.peer_dbm - rssi_dbm;     /* dBm we must send */
    int att = g_mg_txpwr.full_dbm - need;
    if (att < 0) att = 0;
    if (att > g_mg_txpwr.max_att) att = g_mg_txpwr.max_att;
    return att;
}

/* RX end in a connection event, CRC good: fold the frame's RSSI into its connection's average */
static void txpwr_rx(int8_t rssi)
{
    struct ble_ll_conn_sm *sm = g_ble_ll_conn_cur_sm;
    if (!sm || ble_ll_state_get() != BLE_LL_STATE_CONNECTION) {
        return;
    }
    struct txpwr_conn *c = tpc_of(sm, 0);
    if (!c || sm->conn_rssi == BLE_LL_CONN_UNKNOWN_RSSI) {
        c = tpc_of(sm, 1);          /* a new connection (the LL has not yet stored an RSSI for it): start over */
        memset(c, 0, sizeof(*c));
        c->sm = sm;
    }
    tpc_last = c;
    if (c->n == 0) {
        c->rssi_q4 = (int16_t)(rssi * 16);
    } else {
        c->rssi_q4 += (int16_t)((rssi * 16 - c->rssi_q4) / 8);
    }
    if (c->n < 255) {
        c->n++;
    }
    int want = c->n >= MYNEWT_VAL(MG_BLE_TXPWR_MIN_FRAMES) ? txpwr_policy_att(c->rssi_q4 / 16) : 0;
    if (want < c->att) {
        c->att = (uint8_t)want;     /* more power: at once */
    } else if (want > c->att) {
        c->att++;                   /* less power: 1 dB per frame heard */
    }
}

/* n, or fewer so that full power comes within half the supervision timeout after the events a peer may skip under
 * peripheral latency */
static unsigned txpwr_budget(const struct ble_ll_conn_sm *sm, unsigned n)
{
    if (sm->conn_itvl) {
        unsigned ev_tmo = (unsigned)sm->supervision_tmo * 8u / sm->conn_itvl;   /* 10 ms / 1.25 ms units */
        unsigned half = ev_tmo / 2, lat = sm->periph_latency;
        unsigned budget = half > lat ? half - lat : 1;
        if (n > budget) n = budget;
    }
    return n ? n : 1;
}

/* consecutive NACKed events that send a connection to full power */
static unsigned txpwr_nfull(const struct ble_ll_conn_sm *sm)
{
    return txpwr_budget(sm, MYNEWT_VAL(MG_BLE_TXPWR_MISS_FULL));
}

/* consecutive silent events (beyond peripheral latency) that send a connection to full power: the silence guard */
static unsigned txpwr_nsilent(const struct ble_ll_conn_sm *sm)
{
    return txpwr_budget(sm, MYNEWT_VAL(MG_BLE_TXPWR_SILENT_RUN));
}

static uint8_t txpwr_pen(const struct txpwr_conn *c) { return c->pen > c->gpen ? c->pen : c->gpen; }

enum { TXO_HIT, TXO_MISS, TXO_WFR, TXO_CRC };

/* what became of a frame of ours on connection sm: answered and acknowledged (HIT), NACKed by the peer's NESN (MISS),
 * its reply window stayed empty (WFR: counted, and feeds only the silence guard), or the reply failed CRC (CRC:
 * counted apart, not a miss; it proves the peer is listening, so it ends a run of empty windows, but leaves the miss
 * run and the clean count alone: the peer's next NESN decides whether our frame got through). At most one miss and
 * one empty window per event count. */
static void txpwr_outcome(struct ble_ll_conn_sm *sm, int what)
{
    if (!sm || sm->conn_rssi == BLE_LL_CONN_UNKNOWN_RSSI) {
        return;                     /* not heard yet: full power anyway, and txpwr_rx starts the state afresh */
    }
    struct txpwr_conn *c = tpc_of(sm, 0);
    if (!c) {
        return;
    }
    if (!(c->ev_flags & EV_SEEN) || c->ev != sm->event_cntr) {
        c->ev = sm->event_cntr;
        c->ev_flags = EV_SEEN;
    }
    if (what == TXO_CRC) {
        c->wfr_run = 0;
        if (!(c->ev_flags & EV_CRC)) {
            c->ev_flags |= EV_CRC;
            g_mg_txpwr.n_miss_crc++;
        }
        return;
    }
    if (what == TXO_WFR) {
        if (c->ev_flags & EV_WFR) {
            return;                 /* one empty window per event */
        }
        c->ev_flags |= EV_WFR;
        if (c->wfr_run < 255) c->wfr_run++;
        if (c->wfr_run <= sm->periph_latency) {
            return;                 /* the peer may skip this many events */
        }
        g_mg_txpwr.n_miss++;        /* counted by cause (telemetry), but no evidence against the peer by itself */
        g_mg_txpwr.n_miss_wfr++;
        if (c->wfr_run - sm->periph_latency == txpwr_nsilent(sm)) {
            if (c->att > txpwr_pen(c)) {
                g_mg_txpwr.n_fade++;    /* back to full power */
            }
            c->gpen = c->att;       /* nothing heard for SILENT_RUN events: full power before the supervision timeout */
        }
        return;
    }
    c->wfr_run = 0;                 /* the peer answered: it is listening */
    if (what == TXO_HIT) {
        c->miss_run = 0;
        if (!(c->ev_flags & (EV_HIT | EV_MISS))) {
            if (c->pen && ++c->clean >= MYNEWT_VAL(MG_BLE_TXPWR_MISS_DECAY)) {
                c->pen--;
                c->clean = 0;
            }
            unsigned back = MYNEWT_VAL(MG_BLE_TXPWR_SILENT_BACK);
            c->gpen = (uint8_t)(c->gpen > back ? c->gpen - back : 0);   /* the guard gives way fast */
        }
        c->ev_flags |= EV_HIT;
        return;
    }
    if (c->ev_flags & EV_MISS) {
        return;
    }
    c->ev_flags |= EV_MISS;
    c->clean = 0;
    g_mg_txpwr.n_miss++;
    g_mg_txpwr.n_miss_nack++;
    if (c->miss_run < 255) c->miss_run++;
    if (c->miss_run >= txpwr_nfull(sm)) {
        if (c->miss_run == txpwr_nfull(sm) && c->att > txpwr_pen(c)) {
            g_mg_txpwr.n_fade++;    /* back to full power */
        }
        c->pen = c->att;            /* the whole attenuation as penalty: it comes back at the decay rate, as after a
                                     * shorter run, not at the RSSI rule's 1 dB per frame */
    } else if (c->miss_run < MYNEWT_VAL(MG_BLE_TXPWR_MISS_RUN)) {
        /* an isolated miss (so far): no penalty, only the clean count starts again (above) */
    } else {
        unsigned pen = c->pen + MYNEWT_VAL(MG_BLE_TXPWR_MISS_STEP);
        c->pen = (uint8_t)(pen > c->att ? c->att : pen);    /* no penalty beyond full power */
    }
}

/* RX end in a connection event, CRC good, header byte hdr: the peer's NESN acknowledges our last frame that went out
 * (HIT) or asks for it again (MISS). This covers the peripheral too, whose frame usually ends the event: the central's
 * first frame of the next event carries the answer. */
static void txpwr_rx_ack(uint8_t hdr)
{
    struct ble_ll_conn_sm *sm = g_ble_ll_conn_cur_sm;
    txo.await = 0;
    if (!sm || ble_ll_state_get() != BLE_LL_STATE_CONNECTION) {
        return;
    }
    struct txpwr_conn *c = tpc_of(sm, 0);
    if (!c || !(c->sn_pend & SN_PEND)) {
        return;
    }
    uint8_t nesn = (hdr >> 2) & 1;  /* BLE_LL_DATA_HDR_NESN_MASK */
    uint8_t sn = c->sn_pend & 1;
    c->sn_pend = 0;
    txpwr_outcome(sm, nesn != sn ? TXO_HIT : TXO_MISS);
}

/* the attenuation for the frame about to go out: the LL's level, and in a connection the policy's, whichever is
 * lower power; full power while the policy is off, the image has no scale, or the peer was not heard yet */
static uint8_t txpwr_frame_att(void)
{
    struct ble_ll_conn_sm *sm = g_ble_ll_conn_cur_sm;
    if (sm && ble_ll_state_get() == BLE_LL_STATE_CONNECTION) {
        struct txpwr_conn *c = tpc_of(sm, 0);
        if (c) {
            tpc_last = c;           /* telemetry only (0xFFF1 reply) */
        }
    }
    if (!g_mg_txpwr.hw) {
        return 0;
    }
    uint8_t att = g_mg_txpwr.base_att;
    if (g_mg_txpwr.policy && sm && ble_ll_state_get() == BLE_LL_STATE_CONNECTION) {
        struct txpwr_conn *c = tpc_of(sm, 0);
        if (!c || sm->conn_rssi == BLE_LL_CONN_UNKNOWN_RSSI) {
            g_mg_txpwr.conn_att = 0;
        } else {
            uint8_t pen = txpwr_pen(c);
            uint8_t eff = c->att > pen ? (uint8_t)(c->att - pen) : 0;
            g_mg_txpwr.conn_att = eff;
            if (eff > att) att = eff;
        }
    }
    return att;
}

static uint32_t rxbuf[(MG_RXC_BUF_LEN + 3) / 4];   /* word aligned, as ble_phy_rxpdu_copy wants */
/* word aligned and a whole number of words long: the CCM engine moves the PDU as 32-bit words (mg_ccm_pdu) */
static uint8_t txbuf[(2 + BLE_PHY_MAX_PDU_LEN + 4 + 3) & ~3u] __attribute__((aligned(4)));

/* ---- CCM without AesCcm's engine: data length, resent PDUs, late encryption -----------------------------------
 * A reply at T_IFS must be armed within 144.5 us of the received frame's EOF stamp (ble_phy_tx). On the C path
 * (AES block, ccm_hw.c) that holds the receive path, decrypt + MIC check of the received payload and encrypt + MIC of
 * the reply. Measured on the core (Verilator, README.md "Timing budget"): 34.2 us receive path, 2.41 us per AES
 * block, 2 nb + 3 blocks for an nb-block payload. With 10 % margin the largest payload both ways is 128 octets
 * (8 blocks: 1.1 x (34.2 + 2 x 19 x 2.41) = 138.4 us; 144 octets: 1.1 x 135.4 = 148.9 us), so that is what the
 * controller supports (connMaxTx/RxOctets, Core Vol 6 Part B 4.5.10) on an image without the engine; with it, 251
 * (about 91.6 us for 247 + 247). Software AES (AES=sw, about 93 us for one 27-byte CCM) cannot answer at T_IFS at
 * any length, so it offers the minimum, 27. */
#define CCM_C_MAX_OCTETS    128
#define CCM_AES_BLOCK_NS    2410        /* one AES block on the C path, register round trip included */
#define CCM_SW_BLOCK_NS     13300       /* one block of software AES (ISS estimate: 93 us / 7 blocks) */
#define CCM_ENG_BASE_NS     4000        /* AesCcm engine call: base + per payload byte (6.7 / 29.2 us at 27 / 251) */
#define CCM_ENG_BYTE_NS     100

uint8_t ble_phy_max_data_pdu_pyld(void)
{
#ifdef MG_AES_HW
    return mg_ccm_engine() ? BLE_LL_DATA_PDU_MAX_PYLD : CCM_C_MAX_OCTETS;
#else
    return 27;                      /* the least connMaxTxOctets a controller may support */
#endif
}

/* time one encrypt + MIC of a len-byte payload takes, stamps */
static uint32_t ccm_cost(unsigned len)
{
    uint32_t blocks = 2 * ((len + 15) / 16) + 3;
#ifdef MG_AES_HW
    if (p.ccm_eng) {
        return (CCM_ENG_BASE_NS + CCM_ENG_BYTE_NS * len) * US / 1000;
    }
    return blocks * CCM_AES_BLOCK_NS * US / 1000;
#else
    return blocks * CCM_SW_BLOCK_NS * US / 1000;
#endif
}

/* The ciphertext of the last PDU encrypted in C. A resent PDU has the same LLID, payload and packet counter
 * (Core Vol 6 Part B 4.5.9: the counter moves only when a PDU is acknowledged), so its ciphertext is the same:
 * reused instead of computed again. This also gets a PDU out whose first encryption came too late: the second
 * attempt costs a copy. Cleared with every new key or IV. */
static struct {
    uint8_t valid, aad, len, dir;
    uint64_t ctr;
    uint8_t pt[BLE_LL_DATA_PDU_MAX_PYLD];
    uint8_t ct[BLE_LL_DATA_PDU_MAX_PYLD + 4];
} ccm_cache;

/* ---------------------------------------------------------------------------------------------------------- */
static void cmd(uint32_t w)
{
    while (mg_rd(MG_CMD_SPACE) == 0) {
    }
    mg_wr(MG_CMD, w);
}

static uint32_t stamp_now(void)
{
    (void)mg_rd(MG_TMR_US);                 /* latches NOW */
    return mg_rd(MG_TMR_NOW) & STAMP_MASK;
}

/* cputime (us) -> stamp. Exact: the stamp counts 60 per us and both start together. */
static uint32_t us_to_stamp(uint32_t us, uint8_t rem_us) { return (us * US + rem_us * US) & STAMP_MASK; }

/* stamp (in the last 2^23 samples = 139.8 ms) -> cputime, rounded to the nearest us */
static uint32_t stamp_to_us(uint32_t stamp)
{
    uint32_t us = mg_rd(MG_TMR_US);
    int32_t sub = (int32_t)mg_rd(MG_TMR_SUB);
    int32_t now = (int32_t)(mg_rd(MG_TMR_NOW) & STAMP_MASK);
    int32_t age = (now - (int32_t)stamp) & STAMP_MASK;
    if (age >= (1 << 23)) {
        age -= 1 << 24;                      /* a stamp slightly in the future */
    }
    int32_t back = age - sub;                /* samples before the last us edge */
    int32_t whole = back >= 0 ? (back + US - 1) / US : -((-back) / US);
    int32_t frac = whole * US - back;        /* 0..59 samples after the us edge `us - whole` */
    return us - (uint32_t)whole + (frac >= US / 2 ? 1 : 0);
}

static int32_t lead(uint32_t t) { return (int32_t)((t - stamp_now()) << 8) >> 8; }

/* ---- T_IFS / CCM timing (mg_phystat.h, vendor command 0xFFF2) -------------------------------------------------- */
struct mg_enc_timing g_mg_enc_timing = {.ifs_min_lead = 0xFFFF, .ifs_min_lead_enc = 0xFFFF};
static uint16_t sat16(uint32_t v) { return v > 0xFFFE ? 0xFFFE : (uint16_t)v; }
static void ccm_time(uint16_t *max, uint16_t *max_len, uint32_t s0, unsigned len)
{
    uint32_t d = (stamp_now() - s0) & STAMP_MASK;
    if (d > *max) {
        *max = sat16(d);
        *max_len = (uint16_t)len;
    }
}

static int rf_of_chan(uint8_t chan)
{
    if (chan == 37) return 0;
    if (chan == 38) return 12;
    if (chan == 39) return 39;
    return chan <= 10 ? chan + 1 : chan + 2;
}

static void slot_program(int s, uint32_t aa, uint32_t crc)
{
    int own = !(aa == AA_ADV && crc == CRC_ADV);
    if (!own) {
        if (p.slot_own[s]) {
            cmd((uint32_t)MG_OP_BLE_SLOT << 24 | 7u << 21 | (uint32_t)s << 16);
            p.slot_own[s] = 0;
        }
        return;
    }
    if (p.slot_own[s] && p.slot_aa[s] == aa && p.slot_crc[s] == crc) {
        return;
    }
    uint32_t base = (uint32_t)MG_OP_BLE_SLOT << 24 | (uint32_t)s << 16;
    cmd(base | 0u << 21 | (aa & 0xFFFF));
    cmd(base | 1u << 21 | (aa >> 16));
    cmd(base | 2u << 21 | (crc & 0xFFFF));
    cmd(base | 3u << 21 | ((crc >> 16) & 0xFF));
    p.slot_own[s] = 1;
    p.slot_aa[s] = aa;
    p.slot_crc[s] = crc;
}

static void rx_arm(int windowed, uint32_t open_sof, uint32_t close_sof)
{
    p.rx_started = 0;
    p.state = BLE_PHY_STATE_RX;
    if (p.slot < 0) {
        g_mg_phy_stats.deaf++;
        if (windowed) {
            hal_timer_start_at(&p.deaf_wfr, stamp_to_us(close_sof));
        }
        return;
    }
    mg_wr(MG_RXC_CTRL, 1u | (uint32_t)p.slot << 8 | (windowed ? 1u << 16 : 0));
    mg_wr(MG_RXC_OPEN, open_sof & STAMP_MASK);
    mg_wr(MG_RXC_CLOSE, close_sof & STAMP_MASK);
    mg_wr(MG_RXC_ARM, 1);
}

static void rx_disarm(void)
{
    mg_wr(MG_RXC_ARM, 2);
    hal_timer_stop(&p.deaf_wfr);
    mg_wr(MG_IRQ_ACK, MG_IRQ_RX_HDR | MG_IRQ_RX_END | MG_IRQ_RX_WFR);
}

static void deaf_wfr_cb(void *arg)
{
    (void)arg;
    if (p.state == BLE_PHY_STATE_RX && !p.rx_started) {
        p.state = BLE_PHY_STATE_IDLE;
        g_mg_phy_stats.wfr++;
        p.win = 0;                  /* counted as per_deaf when armed */
        txo.await = 0;              /* a channel without a receiver: says nothing about the link */
        ble_ll_wfr_timer_exp(NULL);
    }
}

/* ---------------------------------------------------------------------------------------------------------- */
int ble_phy_init(void)
{
    memset(&p, 0, sizeof(p));
    p.state = BLE_PHY_STATE_IDLE;
    p.chan = BLE_PHY_NUM_CHANS;
    p.slot = -1;
    p.rx_maxlen = 255;
    p.hdr_mask = 0xE3;                                         /* BLE_LL_PDU_HEADERMASK_DATA */
    hal_timer_set_cb(0, &p.deaf_wfr, deaf_wfr_cb, NULL);
    g_mg_txpwr.hw = (mg_rd(MG_X_SYS_STATUS) & MG_X_SYS_ST_BLE_TXSCALE) != 0;
    g_mg_txpwr.base_att = 0;
#ifdef MG_AES_HW
    p.ccm_eng = (uint8_t)mg_ccm_engine();
#endif
    memset(tpc, 0, sizeof(tpc));
    cmd((uint32_t)MG_OP_BLE_CTL << 24 | 1u);                 /* cancel anything armed */
    cmd((uint32_t)MG_OP_BLE_SLOT << 24 | 7u << 21 | 31u << 16);   /* all slots back to the shared AA/CRC */
    mg_wr(MG_RXC_CTRL, 0);
    mg_wr(MG_IRQ_ACK, 0xFFFFFFFF);
    mg_wr(MG_IRQ_EN, mg_rd(MG_IRQ_EN) | MG_IRQ_RX_HDR | MG_IRQ_RX_END | MG_IRQ_RX_WFR | MG_IRQ_TX_RES);
    return 0;
}

int ble_phy_setchan(uint8_t chan, uint32_t access_addr, uint32_t crcinit)
{
    if (chan >= BLE_PHY_NUM_CHANS) {
        return BLE_PHY_ERR_INV_PARAM;
    }
    p.chan = chan;
    p.rf = (int8_t)rf_of_chan(chan);
    p.slot = p.rf < MG_BLE_RF_SLOTS ? p.rf : -1;
    p.aa = access_addr;
    p.crcinit = crcinit & 0xFFFFFF;
    if (p.slot >= 0) {
        slot_program(p.slot, p.aa, p.crcinit);
    }
    return 0;
}

uint8_t ble_phy_chan_get(void) { return p.chan; }
uint32_t ble_phy_access_addr_get(void) { return p.aa; }

void ble_phy_transition_set(uint8_t trans, uint16_t usecs)
{
    p.trans = trans;
    p.trans_us = usecs ? usecs : BLE_LL_IFS;
}

int ble_phy_tx_set_start_time(uint32_t cputime, uint8_t rem_usecs)
{
    uint32_t t = (us_to_stamp(cputime, rem_usecs) - TXA) & STAMP_MASK;
    int cen = 0;
#if MYNEWT_VAL(BLE_LL_ROLE_CENTRAL)
    cen = conn_in_event(BLE_LL_CONN_ROLE_CENTRAL) != NULL;
#endif
    g_mg_role_stats.cen_ev += cen;
    if (lead(t) < 2 + 4 * US) {            /* BLE_AT needs >= 2 samples; keep 4 us for the push */
        g_mg_phy_stats.tx_late++;
        g_mg_role_stats.cen_late += cen;
        ble_phy_disable();
        return BLE_PHY_ERR_TX_LATE;
    }
    p.tx_at = t;
    p.tx_at_valid = 1;
    return 0;
}

int ble_phy_rx_set_start_time(uint32_t cputime, uint8_t rem_usecs)
{
    uint32_t air = us_to_stamp(cputime, rem_usecs);
    int late = lead(air + RXA) < 0;
    p.rx_open_air = air;
    p.win = 0;
#if MYNEWT_VAL(BLE_LL_ROLE_PERIPHERAL)
    struct ble_ll_conn_sm *sm = conn_in_event(BLE_LL_CONN_ROLE_PERIPHERAL);
    if (sm) {
        p.win = sm->periph_cur_tx_win_usecs ? 2 : 1;
        p.win_sof = (us_to_stamp(sm->anchor_point, sm->anchor_point_usecs) + RXA) & STAMP_MASK;
        g_mg_role_stats.per_win++;
        g_mg_role_stats.per_txwin += p.win == 2;
        g_mg_role_stats.per_deaf += p.slot < 0;
    }
#endif
    /* open: 2 us early (active clock accuracy, as the nRF driver) and one receiver grid step. Without a later
     * ble_phy_wfr_enable the window stays open (scanning): CLOSE is pushed out 139 ms and re-armed by the LL. */
    rx_arm(0, air + RXA - 2 * US - GRID, air + RXA + (1u << 23) - 1);
    return late ? BLE_PHY_ERR_RX_LATE : 0;
}

void ble_phy_wfr_enable(int txrx, uint8_t tx_phy_mode, uint32_t wfr_usecs)
{
    (void)txrx; (void)tx_phy_mode;
    /* the frame must have started by open + wfr; its SOF stamp then comes RXA later, after preamble + AA (40 us) */
    uint32_t close = p.rx_open_air + RXA + (wfr_usecs + 3) * US + GRID;
    if (p.win == 1 && wfr_usecs > g_mg_role_stats.per_win_max_us) {
        g_mg_role_stats.per_win_max_us = (uint16_t)(wfr_usecs > 0xFFFF ? 0xFFFF : wfr_usecs);
    }
    rx_arm(1, p.rx_open_air + RXA - 2 * US - GRID, close);
}

void ble_phy_set_txend_cb(ble_phy_tx_end_func cb, void *arg)
{
    p.txend_cb = cb;
    p.txend_arg = arg;
}

#if MYNEWT_VAL(BLE_PHY_ENC_TX_FIT)
/* The LL asks before it starts a new PDU on an encrypted link (controller/ble_phy.h): can its payload be encrypted
 * before the frame is due? The due time is the one ble_phy_tx will use (a scheduled start, or T_IFS after the frame
 * just received); the estimate is ccm_cost + 10 %, plus 1 us for the PDU copy and the push. No: the LL sends an empty
 * PDU now and keeps the PDU (counted in 0xFFF2 enc_defer). */
int ble_phy_enc_tx_fits(uint8_t pyld_len)
{
    uint32_t t;
    if (p.tx_at_valid) {
        t = p.tx_at;
    } else if (p.rx_eof_valid) {
        t = (p.rx_eof + BLE_LL_IFS * US - MG_IFS_PORT_LAT - MG_RADIO_EXTRA) & STAMP_MASK;
    } else {
        return 1;
    }
    if (lead(t) >= (int32_t)(ccm_cost(pyld_len) * 11 / 10 + 2 + US)) {
        return 1;
    }
    g_mg_role_stats.enc_defer++;
    return 0;
}
#endif

int ble_phy_tx(ble_phy_tx_pducb_t pducb, void *pducb_arg)
{
    uint8_t hdr, att;
    uint32_t t, eof = 0;
    unsigned len, n;
    int ifs = 0;

    if (p.slot < 0) {
        g_mg_phy_stats.deaf++;
        ble_phy_disable();
        return BLE_PHY_ERR_INV_PARAM;
    }
    if (p.tx_at_valid) {
        t = p.tx_at;
    } else if (p.rx_eof_valid) {
        /* T_IFS after the frame just received: the BLE_IFS arithmetic (gateware BLE_IFS) on the captured EOF */
        t = (p.rx_eof + p.trans_us * US - MG_IFS_PORT_LAT - MG_RADIO_EXTRA) & STAMP_MASK;
        ifs = 1;
        eof = p.rx_eof;
    } else {
        ble_phy_disable();
        return BLE_PHY_ERR_RADIO_STATE;
    }
    p.tx_at_valid = 0;
    p.rx_eof_valid = 0;
    rx_disarm();
    txo.await = 0;
    att = txpwr_frame_att();        /* before the PDU: the lead check below then covers it */

    len = pducb(&txbuf[2], pducb_arg, &hdr);
    txbuf[0] = hdr;
    if (p.enc && len) {
        uint32_t s0 = stamp_now();
#ifdef MG_AES_HW
        if (p.ccm_eng) {                    /* whole PDU in the gateware engine: MIC appended, length + 4 */
            txbuf[1] = (uint8_t)len;
            mg_ccm_pdu(&p.aes, p.iv, p.ctr, p.dir, p.hdr_mask, txbuf, 0);
            ccm_time(&g_mg_enc_timing.enc_max, &g_mg_enc_timing.enc_max_len, s0, len);
        } else
#endif
        if (ccm_cache.valid && ccm_cache.len == len && ccm_cache.ctr == p.ctr && ccm_cache.dir == p.dir &&
            ccm_cache.aad == (hdr & p.hdr_mask) && memcmp(ccm_cache.pt, &txbuf[2], len) == 0) {
            memcpy(&txbuf[2], ccm_cache.ct, len + 4);       /* resent PDU: the same ciphertext */
            g_mg_role_stats.enc_reuse++;
        } else {
            uint8_t nonce[13];
            memcpy(ccm_cache.pt, &txbuf[2], len);
            ble_ccm_nonce(nonce, p.ctr, p.dir, p.iv);
            ble_ccm_encrypt(&p.aes, nonce, hdr & p.hdr_mask, &txbuf[2], len, &txbuf[2 + len]);
            memcpy(ccm_cache.ct, &txbuf[2], len + 4);
            ccm_cache.len = (uint8_t)len;
            ccm_cache.ctr = p.ctr;
            ccm_cache.dir = p.dir;
            ccm_cache.aad = hdr & p.hdr_mask;
            ccm_cache.valid = 1;
            ccm_time(&g_mg_enc_timing.enc_max, &g_mg_enc_timing.enc_max_len, s0, len);
        }
        len += 4;
    }
    txbuf[1] = (uint8_t)len;

    if (lead(t) < 2) {                      /* pducb + CCM took too long */
        g_mg_phy_stats.tx_late++;
        if (ifs && p.enc) {
            g_mg_enc_timing.ifs_late_enc++;
        }
        ble_phy_disable();
        return BLE_PHY_ERR_TX_LATE;
    }
    n = len + 2;
    for (unsigned k = 0; k < n;) {
        if (n - k >= 3) {
            cmd((uint32_t)MG_OP_BLE_PUSH3 << 24 | txbuf[k] | (uint32_t)txbuf[k + 1] << 8 | (uint32_t)txbuf[k + 2] << 16);
            k += 3;
        } else {
            cmd((uint32_t)MG_OP_BLE_PUSH1 << 24 | txbuf[k]);
            k += 1;
        }
    }
    /* slot's AA / CRC init, and the frame's attenuation */
    cmd((uint32_t)MG_OP_BLE_SET << 24 | (uint32_t)(MG_SRC_BLE0 + p.slot) | 1u << 8 | (uint32_t)att << 16);
    cmd((uint32_t)MG_OP_BLE_AT << 24 | t);
    if (ifs) {                              /* the T_IFS path, measured just after the arm (kept out of the
                                             * path: the stamp read and the bookkeeping cost ~1.7 us before it) */
        uint32_t now = stamp_now();
        int32_t l = (int32_t)((t - now) << 8) >> 8;
        uint16_t lu = sat16(l < 0 ? 0 : (uint32_t)l);
        g_mg_enc_timing.ifs_n++;
#if MYNEWT_VAL(BLE_LL_ROLE_PERIPHERAL)
        g_mg_role_stats.per_ifs += conn_in_event(BLE_LL_CONN_ROLE_PERIPHERAL) != NULL;
#endif
        if (lu < g_mg_enc_timing.ifs_min_lead) {
            g_mg_enc_timing.ifs_min_lead = lu;
        }
        if (p.enc) {
            uint16_t used = sat16((now - eof) & STAMP_MASK);
            g_mg_enc_timing.ifs_enc_n++;
            if (lu < g_mg_enc_timing.ifs_min_lead_enc) {
                g_mg_enc_timing.ifs_min_lead_enc = lu;
            }
            if (used > g_mg_enc_timing.ifs_max_used_enc) {
                g_mg_enc_timing.ifs_max_used_enc = used;
            }
        }
    }
    p.tx_armed = 1;
    p.tx_T = t;
    p.tx_air_us = (uint16_t)((1 + 4 + n + 3) * 8);
    p.state = BLE_PHY_STATE_TX;
    txo.sm = ble_ll_state_get() == BLE_LL_STATE_CONNECTION ? g_ble_ll_conn_cur_sm : NULL;
    txo.sn = (hdr >> 3) & 1;        /* BLE_LL_DATA_HDR_SN_MASK */
    txo.att = att;
    g_mg_txpwr.last_att = att;
    if (att) {
        g_mg_phy_stats.tx_att_frames++;
    }
    g_mg_phy_stats.tx_good++;
    g_mg_phy_stats.tx_bytes += n;
    return BLE_ERR_SUCCESS;
}

/* ---------------------------------------------------------------------------------------------------------- */
/* ISRs */
void ble_phy_isr_tx_res(void)
{
    uint32_t r;
    while ((r = mg_rd(MG_TXR_POP)) & (1u << 31)) {
        uint32_t T = mg_rd(MG_TXR_T) & STAMP_MASK;
        uint8_t st = (r >> 16) & 0xFF;
        if (!p.tx_armed || T != p.tx_T || st == MG_ST_SENT) {
            continue;                       /* stale (cancelled earlier) or the "sent" half of a pair */
        }
        p.tx_armed = 0;
        uint8_t trans = p.trans;
        txo.await = 0;
        if (st != MG_ST_DONE) {
            g_mg_phy_stats.tx_fail++;       /* busy / guard / late / preempted: the peer heard nothing; the LL
                                             * treats it like a lost packet (no response -> wfr). Not the link's
                                             * fault: the transmit power policy does not count it */
        } else if (txo.sm) {
            g_mg_txpwr.n_conn_tx++;         /* 0xFFF1 [79..86]: the connection frames' attenuation, which the
                                             * source-55 result words cannot tell apart from adverts / SCAN_REQs */
            g_mg_txpwr.conn_att_sum += txo.att;
            struct txpwr_conn *c = tpc_of(txo.sm, 0);
            if (c) {
                c->sn_pend = (uint8_t)(SN_PEND | txo.sn);   /* the peer's next NESN says whether it got this */
            }
            txo.await = trans == BLE_PHY_TRANSITION_TO_RX;
        }
        p.state = BLE_PHY_STATE_IDLE;
        p.trans = BLE_PHY_TRANSITION_NONE;
        if (p.txend_cb) {
            p.txend_cb(p.txend_arg);
        }
        if (trans == BLE_PHY_TRANSITION_TO_RX) {
            uint32_t peer = p.tx_T + TXA + (uint32_t)(p.tx_air_us + p.trans_us) * US;   /* peer's air start */
            p.rx_open_air = peer;
            rx_arm(1, peer + RXA - 2 * US - GRID, peer + RXA + (40 + 3) * US + GRID);
        }
    }
}

void ble_phy_isr_rx_hdr(void)
{
    uint8_t *b = (uint8_t *)rxbuf;
    mg_wr(MG_IRQ_ACK, MG_IRQ_RX_HDR);
    if (p.state != BLE_PHY_STATE_RX) {
        return;
    }
    b[0] = (uint8_t)mg_rd(MG_RXC_BUF);
    b[1] = (uint8_t)mg_rd(MG_RXC_BUF + 1);
    memset(&p.rxhdr, 0, sizeof(p.rxhdr));
    p.rxhdr.rxinfo.rx_state = ble_ll_state_get();
    p.rxhdr.rxinfo.channel = p.chan;
    p.rxhdr.rxinfo.phy = BLE_PHY_1M;
    p.rxhdr.rxinfo.phy_mode = BLE_PHY_MODE_1M;
    uint32_t sof = mg_rd(MG_RXC_SOF) & STAMP_MASK;
    p.rxhdr.beg_cputime = stamp_to_us((sof - RXA) & STAMP_MASK);
    if (p.win) {
        g_mg_role_stats.per_hit++;
        if (p.win == 1) {
            int32_t e = (int32_t)((sof - p.win_sof) << 8) >> 8;
            uint32_t a = (uint32_t)(e < 0 ? -e : e);
            g_mg_role_stats.per_err_n++;
            g_mg_role_stats.per_err_sum += e;
            if (a > g_mg_role_stats.per_err_max) {
                g_mg_role_stats.per_err_max = sat16(a);
            }
        }
        p.win = 0;
    }
    p.rxhdr.rem_usecs = 0;
    p.rx_started = 1;
    g_mg_phy_stats.rx_hdr++;
    if (ble_ll_rx_start(b, p.chan, &p.rxhdr) < 0) {
        g_mg_phy_stats.rx_aborts++;
        ble_phy_disable();
    }
}

/* RSSI: BleRx's log code (8 codes per octave of amplitude) -> dBm on a straight line, dBm = (code * slope_q8 +
 * offset_q8) / 256 rounded. The host fits the line to its over-the-air RSSI calibration
 * for the receive gain in use and sends it with 0xFFF1 (10-byte form). The defaults are that fit at gain 40 on RF
 * channel 13 (2428 MHz, next to the LO) over codes 40..131 (above 131 the calibration clamps at 0 dBm): 0.7499 dB per
 * code, -99.41 dB at code 0, within 0.68 dB of the calibration there (its own 1 dB rounding included). Codes below ~40 (the
 * linear part of the log code, and the receiver's floor) read low on this line (code 0: -99 against the calibration's -95): weaker
 * than about -70 dBm at gain 40, where the policy wants full power anyway.
 * The calibration tilts ~9 dB across the band (its per-channel offsets), so a per-RF-channel correction in dB is added
 * (g_mg_rssi_chcorr, index = RF channel, 2402 + 2 n MHz; host-loaded with 0xFFF1's 41-byte form). The defaults are
 * the mean residual of the gain-40 calibration against the line per channel (rounded): with them every channel is
 * within 1 dB of the calibration over its unclamped codes 40.., against up to 9 dB without.
 * The line holds at the receive calibration block's ref_gain (porting/examples/sdrsoc/include/sdrsoc/rxcal.h); when the
 * gateware reports another receive gain, the block's gain motion is added (0 until the gain is known). */
#define MG_RSSI_SLOPE_Q8_DEF 192
#define MG_RSSI_OFFSET_Q8_DEF (-25449)
uint16_t g_mg_rssi_slope_q8 = MG_RSSI_SLOPE_Q8_DEF;
int32_t g_mg_rssi_offset_q8 = MG_RSSI_OFFSET_Q8_DEF;
static int32_t div_round(int32_t a, int32_t b) { return a >= 0 ? (a + b / 2) / b : -((-a + b / 2) / b); }   /* b > 0 */
static int floor_div256(int32_t v) { return v >= 0 ? (int)(v >> 8) : -(int)((-(v + 1)) >> 8) - 1; }
#define MG_RSSI_NCH 40
int8_t g_mg_rssi_chcorr[MG_RSSI_NCH] = {1, 1, 1, 0, 0, 0, -1, -1, -1, -1, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 4, 4, 5, 5, 6, 7,
                                        8, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9};
static int8_t rssi_dbm(uint32_t code, int rf)
{
    int v = floor_div256((int32_t)(code & 0xFFFF) * g_mg_rssi_slope_q8 + g_mg_rssi_offset_q8 + mg_rxcal_delta_q8() + 128);
    if (rf >= 0 && rf < MG_RSSI_NCH) {
        v += g_mg_rssi_chcorr[rf];
    }
    return (int8_t)(v < -127 ? -127 : v > 20 ? 20 : v);
}

void ble_phy_isr_rx_end(void)
{
    uint8_t *b = (uint8_t *)rxbuf;
    uint32_t st = mg_rd(MG_RXC_STATUS);
    /* bytes captured: [15:8] plus bit 8 in [3]. An encrypted 250- or 251-byte payload is 256 / 257 bytes with
     * header, length and MIC; reading only [15:8] took 1 for 257 and decrypted stale buffer contents (MIC failure,
     * the LL ends the link with 0x3D) */
    unsigned n = MG_RXC_STATUS_COUNT(st), len;
    mg_wr(MG_IRQ_ACK, MG_IRQ_RX_END);
    if (p.state != BLE_PHY_STATE_RX || !p.rx_started) {
        return;
    }
    for (unsigned k = 0; k < n; k += 4) {                  /* word reads; the buffer is little-endian bytes */
        rxbuf[k / 4] = mg_rd(MG_RXC_BUF + k);
    }
    len = b[1];
    p.rx_eof = mg_rd(MG_RXC_EOF) & STAMP_MASK;
    p.rx_eof_valid = 1;
    p.rx_started = 0;
    p.state = BLE_PHY_STATE_IDLE;
    p.rxhdr.rxinfo.rssi = rssi_dbm(mg_rd(MG_RXC_RSSI), p.rf);
    g_mg_phy_stats.rx_end++;
    if (st & (1u << 4)) {
        p.rxhdr.rxinfo.flags |= BLE_MBUF_HDR_F_CRC_OK;
        txpwr_rx(p.rxhdr.rxinfo.rssi);
        txpwr_rx_ack(b[0]);
        if (p.enc && len > 4) {
            uint8_t nonce[13];
            uint32_t s0 = stamp_now();
            int bad;
#ifdef MG_AES_HW
            if (p.ccm_eng) {                /* rxbuf in place through the gateware engine */
                bad = !(mg_ccm_pdu(&p.aes, p.iv, p.ctr, p.dir, p.hdr_mask, b, 1) & MG_CCM_ST_MIC_OK);
            } else
#endif
            {
                ble_ccm_nonce(nonce, p.ctr, p.dir, p.iv);
                bad = ble_ccm_decrypt(&p.aes, nonce, b[0] & p.hdr_mask, &b[2], len - 4, &b[2 + len - 4]) != 0;
            }
            if (bad) {
                p.rxhdr.rxinfo.flags |= BLE_MBUF_HDR_F_MIC_FAILURE;
                g_mg_phy_stats.rx_mic_err++;
            }
            ccm_time(&g_mg_enc_timing.dec_max, &g_mg_enc_timing.dec_max_len, s0, len - 4);
            b[1] = (uint8_t)(len - 4);
        }
    } else {
        g_mg_phy_stats.rx_crc_err++;
        if (txo.await) {
            txpwr_outcome(txo.sm, TXO_CRC);     /* our frame's reply failed CRC: counted, not a miss */
        }
    }
    txo.await = 0;
    mg_rpa_rx(b, (st & (1u << 4)) && p.aa == AA_ADV);     /* LL privacy: resolved on demand (ble_hw.c) */
    ble_ll_rx_early_end(b, &p.rxhdr);
    p.trans = BLE_PHY_TRANSITION_NONE;
    if (ble_ll_rx_end(b, &p.rxhdr) < 0) {
        ble_phy_disable();
    }
}

void ble_phy_isr_rx_wfr(void)
{
    mg_wr(MG_IRQ_ACK, MG_IRQ_RX_WFR);
    if (p.state == BLE_PHY_STATE_RX && !p.rx_started) {
        p.state = BLE_PHY_STATE_IDLE;
        g_mg_phy_stats.wfr++;
        g_mg_role_stats.per_empty += p.win != 0;
        p.win = 0;
        if (txo.await) {
            txo.await = 0;
            txpwr_outcome(txo.sm, TXO_WFR);     /* nothing came back after our frame */
        }
        ble_ll_wfr_timer_exp(NULL);
    }
}

/* ---------------------------------------------------------------------------------------------------------- */
void ble_phy_rxpdu_copy(uint8_t *dptr, struct os_mbuf *rxpdu)
{
    uint32_t rem = OS_MBUF_PKTHDR(rxpdu)->omp_len;
    uint32_t room = rxpdu->om_omp->omp_databuf_len - rxpdu->om_pkthdr_len - 4;
    struct os_mbuf *om = rxpdu;
    struct ble_mbuf_hdr *h;

    for (;;) {
        uint32_t k = rem < room ? rem : room;
        memcpy(om->om_data, dptr, k);
        om->om_len = (uint16_t)k;
        dptr += k;
        rem -= k;
        if (!rem) {
            break;
        }
        om = SLIST_NEXT(om, om_next);
        assert(om);
        room = om->om_omp->omp_databuf_len;
    }
    for (om = SLIST_NEXT(om, om_next); om; om = SLIST_NEXT(om, om_next)) {
        om->om_len = 0;
    }
    h = BLE_MBUF_HDR_PTR(rxpdu);
    memcpy(h, &p.rxhdr, sizeof(*h));
}

void ble_phy_disable(void)
{
    if (p.tx_armed) {
        cmd((uint32_t)MG_OP_BLE_CTL << 24 | 1u);
        p.tx_armed = 0;
    }
    rx_disarm();
    txo.await = 0;
    p.win = 0;
    p.state = BLE_PHY_STATE_IDLE;
    p.rx_started = 0;
    p.tx_at_valid = 0;
    p.rx_eof_valid = 0;
    p.trans = BLE_PHY_TRANSITION_NONE;
}

void ble_phy_restart_rx(void)
{
    ble_phy_disable();
    rx_arm(0, stamp_now(), stamp_now() + (1u << 23) - 1);
}

int ble_phy_state_get(void) { return p.state; }
uint8_t ble_phy_xcvr_state_get(void) { return p.state; }
int ble_phy_rx_started(void) { return p.rx_started; }
void ble_phy_rx_maxlen_set(uint8_t maxlen) { p.rx_maxlen = maxlen; }

/* Transmit power (see the top of the file): 0 dBm = full scale at the AD9361's TX gain, 1 dB steps down to
 * -ATT_MAX dBm by the gateware's per-frame scale. Without the scale only 0 dBm exists. */
int ble_phy_tx_power_round(int dbm)
{
    if (dbm >= 0) return 0;
    if (!g_mg_txpwr.hw) return 0;
    return dbm < -ATT_MAX ? -ATT_MAX : dbm;
}

int ble_phy_tx_power_set(int dbm)
{
    if (dbm < 0 && !g_mg_txpwr.hw) {
        g_mg_phy_stats.txpwr_no_hw++;
        g_mg_txpwr.base_att = 0;
        return -1;                  /* the LL ignores the return; the level stays 0 dBm and _get says so */
    }
    g_mg_txpwr.base_att = (uint8_t)(-ble_phy_tx_power_round(dbm));
    return 0;
}

int ble_phy_tx_power_get(void) { return -(int)g_mg_txpwr.base_att; }

/* vendor command 0xFFF1. Parameters: none (read), or [0] policy on/off, optionally [1] target dBm (int8), [2] peer's
 * assumed dBm (int8), [3] the policy's floor in dB (0..ATT_MAX), [4..5] the RSSI line's slope, dB per code x 256
 * (uint16 LE, 1..MG_RSSI_SLOPE_MAX), [6..9] its offset, dB at code 0 x 256 (int32 LE, MG_RSSI_OFF_MIN..MG_RSSI_OFF_MAX
 * x 256); dBm = (code * slope + offset) / 256 + the channel's correction (rssi_dbm). Or the 5-byte form: [0..3] as
 * above and [4] our full-scale output, dBm referred to our RX scale (int8, MG_FULL_MIN..MG_FULL_MAX; only the 5-byte
 * form sets it, the others leave it). Lengths 0, 1, 3, 4, 5 and 10; or
 * the table form, 41 bytes: [0] = 0x80 (not a policy byte), [1..40] the per-RF-channel RSSI corrections in dB (int8,
 * -32..+32; nothing else changes, and the stored averages are left to follow at the averaging rate, since they mix
 * channels). Anything else, or a value out of range, is 0x12 and changes nothing. A new line remaps the stored
 * per-connection RSSI averages (back to the code through the old line, forward through the new), so the RSSI rule
 * sees the new scale at once (its attenuation then moves as the rule says: down at once, up 1 dB per frame heard).
 * Return (MG_TXPWR_REPLY_LEN = 87 bytes; bytes 0..11 as in the 12-byte reply of older firmware, 0..65 as in the 66-byte
 * reply of the first telemetry firmware):
 *   [0] hw  [1] policy  [2] target dBm  [3] peer dBm  [4] floor dB  [5] the LL's attenuation  [6] the last connection
 *   frame's policy attenuation  [7] the last frame's attenuation  [8..11] n_fade (uint32 LE)
 *   [12..13] RSSI slope x 256 (uint16 LE)  [14..17] RSSI offset x 256 (int32 LE)
 *   then for the connection the last frame went to or came from (tpc_last):
 *   [18] its RSSI average, dBm (int8; 0x7F = none: no connection, or nothing heard on it yet: then [19..21] are 0)
 *   [19] frames averaged (uint8, saturates at 255)  [20] the penalty in force, dB: the larger of the miss rule's (NACK
 *   runs) and the silence guard's  [21] the RSSI rule's attenuation, dB, before the penalty (frames go out at
 *   max(0, [21] - [20]) while the policy is on)
 *   [22..25] n_miss: missed connection events by cause = [67..70] + [71..74], all connections (uint32 LE); only the
 *   NACKs feed the miss penalty, empty windows only the silence guard
 *   [26..65] the per-RF-channel RSSI corrections, dB (int8; index = RF channel).
 *   [66] full_dbm (int8)  [67..70] n_miss_wfr  [71..74] n_miss_nack (together n_miss)  [75..78] n_miss_crc (replies
 *   that failed CRC: not misses)  [79..82] n_conn_tx: connection-event frames sent  [83..86] conn_att_sum: their
 *   attenuations summed, dB (all uint32 LE, all connections; the host takes differences for a mean).
 * The connection fields are kept while the policy is off (only the attenuation is not applied); turning the policy
 * off clears them. Turning the policy on without the gateware scale is refused (0x11, unsupported feature): a policy
 * that cannot act must not look enabled. */
#define MG_RSSI_SLOPE_MAX 1023          /* < 4 dB per code */
#define MG_RSSI_OFF_MIN (-200)
#define MG_RSSI_OFF_MAX 50
#define MG_FULL_MIN (-40)
#define MG_FULL_MAX 40
#define MG_TXPWR_TABLE 0x80
#define MG_RSSI_CORR_MAX 32
uint8_t mg_txpwr_vs_cmd(const uint8_t *in, uint8_t len, uint8_t *out, uint8_t *out_len)
{
    uint8_t status = 0;
    uint16_t slope = len == 10 ? (uint16_t)(in[4] | in[5] << 8) : 0;
    int32_t off = len == 10 ? (int32_t)((uint32_t)in[6] | (uint32_t)in[7] << 8 | (uint32_t)in[8] << 16 |
                                        (uint32_t)in[9] << 24) : 0;
    if (len == 1 + MG_RSSI_NCH && in[0] == MG_TXPWR_TABLE) {
        for (unsigned k = 0; k < MG_RSSI_NCH; k++) {
            int v = (int8_t)in[1 + k];
            if (v < -MG_RSSI_CORR_MAX || v > MG_RSSI_CORR_MAX) status = 0x12;
        }
        if (!status) {
            for (unsigned k = 0; k < MG_RSSI_NCH; k++) g_mg_rssi_chcorr[k] = (int8_t)in[1 + k];
        }
    } else if (len == 2 || (len > 5 && len != 10)) {
        status = 0x12;
    } else if (len == 5 && ((int8_t)in[4] < MG_FULL_MIN || (int8_t)in[4] > MG_FULL_MAX)) {
        status = 0x12;
    } else if (len >= 1 && in[0] > 1) {
        status = 0x12;
    } else if (len >= 4 && in[3] > ATT_MAX) {
        status = 0x12;
    } else if (len == 10 && (slope < 1 || slope > MG_RSSI_SLOPE_MAX || off < MG_RSSI_OFF_MIN * 256 ||
                             off > MG_RSSI_OFF_MAX * 256)) {
        status = 0x12;
    } else if (len >= 1 && in[0] && !g_mg_txpwr.hw) {
        status = 0x11;
    } else if (len >= 1) {
        g_mg_txpwr.policy = in[0];
        if (len >= 3) {
            g_mg_txpwr.target_dbm = (int8_t)in[1];
            g_mg_txpwr.peer_dbm = (int8_t)in[2];
        }
        if (len >= 4) {
            g_mg_txpwr.max_att = in[3];
        }
        if (len == 5) {
            g_mg_txpwr.full_dbm = (int8_t)in[4];
        }
        if (len == 10 && (slope != g_mg_rssi_slope_q8 || off != g_mg_rssi_offset_q8)) {
            uint32_t irq = mg_irq_save();   /* the RX ISR reads the line and folds into the averages */
            for (unsigned k = 0; k < sizeof(tpc) / sizeof(tpc[0]); k++) {
                /* code x 16 under the old line (bounded: |rssi_q4| <= 2032, |offset| <= 51200), then the new line */
                int32_t code16 = div_round((int32_t)tpc[k].rssi_q4 * 256 - g_mg_rssi_offset_q8 * 16, g_mg_rssi_slope_q8);
                if (code16 < -16 * 256) code16 = -16 * 256;
                if (code16 > 16 * 512) code16 = 16 * 512;
                int32_t q = div_round(code16 * slope + off * 16, 256);
                tpc[k].rssi_q4 = (int16_t)(q < -127 * 16 ? -127 * 16 : q > 20 * 16 ? 20 * 16 : q);  /* rssi_dbm's range */
            }
            g_mg_rssi_slope_q8 = slope;
            g_mg_rssi_offset_q8 = off;
            mg_irq_restore(irq);
        }
        if (!g_mg_txpwr.policy) {
            memset(tpc, 0, sizeof(tpc));
        }
    }
    out[0] = g_mg_txpwr.hw;
    out[1] = g_mg_txpwr.policy && g_mg_txpwr.hw;
    out[2] = (uint8_t)g_mg_txpwr.target_dbm;
    out[3] = (uint8_t)g_mg_txpwr.peer_dbm;
    out[4] = g_mg_txpwr.max_att;
    out[5] = g_mg_txpwr.base_att;
    out[6] = g_mg_txpwr.conn_att;
    out[7] = g_mg_txpwr.last_att;
    for (int k = 0; k < 4; k++) {
        out[8 + k] = (uint8_t)(g_mg_txpwr.n_fade >> (8 * k));
        out[14 + k] = (uint8_t)((uint32_t)g_mg_rssi_offset_q8 >> (8 * k));
        out[22 + k] = (uint8_t)(g_mg_txpwr.n_miss >> (8 * k));
        out[67 + k] = (uint8_t)(g_mg_txpwr.n_miss_wfr >> (8 * k));
        out[71 + k] = (uint8_t)(g_mg_txpwr.n_miss_nack >> (8 * k));
        out[75 + k] = (uint8_t)(g_mg_txpwr.n_miss_crc >> (8 * k));
        out[79 + k] = (uint8_t)(g_mg_txpwr.n_conn_tx >> (8 * k));
        out[83 + k] = (uint8_t)(g_mg_txpwr.conn_att_sum >> (8 * k));
    }
    out[66] = (uint8_t)g_mg_txpwr.full_dbm;
    out[12] = (uint8_t)(g_mg_rssi_slope_q8 & 0xFF);
    out[13] = (uint8_t)(g_mg_rssi_slope_q8 >> 8);
    const struct txpwr_conn *c = tpc_last;
    if (c && c->sm && c->n && c->sm->conn_rssi != BLE_LL_CONN_UNKNOWN_RSSI) {
        out[18] = (uint8_t)(int8_t)(c->rssi_q4 / 16);
        out[19] = c->n;
        out[20] = txpwr_pen(c);
        out[21] = c->att;
    } else {
        out[18] = 0x7F;
        out[19] = out[20] = out[21] = 0;
    }
    for (unsigned k = 0; k < MG_RSSI_NCH; k++) {
        out[26 + k] = (uint8_t)g_mg_rssi_chcorr[k];
    }
    *out_len = MG_TXPWR_REPLY_LEN;
    return status;
}

void ble_phy_rfclk_enable(void) {}
void ble_phy_rfclk_disable(void) {}
void ble_phy_resolv_list_enable(void) { mg_rpa_enable(1); }
void ble_phy_resolv_list_disable(void) { mg_rpa_enable(0); }

#if MYNEWT_VAL(BLE_LL_CFG_FEAT_LE_ENCRYPTION)
void ble_phy_encrypt_enable(const uint8_t *key)
{
    aes128_init(&p.aes, key);
    p.enc = 1;
    ccm_cache.valid = 0;
}
void ble_phy_encrypt_header_mask_set(uint8_t mask) { p.hdr_mask = mask; }
void ble_phy_encrypt_iv_set(const uint8_t *iv)
{
    memcpy(p.iv, iv, 8);
    ccm_cache.valid = 0;
}
void ble_phy_encrypt_counter_set(uint64_t counter, uint8_t dir_bit)
{
    p.ctr = counter;
    p.dir = dir_bit;
}
void ble_phy_encrypt_disable(void) { p.enc = 0; }
#endif

/* Vendor command 0xFFF2 (mg_phystat.h): PHY counters and the T_IFS / CCM timing, all little-endian:
 * [0] format (1); u32 tx_good, tx_late, rx_end, rx_crc_err, rx_mic_err, wfr, ifs_n, ifs_enc_n, ifs_late_enc;
 * u16 ifs_min_lead, ifs_min_lead_enc, ifs_max_used_enc, dec_max, dec_max_len, enc_max, enc_max_len (stamps,
 * 60 per us; 0xFFFF = nothing measured yet); then the connection-role block (struct mg_role_stats, 48 bytes). */
static uint8_t *put32(uint8_t *o, uint32_t v) { o[0] = v; o[1] = v >> 8; o[2] = v >> 16; o[3] = v >> 24; return o + 4; }
static uint8_t *put16(uint8_t *o, uint16_t v) { o[0] = v; o[1] = v >> 8; return o + 2; }
uint8_t mg_phystat_vs_cmd(const uint8_t *in, uint8_t len, uint8_t *out, uint8_t *out_len)
{
    struct mg_enc_timing *e = &g_mg_enc_timing;
    if (len > 1 || (len == 1 && in[0] != 0x01)) {
        *out_len = 0;
        return 0x12;
    }
    uint32_t s = mg_irq_save();            /* one consistent snapshot against the ISRs that update it */
    uint8_t *o = out;
    *o++ = MG_PHYSTAT_FORMAT;
    o = put32(o, g_mg_phy_stats.tx_good);
    o = put32(o, g_mg_phy_stats.tx_late);
    o = put32(o, g_mg_phy_stats.rx_end);
    o = put32(o, g_mg_phy_stats.rx_crc_err);
    o = put32(o, g_mg_phy_stats.rx_mic_err);
    o = put32(o, g_mg_phy_stats.wfr);
    o = put32(o, e->ifs_n);
    o = put32(o, e->ifs_enc_n);
    o = put32(o, e->ifs_late_enc);
    o = put16(o, e->ifs_min_lead);
    o = put16(o, e->ifs_min_lead_enc);
    o = put16(o, e->ifs_max_used_enc);
    o = put16(o, e->dec_max);
    o = put16(o, e->dec_max_len);
    o = put16(o, e->enc_max);
    o = put16(o, e->enc_max_len);
    struct mg_role_stats *r = &g_mg_role_stats;
    o = put32(o, r->per_win);
    o = put32(o, r->per_hit);
    o = put32(o, r->per_empty);
    o = put32(o, r->per_deaf);
    o = put32(o, r->per_txwin);
    o = put32(o, r->per_ifs);
    o = put32(o, r->cen_ev);
    o = put32(o, r->cen_late);
    o = put32(o, r->per_err_n);
    o = put32(o, (uint32_t)r->per_err_sum);
    o = put16(o, r->per_win_max_us);
    o = put16(o, r->per_err_max);
    o = put32(o, r->lon_skip);
    o = put32(o, r->enc_defer);
    o = put32(o, r->enc_reuse);
    if (len == 1) {
        memset(r, 0, sizeof(*r));
        memset(&g_mg_phy_stats, 0, sizeof(g_mg_phy_stats));
        memset(e, 0, sizeof(*e));
        e->ifs_min_lead = e->ifs_min_lead_enc = 0xFFFF;
    }
    mg_irq_restore(s);
    *out_len = (uint8_t)(o - out);
    return 0;
}
