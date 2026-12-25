/* SPDX-License-Identifier: MIT */
/* otPlatRadio* on the gateware's 802.15.4 MAC, for ot-rcp on the soft core.
 *
 * The gateware runs a receiver on every 802.15.4 channel in the radio window (11-21) all the time; "receive on
 * channel n" selects which slot's frames the capture hands to the CPU and which slot transmits. It also does the
 * automatic ACK (with the frame-pending bit from its source-match table), CCA + CSMA-CA and the ACK wait, and reports
 * one result per GO (source 60: acked, no-ack, channel-access failure, sent, or a guard's cut). OpenThread's SubMac
 * does the retries, TX security, timed TX and energy-scan bookkeeping in software on top.
 *
 * The command words are the host interface's (the same words a host-side RCP writes): CFG 0x10, EN 0x11, PUSH 0x20,
 * GO 0x21, PUSH3 0x23, SRC_SHORT/EXT/CLEAR 0x24-0x26, TX_RESET 0x27. The read paths are IO page 9 (the gateware
 * contract, otrcp_regs.h): the RX capture ring, the MAC event FIFO (source-60 results), the energy registers, the
 * TX-buffer owner flag and the LO-away bit.
 *
 * Transmit power: OpenThread's power (otPlatRadioSetTransmitPower) is a ceiling, and on an image with the 802.15.4
 * transmit scale (feature word bit MG_ZTX_FLAGS2_ZTXPWR) a unicast to a peer heard recently also gets a power
 * policy: att = clamp(P_full + rssi(peer) - P_peer - target, 0, floor) dB below full scale, in the GO word [21:16],
 * the timed-TX control word and the automatic ACKs' table (one rule and one set of constants with a host-side
 * RCP on the same gateware: the MG_ZTX_* values of the generated register header).
 *
 * Thread 1.2 (CAPS MG_OTR_CAP_ZTHREAD: the gateware's Thread block, commands 0x58-0x5F through the same command
 * register, its source-47 events through the event FIFO): Enhanced ACKs built in gateware (secured with the MAC keys
 * held there, link-metrics probing IEs, the CSL IE), frame security for transmissions here (the radio then owns the
 * frame counter, shared with the gateware's secured Enhanced ACKs), timed transmissions at a sample stamp (CSL
 * transmitter, and every frame that carries a CSL IE, so its phase is exact), and the CSL receiver's sample time. */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <openthread/platform/crypto.h>
#include <openthread/platform/radio.h>
#include "hal/hal_timer.h"
#include "sdrsoc/arch.h"
#include "sdrsoc/rxcal.h"
#include "otrcp.h"

#define CMD_CFG 0x10u
#define CMD_EN 0x11u
#define CMD_PUSH 0x20u
#define CMD_GO 0x21u
#define CMD_PUSH3 0x23u
#define CMD_SRC_SHORT 0x24u
#define CMD_SRC_EXT 0x25u
#define CMD_SRC_CLEAR 0x26u
#define CMD_TX_RESET 0x27u
#define TXR_CLEAR 1u
#define TXR_CHAIN 2u
#define CFG_PAN 0
#define CFG_SHORT 2
#define CFG_EXT 4
#define CFG_ACK 12
#define CFG_MAC 24
#define CFG_CCA_THRESH 25
#define CFG_MAX_BACKOFFS 26
#define CFG_MAC_BASE 0x0Cu            /* cfg 24 b2 b3: CCA by energy and by carrier; b0 CSMA, b1 pend-all */
#define SRC_ENTRIES 8
#define CH_FIRST 11
#define CH_LAST 21
#define N_SLOTS (CH_LAST - CH_FIRST + 1)

/* source-60 result codes (the host's TX_STATUS_NAMES) */
enum { ST_ACKED, ST_NOACK, ST_CAF, ST_SENT, ST_EMPTY, ST_WATCHDOG, ST_DUTY, ST_RESET, ST_LOAWAY, ST_APCH, ST_OWNED };
#define SRC_TX_RESULT 60
#define SRC_ZTHREAD 47
#define CLAIM_RETRY_US 1000u
#define CLAIM_TRIES 20

#define GO_TIMEOUT_US 50000u          /* no result this long after GO (CSMA's worst case is ~36 ms): GO dropped or result lost */
#define ECHO_HOLD_US 20000u           /* our own frame heard back within this long after its result is dropped */
#define RESET_SETTLE_US 5000u         /* after a chain reset, before the frame is pushed again */
#define CCA_FLOOR_MARGIN_DB 6         /* the CCA threshold stays at least this far above the receiver's own noise floor */

/* the RCP's factory EUI-64 (Spinel HWADDR; the host keys its settings file on it): a build option, eight
 * comma-separated bytes (make OTRCP_EUI64=0x02,...); the default is a locally administered placeholder */
#ifdef OTRCP_EUI64
static const uint8_t eui64[8] = {OTRCP_EUI64};
#else
static const uint8_t eui64[8] = {0x02, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x00, 0x01};
#endif

static otRadioFrame tx_frame, rx_frame, ack_frame;
static uint8_t tx_psdu[OT_RADIO_FRAME_MAX_SIZE], rx_psdu[OT_RADIO_FRAME_MAX_SIZE], ack_psdu[OT_RADIO_FRAME_MAX_SIZE];
static otRadioState state = OT_RADIO_STATE_DISABLED;
static uint8_t channel = CH_FIRST;
static bool promisc, src_enabled;
/* OpenThread's transmit power: a ceiling once OpenThread sets one (tx_power_set); until then full scale */
static int8_t tx_power = (MG_ZTX_FULL_DEFAULT_DBM_X10 + 9) / 10, cca_thresh = -75;
static bool tx_power_set;
/* OpenThread's per-channel maximum (otPlatRadioSetChannelMaxTransmitPower / ...TargetPower), dBm, channels 11-26;
 * OT_RADIO_POWER_INVALID (127) = none. The lower of it and tx_power is the ceiling (ztx_cap). */
#define CH_VALID_MIN 11
#define CH_VALID_MAX 26
static int8_t chan_max[CH_VALID_MAX - CH_VALID_MIN + 1] = {
    OT_RADIO_POWER_INVALID, OT_RADIO_POWER_INVALID, OT_RADIO_POWER_INVALID, OT_RADIO_POWER_INVALID,
    OT_RADIO_POWER_INVALID, OT_RADIO_POWER_INVALID, OT_RADIO_POWER_INVALID, OT_RADIO_POWER_INVALID,
    OT_RADIO_POWER_INVALID, OT_RADIO_POWER_INVALID, OT_RADIO_POWER_INVALID, OT_RADIO_POWER_INVALID,
    OT_RADIO_POWER_INVALID, OT_RADIO_POWER_INVALID, OT_RADIO_POWER_INVALID, OT_RADIO_POWER_INVALID};
static uint16_t pan = 0xFFFF, short_addr = 0xFFFE;
static uint8_t ext_addr[8];           /* as OpenThread gives it: m8[0] is the first byte on air */
static uint16_t src_short[SRC_ENTRIES];
static uint8_t src_ext[SRC_ENTRIES][8];
static uint8_t n_short, n_ext;
static int16_t cfg_cache[32];         /* -1 = unknown */
static uint32_t flags2;               /* the image's feature word (X_OTR_FLAGS2): 0 on images without the register */
static bool zt_on;                    /* the Thread block is in the build (CAPS [7]) */
/* samples (60 MS/s) from the end of the SFD to a frame's SOF stamp: the image's receiver says which (X_OTR_FLAGS2) */
static int32_t sof_latency = MG_OTR_SOF_LATENCY_CHAN;

/* transmit state */
static enum { TX_IDLE, TX_CLAIM, TX_WAIT, TX_SETTLE, TX_DONE } tx_state;
static uint8_t tx_seq, tx_ar, tx_lost, tx_result, tx_ack_fp, tx_suspect, tx_claims;
static bool ack_seen;
static uint32_t tx_echo_until;
static uint8_t tx_echo_len;
static struct hal_timer tx_timer;
static volatile uint8_t tx_timer_fired, lapse_seen;
static uint8_t tx_clear;
static uint8_t tx_att;                /* dB below full scale of the frame in flight (0 without the transmit scale) */
static bool tx_zt;                    /* the frame in flight goes through the Thread block's timed transmitter */
static uint32_t zt_lead_until;        /* timed frame too far ahead to arm: arm at this MG_TMR_US time */
static bool zt_hold;
static uint32_t zt_t_sfd;             /* the timed frame's end of SFD (radio clock, low 32 bits) */
static void zt_go(void);
static bool hold_for_enh(otInstance *aInstance, unsigned slot);

/* energy scan */
static bool ed_on;
static struct hal_timer ed_timer;
static volatile uint8_t ed_timer_fired;

static void cmd(uint32_t w)
{
    while (mg_rd(MG_CMD_SPACE) == 0) {
    }
    mg_wr(MG_CMD, w);
}

static void cfg(unsigned n, uint8_t v)
{
    if (cfg_cache[n] == v) {
        return;
    }
    cfg_cache[n] = v;
    cmd((CMD_CFG << 24) | (n << 16) | v);
}

static bool pend_all(void) { return !src_enabled; }
static void cfg_mac(bool csma) { cfg(CFG_MAC, CFG_MAC_BASE | (csma ? 1u : 0u) | (pend_all() ? 2u : 0u)); }
static void update_ack(void) { cfg(CFG_ACK, (state != OT_RADIO_STATE_DISABLED && !promisc) ? 1 : 0); }

static void ztx_ack_table(uint8_t ch);
static void probes_write(bool luts_only_if_moved);

static void capture_slot(uint8_t ch)
{
    channel = ch;
    ztx_ack_table(ch);
    if (zt_on) {
        probes_write(true);           /* the metric tables are on this channel's scale */
    }
    cmd((CMD_EN << 24) | (1u << 8) | (unsigned)(ch - CH_FIRST));   /* receivers stay on; make sure this one is */
    mg_wr(MG_X_OTR_RX_CTRL, MG_OTR_RXC_ENABLE | (unsigned)(ch - CH_FIRST) << MG_OTR_RXC_SLOT_SHIFT);
}

static uint8_t ed_code(uint32_t base, uint8_t ch)
{
    unsigned slot = (unsigned)(ch - CH_FIRST);
    return (uint8_t)(mg_rd(base + 4 * (slot / 4)) >> (8 * (slot % 4)));
}

static bool lo_away(void) { return (mg_rd(MG_X_OTR_LO) & MG_OTR_LO_AWAY) != 0; }

/* ---- RSSI: the receiver's log code to dBm ---------------------------------------------------------------------------
 * Built-in scale: the host-side calibration at receive gain 40 (per-channel offsets, effective noise figure 42 dB).
 * The receive calibration block (sdrsoc/rxcal.h) moves it: its zoff + the channel's zch + the gain motion since its
 * ref_gain (mg_rxcal_z_q8). Codes below 16 are the receiver's linear value, above that 8 codes per octave (0.376 dB). */
static const int16_t off100[N_SLOTS] = {-10300, -10390, -10430, -10430, -10400, -10330, -10230, -10080, -9910,
                                        -9760, -9500};
static const int16_t low100[16] = {1505, 1982, 2204, 2350, 2459, 2547, 2619, 2681, 2736, 2784, 2827, 2867, 2903,
                                   2937, 2968, 2997};
static unsigned ch_index(uint8_t ch) { return (unsigned)((ch >= CH_FIRST && ch <= CH_LAST ? ch : 13) - CH_FIRST); }
static int8_t code_dbm_z(uint32_t code, uint8_t ch, int32_t z_q8)
{
    code &= 0xFF;
    int32_t l100 = code < 16 ? low100[code] : (int32_t)(376 * code / 10 + 2448);
    int32_t d = l100 + off100[ch_index(ch)] - 2448 + 3400 + z_q8 * 100 / 256;
    d = d >= 0 ? (d + 50) / 100 : -((-d + 50) / 100);
    return (int8_t)(d < -127 ? -127 : d > 0 ? 0 : d);
}
static int8_t code_dbm(uint32_t code, uint8_t ch) { return code_dbm_z(code, ch, mg_rxcal_z_q8(ch)); }

/* ---- CCA threshold (cfg 25): OpenThread's dBm on the energy register's scale, which is the frame RSSI's ---------------
 * The gateware's energy CCA is busy while the slot's energy code exceeds cfg 25. The threshold converts at the current
 * calibration and channel, clamped to CCA_FLOOR_MARGIN_DB above the noise floor (the block's channel-13 floor at the
 * live gain, tilted per channel like the built-in offsets): taken literally, a threshold under the floor makes every
 * CCA busy. Re-done before each transmission when any input changed. */
/* ---- measured floor: the energy registers' idle level per slot -------------------------------------------------------
 * Every FLOOR_SAMPLE_US the port reads ED_LIVE of all 11 slots (not while it transmits or the LO is away), converts
 * each code to dBm with the calibration in force at that moment (so the value is referred to the input and survives a
 * gain step) and keeps the last FLOOR_N per slot with the gain they were taken at. The floor is the FLOOR_PCTL quantile
 * of the samples at the current gain (all samples while fewer than FLOOR_MIN_N are at it), once FLOOR_MIN_N exist: the
 * same rule as a host-side RCP's band-report floor (10th percentile over 60 s), here on the
 * CCA's own measure. Until then the block's model floor holds. cfg 25 is re-derived at every sample tick (gain steps,
 * floor moves), not only before a transmission. */
#define FLOOR_SAMPLE_US 1000000u
#define FLOOR_N 60                    /* 60 s of samples */
#define FLOOR_MIN_N 20
#define FLOOR_PCTL_X100 10
static struct hal_timer floor_timer;
static volatile uint8_t floor_fired;
static int16_t floor_s100[N_SLOTS][FLOOR_N];   /* dBm x 100, input-referred, calibration applied */
static uint8_t floor_gain[FLOOR_N];             /* the live gain at each sample (0xFF unknown) */
static uint8_t floor_n, floor_w;
static int16_t floor_meas100[N_SLOTS];
static uint32_t floor_total, floor_at[N_SLOTS];  /* samples taken; the sample count each slot's floor was computed at */
static void floor_timer_cb(void *arg) { (void)arg; floor_fired = 1; otrcp_kick(); }

/* one slot's measured floor (dBm x 100) into *out, false while too few samples; computed only when asked for and
 * only once per new sample (a slot's quantile is an insertion sort of up to 60 values, ~50 us on the core: the
 * transmit channel's slot is the one asked for, so the sampler's event stays short) */
static bool floor_meas(unsigned k, int32_t *out)
{
    if (floor_at[k] == floor_total && floor_total) {
        *out = floor_meas100[k];
        return floor_meas100[k] != INT16_MIN;
    }
    floor_at[k] = floor_total;
    floor_meas100[k] = INT16_MIN;
    int g = mg_rxcal_live_gain();
    uint8_t gk = g < 0 ? 0xFF : (uint8_t)g;
    unsigned same = 0;
    for (unsigned i = 0; i < floor_n; i++) {
        same += floor_gain[i] == gk;
    }
    bool use_same = same >= FLOOR_MIN_N;
    if ((use_same ? same : floor_n) < FLOOR_MIN_N) {
        return false;
    }
    int16_t v[FLOOR_N];
    unsigned m = 0;
    for (unsigned i = 0; i < floor_n; i++) {
        if (!use_same || floor_gain[i] == gk) {
            int16_t x = floor_s100[k][i];
            unsigned j = m++;
            while (j > 0 && v[j - 1] > x) {
                v[j] = v[j - 1];
                j--;
            }
            v[j] = x;
        }
    }
    floor_meas100[k] = v[FLOOR_PCTL_X100 * (m - 1) / 100];
    *out = floor_meas100[k];
    return true;
}

static void floor_sample(void)
{
    if (tx_state != TX_IDLE || lo_away()) {
        return;                               /* our own transmission or another LO epoch is not the floor */
    }
    int g = mg_rxcal_live_gain();
    for (unsigned k = 0; k < N_SLOTS; k++) {
        uint8_t ch = (uint8_t)(CH_FIRST + k);
        uint32_t c = ed_code(MG_X_OTR_ED_LIVE0, ch) & 0xFF;
        int32_t l100 = c < 16 ? low100[c] : (int32_t)(376 * c / 10 + 2448);
        floor_s100[k][floor_w] = (int16_t)(l100 + off100[k] - 2448 + 3400 + mg_rxcal_z_q8(ch) * 100 / 256);
    }
    floor_gain[floor_w] = g < 0 ? 0xFF : (uint8_t)g;
    floor_w = (uint8_t)((floor_w + 1) % FLOOR_N);
    if (floor_n < FLOOR_N) {
        floor_n++;
    }
    floor_total++;
    otrcp_stats.floor_samples++;
}

static struct { int16_t target; uint8_t ch; int32_t z_q8; bool valid; } cca_last;
static void cca_apply(uint8_t ch)
{
    int32_t z = mg_rxcal_z_q8(ch);
    /* the floor referred to the input: measured on this slot, else the block's channel-13 floor tilted per channel
     * (constant over gain; the gain motion only moves the code it lands on, through z) */
    int32_t floor100;
    bool measured = floor_meas(ch_index(ch), &floor100);
    if (!measured) {
        floor100 = 100 * (int32_t)g_mg_rxcal.floor_dbm + off100[ch_index(ch)] - off100[13 - CH_FIRST];
    } else {
        otrcp_stats.floor_meas_dbm = (int8_t)(floor100 / 100);
    }
    int32_t low = (floor100 + 100 * CCA_FLOOR_MARGIN_DB + (floor100 >= 0 ? 50 : -50)) / 100;
    int16_t target = (int16_t)(cca_thresh > low ? cca_thresh : low);
    if (cca_last.valid && cca_last.target == target && cca_last.ch == ch && cca_last.z_q8 == z) {
        return;
    }
    unsigned c = 0;
    while (c < 255 && code_dbm_z(c, ch, z) < target) {
        c++;
    }
    cca_last.target = target;
    cca_last.ch = ch;
    cca_last.z_q8 = z;
    cca_last.valid = true;
    otrcp_stats.cca_code = (uint8_t)c;
    otrcp_stats.cca_dbm = (int8_t)target;
    otrcp_stats.cca_floor_measured = measured;
    cfg(CFG_CCA_THRESH, (uint8_t)c);
}


static uint8_t alen(unsigned mode) { return mode == 2 ? 2 : mode == 3 ? 8 : 0; }

/* ---- the MAC header: addresses, security and IE offsets (802.15.4-2015 7.2, Table 7-2) ---------------------------- */
struct mhr {
    uint8_t ftype, sec, ar, ver, seqp, iep, dmode, smode, seq;
    uint16_t dpan;                    /* 0xFFFF when absent */
    uint8_t dst[8], src[8];           /* as on air (little-endian); short addresses in [0..1] */
    uint8_t o_aux;                    /* offset of the auxiliary security header (= end of the addressing fields) */
};

static bool mhr_parse(const uint8_t *f, unsigned len, struct mhr *h)
{
    if (len < 3) {
        return false;
    }
    unsigned fc = f[0] | f[1] << 8;
    h->ftype = fc & 7;
    h->sec = (fc >> 3) & 1;
    h->ar = (fc >> 5) & 1;
    unsigned comp = (fc >> 6) & 1, seqsup = (fc >> 8) & 1;
    h->iep = (fc >> 9) & 1;
    h->dmode = (fc >> 10) & 3;
    h->ver = (fc >> 12) & 3;
    h->smode = (fc >> 14) & 3;
    bool v2 = h->ver == 2, dp = h->dmode >= 2, sp = h->smode >= 2, both_ext = h->dmode == 3 && h->smode == 3, dpan, span;
    h->seqp = !(v2 && seqsup);
    if (v2) {
        if (dp && sp) dpan = both_ext ? !comp : true;
        else if (dp) dpan = !comp;
        else if (sp) dpan = false;
        else dpan = comp;
        span = sp && !comp && !(dp && both_ext);
    } else {
        dpan = dp;
        span = sp && !comp;
    }
    unsigned o = 2 + (h->seqp ? 1 : 0);
    h->seq = h->seqp ? f[2] : 0;
    h->dpan = 0xFFFF;
    if (o + (dpan ? 2 : 0) + alen(h->dmode) + (span ? 2 : 0) + alen(h->smode) > len) {
        return false;
    }
    if (dpan) {
        h->dpan = f[o] | f[o + 1] << 8;
        o += 2;
    }
    memcpy(h->dst, &f[o], alen(h->dmode));
    o += alen(h->dmode);
    if (span) {
        o += 2;
    }
    memcpy(h->src, &f[o], alen(h->smode));
    o += alen(h->smode);
    h->o_aux = (uint8_t)o;
    return true;
}

/* ---- transmit power ------------------------------------------------------------------------------------------------
 * The same rule and numbers as a host-side RCP on this gateware uses (the MG_ZTX_* constants come from the gateware's
 * register table): unicast to a peer heard within MG_ZTX_STALE_S on the receiver's scale (its frames' RSSI, EMA 1/8 per
 * frame) gets att = clamp(P_full + rssi - P_peer - target, 0, floor), rounded to the nearest dB, with P_peer the
 * unknown peer's assumed +20 dBm; broadcast, a retransmission, a stale peer or a peer under a NO_ACK penalty go at
 * full scale; a NO_ACK after an attenuated attempt holds that peer at full scale for MG_ZTX_PENALTY_S. OpenThread's
 * own power, once it sets one, is a ceiling on top (att >= P_full - power). Automatic ACKs: the gateware's 64-entry
 * table by the acked frame's RSSI code, computed with P_peer at each entry's lowest code. All of it only with the
 * transmit scale in the image; otherwise every frame goes at full scale as before.
 *
 * The host's two inputs come with the receive calibration block (sdrsoc/rxcal.h, vendor command 0xFFF4): P_full (its
 * measured figure on this receiver's scale; the built-in assumption until it sends one) and the mode. The default mode
 * OBSERVES: the rule runs and counts (g_mg_ztx) but frames and the ACK table carry only OpenThread's ceiling; APPLY puts
 * the rule's attenuation on the air. A host-side RCP's `observe` / `on` are the same two behaviours. */
#define ZTX_PEERS 8
static struct ztx_peer { uint8_t mode, addr[8]; int16_t rssi_q4; uint32_t t_s, pen_s; } ztx_peers[ZTX_PEERS];
static bool ztx_hw;
static struct { uint8_t ch, cap, apply; int32_t z_q8, p_full; bool valid; } ztx_tab_last;
static uint32_t ztx_seq_seen;        /* g_mg_rxcal.seq the ACK table was last checked at */

static uint32_t now_s(void) { return (uint32_t)(otrcp_clk64() / 1000000u); }
static int32_t fdiv(int32_t a, int32_t b) { return a >= 0 ? a / b : -((-a + b - 1) / b); }   /* floor, b > 0 */

/* the rule at a peer RSSI (1/16 dB), in whole dB */
static unsigned ztx_rule(int32_t rssi_q4)
{
    /* P_full + rssi - P_peer - target, target = -MG_ZTX_TARGET_DBM_NEG: x 160 (P_full is x 10, rssi x 16) */
    int32_t x160 = mg_rxcal_p_full_x10() * 16 + rssi_q4 * 10 -
                   ((int32_t)MG_ZTX_PEER_DBM - (int32_t)MG_ZTX_TARGET_DBM_NEG) * 160;
    int32_t a = fdiv(x160 + 80, 160);
    return (unsigned)(a < 0 ? 0 : a > (int32_t)MG_ZTX_FLOOR_DB ? (int32_t)MG_ZTX_FLOOR_DB : a);
}

/* OpenThread's ceiling on a channel as an attenuation: ceil(P_full - ceiling), the ceiling being the lower of its
 * transmit power (once it sets one) and the channel's maximum power (once it sets one); 0 without either */
static unsigned ztx_cap(uint8_t ch)
{
    int32_t ceil_dbm = tx_power_set ? tx_power : OT_RADIO_POWER_INVALID;
    if (ch >= CH_VALID_MIN && ch <= CH_VALID_MAX && chan_max[ch - CH_VALID_MIN] < ceil_dbm) {
        ceil_dbm = chan_max[ch - CH_VALID_MIN];
    }
    if (ceil_dbm >= OT_RADIO_POWER_INVALID) {
        return 0;
    }
    int32_t a = -fdiv(-(mg_rxcal_p_full_x10() - 10 * ceil_dbm), 10);
    return (unsigned)(a < 0 ? 0 : a > (int32_t)MG_ZTX_ATT_MAX ? (int32_t)MG_ZTX_ATT_MAX : a);
}

static struct ztx_peer *ztx_find(uint8_t mode, const uint8_t *addr, bool make)
{
    struct ztx_peer *victim = NULL;
    for (unsigned k = 0; k < ZTX_PEERS; k++) {
        struct ztx_peer *e = &ztx_peers[k];
        if (e->mode == mode && !memcmp(e->addr, addr, alen(mode))) {
            return e;
        }
        /* a free entry first, else the least recently heard */
        if (victim == NULL || (victim->mode != 0 && (e->mode == 0 || (int32_t)(e->t_s - victim->t_s) < 0))) {
            victim = e;
        }
    }
    if (!make) {
        return NULL;
    }
    memset(victim, 0, sizeof(*victim));
    victim->mode = mode;
    memcpy(victim->addr, addr, alen(mode));
    return victim;
}

/* a good frame from a source heard at dbm */
static void ztx_heard(const struct mhr *h, int8_t dbm)
{
    if (h->smode < 2) {
        return;
    }
    uint32_t t = now_s();
    struct ztx_peer *e = ztx_find(h->smode, h->src, true);
    if (e->t_s == 0 || t - e->t_s > MG_ZTX_STALE_S) {
        e->rssi_q4 = (int16_t)(dbm * 16);
    } else {
        e->rssi_q4 = (int16_t)(e->rssi_q4 + fdiv(dbm * 16 - e->rssi_q4, 1 << MG_ZTX_EMA_SHIFT));
    }
    e->t_s = t ? t : 1;
}

/* the attenuation of this transmission */
static unsigned ztx_for_tx(const otRadioFrame *f)
{
    struct mhr h;
    unsigned att = 0;
    if (!ztx_hw) {
        return 0;
    }
    if (mhr_parse(f->mPsdu, f->mLength - 2u, &h) && h.dmode >= 2 && !f->mInfo.mTxInfo.mIsARetx &&
        !(h.dmode == 2 && h.dst[0] == 0xFF && h.dst[1] == 0xFF)) {
        struct ztx_peer *e = ztx_find(h.dmode, h.dst, false);
        uint32_t t = now_s();
        if (e != NULL && t - e->t_s <= MG_ZTX_STALE_S && (int32_t)(e->pen_s - t) <= 0) {
            att = ztx_rule(e->rssi_q4);
        }
    }
    g_mg_ztx.frames++;
    if (att) {
        g_mg_ztx.would++;
        g_mg_ztx.would_db += att;
    }
    if (!mg_rxcal_tx_apply()) {
        att = 0;                              /* observe: counted above, not sent */
    } else if (att) {
        g_mg_ztx.applied++;
    }
    otrcp_stats.tx_att_rule = (uint8_t)att;
    unsigned cap = ztx_cap(f->mChannel);
    att = att > cap ? att : cap;
    otrcp_stats.tx_att_last = (uint8_t)att;
    return att;
}

static void ztx_noack(const otRadioFrame *f)
{
    struct mhr h;
    if (tx_att == 0 || !mhr_parse(f->mPsdu, f->mLength - 2u, &h) || h.dmode < 2) {
        return;
    }
    struct ztx_peer *e = ztx_find(h.dmode, h.dst, false);
    if (e != NULL) {
        e->pen_s = now_s() + MG_ZTX_PENALTY_S;
        otrcp_stats.tx_att_penalty++;
    }
}

/* the automatic ACKs' table for the channel in use, re-sent when the channel, the calibration or the ceiling moved */
static void ztx_ack_table(uint8_t ch)
{
    if (!ztx_hw) {
        return;
    }
    ztx_seq_seen = g_mg_rxcal.seq;
    int32_t z = mg_rxcal_z_q8(ch), pf = mg_rxcal_p_full_x10();
    unsigned cap = ztx_cap(ch), apply = mg_rxcal_tx_apply() ? 1u : 0u;
    if (ztx_tab_last.valid && ztx_tab_last.cap == cap && ztx_tab_last.apply == apply &&
        (!apply || (ztx_tab_last.ch == ch && ztx_tab_last.z_q8 == z && ztx_tab_last.p_full == pf))) {
        return;
    }
    for (unsigned k = 0; k < MG_ZTX_LUT_N; k++) {
        unsigned a = apply ? ztx_rule(code_dbm_z(k << MG_ZTX_LUT_SHIFT, ch, z) * 16) : 0u;   /* observe: the ceiling only */
        a = a > cap ? a : cap;
        cmd((MG_ZTX_CMD_ZTXPWR << 24) | (a << 8) | k);
    }
    ztx_tab_last.ch = ch;
    ztx_tab_last.z_q8 = z;
    ztx_tab_last.cap = (uint8_t)cap;
    ztx_tab_last.apply = (uint8_t)apply;
    ztx_tab_last.p_full = pf;
    ztx_tab_last.valid = true;
    otrcp_stats.ztx_tables++;
}

/* ---- Thread 1.2 through the gateware's Thread block (CAPS MG_OTR_CAP_ZTHREAD) ---------------------------------------
 * Configuration words go out through the command register as a host-side RCP would send them (the guard keeps the host's
 * out while the RCP is active); results come back as source-47 words in the event FIFO. */
#define KEY_INDEX_MIN 1u
#define KEY_INDEX_MAX 0x80u
#define FC_GAP 64u                    /* counter values a frame secured here skips: the gateware's secured Enhanced
                                         ACKs may have used up to this many not yet reported (no nonce twice) */
#define ENH_HOLD_US 50000u            /* a received 2015 frame waits this long for its Enhanced ACK's event */
#define ZT_ARM_MAX_US 100000u         /* the timed transmitter takes a time at most 2^23 samples (139 ms) ahead */
#define ZT_ARM_EARLY_US 50000u        /* ... further ahead: armed this long before */
#define ZT_ASAP_US 1000u              /* an untimed frame with a CSL IE: sent this long after the call (exact phase) */
#define CSL_ACCURACY_PPM 5            /* the sample clock: -0.44 ppm measured against GPS, margin for temperature */
#define CSL_UNCERTAINTY_10US 1        /* stamps and timed transmissions are sample-exact at the gateware's ports */
#define IE_ID_CSL 0x1Au
#define N_HELD 4

static uint16_t zt_flags_now;
static uint8_t mac_keys[3][16];       /* [MG_ZT_KSLOT_PREV, CUR, NEXT] */
static uint8_t key_index;
static bool keys_set;
static uint32_t fc_next, fc_prev;     /* the current and the previous key's next frame counter */
static uint16_t csl_period;           /* 10-symbol units; 0 = CSL receiver off */
static uint32_t csl_sample_us;        /* the next CSL sample time on the radio clock (low 32 bits) */
static uint32_t gps_extra;            /* samples the GPS carrier correction adds to the transmit path */
static struct probe { bool used; uint16_t short_addr; uint8_t ext_be[8]; uint8_t sels[2], n; } probes[MG_ZT_N_IE / 2];
static struct { uint8_t ch; int32_t z_q8; uint8_t sent; } lut_last;

/* Enhanced ACK events seen and received frames waiting for theirs (matched by slot + sequence number) */
static struct enh_ev { bool used; uint8_t slot, seq, status, fp, secured, kidx; uint32_t fcnt, t_us; } enh_recent[N_HELD];
static struct held { bool used; uint8_t slot, seq; uint32_t t_us; otRadioFrame fr; uint8_t psdu[OT_RADIO_FRAME_MAX_SIZE]; } held[N_HELD];
static uint32_t zt_hdr, zt_ext[2];
static uint8_t zt_ext_wait;

static uint8_t kidx_prev(uint8_t k) { return k == KEY_INDEX_MIN ? KEY_INDEX_MAX : (uint8_t)(k - 1); }
static uint8_t kidx_next(uint8_t k) { return k == KEY_INDEX_MAX ? KEY_INDEX_MIN : (uint8_t)(k + 1); }
static void zt_cfg(unsigned field, unsigned v) { cmd((MG_ZT_CMD_THR_CFG << 24) | (field << 20) | (v & 0xFFFFu)); }
static void zt_ie(unsigned field, unsigned entry, unsigned v)
{
    cmd((MG_ZT_CMD_ENH_IE << 24) | (field << 21) | ((entry & 3u) << 19) | (v & 0xFFFFu));
}

static void zt_fcnt(void)
{
    zt_cfg(MG_ZT_F_FCNT_LO, fc_next & 0xFFFF);
    zt_cfg(MG_ZT_F_FCNT_HI, fc_next >> 16);
    zt_cfg(MG_ZT_F_FCNT2_LO, fc_prev & 0xFFFF);
    zt_cfg(MG_ZT_F_FCNT2_HI, fc_prev >> 16);
}

/* Enhanced ACKs for 2015 frames, Frame Pending from the table for data frames too (Thread 1.2's rule), secured
 * Enhanced ACKs once keys are set, the CSL IE in every Enhanced ACK while the CSL receiver is on */
static void zt_flags(void)
{
    uint16_t f = MG_ZT_FL_ENH | MG_ZT_FL_FP_DATA | (keys_set ? MG_ZT_FL_SEC : 0) |
                 (csl_period ? (MG_ZT_FL_CSL | MG_ZT_FL_CSL_ALL) : 0);
    zt_cfg(MG_ZT_F_PERIOD, csl_period);
    zt_cfg(MG_ZT_F_FLAGS, f);
    zt_flags_now = f;
}

static void zt_keys(void)
{
    static const uint8_t slot_of[3] = {MG_ZT_KSLOT_PREV, MG_ZT_KSLOT_CUR, MG_ZT_KSLOT_NEXT};
    uint8_t idx[3] = {kidx_prev(key_index), key_index, kidx_next(key_index)};
    for (unsigned k = 0; k < 3; k++) {
        for (unsigned c = 0; c < 8; c++) {
            cmd((MG_ZT_CMD_KEY << 24) | (c << 21) | ((unsigned)slot_of[k] << 19) | mac_keys[k][2 * c] |
                (unsigned)mac_keys[k][2 * c + 1] << 8);
        }
        zt_cfg(MG_ZT_F_KIDX, (unsigned)slot_of[k] << 8 | idx[k]);
    }
}

/* a radio-clock time (us, low 32 bits) -> the 24-bit sample stamp; false while the samples stop. One CLK_LO read
 * latches the sample stamp beside it; the radio clock's sub-microsecond phase is not known (up to 1 us) */
static bool clk_to_stamp(uint32_t t_us, uint32_t *stamp, int32_t *ahead_us)
{
    uint32_t s = mg_irq_save();
    uint32_t c = mg_rd(MG_X_OTR_CLK_LO), n = mg_rd(MG_X_OTR_CLK_NOW);
    mg_irq_restore(s);
    if (!(n & MG_OTR_CLKN_RUNNING)) {
        return false;
    }
    int32_t d = (int32_t)(t_us - c);
    *ahead_us = d;
    *stamp = (n + (uint32_t)d * 60u) & 0xFFFFFFu;
    return true;
}

/* ---- link-metrics probing (the Enhanced ACK's vendor IE, Thread OUI, subtype 0) ------------------------------------
 * Each initiator takes two table entries (its short and its extended address: the frame acked may carry either);
 * the metric bytes are patched in by the gateware from the acked frame's RSSI code through three tables written here
 * on the receiver's scale: A = LQI, B = link margin over the receive sensitivity (0-130 dB -> 0-255), C = RSSI
 * (-130..0 dBm -> 0-255), as OpenThread's link metrics compute them. */
static uint8_t lut_value(unsigned sel, int32_t dbm)
{
    int32_t v;
    if (sel == MG_ZT_SEL_A) {
        v = dbm <= -100 ? 0 : dbm >= -40 ? 255 : (dbm + 100) * 255 / 60;
    } else if (sel == MG_ZT_SEL_B) {
        int32_t mrg = dbm - mg_rxcal_sens_dbm();
        v = (mrg < 0 ? 0 : mrg > 130 ? 130 : mrg) * 255 / 130;
    } else {
        v = (dbm + 130) * 255 / 130;
        v = v < 0 ? 0 : v > 255 ? 255 : v;
    }
    return (uint8_t)v;
}

static void probes_write(bool luts_only_if_moved)
{
    int32_t z = mg_rxcal_z_q8(channel);
    uint8_t want = 0;
    for (unsigned k = 0; k < MG_ZT_N_IE / 2; k++) {
        for (unsigned j = 0; probes[k].used && j < probes[k].n; j++) {
            want |= (uint8_t)(1u << probes[k].sels[j]);
        }
    }
    bool moved = lut_last.ch != channel || lut_last.z_q8 != z;
    for (unsigned sel = MG_ZT_SEL_A; sel <= MG_ZT_SEL_C; sel++) {
        if (!(want & (1u << sel)) || (!moved && (lut_last.sent & (1u << sel)))) {
            continue;
        }
        for (unsigned c = 0; c < 256; c++) {
            cmd((MG_ZT_CMD_ENH_IE << 24) | (MG_ZT_IE_LUT << 21) | (sel << 16) | (c << 8) |
                lut_value(sel, code_dbm_z(c, channel, z)));
        }
    }
    if (moved) {
        lut_last.sent = 0;
    }
    lut_last.sent |= want;
    lut_last.ch = channel;
    lut_last.z_q8 = z;
    if (luts_only_if_moved) {
        return;
    }
    unsigned e = 0;
    for (unsigned k = 0; k < MG_ZT_N_IE / 2; k++) {
        struct probe *p = &probes[k];
        if (!p->used) {
            continue;
        }
        uint8_t blob[6 + 2] = {(uint8_t)(4 + p->n), 0x00, 0x9B, 0xB8, 0xEA, 0x00, 0, 0};
        unsigned patch = 0;
        for (unsigned j = 0; j < p->n; j++) {
            patch |= ((6u + j) | (unsigned)p->sels[j] << 4) << (8 * j);
        }
        for (unsigned form = 0; form < 2 && e < MG_ZT_N_IE; form++) {
            uint16_t q[4] = {0, 0, 0, 0};
            unsigned mode;
            if (form == 0) {
                if (p->short_addr >= 0xFFFE) {
                    continue;
                }
                mode = 2;
                q[0] = p->short_addr;
            } else {
                mode = 3;             /* the address as the frame carries it, read as a little-endian integer */
                for (unsigned i = 0; i < 4; i++) {
                    q[i] = (uint16_t)(p->ext_be[7 - 2 * i] | p->ext_be[6 - 2 * i] << 8);
                }
            }
            zt_ie(MG_ZT_IE_CFG, e, 0);                    /* off while it is rewritten */
            for (unsigned i = 0; i < 4; i++) {
                zt_ie(MG_ZT_IE_ADDR0 + i, e, q[i]);
            }
            for (unsigned i = 0; i < 6u + p->n; i++) {
                zt_ie(MG_ZT_IE_BLOB, e, i << 8 | blob[i]);
            }
            zt_ie(MG_ZT_IE_PATCH, e, patch);
            zt_ie(MG_ZT_IE_CFG, e, mode | (6u + p->n) << 4);
            e++;
        }
    }
    for (; e < MG_ZT_N_IE; e++) {
        zt_ie(MG_ZT_IE_CFG, e, 0);
    }
}

/* CCM* for 802.15.4 (802.15.4-2015 9.3, NIST SP 800-38C with L = 2 and a 13-byte nonce) over OpenThread's AES-ECB
 * platform function, in place: a[0..a_len) authenticated, m[0..m_len) encrypted, MIC (mic bytes) after m */
static uint32_t aes_ctx_mem[128];      /* the AES context of OpenThread's crypto platform (mbedTLS: ~280 bytes) */
static bool ccm_star(const uint8_t *key, const uint8_t *nonce, const uint8_t *a, unsigned a_len, uint8_t *m,
                     unsigned m_len, unsigned mic)
{
    otCryptoContext ctx = {aes_ctx_mem, sizeof(aes_ctx_mem)};
    otCryptoKey k = {key, 16, 0};
    uint8_t x[16], blk[16], s[16];
    bool ok = otPlatCryptoAesInit(&ctx) == OT_ERROR_NONE && otPlatCryptoAesSetKey(&ctx, &k) == OT_ERROR_NONE;
    /* the MIC: CBC-MAC over B0, the length-prefixed a, then m */
    blk[0] = (uint8_t)((a_len ? 0x40 : 0) | ((mic - 2) / 2) << 3 | 1);
    memcpy(&blk[1], nonce, 13);
    blk[14] = (uint8_t)(m_len >> 8);
    blk[15] = (uint8_t)m_len;
    ok = ok && otPlatCryptoAesEncrypt(&ctx, blk, x) == OT_ERROR_NONE;
    unsigned i = 0, fill = 2;
    memset(blk, 0, 16);
    blk[0] = (uint8_t)(a_len >> 8);
    blk[1] = (uint8_t)a_len;
    for (unsigned part = 0; part < 2 && ok; part++) {      /* 0: a (after its length), 1: m (from a fresh block) */
        const uint8_t *src = part ? m : a;
        unsigned len = part ? m_len : a_len;
        if (part) {
            fill = 0;
            memset(blk, 0, 16);
        }
        for (i = 0; i < len || fill; ) {
            while (fill < 16 && i < len) {
                blk[fill++] = src[i++];
            }
            if (fill == 0) {
                break;
            }
            for (unsigned j = 0; j < 16; j++) {
                blk[j] ^= x[j];
            }
            ok = ok && otPlatCryptoAesEncrypt(&ctx, blk, x) == OT_ERROR_NONE;
            memset(blk, 0, 16);
            fill = 0;
        }
    }
    /* encryption: counter blocks A_i = 1 | nonce | i; S_0 masks the MIC */
    uint8_t ctr[16];
    ctr[0] = 1;
    memcpy(&ctr[1], nonce, 13);
    for (unsigned c = 0; ok && c * 16 < m_len + 16; c++) {
        ctr[14] = (uint8_t)(c >> 8);
        ctr[15] = (uint8_t)c;
        ok = otPlatCryptoAesEncrypt(&ctx, ctr, s) == OT_ERROR_NONE;
        if (c == 0) {
            for (unsigned j = 0; j < mic; j++) {
                m[m_len + j] = x[j] ^ s[j];
            }
            continue;
        }
        for (unsigned j = 0; j < 16 && (c - 1) * 16 + j < m_len; j++) {
            m[(c - 1) * 16 + j] ^= s[j];
        }
    }
    otPlatCryptoAesFree(&ctx);
    return ok;
}

/* ---- frame security for transmissions (OT_RADIO_CAPS_TRANSMIT_SEC with the Thread block) ----------------------------
 * As OpenThread's own radios do it: unless OpenThread already did (mIsSecurityProcessed), a key-id-mode-1 frame gets
 * the key index and the next frame counter (unless mIsHeaderUpdated), then CCM*: the header (with header IEs) is
 * authenticated, the rest encrypted for levels 5-7 (authenticated only for 1-3), MIC in the footer. The nonce is our
 * extended address, the frame counter, the level. The counter is shared with the gateware's secured Enhanced ACKs:
 * a frame here takes fc_next + FC_GAP and moves the gateware's counter past it. */
static bool tx_security(otRadioFrame *f)
{
    static const uint8_t mic_len[4] = {0, 4, 8, 16};
    struct mhr h;
    uint8_t *p = f->mPsdu;
    unsigned n = f->mLength - 2u;     /* without the FCS (the gateware computes it) */
    if (!zt_on || f->mInfo.mTxInfo.mIsSecurityProcessed || !mhr_parse(p, n, &h) || !h.sec) {
        return true;
    }
    unsigned o = h.o_aux, end = o + 6u;
    if (end > n) {
        return false;
    }
    uint8_t sc = p[o], level = sc & 7, kim = (sc >> 3) & 3;
    unsigned m = mic_len[level & 3];
    if (kim != 1 || (h.ver == 2 && (sc >> 5) & 1) || level == 0 || level == 4 || end + m > n || !keys_set) {
        otrcp_stats.tx_sec_refused++;
        return false;                 /* OpenThread leaves only key id mode 1 with a frame counter to the radio */
    }
    if (!f->mInfo.mTxInfo.mIsHeaderUpdated) {
        uint32_t c = fc_next + FC_GAP;
        fc_next = c + 1;
        zt_fcnt();
        p[o + 1] = (uint8_t)c;
        p[o + 2] = (uint8_t)(c >> 8);
        p[o + 3] = (uint8_t)(c >> 16);
        p[o + 4] = (uint8_t)(c >> 24);
        p[o + 5] = key_index;
    }
    if (h.iep) {                      /* header IEs belong to the authenticated header */
        while (end + 2 <= n - m) {
            unsigned d = p[end] | p[end + 1] << 8, eid = (d >> 7) & 0xFF;
            end += 2 + (d & 0x7F);
            if (eid == 0x7E || eid == 0x7F) {
                break;
            }
        }
        if (end > n - m) {
            end = n - m;
        }
    }
    uint8_t ki = p[o + 5];
    const uint8_t *key = ki == key_index ? mac_keys[1] : ki == kidx_prev(key_index) ? mac_keys[0] :
                         ki == kidx_next(key_index) ? mac_keys[2] : NULL;
    if (key == NULL) {
        otrcp_stats.tx_sec_refused++;
        return false;
    }
    uint8_t nonce[13];
    for (unsigned k = 0; k < 8; k++) {
        nonce[k] = ext_addr[7 - k];   /* big-endian: ext_addr is in over-the-air order */
    }
    for (unsigned k = 0; k < 4; k++) {
        nonce[8 + k] = p[o + 4 - k];
    }
    nonce[12] = level;
    unsigned a_len = (level & 4) ? end : n - m;            /* authenticated only for levels 1-3 */
    if (!ccm_star(key, nonce, p, a_len, p + a_len, n - m - a_len, m)) {
        otrcp_stats.tx_sec_refused++;
        return false;
    }
    f->mInfo.mTxInfo.mIsSecurityProcessed = true;
    f->mInfo.mTxInfo.mIsHeaderUpdated = true;
    otrcp_stats.tx_secured++;
    return true;
}

/* the CSL IE of a frame we send (OpenThread leaves the phase to the radio unless mIsHeaderUpdated): phase from the
 * frame's first MHR symbol, t_sfd_us + PHR, to the next sample time, in 10-symbol units (0 -> one period) */
static void csl_ie_fill(otRadioFrame *f, uint32_t t_sfd_us)
{
    struct mhr h;
    uint8_t *p = f->mPsdu;
    unsigned n = f->mLength - 2u;
    if (!f->mInfo.mTxInfo.mCslPresent || f->mInfo.mTxInfo.mIsHeaderUpdated || !csl_period || !mhr_parse(p, n, &h) ||
        !h.iep) {
        return;
    }
    unsigned o = h.o_aux;
    if (h.sec) {
        uint8_t sc = p[o];
        o += 1 + ((h.ver == 2 && (sc >> 5) & 1) ? 0 : 4) + (unsigned[]){0, 1, 5, 9}[(sc >> 3) & 3];
    }
    while (o + 2 <= n) {
        unsigned d = p[o] | p[o + 1] << 8, len = d & 0x7F, eid = (d >> 7) & 0xFF;
        if (eid == IE_ID_CSL && len >= 4 && o + 6 <= n) {
            int32_t pt = (int32_t)csl_period * 160;
            int32_t d_us = (int32_t)(csl_sample_us - (t_sfd_us + 32u)) % pt;   /* + the PHR: 2 symbols */
            d_us = d_us <= 0 ? d_us + pt : d_us;
            uint32_t ph = ((uint32_t)d_us + 80u) / 160u;
            ph = ph == 0 ? csl_period : ph;
            p[o + 2] = (uint8_t)ph;
            p[o + 3] = (uint8_t)(ph >> 8);
            p[o + 4] = (uint8_t)csl_period;
            p[o + 5] = (uint8_t)(csl_period >> 8);
            otrcp_stats.tx_csl_ie++;
            return;
        }
        if (eid == 0x7E || eid == 0x7F) {
            return;
        }
        o += 2 + len;
    }
}

/* ---- init / reset -------------------------------------------------------------------------------------------------- */
static void tx_timer_cb(void *arg) { (void)arg; tx_timer_fired = 1; otrcp_kick(); }
static void ed_timer_cb(void *arg) { (void)arg; ed_timer_fired = 1; otrcp_kick(); }
static struct hal_timer held_timer;
static void held_timer_cb(void *arg) { (void)arg; otrcp_kick(); }

void otrcp_radio_init(void)
{
    tx_frame.mPsdu = tx_psdu;
    rx_frame.mPsdu = rx_psdu;
    ack_frame.mPsdu = ack_psdu;
    for (unsigned i = 0; i < sizeof(cfg_cache) / sizeof(cfg_cache[0]); i++) {
        cfg_cache[i] = -1;
    }
    /* a folded 802.15.4 receiver raises every frame event later by a constant; images without the register read 0 */
    flags2 = mg_rd(MG_X_OTR_FLAGS2);
    sof_latency = (flags2 & MG_OTR_FLAGS2_ZFOLD) ? MG_OTR_SOF_LATENCY_ZFOLD : MG_OTR_SOF_LATENCY_CHAN;
    zt_on = (mg_rd(MG_X_OTR_CAPS) & MG_OTR_CAP_ZTHREAD) != 0;
    ztx_hw = (flags2 & MG_ZTX_FLAGS2_ZTXPWR) != 0;
    g_mg_ztx.active = ztx_hw;
    gps_extra = (flags2 & MG_GPSCAR_FLAGS2) ? MG_GPSCAR_LATENCY : 0;
    ztx_tab_last.valid = false;
    lut_last.ch = 0xFF;
    tx_zt = zt_hold = false;
    otrcp_stats.sof_latency = (uint16_t)sof_latency;
    state = OT_RADIO_STATE_DISABLED;
    promisc = src_enabled = false;
    pan = 0xFFFF;
    short_addr = 0xFFFE;
    n_short = n_ext = 0;
    tx_state = TX_IDLE;
    cca_last.valid = false;
    ed_on = false;
    hal_timer_set_cb(0, &tx_timer, tx_timer_cb, NULL);
    hal_timer_set_cb(0, &ed_timer, ed_timer_cb, NULL);
    hal_timer_set_cb(0, &held_timer, held_timer_cb, NULL);
    hal_timer_set_cb(0, &floor_timer, floor_timer_cb, NULL);
    floor_n = floor_w = 0;
    floor_total = 0;
    hal_timer_start(&floor_timer, FLOOR_SAMPLE_US);
    cfg(CFG_ACK, 0);
    cfg_mac(false);
    cmd((CMD_SRC_CLEAR << 24) | 3);
    if (zt_on) {                      /* a clean Thread block: no timed frame, no probing entries, flags as below */
        cmd((MG_ZT_CMD_ZT_CTL << 24) | MG_ZT_ZC_CANCEL | MG_ZT_ZC_CLEAR);
        memset(probes, 0, sizeof(probes));
        memset(held, 0, sizeof(held));
        memset(enh_recent, 0, sizeof(enh_recent));
        zt_ext_wait = 0;
        probes_write(false);
        if (keys_set) {
            zt_keys();
            zt_fcnt();
        }
        zt_flags();
    }
    capture_slot(channel);
    mg_wr(MG_X_OTR_TX_OWN, 0);
    mg_wr(MG_X_OTR_LO, MG_OTR_LO_MOVED);
    mg_wr(MG_IRQ_ACK, OTR_IRQ_LO | OTR_IRQ_LAPSE);
    otrcp_irq_enable(OTR_IRQ_RX | OTR_IRQ_EV | OTR_IRQ_LO | OTR_IRQ_LAPSE);
}

bool otrcp_radio_isr(uint32_t pend)
{
    uint32_t level = pend & (OTR_IRQ_RX | OTR_IRQ_EV), latched = pend & (OTR_IRQ_LO | OTR_IRQ_LAPSE);
    if (level) {
        mg_wr(MG_IRQ_EN, mg_rd(MG_IRQ_EN) & ~level);   /* level sources: masked until the loop has read them */
    }
    if (latched) {
        mg_wr(MG_IRQ_ACK, latched);
        if (latched & OTR_IRQ_LAPSE) {
            otrcp_stats.tx_lapse++;
            lapse_seen = 1;
        }
    }
    return (level | latched) != 0;
}

/* ---- identity, addresses ------------------------------------------------------------------------------------------ */
otRadioCaps otPlatRadioGetCaps(otInstance *aInstance)
{
    (void)aInstance;
    /* in gateware: the ACK wait and CSMA-CA; energy scans from the energy register; with the Thread block also timed
     * transmissions, and frame security here (the radio then owns the frame counter it shares with the gateware's
     * secured Enhanced ACKs) */
    return OT_RADIO_CAPS_ACK_TIMEOUT | OT_RADIO_CAPS_CSMA_BACKOFF | OT_RADIO_CAPS_ENERGY_SCAN |
           OT_RADIO_CAPS_SLEEP_TO_TX | (zt_on ? (OT_RADIO_CAPS_TRANSMIT_SEC | OT_RADIO_CAPS_TRANSMIT_TIMING) : 0);
}

void otPlatRadioGetIeeeEui64(otInstance *aInstance, uint8_t *aIeeeEui64)
{
    (void)aInstance;
    memcpy(aIeeeEui64, eui64, 8);
}

void otPlatRadioSetPanId(otInstance *aInstance, otPanId aPanId)
{
    (void)aInstance;
    pan = aPanId;
    cfg(CFG_PAN, aPanId & 0xFF);
    cfg(CFG_PAN + 1, aPanId >> 8);
}

void otPlatRadioSetExtendedAddress(otInstance *aInstance, const otExtAddress *aExtAddress)
{
    (void)aInstance;
    /* OpenThread passes the address in over-the-air (little-endian) order: m8[0] is the first byte on air */
    memcpy(ext_addr, aExtAddress->m8, 8);
    for (unsigned k = 0; k < 8; k++) {
        cfg(CFG_EXT + k, ext_addr[k]);
    }
}

void otPlatRadioSetShortAddress(otInstance *aInstance, otShortAddress aShortAddress)
{
    (void)aInstance;
    short_addr = aShortAddress;
    cfg(CFG_SHORT, aShortAddress & 0xFF);
    cfg(CFG_SHORT + 1, aShortAddress >> 8);
}

/* the radio window: 802.15.4 channels 11-21 have a receiver (22-26 need an LO move) */
uint32_t otPlatRadioGetSupportedChannelMask(otInstance *aInstance) { (void)aInstance; return 0x003FF800u; }
uint32_t otPlatRadioGetPreferredChannelMask(otInstance *aInstance) { (void)aInstance; return 0x003FF800u; }

/* ---- states ---------------------------------------------------------------------------------------------------------- */
bool otPlatRadioIsEnabled(otInstance *aInstance) { (void)aInstance; return state != OT_RADIO_STATE_DISABLED; }
otRadioState otPlatRadioGetState(otInstance *aInstance) { (void)aInstance; return state; }

otError otPlatRadioEnable(otInstance *aInstance)
{
    (void)aInstance;
    if (state == OT_RADIO_STATE_DISABLED) {
        state = OT_RADIO_STATE_SLEEP;
    }
    update_ack();
    return OT_ERROR_NONE;
}

otError otPlatRadioDisable(otInstance *aInstance)
{
    (void)aInstance;
    state = OT_RADIO_STATE_DISABLED;
    update_ack();
    return OT_ERROR_NONE;
}

otError otPlatRadioSleep(otInstance *aInstance)
{
    (void)aInstance;
    if (state == OT_RADIO_STATE_DISABLED) {
        return OT_ERROR_INVALID_STATE;
    }
    /* the receivers never sleep; the gateware keeps acknowledging (an RCP that sleeps between frames would not) */
    if (state != OT_RADIO_STATE_TRANSMIT) {
        state = OT_RADIO_STATE_SLEEP;
    }
    return OT_ERROR_NONE;
}

otError otPlatRadioReceive(otInstance *aInstance, uint8_t aChannel)
{
    (void)aInstance;
    if (state == OT_RADIO_STATE_DISABLED) {
        return OT_ERROR_INVALID_STATE;
    }
    if (aChannel < CH_FIRST || aChannel > CH_LAST) {
        return OT_ERROR_INVALID_ARGS;         /* outside the radio window (no receiver without an LO move) */
    }
    if (aChannel != channel || cfg_cache[CFG_ACK] < 0) {
        capture_slot(aChannel);
    }
    if (tx_state == TX_IDLE) {
        state = OT_RADIO_STATE_RECEIVE;
    }
    update_ack();
    return OT_ERROR_NONE;
}

bool otPlatRadioGetPromiscuous(otInstance *aInstance) { (void)aInstance; return promisc; }
void otPlatRadioSetPromiscuous(otInstance *aInstance, bool aEnable)
{
    (void)aInstance;
    promisc = aEnable;
    update_ack();
}

/* ---- source match: the gateware's 8 + 8 entries are the table ------------------------------------------------------
 * As on any ot-rcp platform the table's size is what the radio holds: a ninth entry of a kind is refused with
 * OT_ERROR_NO_BUFS (as OpenThread's soft source-match table does when full). OpenThread's SourceMatchController then
 * disables source match, and with it off the gateware sets Frame Pending in every ACK to a Data Request (pend_all)
 * until there is room again. An entry already present is accepted once (OpenThread never adds one twice). */
static void write_short(unsigned k, bool valid)
{
    cmd((CMD_SRC_SHORT << 24) | ((valid ? 1u : 0u) << 23) | (k << 16) | (valid ? src_short[k] : 0xFFFFu));
}

static void write_ext(unsigned k, bool valid)
{
    /* the table holds the address as an integer read little-endian from the frame; quarter q = bits 16q..16q+15 */
    for (unsigned q = 0; q < 4; q++) {
        uint32_t v = (q == 3 && valid) ? 1u : 0u;
        uint32_t h = valid ? (uint32_t)(src_ext[k][2 * q] | src_ext[k][2 * q + 1] << 8) : 0xFFFFu;
        cmd((CMD_SRC_EXT << 24) | (v << 23) | (k << 18) | (q << 16) | h);
    }
}

void otPlatRadioEnableSrcMatch(otInstance *aInstance, bool aEnable)
{
    (void)aInstance;
    src_enabled = aEnable;
    cfg_mac(tx_state != TX_IDLE && tx_frame.mInfo.mTxInfo.mCsmaCaEnabled);
}

otError otPlatRadioAddSrcMatchShortEntry(otInstance *aInstance, otShortAddress aShortAddress)
{
    (void)aInstance;
    for (unsigned k = 0; k < n_short; k++) {
        if (src_short[k] == aShortAddress) {
            return OT_ERROR_NONE;
        }
    }
    if (n_short >= SRC_ENTRIES) {
        otrcp_stats.src_full++;
        return OT_ERROR_NO_BUFS;
    }
    src_short[n_short] = aShortAddress;
    write_short(n_short++, true);
    return OT_ERROR_NONE;
}

otError otPlatRadioAddSrcMatchExtEntry(otInstance *aInstance, const otExtAddress *aExtAddress)
{
    (void)aInstance;
    for (unsigned k = 0; k < n_ext; k++) {
        if (!memcmp(src_ext[k], aExtAddress->m8, 8)) {
            return OT_ERROR_NONE;
        }
    }
    if (n_ext >= SRC_ENTRIES) {
        otrcp_stats.src_full++;
        return OT_ERROR_NO_BUFS;
    }
    memcpy(src_ext[n_ext], aExtAddress->m8, 8);
    write_ext(n_ext++, true);
    return OT_ERROR_NONE;
}

otError otPlatRadioClearSrcMatchShortEntry(otInstance *aInstance, otShortAddress aShortAddress)
{
    (void)aInstance;
    for (unsigned k = 0; k < n_short; k++) {
        if (src_short[k] == aShortAddress) {
            src_short[k] = src_short[--n_short];
            write_short(k, k < n_short);
            write_short(n_short, false);
            return OT_ERROR_NONE;
        }
    }
    return OT_ERROR_NO_ADDRESS;
}

otError otPlatRadioClearSrcMatchExtEntry(otInstance *aInstance, const otExtAddress *aExtAddress)
{
    (void)aInstance;
    for (unsigned k = 0; k < n_ext; k++) {
        if (!memcmp(src_ext[k], aExtAddress->m8, 8)) {
            memcpy(src_ext[k], src_ext[--n_ext], 8);
            write_ext(k, k < n_ext);
            write_ext(n_ext, false);
            return OT_ERROR_NONE;
        }
    }
    return OT_ERROR_NO_ADDRESS;
}

void otPlatRadioClearSrcMatchShortEntries(otInstance *aInstance)
{
    (void)aInstance;
    n_short = 0;
    cmd((CMD_SRC_CLEAR << 24) | 1);
    cfg_mac(tx_state != TX_IDLE && tx_frame.mInfo.mTxInfo.mCsmaCaEnabled);
}

void otPlatRadioClearSrcMatchExtEntries(otInstance *aInstance)
{
    (void)aInstance;
    n_ext = 0;
    cmd((CMD_SRC_CLEAR << 24) | 2);
    cfg_mac(tx_state != TX_IDLE && tx_frame.mInfo.mTxInfo.mCsmaCaEnabled);
}

/* ---- power, CCA, sensitivity ------------------------------------------------------------------------------------------ */
otError otPlatRadioGetTransmitPower(otInstance *aInstance, int8_t *aPower) { (void)aInstance; *aPower = tx_power; return OT_ERROR_NONE; }
otError otPlatRadioSetTransmitPower(otInstance *aInstance, int8_t aPower)
{
    (void)aInstance;
    tx_power = aPower;                        /* the ceiling: att >= P_full - power on an image with the transmit scale */
    tx_power_set = true;
    ztx_ack_table(channel);                   /* the automatic ACKs follow the new ceiling now */
    return OT_ERROR_NONE;
}

/* PHY_CHAN_MAX_POWER: a per-channel maximum on top of the transmit power (OT_RADIO_POWER_INVALID removes it) */
otError otPlatRadioSetChannelMaxTransmitPower(otInstance *aInstance, uint8_t aChannel, int8_t aMaxPower)
{
    (void)aInstance;
    if (aChannel < CH_VALID_MIN || aChannel > CH_VALID_MAX) {
        return OT_ERROR_INVALID_ARGS;
    }
    chan_max[aChannel - CH_VALID_MIN] = aMaxPower;
    ztx_ack_table(channel);
    return OT_ERROR_NONE;
}

/* PHY_CHAN_TARGET_POWER (0.01 dBm): without power calibration the same per-channel maximum, rounded down to whole dB
 * (as OpenThread's simulation platform maps it); OT_RADIO_POWER_INVALID_IN_MBM removes it */
otError otPlatRadioSetChannelTargetPower(otInstance *aInstance, uint8_t aChannel, int16_t aTargetPower)
{
    int32_t dbm;
    if (aTargetPower == OT_RADIO_POWER_INVALID_IN_MBM) {
        dbm = OT_RADIO_POWER_INVALID;
    } else {
        dbm = aTargetPower / 100 - ((aTargetPower < 0 && aTargetPower % 100 != 0) ? 1 : 0);
        dbm = dbm < -128 ? -128 : dbm > OT_RADIO_POWER_INVALID - 1 ? OT_RADIO_POWER_INVALID - 1 : dbm;
    }
    return otPlatRadioSetChannelMaxTransmitPower(aInstance, aChannel, (int8_t)dbm);
}

/* PHY_FEM_LNA_GAIN and PHY_REGION_CODE: kept and read back, as OpenThread's simulation platform and the host-side RCP do
 * (no front-end module on this board: the LNA gain changes nothing here; the receive scale is the 0xFFF4 calibration
 * block's. The region code is only reached by a host without a product configuration file: otbr with one keeps the
 * region itself and sends per-channel maximum powers instead) */
static int8_t fem_lna_gain;
static uint16_t region_code;

otError otPlatRadioGetFemLnaGain(otInstance *aInstance, int8_t *aGain)
{
    (void)aInstance;
    *aGain = fem_lna_gain;
    return OT_ERROR_NONE;
}

otError otPlatRadioSetFemLnaGain(otInstance *aInstance, int8_t aGain)
{
    (void)aInstance;
    fem_lna_gain = aGain;
    return OT_ERROR_NONE;
}

otError otPlatRadioSetRegion(otInstance *aInstance, uint16_t aRegionCode)
{
    (void)aInstance;
    region_code = aRegionCode;
    return OT_ERROR_NONE;
}

otError otPlatRadioGetRegion(otInstance *aInstance, uint16_t *aRegionCode)
{
    (void)aInstance;
    if (aRegionCode == NULL) {
        return OT_ERROR_INVALID_ARGS;
    }
    *aRegionCode = region_code;
    return OT_ERROR_NONE;
}
otError otPlatRadioGetCcaEnergyDetectThreshold(otInstance *aInstance, int8_t *aThreshold)
{
    (void)aInstance;
    *aThreshold = cca_thresh;
    return OT_ERROR_NONE;
}
otError otPlatRadioSetCcaEnergyDetectThreshold(otInstance *aInstance, int8_t aThreshold)
{
    (void)aInstance;
    cca_thresh = aThreshold;                  /* cfg 25 follows at the next transmission (cca_apply) */
    return OT_ERROR_NONE;
}
int8_t otPlatRadioGetReceiveSensitivity(otInstance *aInstance)
{
    (void)aInstance;
    return (int8_t)mg_rxcal_sens_dbm();       /* the calibration block's, at the live gain (built-in: -68 dBm at gain 40) */
}
int8_t otPlatRadioGetRssi(otInstance *aInstance)
{
    (void)aInstance;
    return code_dbm(ed_code(MG_X_OTR_ED_LIVE0, channel), channel);
}

/* ---- energy scan: ED_CLR, wait the scan time on the timer, read ED_PEAK ------------------------------------------- */
otError otPlatRadioEnergyScan(otInstance *aInstance, uint8_t aScanChannel, uint16_t aScanDuration)
{
    if (aScanChannel < CH_FIRST || aScanChannel > CH_LAST) {
        return OT_ERROR_INVALID_ARGS;
    }
    otPlatRadioReceive(aInstance, aScanChannel);
    mg_wr(MG_X_OTR_ED_CLR, 1u << (aScanChannel - CH_FIRST));
    ed_on = true;
    ed_timer_fired = 0;
    hal_timer_start(&ed_timer, aScanDuration ? (uint32_t)aScanDuration * 1000u : 128u);
    otrcp_stats.energy_scans++;
    return OT_ERROR_NONE;
}

static void ed_process(otInstance *aInstance)
{
    if (!ed_on || !ed_timer_fired) {
        return;
    }
    ed_timer_fired = 0;
    ed_on = false;
    otPlatRadioEnergyScanDone(aInstance, code_dbm(ed_code(MG_X_OTR_ED_PEAK0, channel), channel));
}

/* ---- transmit ---------------------------------------------------------------------------------------------------------- */
static void tx_try_claim(void);

otRadioFrame *otPlatRadioGetTransmitBuffer(otInstance *aInstance)
{
    (void)aInstance;
    return &tx_frame;
}

static void push_and_go(bool clear)
{
    otRadioFrame *f = &tx_frame;
    uint8_t phr = (uint8_t)f->mLength;        /* PSDU length: counts the FCS, which the gateware computes */
    uint8_t n = (uint8_t)(f->mLength - 2);    /* MPDU bytes to push */
    if (clear) {
        cmd((CMD_TX_RESET << 24) | TXR_CLEAR); /* never leave stale bytes in front of a frame */
    }
    cfg_mac(f->mInfo.mTxInfo.mCsmaCaEnabled);
    cca_apply(f->mChannel);
    if (f->mInfo.mTxInfo.mCsmaCaEnabled) {
        cfg(CFG_MAX_BACKOFFS, f->mInfo.mTxInfo.mMaxCsmaBackoffs > 31 ? 31 : f->mInfo.mTxInfo.mMaxCsmaBackoffs);
    }
    /* PHR + MPDU, three bytes per PUSH3 (first byte in [7:0]), the rest one per PUSH */
    uint8_t b0 = phr;
    unsigned i = 0;                           /* index into the MPDU of the next byte after b0 */
    unsigned total = 1u + n, k = 0;
    const uint8_t *p = f->mPsdu;
    while (total - k >= 3) {
        uint8_t a = k == 0 ? b0 : p[i++];
        uint8_t b = p[i++];
        uint8_t c = p[i++];
        cmd((CMD_PUSH3 << 24) | a | (uint32_t)b << 8 | (uint32_t)c << 16);
        k += 3;
    }
    while (k < total) {
        cmd((CMD_PUSH << 24) | (k == 0 ? b0 : p[i++]));
        k++;
    }
    cmd((CMD_GO << 24) | ((uint32_t)tx_att << 16) | (unsigned)(f->mChannel - CH_FIRST));
    tx_timer_fired = 0;
    hal_timer_start(&tx_timer, GO_TIMEOUT_US);
}

otError otPlatRadioTransmit(otInstance *aInstance, otRadioFrame *aFrame)
{
    if (state == OT_RADIO_STATE_DISABLED || tx_state != TX_IDLE) {
        otrcp_stats.tx_refused++;
        return OT_ERROR_INVALID_STATE;
    }
    otrcp_stats.tx++;
    state = OT_RADIO_STATE_TRANSMIT;
    tx_seq = aFrame->mPsdu[2];
    tx_ar = (aFrame->mPsdu[0] >> 5) & 1;
    tx_lost = 0;
    tx_att = 0;
    ack_seen = false;
    tx_ack_fp = 0;
    bool away = lo_away();
    if (aFrame->mChannel < CH_FIRST || aFrame->mChannel > CH_LAST || aFrame->mLength < 5 ||
        aFrame->mLength > OT_RADIO_FRAME_MAX_SIZE || away) {
        /* outside the window, or the LO is away from home: answered as channel access failure (the MAC backs off and
         * tries again later; a request is never left without an answer) */
        if (away) otrcp_stats.tx_away++; else otrcp_stats.tx_window++;
        tx_result = ST_CAF;
        tx_state = TX_DONE;
        otrcp_kick();
        return OT_ERROR_NONE;
    }
    if (aFrame->mChannel != channel) {
        capture_slot(aFrame->mChannel);
    }
    ztx_ack_table(aFrame->mChannel);
    tx_zt = zt_on && (aFrame->mInfo.mTxInfo.mTxDelay != 0 ||
                      (aFrame->mInfo.mTxInfo.mCslPresent && !aFrame->mInfo.mTxInfo.mIsHeaderUpdated && csl_period));
    if (tx_zt) {
        /* a timed frame, or one whose CSL IE needs the phase at a known instant: the Thread block's timed transmitter */
        zt_t_sfd = aFrame->mInfo.mTxInfo.mTxDelay != 0
                       ? aFrame->mInfo.mTxInfo.mTxDelayBaseTime + aFrame->mInfo.mTxInfo.mTxDelay
                       : mg_rd(MG_X_OTR_CLK_LO) + ZT_ASAP_US;
        otPlatRadioTxStarted(aInstance, aFrame);
        zt_go();
        if (tx_state == TX_DONE) {
            otrcp_kick();
        }
        return OT_ERROR_NONE;
    }
    if (!tx_security(aFrame)) {
        tx_result = ST_CAF;
        tx_state = TX_DONE;
        otrcp_kick();
        return OT_ERROR_NONE;
    }
    tx_att = (uint8_t)ztx_for_tx(aFrame);
    otPlatRadioTxStarted(aInstance, aFrame);
    tx_claims = 0;
    tx_clear = 0;
    tx_state = TX_CLAIM;
    tx_try_claim();
    return OT_ERROR_NONE;
}

/* claim the TX buffer (the owner flag), then push + GO; refused: try again every ms, then give up as CCA failure */
#ifdef MG_RFCAT
static uint8_t ext_owner;                     /* another client in this firmware owns the buffer (otrcp_ext_tx_claim) */
#endif
static void tx_try_claim(void)
{
#ifdef MG_RFCAT
    if (ext_owner) {                          /* the gateware's owner is "the core": our claim would succeed at once */
        mg_rd(MG_X_OTR_TX_OWN);
    } else
#endif
    mg_wr(MG_X_OTR_TX_OWN, MG_OTR_OWN_CLAIM);
    if (
#ifdef MG_RFCAT
        ext_owner ||
#endif
        !(mg_rd(MG_X_OTR_TX_OWN) & MG_OTR_OWN_OWNED)) {
        otrcp_stats.tx_claim_retry++;
        if (++tx_claims >= CLAIM_TRIES) {
            tx_result = ST_CAF;
            tx_state = TX_DONE;
            otrcp_kick();
            return;
        }
        tx_timer_fired = 0;
        hal_timer_start(&tx_timer, CLAIM_RETRY_US);
        return;
    }
    tx_state = TX_WAIT;
    if (tx_suspect) {
        /* the last frame's result never came: reset the transmit chain first, push + GO a few ms later */
        tx_suspect = 0;
        cmd((CMD_TX_RESET << 24) | TXR_CLEAR | TXR_CHAIN);
        tx_state = TX_SETTLE;
        tx_timer_fired = 0;
        hal_timer_start(&tx_timer, RESET_SETTLE_US);
        return;
    }
    push_and_go(tx_clear);
}

static void tx_finish(otInstance *aInstance)
{
    otError err;
    otRadioFrame *ack = NULL;
    hal_timer_stop(&tx_timer);
    if (!tx_zt) {
        mg_wr(MG_X_OTR_TX_OWN, 0);            /* never hold the buffer idle (it would lapse after 8.7 ms anyway) */
    }
    tx_zt = zt_hold = false;
    tx_state = TX_IDLE;
    state = OT_RADIO_STATE_RECEIVE;
    tx_echo_until = mg_rd(MG_TMR_US) + ECHO_HOLD_US;
    tx_echo_len = (uint8_t)tx_frame.mLength;
    cfg_mac(false);
    switch (tx_result) {
    case ST_ACKED:
        otrcp_stats.tx_acked++;
        if (!ack_seen) {                      /* the ACK's bytes were not captured: rebuild it */
            ack_psdu[0] = 0x02 | (tx_ack_fp ? 0x10 : 0);
            ack_psdu[1] = 0;
            ack_psdu[2] = tx_seq;
            ack_frame.mLength = 5;
            ack_frame.mChannel = tx_frame.mChannel;
            ack_frame.mInfo.mRxInfo.mRssi = OT_RADIO_RSSI_INVALID;
            ack_frame.mInfo.mRxInfo.mLqi = 0;
            ack_frame.mInfo.mRxInfo.mTimestamp = otrcp_clk64();
        }
        ack = &ack_frame;
        err = OT_ERROR_NONE;
        break;
    case ST_SENT:
        otrcp_stats.tx_sent++;
        err = OT_ERROR_NONE;
        break;
    case ST_NOACK:
        otrcp_stats.tx_noack++;
        ztx_noack(&tx_frame);
        err = OT_ERROR_NO_ACK;
        break;
    default:
        otrcp_stats.tx_caf++;
        err = OT_ERROR_CHANNEL_ACCESS_FAILURE;
        break;
    }
    if (tx_frame.mInfo.mTxInfo.mRxChannelAfterTxDone >= CH_FIRST && tx_frame.mInfo.mTxInfo.mRxChannelAfterTxDone <= CH_LAST &&
        tx_frame.mInfo.mTxInfo.mRxChannelAfterTxDone != channel) {
        capture_slot(tx_frame.mInfo.mTxInfo.mRxChannelAfterTxDone);
    }
    otPlatRadioTxDone(aInstance, &tx_frame, ack, err);
}

#ifdef MG_RFCAT
/* ---- other transmit clients in this firmware (src/rfcat_ep.c) -----------------------------------------------------
 * The gateware knows one owner of the transmit buffer, the core; inside the core OpenThread and the other client take
 * turns: a claim is granted only while OpenThread has no frame of its own in progress, OpenThread's claims are refused
 * (and retried every ms, as for a host-held buffer) while the other client owns it, and the source-60 words that come
 * meanwhile go to the client. */
static void (*ext_result)(uint32_t w);
uint32_t otrcp_ext_claims;
int otrcp_ext_tx_claim(void (*result)(uint32_t w))
{
    if (ext_owner) {
        return 1;
    }
    if (tx_state != TX_IDLE) {
        return 0;
    }
    mg_wr(MG_X_OTR_TX_OWN, MG_OTR_OWN_CLAIM);
    if (!(mg_rd(MG_X_OTR_TX_OWN) & MG_OTR_OWN_OWNED)) {
        return 0;
    }
    ext_owner = 1;
    ext_result = result;
    otrcp_ext_claims++;
    return 1;
}

void otrcp_ext_tx_release(void)
{
    if (!ext_owner) {
        return;
    }
    if (tx_state == TX_IDLE) {
        mg_wr(MG_X_OTR_TX_OWN, 0);
    }
    ext_owner = 0;
    ext_result = NULL;
    otrcp_kick();                             /* the event FIFO may hold words that arrived meanwhile */
}
#endif

static void tx_result_word(uint32_t r)
{
    unsigned st = (r >> 16) & 0xF;
#ifdef MG_RFCAT
    if (ext_owner && st != ST_OWNED) {
        if (ext_result) ext_result(r);
        return;
    }
#endif
    if (st == ST_OWNED) {
        return;                               /* a host GO refused because we own the buffer: not our frame */
    }
    if (tx_state != TX_WAIT || tx_zt) {      /* a timed frame's result comes from the Thread block (source 47) */
        otrcp_stats.tx_stray++;
        return;
    }
    switch (st) {
    case ST_EMPTY:                            /* a GO found the buffer empty (its frame's GO was taken): keep waiting */
        return;
    case ST_WATCHDOG: case ST_DUTY: case ST_RESET: case ST_LOAWAY: case ST_APCH:
        otrcp_stats.tx_guard++;               /* a guard cut, muted or reset the frame */
        tx_result = ST_CAF;
        break;
    case ST_ACKED: case ST_NOACK: case ST_CAF: case ST_SENT:
        if (((r >> 8) & 0xFF) != tx_seq) {
            otrcp_stats.tx_stray++;
            return;
        }
        tx_result = (uint8_t)st;
        tx_ack_fp = (r >> 7) & 1;
        break;
    default:
        otrcp_stats.tx_stray++;
        return;
    }
    tx_state = TX_DONE;
}

static void tx_timeout(void)
{
    if (tx_state == TX_CLAIM) {
        tx_try_claim();
        return;
    }
    if (tx_state == TX_SETTLE && tx_zt) {
        zt_go();                              /* a timed frame that was too far ahead: arm it now */
        return;
    }
    if (tx_state == TX_SETTLE) {
        tx_state = TX_WAIT;
        push_and_go(false);
        return;
    }
    if (tx_state != TX_WAIT) {
        return;
    }
    if (tx_zt) {                              /* no result for a timed frame: its time has passed, no retry here */
        otrcp_stats.tx_lost++;
        cmd((MG_ZT_CMD_ZT_CTL << 24) | MG_ZT_ZC_CANCEL);
        tx_result = ST_CAF;
        tx_state = TX_DONE;
        return;
    }
    otrcp_stats.tx_lost++;
    if (++tx_lost == 1) {
        /* claim again (an idle buffer lapses after 8.7 ms), then always clear + push + GO, never a bare GO */
        tx_claims = 0;
        tx_clear = 1;
        tx_state = TX_CLAIM;
        tx_try_claim();
    } else {
        tx_suspect = 1;                       /* the next frame resets the chain first */
        tx_result = ST_CAF;
        tx_state = TX_DONE;
    }
}

/* ---- receive ------------------------------------------------------------------------------------------------------------ */
/* the destination of a frame is us? (802.15.4-2006 and -2015 PAN ID compression; frames without a destination pass) */
static bool for_us(const uint8_t *f, unsigned len)
{
    unsigned fc = f[0] | f[1] << 8;
    unsigned comp = (fc >> 6) & 1, seqsup = (fc >> 8) & 1, dmode = (fc >> 10) & 3, ver = (fc >> 12) & 3,
             smode = (fc >> 14) & 3;
    bool v2 = ver == 2, dp = dmode >= 2, spres = smode >= 2, dpan;
    if (dmode == 0) {
        return true;
    }
    if (v2) {
        if (dp && spres) dpan = (dmode == 3 && smode == 3) ? !comp : true;
        else if (dp) dpan = !comp;
        else dpan = false;
    } else {
        dpan = dp;
    }
    unsigned o = 2 + ((v2 && seqsup) ? 0 : 1);
    if (o + (dpan ? 2 : 0) + alen(dmode) > len) {
        return false;
    }
    if (dpan) {
        uint16_t dp16 = f[o] | f[o + 1] << 8;
        if (dp16 != pan && dp16 != 0xFFFF) {
            return false;
        }
        o += 2;
    }
    if (dmode == 2) {
        uint16_t d = f[o] | f[o + 1] << 8;
        return d == short_addr || d == 0xFFFF;
    }
    if (dmode == 3) {
        return memcmp(&f[o], ext_addr, 8) == 0;
    }
    return false;
}

static void rx_one(otInstance *aInstance)
{
    uint32_t d = mg_rd(MG_X_OTR_RX_DESC);
    uint32_t sof_us = mg_rd(MG_X_OTR_RX_SOF_US);
    unsigned n = d & MG_OTR_DESC_LEN_MASK;
    bool crc_ok = (d & MG_OTR_DESC_FCS_OK) != 0;
    uint32_t code = (d >> MG_OTR_DESC_RSSI_SHIFT) & 0xFF;
    unsigned slot = (d >> MG_OTR_DESC_SLOT_SHIFT) & 0xF;
    int32_t sub = (int32_t)((d >> MG_OTR_DESC_SUB_SHIFT) & 0x3F);
    for (unsigned i = 0; i < n; i += 4) {
        uint32_t w = mg_rd(MG_X_OTR_RX_BUF + i);
        for (unsigned j = 0; j < 4 && i + j < n; j++) {
            rx_psdu[i + j] = (uint8_t)(w >> (8 * j));
        }
    }
    mg_wr(MG_X_OTR_RX_POP, 1);
    otrcp_stats.rx_frames++;
    if (!crc_ok || n < 5) {
        otrcp_stats.rx_bad_crc++;
        return;
    }
    if (lo_away()) {
        otrcp_stats.rx_away++;               /* the LO left home: stop forwarding until it is back */
        return;
    }
    uint8_t ch = (uint8_t)(CH_FIRST + slot);
    /* end of SFD on the core's microsecond clock (MG_TMR_US axis), then onto the free-running radio clock;
     * sub - sof_latency < 0: rounded down, not toward zero, so the stamp is the microsecond the end of SFD fell in */
    int32_t eosfd_us = -((sof_latency - sub + 59) / 60);
    uint32_t t_tmr = sof_us + (uint32_t)eosfd_us;
    uint32_t s = mg_irq_save();
    uint32_t c = mg_rd(MG_X_OTR_CLK_LO), hi = mg_rd(MG_X_OTR_CLK_HI), t = mg_rd(MG_TMR_US);
    mg_irq_restore(s);
    uint64_t ts = (((uint64_t)hi << 32) | c) - (uint32_t)(t - t_tmr);
    otrcp_stats.rx_last_ts = ts;
    otrcp_stats.rx_last_tmr = t_tmr;
    int8_t dbm = code_dbm(code, ch);
    unsigned ftype = rx_psdu[0] & 7;
    if (ftype == 2) {                         /* ACKs belong to transmissions and are never forwarded */
        otrcp_stats.rx_acks++;
        if (tx_state == TX_WAIT && tx_ar && rx_psdu[2] == tx_seq && ch == tx_frame.mChannel) {
            memcpy(ack_psdu, rx_psdu, n);
            ack_frame.mLength = (uint16_t)n;
            ack_frame.mChannel = ch;
            ack_frame.mInfo.mRxInfo.mRssi = dbm;
            ack_frame.mInfo.mRxInfo.mLqi = 255;
            ack_frame.mInfo.mRxInfo.mTimestamp = ts;
            ack_seen = true;
        }
        return;
    }
    /* self-reception: the own-TX tag, or the frame we just sent heard back */
    bool same = n == tx_frame.mLength && memcmp(rx_psdu, tx_psdu, n - 2) == 0;
    if ((d & MG_OTR_DESC_OWN_TX) ||
        (same && (tx_state != TX_IDLE || (int32_t)(mg_rd(MG_TMR_US) - tx_echo_until) < 0))) {
        otrcp_stats.rx_echo++;
        return;
    }
    struct mhr h;
    bool parsed = mhr_parse(rx_psdu, n - 2, &h);
    if (parsed) {
        ztx_heard(&h, dbm);                   /* the transmit power rule's view of the peer */
    }
    if (state == OT_RADIO_STATE_DISABLED || ch != channel) {
        otrcp_stats.rx_filtered++;
        return;
    }
    if (!promisc && !for_us(rx_psdu, n - 2)) {
        otrcp_stats.rx_filtered++;
        return;
    }
    rx_frame.mLength = (uint16_t)n;
    rx_frame.mChannel = ch;
    rx_frame.mInfo.mRxInfo.mRssi = dbm;
    rx_frame.mInfo.mRxInfo.mLqi = (uint8_t)(dbm <= -100 ? 0 : dbm >= -40 ? 255 : (dbm + 100) * 255 / 60);
    rx_frame.mInfo.mRxInfo.mTimestamp = ts;
    rx_frame.mInfo.mRxInfo.mAckedWithFramePending = (d & MG_OTR_DESC_ACKED) && (d & MG_OTR_DESC_ACK_FP);
    rx_frame.mInfo.mRxInfo.mAckedWithSecEnhAck = false;
    rx_frame.mInfo.mRxInfo.mAckFrameCounter = 0;
    rx_frame.mInfo.mRxInfo.mAckKeyId = 0;
    if (zt_on && parsed && h.ver == 2 && h.ar && h.seqp && (d & MG_OTR_DESC_AR) && !promisc &&
        hold_for_enh(aInstance, slot)) {
        hal_timer_start(&held_timer, ENH_HOLD_US + 1000u);
        return;                               /* forwarded with its Enhanced ACK's event (or after ENH_HOLD_US) */
    }
    otrcp_stats.rx_forwarded++;
    otPlatRadioReceiveDone(aInstance, &rx_frame, OT_ERROR_NONE);
}


/* ---- Thread 1.2 platform functions ------------------------------------------------------------------------------- */
void otPlatRadioSetMacKey(otInstance *aInstance, uint8_t aKeyIdMode, uint8_t aKeyIndex, const otMacKeyMaterial *aPrevKey,
                          const otMacKeyMaterial *aCurrKey, const otMacKeyMaterial *aNextKey, otRadioKeyType aKeyType)
{
    (void)aInstance;
    (void)aKeyIdMode;
    if (aKeyType != OT_KEY_TYPE_LITERAL_KEY || aKeyIndex < KEY_INDEX_MIN || aKeyIndex > KEY_INDEX_MAX) {
        return;
    }
    /* a new index: the current counter becomes the previous key's, the new key starts at 0 (OpenThread sets it next) */
    if (keys_set && aKeyIndex != key_index) {
        fc_prev = fc_next;
        fc_next = 0;
    }
    memcpy(mac_keys[0], aPrevKey->mKeyMaterial.mKey.m8, 16);
    memcpy(mac_keys[1], aCurrKey->mKeyMaterial.mKey.m8, 16);
    memcpy(mac_keys[2], aNextKey->mKeyMaterial.mKey.m8, 16);
    key_index = aKeyIndex;
    keys_set = true;
    if (zt_on) {
        zt_keys();
        zt_fcnt();
        zt_flags();
    }
}

void otPlatRadioSetMacFrameCounter(otInstance *aInstance, uint32_t aMacFrameCounter)
{
    (void)aInstance;
    fc_next = aMacFrameCounter;
    if (zt_on) {
        zt_fcnt();
    }
}

void otPlatRadioSetMacFrameCounterIfLarger(otInstance *aInstance, uint32_t aMacFrameCounter)
{
    if (aMacFrameCounter > fc_next) {
        otPlatRadioSetMacFrameCounter(aInstance, aMacFrameCounter);
    }
}

otError otPlatRadioEnableCsl(otInstance *aInstance, uint32_t aCslPeriod, otShortAddress aShortAddr,
                             const otExtAddress *aExtAddr)
{
    (void)aInstance;
    (void)aShortAddr;
    (void)aExtAddr;                   /* the CSL IE goes into every Enhanced ACK (FL_CSL_ALL), not only the peer's */
    if (!zt_on) {
        /* no Thread block: nothing to reset. OpenThread's Radio::Init calls ResetCsl unconditionally (CSL receiver
         * config) and asserts on any error, so turning CSL off must succeed; turning it on cannot */
        return aCslPeriod == 0 ? OT_ERROR_NONE : OT_ERROR_NOT_IMPLEMENTED;
    }
    csl_period = (uint16_t)(aCslPeriod > 0xFFFF ? 0xFFFF : aCslPeriod);
    zt_flags();
    return OT_ERROR_NONE;
}

otError otPlatRadioResetCsl(otInstance *aInstance) { return otPlatRadioEnableCsl(aInstance, 0, 0xFFFE, NULL); }

void otPlatRadioUpdateCslSampleTime(otInstance *aInstance, otRadioTime32 aCslSampleTime)
{
    (void)aInstance;
    uint32_t stamp;
    int32_t ahead;
    csl_sample_us = aCslSampleTime;
    if (zt_on && clk_to_stamp(aCslSampleTime, &stamp, &ahead)) {
        cmd((MG_ZT_CMD_CSL_AT << 24) | stamp);   /* the first MHR symbol's sample stamp at the TX port timeline */
    }
}

uint8_t otPlatRadioGetCslAccuracy(otInstance *aInstance) { (void)aInstance; return CSL_ACCURACY_PPM; }
uint8_t otPlatRadioGetCslUncertainty(otInstance *aInstance) { (void)aInstance; return CSL_UNCERTAINTY_10US; }

otError otPlatRadioConfigureEnhAckProbing(otInstance *aInstance, otLinkMetrics aLinkMetrics,
                                          otShortAddress aShortAddress, const otExtAddress *aExtAddress)
{
    (void)aInstance;
    if (!zt_on) {
        return OT_ERROR_NOT_IMPLEMENTED;
    }
    if (aExtAddress == NULL) {
        return OT_ERROR_INVALID_ARGS;
    }
    struct probe *p = NULL, *free_p = NULL;
    for (unsigned k = 0; k < MG_ZT_N_IE / 2; k++) {
        if (probes[k].used && probes[k].short_addr == aShortAddress) {
            p = &probes[k];
        } else if (!probes[k].used && free_p == NULL) {
            free_p = &probes[k];
        }
    }
    uint8_t sels[3], n = 0;           /* at most two, in the order LQI, link margin, RSSI */
    if (aLinkMetrics.mLqi) sels[n++] = MG_ZT_SEL_A;
    if (aLinkMetrics.mLinkMargin) sels[n++] = MG_ZT_SEL_B;
    if (aLinkMetrics.mRssi) sels[n++] = MG_ZT_SEL_C;
    if (n == 0) {
        if (p == NULL) {
            return OT_ERROR_NOT_FOUND;
        }
        p->used = false;
    } else {
        if (p == NULL && (p = free_p) == NULL) {
            return OT_ERROR_NO_BUFS;
        }
        p->used = true;
        p->short_addr = aShortAddress;
        memcpy(p->ext_be, aExtAddress->m8, 8);
        p->n = n > 2 ? 2 : n;
        p->sels[0] = sels[0];
        p->sels[1] = sels[1];
    }
    probes_write(false);
    return OT_ERROR_NONE;
}

/* ---- timed transmission (OT_RADIO_CAPS_TRANSMIT_TIMING with the Thread block) ------------------------------------
 * The frame's end of SFD at t_sfd (radio clock): the strobe of the timed transmitter is that sample stamp minus the
 * preamble + SFD and the gateware's TX latency (and the GPS carrier correction's, on an image with it). Further ahead
 * than the transmitter takes: armed later from the timer. Its own buffer: no TX-buffer claim. */
static void zt_go(void)
{
    otRadioFrame *f = &tx_frame;
    uint32_t stamp;
    int32_t ahead;
    if (!clk_to_stamp(zt_t_sfd, &stamp, &ahead)) {
        otrcp_stats.zt_no_samples++;  /* the samples stopped: no timeline to arm on */
        tx_result = ST_CAF;
        tx_state = TX_DONE;
        return;
    }
    if (ahead > (int32_t)ZT_ARM_MAX_US) {
        zt_hold = true;
        tx_state = TX_SETTLE;
        tx_timer_fired = 0;
        hal_timer_start(&tx_timer, (uint32_t)ahead - ZT_ARM_EARLY_US);
        return;
    }
    zt_hold = false;
    csl_ie_fill(f, zt_t_sfd);
    if (!tx_security(f)) {
        tx_result = ST_CAF;
        tx_state = TX_DONE;
        return;
    }
    tx_att = (uint8_t)ztx_for_tx(f);
    uint32_t t = (stamp - MG_ZT_SHR - MG_ZT_ZT_TX_LATENCY - gps_extra) & 0xFFFFFFu;
    cmd((MG_ZT_CMD_ZT_CTL << 24) | MG_ZT_ZC_CLEAR);
    uint8_t phr = (uint8_t)f->mLength;
    unsigned total = 1u + f->mLength - 2u;
    for (unsigned k = 0; k < total; k += 3) {
        uint8_t b[3];
        for (unsigned j = 0; j < 3; j++) {
            unsigned i = k + j;
            b[j] = i == 0 ? phr : i < total ? f->mPsdu[i - 1] : 0;
        }
        cmd((MG_ZT_CMD_ZT_PUSH3 << 24) | b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16);
    }
    cmd((MG_ZT_CMD_ZT_CTL << 24) | (unsigned)(f->mChannel - CH_FIRST) |
        (f->mInfo.mTxInfo.mCsmaCaEnabled ? MG_ZT_ZC_CCA : 0) | (tx_ar ? MG_ZT_ZC_ACKWAIT : 0) |
        ((uint32_t)tx_att << MG_ZT_ZC_ATT_SHIFT));
    cmd((MG_ZT_CMD_ZT_AT << 24) | t);
    otrcp_stats.zt_tx++;
    tx_state = TX_WAIT;
    tx_timer_fired = 0;
    hal_timer_start(&tx_timer, GO_TIMEOUT_US + (ahead > 0 ? (uint32_t)ahead : 0));
}

static void zt_result(uint32_t p)
{
    if (!tx_zt || tx_state != TX_WAIT) {
        otrcp_stats.tx_stray++;
        return;
    }
    unsigned st = (p >> 16) & 15;
    if ((st == MG_ZT_ZTX_SENT || st == MG_ZT_ZTX_ACKED || st == MG_ZT_ZTX_NO_ACK) && ((p >> 8) & 0xFF) != tx_seq) {
        otrcp_stats.tx_stray++;
        return;
    }
    switch (st) {
    case MG_ZT_ZTX_SENT: tx_result = ST_SENT; break;
    case MG_ZT_ZTX_ACKED: tx_result = ST_ACKED; tx_ack_fp = (p >> 7) & 1; break;
    case MG_ZT_ZTX_NO_ACK: tx_result = ST_NOACK; break;
    case MG_ZT_ZTX_LATE: otrcp_stats.zt_late++; tx_result = ST_CAF; break;
    default: tx_result = ST_CAF; break;   /* CCA busy, busy, armed, cancelled, empty, abort */
    }
    tx_state = TX_DONE;
}

/* ---- Enhanced ACK events and the frames waiting for them --------------------------------------------------------- */
static void forward(otInstance *aInstance, otRadioFrame *fr, const struct enh_ev *ev)
{
    fr->mInfo.mRxInfo.mAckedWithFramePending = ev && ev->status == MG_ZT_ENH_SENT && ev->fp;
    fr->mInfo.mRxInfo.mAckedWithSecEnhAck = ev && ev->status == MG_ZT_ENH_SENT && ev->secured;
    fr->mInfo.mRxInfo.mAckFrameCounter = fr->mInfo.mRxInfo.mAckedWithSecEnhAck ? ev->fcnt : 0;
    fr->mInfo.mRxInfo.mAckKeyId = fr->mInfo.mRxInfo.mAckedWithSecEnhAck ? ev->kidx : 0;
    otrcp_stats.rx_forwarded++;
    otPlatRadioReceiveDone(aInstance, fr, OT_ERROR_NONE);
}

static void enh_event(otInstance *aInstance, uint32_t p, uint32_t x0, uint32_t x1)
{
    struct enh_ev ev = {true, (uint8_t)(p & 15), (uint8_t)(p >> 8), (uint8_t)((p >> 16) & 15), (uint8_t)((p >> 5) & 1),
                        (uint8_t)((p >> 7) & 1), (uint8_t)(x0 >> 16), (x0 & 0xFFFF) | (x1 & 0xFFFF) << 16,
                        mg_rd(MG_TMR_US)};
    if (ev.status == MG_ZT_ENH_SENT) {
        otrcp_stats.enh_sent++;
        if (ev.secured) {             /* the gateware used this counter: the radio's next one is past it */
            if (ev.kidx == key_index && ev.fcnt + 1 > fc_next) fc_next = ev.fcnt + 1;
            else if (ev.kidx == kidx_prev(key_index) && ev.fcnt + 1 > fc_prev) fc_prev = ev.fcnt + 1;
        }
    } else {
        otrcp_stats.enh_refused++;
    }
    for (unsigned k = 0; k < N_HELD; k++) {
        if (held[k].used && held[k].slot == ev.slot && held[k].seq == ev.seq) {
            held[k].used = false;
            forward(aInstance, &held[k].fr, &ev);
            return;
        }
    }
    unsigned v = 0;                   /* the frame is not here yet: keep the event (the oldest goes) */
    for (unsigned k = 1; k < N_HELD; k++) {
        if (!enh_recent[k].used || (enh_recent[v].used && (int32_t)(enh_recent[k].t_us - enh_recent[v].t_us) < 0)) {
            v = k;
        }
    }
    enh_recent[v] = ev;
}

static void zt_word(otInstance *aInstance, uint32_t w)
{
    unsigned kind = (w >> 24) & 3;
    uint32_t p = w & 0xFFFFFFu;
    if (kind == MG_ZT_KIND_TIME) {
        zt_ext_wait = 0;
        return;
    }
    if (kind == MG_ZT_KIND_EV) {
        unsigned typ = p >> 20;
        zt_ext_wait = 0;
        if (typ == MG_ZT_EV_ENH && ((p >> 16) & 15) == MG_ZT_ENH_SENT && ((p >> 7) & 1)) {
            zt_hdr = p;               /* a secured Enhanced ACK: two extension words follow (key index, counter) */
            zt_ext_wait = 2;
        } else if (typ == MG_ZT_EV_ENH) {
            enh_event(aInstance, p, 0, 0);
        } else if (typ == MG_ZT_EV_ZTX) {
            zt_result(p);
        }
        return;
    }
    if (kind == MG_ZT_KIND_EXT && zt_ext_wait) {
        zt_ext[2 - zt_ext_wait] = p;
        if (--zt_ext_wait == 0) {
            enh_event(aInstance, zt_hdr, zt_ext[0], zt_ext[1]);
        }
    }
}

/* a received 2015 frame with AR set that the gateware answers with an Enhanced ACK: forwarded with the ACK's facts */
static bool hold_for_enh(otInstance *aInstance, unsigned slot)
{
    uint8_t seq = rx_psdu[2];
    for (unsigned k = 0; k < N_HELD; k++) {
        if (enh_recent[k].used && enh_recent[k].slot == slot && enh_recent[k].seq == seq &&
            (uint32_t)(mg_rd(MG_TMR_US) - enh_recent[k].t_us) < ENH_HOLD_US) {
            enh_recent[k].used = false;
            forward(aInstance, &rx_frame, &enh_recent[k]);
            return true;
        }
    }
    struct held *h = NULL;
    for (unsigned k = 0; k < N_HELD && h == NULL; k++) {
        h = held[k].used ? NULL : &held[k];
    }
    if (h == NULL) {
        otrcp_stats.enh_hold_full++;
        return false;                 /* forwarded without the ACK's facts */
    }
    h->used = true;
    h->slot = (uint8_t)slot;
    h->seq = seq;
    h->t_us = mg_rd(MG_TMR_US);
    h->fr = rx_frame;
    memcpy(h->psdu, rx_psdu, rx_frame.mLength);
    h->fr.mPsdu = h->psdu;
    return true;
}

static void held_expire(otInstance *aInstance)
{
    for (unsigned k = 0; k < N_HELD; k++) {
        if (held[k].used && (uint32_t)(mg_rd(MG_TMR_US) - held[k].t_us) >= ENH_HOLD_US) {
            held[k].used = false;
            otrcp_stats.enh_unmatched++;
            forward(aInstance, &held[k].fr, NULL);
        }
    }
}

void otrcp_radio_process(otInstance *aInstance)
{
    /* frames first (an ACK captured before its result word completes TxDone with the real ACK bytes) */
    for (int k = 0; k < 4 && (mg_rd(MG_X_OTR_RX_STAT) & MG_OTR_RXS_READY); k++) {
        rx_one(aInstance);
    }
    if (ztx_hw && g_mg_rxcal.seq != ztx_seq_seen && channel >= CH_FIRST) {
        ztx_ack_table(channel);              /* the host changed the mode, P_full or the scale: the ACKs follow now */
    }
    uint32_t w;
    while ((w = mg_rd(MG_X_OTR_EV_POP)) != 0) {  /* one place pops the event FIFO; dispatch by source */
        otrcp_stats.ev_words++;
        if ((w >> 26) == SRC_TX_RESULT && ((w >> 24) & 3) == 2) {
            tx_result_word(w & 0xFFFFFF);
        } else if ((w >> 26) == SRC_ZTHREAD && zt_on) {
            otrcp_stats.ev_zthread++;
            zt_word(aInstance, w);
        } else {
            otrcp_stats.ev_other++;
        }
    }
    if (lapse_seen) {
        lapse_seen = 0;
        if (tx_state == TX_WAIT && !tx_zt && !(mg_rd(MG_X_OTR_TX_OWN) & MG_OTR_OWN_OWNED)) {
            tx_timer_fired = 0;               /* the buffer went idle with no result for our frame: lost now */
            hal_timer_stop(&tx_timer);
            tx_timeout();
        }
    }
    if (tx_timer_fired) {
        tx_timer_fired = 0;
        tx_timeout();
    }
    if (tx_state == TX_DONE) {
        tx_finish(aInstance);
    }
    ed_process(aInstance);
    if (floor_fired) {
        floor_fired = 0;
        hal_timer_start(&floor_timer, FLOOR_SAMPLE_US);
        floor_sample();
        if (tx_state == TX_IDLE && state != OT_RADIO_STATE_DISABLED && channel >= CH_FIRST) {
            cca_apply(channel);               /* a gain step or a floor move: cfg 25 follows now, not at the next frame */
        }
    }
    if (zt_on) {
        held_expire(aInstance);
    }
    bool more = (mg_rd(MG_X_OTR_RX_STAT) & MG_OTR_RXS_READY) != 0;
    if (more) {
        otrcp_kick();                         /* more frames: after the LL's queued events */
    }
    otrcp_irq_enable((more ? 0 : OTR_IRQ_RX) | OTR_IRQ_EV);
}
