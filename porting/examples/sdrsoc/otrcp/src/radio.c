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
 * TX-buffer owner flag and the LO-away bit. */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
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
static int8_t tx_power, cca_thresh = -75;
static uint16_t pan = 0xFFFF, short_addr = 0xFFFE;
static uint8_t ext_addr[8];           /* as OpenThread gives it: m8[0] is the first byte on air */
static uint16_t src_short[SRC_ENTRIES + 1];
static uint8_t src_ext[SRC_ENTRIES + 1][8];
static uint8_t n_short, n_ext;        /* SRC_ENTRIES + 1 = overflow: pend-all */
static int16_t cfg_cache[32];         /* -1 = unknown */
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

static bool pend_all(void) { return !src_enabled || n_short > SRC_ENTRIES || n_ext > SRC_ENTRIES; }
static void cfg_mac(bool csma) { cfg(CFG_MAC, CFG_MAC_BASE | (csma ? 1u : 0u) | (pend_all() ? 2u : 0u)); }
static void update_ack(void) { cfg(CFG_ACK, (state != OT_RADIO_STATE_DISABLED && !promisc) ? 1 : 0); }

static void capture_slot(uint8_t ch)
{
    channel = ch;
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
static struct { int16_t target; uint8_t ch; int32_t z_q8; bool valid; } cca_last;
static void cca_apply(uint8_t ch)
{
    int32_t z = mg_rxcal_z_q8(ch);
    int32_t floor100 = 100 * (int32_t)g_mg_rxcal.floor_dbm + mg_rxcal_delta_q8() * 100 / 256 + off100[ch_index(ch)] -
                       off100[13 - CH_FIRST];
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
    cfg(CFG_CCA_THRESH, (uint8_t)c);
}

/* ---- init / reset -------------------------------------------------------------------------------------------------- */
static void tx_timer_cb(void *arg) { (void)arg; tx_timer_fired = 1; otrcp_kick(); }
static void ed_timer_cb(void *arg) { (void)arg; ed_timer_fired = 1; otrcp_kick(); }

void otrcp_radio_init(void)
{
    tx_frame.mPsdu = tx_psdu;
    rx_frame.mPsdu = rx_psdu;
    ack_frame.mPsdu = ack_psdu;
    for (unsigned i = 0; i < sizeof(cfg_cache) / sizeof(cfg_cache[0]); i++) {
        cfg_cache[i] = -1;
    }
    /* a folded 802.15.4 receiver raises every frame event later by a constant; images without the register read 0 */
    sof_latency = (mg_rd(MG_X_OTR_FLAGS2) & MG_OTR_FLAGS2_ZFOLD) ? MG_OTR_SOF_LATENCY_ZFOLD : MG_OTR_SOF_LATENCY_CHAN;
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
    cfg(CFG_ACK, 0);
    cfg_mac(false);
    cmd((CMD_SRC_CLEAR << 24) | 3);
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
    /* in gateware: the ACK wait and CSMA-CA; energy scans from the energy register */
    return OT_RADIO_CAPS_ACK_TIMEOUT | OT_RADIO_CAPS_CSMA_BACKOFF | OT_RADIO_CAPS_ENERGY_SCAN |
           OT_RADIO_CAPS_SLEEP_TO_TX;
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

/* ---- source match: the gateware's 8 + 8 entries; more than 8 of a kind = frame pending on every Data Request ------ */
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

static void rewrite_table(void)
{
    for (unsigned k = 0; k < SRC_ENTRIES; k++) {
        write_short(k, n_short <= SRC_ENTRIES && k < n_short);
        write_ext(k, n_ext <= SRC_ENTRIES && k < n_ext);
    }
    cfg_mac(tx_state != TX_IDLE && tx_frame.mInfo.mTxInfo.mCsmaCaEnabled);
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
    for (unsigned k = 0; k < n_short && k < SRC_ENTRIES; k++) {
        if (src_short[k] == aShortAddress) {
            return OT_ERROR_NONE;
        }
    }
    if (n_short >= SRC_ENTRIES) {
        n_short = SRC_ENTRIES + 1;            /* overflow: pend-all until the list is cleared */
        rewrite_table();
        return OT_ERROR_NONE;
    }
    src_short[n_short] = aShortAddress;
    write_short(n_short++, true);
    return OT_ERROR_NONE;
}

otError otPlatRadioAddSrcMatchExtEntry(otInstance *aInstance, const otExtAddress *aExtAddress)
{
    (void)aInstance;
    for (unsigned k = 0; k < n_ext && k < SRC_ENTRIES; k++) {
        if (!memcmp(src_ext[k], aExtAddress->m8, 8)) {
            return OT_ERROR_NONE;
        }
    }
    if (n_ext >= SRC_ENTRIES) {
        n_ext = SRC_ENTRIES + 1;
        rewrite_table();
        return OT_ERROR_NONE;
    }
    memcpy(src_ext[n_ext], aExtAddress->m8, 8);
    write_ext(n_ext++, true);
    return OT_ERROR_NONE;
}

otError otPlatRadioClearSrcMatchShortEntry(otInstance *aInstance, otShortAddress aShortAddress)
{
    (void)aInstance;
    if (n_short > SRC_ENTRIES) {
        return OT_ERROR_NONE;                 /* overflowed: stays pend-all until cleared */
    }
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
    if (n_ext > SRC_ENTRIES) {
        return OT_ERROR_NONE;
    }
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
    tx_power = aPower;                        /* stored: 802.15.4 frames go out at the transmit gain (no per-frame scale) */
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
    cmd((CMD_GO << 24) | (unsigned)(f->mChannel - CH_FIRST));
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
    otPlatRadioTxStarted(aInstance, aFrame);
    tx_claims = 0;
    tx_clear = 0;
    tx_state = TX_CLAIM;
    tx_try_claim();
    return OT_ERROR_NONE;
}

/* claim the TX buffer (the owner flag), then push + GO; refused: try again every ms, then give up as CCA failure */
static void tx_try_claim(void)
{
    mg_wr(MG_X_OTR_TX_OWN, MG_OTR_OWN_CLAIM);
    if (!(mg_rd(MG_X_OTR_TX_OWN) & MG_OTR_OWN_OWNED)) {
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
    mg_wr(MG_X_OTR_TX_OWN, 0);                /* never hold the buffer idle (it would lapse after 8.7 ms anyway) */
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

static void tx_result_word(uint32_t r)
{
    unsigned st = (r >> 16) & 0xF;
    if (st == ST_OWNED) {
        return;                               /* a host GO refused because we own the buffer: not our frame */
    }
    if (tx_state != TX_WAIT) {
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
    if (tx_state == TX_SETTLE) {
        tx_state = TX_WAIT;
        push_and_go(false);
        return;
    }
    if (tx_state != TX_WAIT) {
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
static uint8_t alen(unsigned mode) { return mode == 2 ? 2 : mode == 3 ? 8 : 0; }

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
    otrcp_stats.rx_forwarded++;
    otPlatRadioReceiveDone(aInstance, &rx_frame, OT_ERROR_NONE);
}

void otrcp_radio_process(otInstance *aInstance)
{
    /* frames first (an ACK captured before its result word completes TxDone with the real ACK bytes) */
    for (int k = 0; k < 4 && (mg_rd(MG_X_OTR_RX_STAT) & MG_OTR_RXS_READY); k++) {
        rx_one(aInstance);
    }
    uint32_t w;
    while ((w = mg_rd(MG_X_OTR_EV_POP)) != 0) {  /* one place pops the event FIFO; dispatch by source */
        otrcp_stats.ev_words++;
        if ((w >> 26) == SRC_TX_RESULT && ((w >> 24) & 3) == 2) {
            tx_result_word(w & 0xFFFFFF);
        } else {
            otrcp_stats.ev_other++;           /* source 47 (Thread 1.2 block): not used by this build */
        }
    }
    if (lapse_seen) {
        lapse_seen = 0;
        if (tx_state == TX_WAIT && !(mg_rd(MG_X_OTR_TX_OWN) & MG_OTR_OWN_OWNED)) {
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
    bool more = (mg_rd(MG_X_OTR_RX_STAT) & MG_OTR_RXS_READY) != 0;
    if (more) {
        otrcp_kick();                         /* more frames: after the LL's queued events */
    }
    otrcp_irq_enable((more ? 0 : OTR_IRQ_RX) | OTR_IRQ_EV);
}
