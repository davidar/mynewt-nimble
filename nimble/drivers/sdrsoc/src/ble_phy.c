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
 * - AES-CCM is done here (ccm_hw.c on the fabric AES block, or ble_ccm.c in software with AES=sw): encrypt
 *   in ble_phy_tx before pushing, decrypt + MIC check at RX_END before ble_ll_rx_end.
 */
#include <assert.h>
#include <string.h>
#include "syscfg/syscfg.h"
#include "os/os.h"
#include "os/os_cputime.h"
#include "nimble/ble.h"
#include "controller/ble_phy.h"
#include "controller/ble_ll.h"
#include "sdrsoc/arch.h"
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
} g_mg_phy_stats;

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
    /* per-slot access address state written to the gateware (0x12), to skip redundant writes */
    uint32_t slot_aa[MG_BLE_RF_SLOTS], slot_crc[MG_BLE_RF_SLOTS];
    uint8_t slot_own[MG_BLE_RF_SLOTS];
    struct hal_timer deaf_wfr;      /* window on a channel without a receiver: time out in software */
} p;

static uint32_t rxbuf[(MG_RXC_BUF_LEN + 3) / 4];   /* word aligned, as ble_phy_rxpdu_copy wants */
static uint8_t txbuf[2 + BLE_PHY_MAX_PDU_LEN + 4];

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
    if (lead(t) < 2 + 4 * US) {            /* BLE_AT needs >= 2 samples; keep 4 us for the push */
        g_mg_phy_stats.tx_late++;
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
    rx_arm(1, p.rx_open_air + RXA - 2 * US - GRID, close);
}

void ble_phy_set_txend_cb(ble_phy_tx_end_func cb, void *arg)
{
    p.txend_cb = cb;
    p.txend_arg = arg;
}

int ble_phy_tx(ble_phy_tx_pducb_t pducb, void *pducb_arg)
{
    uint8_t hdr;
    uint32_t t;
    unsigned len, n;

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
    } else {
        ble_phy_disable();
        return BLE_PHY_ERR_RADIO_STATE;
    }
    p.tx_at_valid = 0;
    p.rx_eof_valid = 0;
    rx_disarm();

    len = pducb(&txbuf[2], pducb_arg, &hdr);
    txbuf[0] = hdr;
    if (p.enc && len) {
        uint8_t nonce[13];
        ble_ccm_nonce(nonce, p.ctr, p.dir, p.iv);
        ble_ccm_encrypt(&p.aes, nonce, hdr & p.hdr_mask, &txbuf[2], len, &txbuf[2 + len]);
        len += 4;
    }
    txbuf[1] = (uint8_t)len;

    if (lead(t) < 2) {                      /* pducb + CCM took too long */
        g_mg_phy_stats.tx_late++;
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
    cmd((uint32_t)MG_OP_BLE_SET << 24 | (uint32_t)(MG_SRC_BLE0 + p.slot) | 1u << 8);   /* slot's AA / CRC init */
    cmd((uint32_t)MG_OP_BLE_AT << 24 | t);
    p.tx_armed = 1;
    p.tx_T = t;
    p.tx_air_us = (uint16_t)((1 + 4 + n + 3) * 8);
    p.state = BLE_PHY_STATE_TX;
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
        if (st != MG_ST_DONE) {
            g_mg_phy_stats.tx_fail++;       /* busy / guard / late / preempted: the peer heard nothing; the LL
                                             * treats it like a lost packet (no response -> wfr) */
        }
        p.state = BLE_PHY_STATE_IDLE;
        uint8_t trans = p.trans;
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
    p.rxhdr.beg_cputime = stamp_to_us((mg_rd(MG_RXC_SOF) - RXA) & STAMP_MASK);
    p.rxhdr.rem_usecs = 0;
    p.rx_started = 1;
    g_mg_phy_stats.rx_hdr++;
    if (ble_ll_rx_start(b, p.chan, &p.rxhdr) < 0) {
        g_mg_phy_stats.rx_aborts++;
        ble_phy_disable();
    }
}

/* RSSI: BleRx's log code -> dBm. Placeholder line; the host sets the real one per RX gain (its own calibration). */
int16_t g_mg_rssi_offset = -110;
static int8_t rssi_dbm(uint32_t code)
{
    int v = (int)(code & 0xFFFF) / 2 + g_mg_rssi_offset;
    return (int8_t)(v < -127 ? -127 : v > 20 ? 20 : v);
}

void ble_phy_isr_rx_end(void)
{
    uint8_t *b = (uint8_t *)rxbuf;
    uint32_t st = mg_rd(MG_RXC_STATUS);
    unsigned n = (st >> 8) & 0xFF, len;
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
    p.rxhdr.rxinfo.rssi = rssi_dbm(mg_rd(MG_RXC_RSSI));
    g_mg_phy_stats.rx_end++;
    if (st & (1u << 4)) {
        p.rxhdr.rxinfo.flags |= BLE_MBUF_HDR_F_CRC_OK;
        if (p.enc && len > 4) {
            uint8_t nonce[13];
            ble_ccm_nonce(nonce, p.ctr, p.dir, p.iv);
            if (ble_ccm_decrypt(&p.aes, nonce, b[0] & p.hdr_mask, &b[2], len - 4, &b[2 + len - 4])) {
                p.rxhdr.rxinfo.flags |= BLE_MBUF_HDR_F_MIC_FAILURE;
                g_mg_phy_stats.rx_mic_err++;
            }
            b[1] = (uint8_t)(len - 4);
        }
    } else {
        g_mg_phy_stats.rx_crc_err++;
    }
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
uint8_t ble_phy_max_data_pdu_pyld(void) { return BLE_LL_DATA_PDU_MAX_PYLD; }
void ble_phy_rx_maxlen_set(uint8_t maxlen) { p.rx_maxlen = maxlen; }

/* Transmit power is the host's (AD9361 TX attenuation); the LL is told a fixed 0 dBm. */
int ble_phy_tx_power_set(int dbm) { (void)dbm; return 0; }
int ble_phy_tx_power_round(int dbm) { (void)dbm; return 0; }
int ble_phy_tx_power_get(void) { return 0; }

void ble_phy_rfclk_enable(void) {}
void ble_phy_rfclk_disable(void) {}
void ble_phy_resolv_list_enable(void) {}
void ble_phy_resolv_list_disable(void) {}

#if MYNEWT_VAL(BLE_LL_CFG_FEAT_LE_ENCRYPTION)
void ble_phy_encrypt_enable(const uint8_t *key)
{
    aes128_init(&p.aes, key);
    p.enc = 1;
}
void ble_phy_encrypt_header_mask_set(uint8_t mask) { p.hdr_mask = mask; }
void ble_phy_encrypt_iv_set(const uint8_t *iv) { memcpy(p.iv, iv, 8); }
void ble_phy_encrypt_counter_set(uint64_t counter, uint8_t dir_bit)
{
    p.ctr = counter;
    p.dir = dir_bit;
}
void ble_phy_encrypt_disable(void) { p.enc = 0; }
#endif
