/* SPDX-License-Identifier: MIT */
/* PHY counters and the T_IFS / AES-CCM timing of the BLE PHY driver (ble_phy.c), read with the port's vendor command
 * 0xFFF2 (porting/examples/sdrsoc/README.md "Encryption"). The times are the SoC's own sample stamps
 * (60 per microsecond), taken on the core, so the numbers are measurements of the real T_IFS path on the board. */
#ifndef H_MG_PHYSTAT_
#define H_MG_PHYSTAT_
#include <stdint.h>

#define MG_PHYSTAT_FORMAT 1
#define MG_PHYSTAT_LEN_V1 51    /* the first reply; readers of it take the first 51 bytes of a longer one */
#define MG_PHYSTAT_LEN 107      /* return parameter bytes after the status: v1 + the connection-role block */

struct mg_enc_timing {
    uint32_t ifs_n;             /* replies armed T_IFS after a received frame */
    uint32_t ifs_enc_n;         /* of those, on an encrypted link */
    uint32_t ifs_late_enc;      /* encrypted-link replies refused as too late (BLE_PHY_ERR_TX_LATE) */
    uint16_t ifs_min_lead;      /* least time left before T when BLE_AT went out, stamps (0xFFFF: none yet) */
    uint16_t ifs_min_lead_enc;  /* the same on encrypted links */
    uint16_t ifs_max_used_enc;  /* most time from the received frame's EOF stamp to BLE_AT, encrypted links, stamps */
    uint16_t dec_max;           /* longest decrypt + MIC check at RX_END, stamps */
    uint16_t dec_max_len;       /* its payload length (without the MIC) */
    uint16_t enc_max;           /* longest encrypt + MIC in ble_phy_tx, stamps */
    uint16_t enc_max_len;       /* its payload length */
};
extern struct mg_enc_timing g_mg_enc_timing;

/* connection events by role (bytes 51..98 of the reply), then the encryption counters (99..106). As peripheral, an "anchor window" is the receive window the
 * LL opens for the central's first frame of an event (ble_phy_rx_set_start_time + ble_phy_wfr_enable in a connection
 * event of a peripheral connection); a transmit window is the first one after CONNECT_IND or a connection update,
 * where the anchor can be anywhere inside transmitWindowSize. The anchor error is the received frame's SOF stamp minus
 * the SOF stamp the LL's expected anchor point gives (the central's clock against ours, plus our receiver's SOF
 * jitter), on windows that are not transmit windows. */
struct mg_role_stats {
    uint32_t per_win;           /* anchor windows armed as peripheral (all, deaf ones included) */
    uint32_t per_hit;           /* the central's frame arrived in the window (any CRC) */
    uint32_t per_empty;         /* the window closed with nothing (a receiver was there) */
    uint32_t per_deaf;          /* the window was on a channel without a receiver (data channels 27..36) */
    uint32_t per_txwin;         /* of per_win, transmit windows */
    uint32_t per_ifs;           /* replies armed T_IFS after a received frame as peripheral (part of ifs_n) */
    uint32_t cen_ev;            /* connection events started as central (anchor frame armed) */
    uint32_t cen_late;          /* of those, refused as late (BLE_PHY_ERR_TX_LATE: the event is lost) */
    uint32_t per_err_n;         /* anchor errors summed in per_err_sum */
    int32_t per_err_sum;        /* their sum, stamps (mean = sum / n) */
    uint16_t per_win_max_us;    /* longest window asked for outside transmit windows (2 x widening + 61 us) */
    uint16_t per_err_max;       /* largest |anchor error|, stamps (saturates at 0xFFFE) */
    uint32_t lon_skip;          /* connection events skipped for a radio-away notice (vendor command 0xFFF5,
                                 * porting/examples/sdrsoc/include/sdrsoc/lonotice.h); not misses */
    uint32_t enc_defer;         /* new PDUs held back on an encrypted link because their encryption would have come
                                 * too late, an empty PDU sent instead (ble_phy_enc_tx_fits) */
    uint32_t enc_reuse;         /* resent PDUs whose ciphertext was reused rather than computed again (C path) */
};
extern struct mg_role_stats g_mg_role_stats;

/* Vendor command 0xFFF2: no parameters = read; one byte 0x01 = read, then clear the counters and timing.
 * Writes MG_PHYSTAT_LEN bytes to out; returns the HCI status. Layout: [0] format (1); u32 tx_good, tx_late, rx_end,
 * rx_crc_err, rx_mic_err, wfr, ifs_n, ifs_enc_n, ifs_late_enc; u16 ifs_min_lead, ifs_min_lead_enc, ifs_max_used_enc,
 * dec_max, dec_max_len, enc_max, enc_max_len (51 bytes, the original format 1 reply); then u32 per_win, per_hit,
 * per_empty, per_deaf, per_txwin, per_ifs, cen_ev, cen_late, per_err_n; i32 per_err_sum; u16 per_win_max_us,
 * per_err_max; u32 lon_skip, enc_defer, enc_reuse (struct mg_role_stats order). Readers of an older, shorter reply take its first bytes. */
uint8_t mg_phystat_vs_cmd(const uint8_t *in, uint8_t len, uint8_t *out, uint8_t *out_len);
#endif
