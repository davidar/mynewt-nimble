/* SPDX-License-Identifier: MIT */
/* The receive calibration block: one set of numbers for every RSSI the core reports (the BLE driver's RSSI line and
 * OpenThread's radio port), so both follow the receive gain the host runs at and the corrections it measured.
 *
 * The RSSI scales built into the firmware (the BLE line's defaults, the 802.15.4 tables in otrcp/src/radio.c) hold at
 * one receive gain index, `ref_gain`. When the gain moves, the receiver's noise figure moves with it and every dBm
 * figure shifts by delta = clamp(gain_q8 x (live - ref_gain), delta_min_q8, delta_max_q8) / 256 dB. The live gain is
 * the gateware's gain register (page 9, written by the gateware from the host's gain writes, when the image has it)
 * when FOLLOW_HW is set, else ref_gain (delta 0). The host sets the block with vendor command 0xFFF4 whenever its own
 * calibration or the gain changes; the gateware register covers gain changes between those pushes.
 *
 * What it changes:
 * - BLE: rssi_dbm in ble_phy.c adds delta (the 0xFFF1 line is taken as fitted at ref_gain);
 * - 802.15.4 (otrcp): frame RSSI, otPlatRadioGetRssi and energy scans add zoff + the channel's zch + delta to the
 *   built-in tables; otPlatRadioGetReceiveSensitivity is sens + delta; the CCA threshold converts on the same scale,
 *   clamped to CCA_FLOOR_MARGIN above the noise floor (floor + delta, tilted per channel like the tables).
 *
 * Defaults (nothing pushed) are the built-in scales: ref_gain 40, zoff 0, sensitivity -68 dBm, floor -66 dBm. On an
 * image without the gain register the live gain is unknown and delta is 0, so nothing changes until the host pushes. */
#ifndef SDRSOC_RXCAL_H
#define SDRSOC_RXCAL_H
#include <stdint.h>

#define MG_RXCAL_N_ZCH 11                   /* 802.15.4 channels 11-21 */
#define MG_RXCAL_FOLLOW_HW 0x01u            /* flags: take the live gain from the gateware's gain register */
#define MG_RXCAL_VERSION 1
#define MG_RXCAL_SET_LEN 23                 /* 0xFFF4 parameters: the block */
#define MG_RXCAL_DEFAULTS 0xFFu             /* 0xFFF4 with this one byte: back to the built-in defaults */
#define MG_RXCAL_REPLY_LEN 34

struct mg_rxcal {
    uint8_t flags;                          /* MG_RXCAL_FOLLOW_HW */
    uint8_t ref_gain;                       /* the gain index the built-in scales and the values below hold at, 0-127 */
    int16_t gain_q8;                        /* dB the scales move per gain step above ref_gain, x 256 */
    int16_t delta_min_q8, delta_max_q8;     /* clamps of the gain motion, x 256 (min <= 0 <= max) */
    int16_t zoff_q8;                        /* dB added to the built-in 802.15.4 scale at ref_gain, x 256 */
    int8_t zch[MG_RXCAL_N_ZCH];             /* per 802.15.4 channel 11-21, dB on top of zoff */
    int8_t floor_dbm;                       /* the receiver's noise floor on channel 13 at ref_gain, dBm */
    int8_t sens_dbm;                        /* the weakest frame decoded, at ref_gain, dBm */
    uint32_t sets;                          /* accepted set commands since boot */
    uint32_t seq;                           /* changes whenever the block changes (consumers cache derived values) */
};
extern struct mg_rxcal g_mg_rxcal;

/* the gateware's gain register: [6:0] gain index, [7] valid; 0 if the image has none */
uint8_t mg_rxcal_hw(void);
/* the gain index the receivers run at: the register's (FOLLOW_HW and valid), else -1 */
int mg_rxcal_live_gain(void);
/* the gain motion since ref_gain, dB x 256 (0 when the live gain is unknown) */
int32_t mg_rxcal_delta_q8(void);
/* dB x 256 to add to the built-in 802.15.4 scale on channel ch (11-21; others count as 13): zoff + zch + delta */
int32_t mg_rxcal_z_q8(unsigned ch);
/* receive sensitivity and channel-13 noise floor at the live gain, dBm */
int mg_rxcal_sens_dbm(void);
int mg_rxcal_floor_dbm(void);

/* vendor command 0xFFF4: parameters in[0..len), return parameters to out (room for MG_RXCAL_REPLY_LEN); returns the
 * HCI status and sets *out_len */
uint8_t mg_rxcal_vs_cmd(const uint8_t *in, uint8_t len, uint8_t *out, uint8_t *out_len);
#endif
