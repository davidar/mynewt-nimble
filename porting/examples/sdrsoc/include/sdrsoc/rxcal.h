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
 *   built-in tables; otPlatRadioGetReceiveSensitivity is sens (referred to the input: no gain motion); the CCA
 *   threshold converts on the same scale, clamped to CCA_FLOOR_MARGIN above the noise floor: the floor the port
 *   measures on the energy registers (radio.c "measured floor") once it has enough samples, else the block's floor
 *   (input-referred: constant over gain, tilted per channel like the tables).
 *
 * Defaults (nothing pushed) are the built-in scales: ref_gain 40, zoff 0, sensitivity -68 dBm, floor -66 dBm. On an
 * image without the gain register the live gain is unknown and delta is 0, so nothing changes until the host pushes.
 *
 * The same command carries the 802.15.4 transmit power rule's two host inputs (otrcp/src/radio.c "transmit power"),
 * so one host path keeps everything the core needs from the host's calibration:
 * - tx_mode: MG_RXCAL_TX_APPLY puts the rule's attenuation on the air; without it (the default) the rule OBSERVES:
 *   it computes and counts what it would do and every frame and automatic ACK goes at full scale (OpenThread's own
 *   transmit power, once OpenThread sets one, is still honoured as a ceiling: that is the radio API, not the rule);
 * - p_full_x10: the full-scale output referred to this receiver's scale (the same scale as the frame RSSI the rule
 *   reads), dBm x 10; MG_RXCAL_PFULL_BUILTIN = the built-in assumption (MG_ZTX_FULL_DEFAULT_DBM_X10).
 * A 23-byte set (the receive block alone) leaves both as they are; the 26-byte set replaces them too. g_mg_ztx counts
 * the rule's decisions for the reply and the statistics line (all zero in a build without the radio port). */
#ifndef SDRSOC_RXCAL_H
#define SDRSOC_RXCAL_H
#include <stdint.h>

#define MG_RXCAL_N_ZCH 11                   /* 802.15.4 channels 11-21 */
#define MG_RXCAL_FOLLOW_HW 0x01u            /* flags: take the live gain from the gateware's gain register */
#define MG_RXCAL_VERSION 1
#define MG_RXCAL_SET_LEN 23                 /* 0xFFF4 parameters: the block */
#define MG_RXCAL_DEFAULTS 0xFFu             /* 0xFFF4 with this one byte: back to the built-in defaults */
#define MG_RXCAL_SET_LEN_TX 26                /* 0xFFF4 parameters: the block + tx_mode + p_full_x10 */
#define MG_RXCAL_V1_REPLY_LEN 34              /* the receive part of the reply (what firmware before the tx part sent) */
#define MG_RXCAL_TX_VERSION 1                 /* reply byte 34: the layout of the tx part */
#define MG_RXCAL_REPLY_LEN 55
#define MG_RXCAL_TX_APPLY 0x01u               /* tx_mode: the transmit power rule acts (else it observes) */
#define MG_RXCAL_PFULL_BUILTIN 0x7FFF         /* p_full_x10: the built-in figure */
#define MG_RXCAL_PFULL_MIN_X10 (-100)         /* -10 .. +40 dBm accepted */
#define MG_RXCAL_PFULL_MAX_X10 400
#define MG_ZTXC_ACTIVE 0x01u                  /* reply byte 36: the rule runs (radio port up, image with the scale) */
#define MG_ZTXC_APPLYING 0x02u                /* ... and acts (ACTIVE and tx_mode APPLY) */
#define MG_ZTXC_PFULL_HOST 0x04u              /* ... with the host's P_full (else the built-in) */

struct mg_rxcal {
    uint8_t flags;                          /* MG_RXCAL_FOLLOW_HW */
    uint8_t ref_gain;                       /* the gain index the built-in scales and the values below hold at, 0-127 */
    int16_t gain_q8;                        /* dB the scales move per gain step above ref_gain, x 256 */
    int16_t delta_min_q8, delta_max_q8;     /* clamps of the gain motion, x 256 (min <= 0 <= max) */
    int16_t zoff_q8;                        /* dB added to the built-in 802.15.4 scale at ref_gain, x 256 */
    int8_t zch[MG_RXCAL_N_ZCH];             /* per 802.15.4 channel 11-21, dB on top of zoff */
    int8_t floor_dbm;                       /* the receiver's noise floor on channel 13, referred to the input, dBm */
    int8_t sens_dbm;                        /* the weakest frame decoded, referred to the input, dBm */
    uint8_t tx_mode;                        /* MG_RXCAL_TX_APPLY or 0 (observe) */
    int16_t p_full_x10;                     /* dBm x 10, or MG_RXCAL_PFULL_BUILTIN */
    uint32_t sets;                          /* accepted set commands since boot */
    uint32_t seq;                           /* changes whenever the block changes (consumers cache derived values) */
};
extern struct mg_rxcal g_mg_rxcal;

/* the transmit power rule's decisions since boot (the radio port counts, 0xFFF4 reports) */
struct mg_ztx_count {
    uint8_t active;                         /* the rule runs (set by the radio port at init) */
    uint32_t frames;                        /* transmissions that went through the rule */
    uint32_t would;                         /* ... whose rule attenuation was > 0 */
    uint32_t applied;                       /* ... that went on the air attenuated by the rule (APPLY only) */
    uint32_t would_db;                      /* sum of the rule's attenuation over `would`, dB */
};
extern struct mg_ztx_count g_mg_ztx;
/* the transmit power rule's P_full in use, dBm x 10 (the host's, else the built-in) */
int32_t mg_rxcal_p_full_x10(void);
/* the rule acts (tx_mode APPLY) */
static inline int mg_rxcal_tx_apply(void) { return (g_mg_rxcal.tx_mode & MG_RXCAL_TX_APPLY) != 0; }

/* the gateware's gain register: [6:0] gain index, [7] valid; 0 if the image has none */
uint8_t mg_rxcal_hw(void);
/* the gain index the receivers run at: the register's (FOLLOW_HW and valid), else -1 */
int mg_rxcal_live_gain(void);
/* the gain motion since ref_gain, dB x 256 (0 when the live gain is unknown) */
int32_t mg_rxcal_delta_q8(void);
/* dB x 256 to add to the built-in 802.15.4 scale on channel ch (11-21; others count as 13): zoff + zch + delta */
int32_t mg_rxcal_z_q8(unsigned ch);
/* receive sensitivity and channel-13 noise floor (input-referred: the same at every gain), dBm */
int mg_rxcal_sens_dbm(void);
int mg_rxcal_floor_dbm(void);

/* vendor command 0xFFF4: parameters in[0..len), return parameters to out (room for MG_RXCAL_REPLY_LEN); returns the
 * HCI status and sets *out_len */
uint8_t mg_rxcal_vs_cmd(const uint8_t *in, uint8_t len, uint8_t *out, uint8_t *out_len);
#endif
