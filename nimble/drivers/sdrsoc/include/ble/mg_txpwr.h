/* SPDX-License-Identifier: MIT */
/* BLE transmit power on the radio gateware (ble_phy.c; porting/examples/sdrsoc/README.md "Transmit power").
 * Every frame carries an attenuation (dB below full scale = NimBLE's 0 dBm) in its BLE_SET command; the gateware scales
 * the GFSK samples by 10^(-att/20). The LL's level is the ceiling; the per-connection policy attenuates further
 * from the peer's RSSI, and gives power back when the peer NACKs our frames in a row, or when nothing comes back for
 * long enough to threaten the supervision timeout (ble_phy.c txpwr_outcome). Only the policy uses full_dbm (what full
 * scale radiates, referred to our RX scale); the LL's level and ble_phy_tx_power_* stay "dB below full scale". */
#ifndef H_MG_TXPWR_
#define H_MG_TXPWR_
#include <stdint.h>

struct mg_txpwr {
    uint8_t hw;                 /* MG_X_SYS_STATUS [0]: the image applies BLE_SET [21:16] (read at ble_phy_init) */
    uint8_t policy;             /* per-connection policy on (syscfg MG_BLE_TXPWR_POLICY; vendor command 0xFFF1) */
    int8_t target_dbm;          /* the level the peer should hear us at (its sensitivity + margin) */
    int8_t peer_dbm;            /* the peer's assumed transmit power (path loss = peer_dbm - its RSSI here) */
    int8_t full_dbm;            /* our full-scale output referred to our RX scale (MG_BLE_TXPWR_FULL_DBM) */
    uint8_t max_att;            /* the policy's floor: at most this many dB below full scale */
    uint8_t base_att;           /* the LL's level (ble_phy_tx_power_set), dB below full scale */
    uint8_t conn_att;           /* the policy's attenuation for the last connection-event frame */
    uint8_t last_att;           /* the attenuation of the last frame sent */
    uint32_t n_fade;            /* times a connection went back to full power: MG_BLE_TXPWR_MISS_FULL NACKed events
                                 * in a row, or the silence guard (MG_BLE_TXPWR_SILENT_RUN events with nothing heard)
                                 * (0xFFF1 return bytes [8..11]) */
    uint32_t n_miss;            /* missed connection events by cause = n_miss_wfr + n_miss_nack
                                 * (0xFFF1 return bytes [22..25]) */
    uint32_t n_miss_wfr;        /* of those: the reply window stayed empty (beyond peripheral latency); feeds only the
                                 * silence guard, not the miss penalty (our receiver loses replies too) */
    uint32_t n_miss_nack;       /* of those: the peer's NESN asked for our frame again; the miss penalty's evidence */
    uint32_t n_miss_crc;        /* events whose reply to our frame failed CRC: NOT misses (the peer heard us; our
                                 * receiver lost its answer); the next good frame's NESN decides */
    uint32_t n_conn_tx;         /* connection-event frames that went out (gateware result DONE), all connections */
    uint32_t conn_att_sum;      /* the sum of their attenuations, dB (wraps; the host takes differences) */
};
extern struct mg_txpwr g_mg_txpwr;

/* Vendor command 0xFFF1 (porting/examples/sdrsoc/README.md): parameters in[0..len), return parameters
 * written to out (after the status byte; room for MG_TXPWR_REPLY_LEN); returns the HCI status and sets *out_len. */
#define MG_TXPWR_REPLY_LEN 87
uint8_t mg_txpwr_vs_cmd(const uint8_t *in, uint8_t len, uint8_t *out, uint8_t *out_len);
#endif
