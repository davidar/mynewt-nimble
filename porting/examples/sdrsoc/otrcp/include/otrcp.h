/* SPDX-License-Identifier: MIT */
/* ot-rcp beside NimBLE on the soft core: what main.c and the trap dispatch call, and the platform's internals.
 * Registers: otrcp_regs.h (IO page 9), a verbatim copy of the header generated from the gateware contract's table. */
#ifndef OTRCP_H
#define OTRCP_H
#include <stdbool.h>
#include <stdint.h>
#include "otrcp_regs.h"

/* the contract numbers interrupt bits; these are the masks */
#define OTR_IRQ_RX     (1u << MG_X_IRQ_OTR_RX)
#define OTR_IRQ_EV     (1u << MG_X_IRQ_OTR_EV)
#define OTR_IRQ_SRX    (1u << MG_X_IRQ_SMBX_RX)
#define OTR_IRQ_STX    (1u << MG_X_IRQ_SMBX_TX)
#define OTR_IRQ_LO     (1u << MG_X_IRQ_OTR_LO)
#define OTR_IRQ_LAPSE  (1u << MG_X_IRQ_OTR_LAPSE)
#define OTRCP_IRQ_MASK (OTR_IRQ_RX | OTR_IRQ_EV | OTR_IRQ_SRX | OTR_IRQ_STX | OTR_IRQ_LO | OTR_IRQ_LAPSE)

struct otInstance;

int otrcp_init(void);                 /* after NimBLE's init, before ble_ll_task; 0 = no RCP block in this SoC */
void otrcp_isr(uint32_t pend);        /* from mg_ext_isr with MG_IRQ_PEND & MG_IRQ_EN & OTRCP_IRQ_MASK */

/* internal */
void otrcp_kick(void);                /* queue the OpenThread event (any context) */
void otrcp_irq_enable(uint32_t bits);
uint64_t otrcp_clk64(void);           /* the free-running microsecond radio clock (CLK_LO/HI) */
uint32_t otrcp_clk_to_tmr(uint32_t clk_us);   /* a CLK_LO time -> MG_TMR_US (hal_timer) time */
void otrcp_radio_init(void);
bool otrcp_radio_isr(uint32_t pend);  /* true: OpenThread has work */
void otrcp_radio_process(struct otInstance *aInstance);

struct otrcp_stats {
    uint32_t runs, run_max_us, resets;
    uint32_t spinel_rx_bytes, spinel_tx_bytes, spinel_tx_chunks;
    uint32_t rx_frames, rx_bad_crc, rx_forwarded, rx_filtered, rx_acks, rx_echo, rx_away;
    uint32_t tx, tx_acked, tx_sent, tx_noack, tx_caf, tx_guard, tx_lost, tx_refused, tx_stray, tx_claim_retry,
        tx_away, tx_window, tx_lapse;
    uint32_t ev_words, ev_other, ev_zthread;
    uint32_t energy_scans;
    /* transmit power (on images with the 802.15.4 transmit scale) */
    uint32_t tx_att_penalty, ztx_tables;
    uint8_t tx_att_last;              /* dB below full scale of the last transmission */
    uint8_t tx_att_rule;              /* ... of which the rule's (0 when it observes; rxcal.h g_mg_ztx counts) */
    /* the Thread block (CAPS ZTHREAD) */
    uint32_t zt_tx, zt_late, zt_no_samples, tx_secured, tx_sec_refused, tx_csl_ie;
    uint32_t enh_sent, enh_refused, enh_unmatched, enh_hold_full;
    uint8_t cca_code;                 /* the last cfg 25 written, and the dBm it stands for (calibration applied) */
    int8_t cca_dbm;
    uint16_t sof_latency;             /* samples, SOF stamp after the end of the SFD, as chosen from X_OTR_FLAGS2 */
    uint64_t rx_last_ts;              /* the last good frame's end of SFD on the radio clock (us) */
    uint32_t rx_last_tmr;             /* ... and on the core's timer (MG_TMR_US), before the move onto the radio clock */
    uint32_t src_full;                /* source-match entries refused (the table's 8 per kind were in use) */
    uint32_t diag_cmds;               /* factory diag mode changes (otPlatDiagModeSet) */
    uint32_t floor_samples;           /* energy-register floor samples taken (radio.c measured floor) */
    int8_t floor_meas_dbm;            /* the measured channel-13 floor (dBm, input-referred), valid with cca_floor_measured */
    bool cca_floor_measured;          /* the last cfg 25 was clamped on the measured floor (else the block's model) */
};
extern struct otrcp_stats otrcp_stats;
#endif
