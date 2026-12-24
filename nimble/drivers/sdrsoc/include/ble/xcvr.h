/* SPDX-License-Identifier: MIT */
/* Transceiver constants NimBLE's scheduler and advertiser read (the nRF driver has its own copy). Values for the
 * SDR's gateware: no ramp-up (the receivers and the transmit chain are always on), but the PHY HAL needs time
 * between the scheduler's callback and the frame to push the PDU (and encrypt it in software). */
#ifndef H_BLE_XCVR_
#define H_BLE_XCVR_
#include <syscfg/syscfg.h>

#define XCVR_RX_RADIO_RAMPUP_USECS  (0)
#define XCVR_TX_RADIO_RAMPUP_USECS  (0)
/* scheduler callback -> start of the event: covers ISR entry, ble_phy_tx's pducb, software CCM of a 251-byte PDU
 * (35 AES blocks, porting/examples/sdrsoc/README.md) and pushing it; BLE_AT then needs >= 2 samples of lead. */
#ifndef XCVR_PROC_DELAY_USECS
#define XCVR_PROC_DELAY_USECS       (400)
#endif
#define XCVR_RX_START_DELAY_USECS   (XCVR_RX_RADIO_RAMPUP_USECS)
#define XCVR_TX_START_DELAY_USECS   (XCVR_TX_RADIO_RAMPUP_USECS)
#define XCVR_TX_SCHED_DELAY_USECS   (XCVR_TX_START_DELAY_USECS + XCVR_PROC_DELAY_USECS)
#define XCVR_RX_SCHED_DELAY_USECS   (XCVR_RX_START_DELAY_USECS + XCVR_PROC_DELAY_USECS)
#define BLE_HW_WHITE_LIST_SIZE      (8)
#endif
