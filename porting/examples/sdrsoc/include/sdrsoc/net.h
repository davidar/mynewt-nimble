/* SPDX-License-Identifier: MIT */
/* The RA sender / ND / echo on the SoC's SocFrames page (src/mg_net.c). */
#ifndef SDRSOC_NET_H
#define SDRSOC_NET_H
#include <stdint.h>

struct mg_net_stats {
    uint32_t polls, rx_frames, rx_bad, rx_ignored, rs_seen, ra_sent, na_sent, echo_sent, tx_busy;
};
extern struct mg_net_stats mg_net_stats;

int mg_net_init(void);          /* after ble_ll_init: 1 if the SoC has the SocFrames page (net on), else 0 */
void mg_net_isr(void);          /* MG_X_IRQ_NET_RX: masks itself, posts the poll event */
#endif
