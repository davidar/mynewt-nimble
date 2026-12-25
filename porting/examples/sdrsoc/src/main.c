/* SPDX-License-Identifier: MIT */
/* Firmware entry: NimBLE controller on the SDR's soft core. One thread: the LL's event loop; everything
 * time-critical runs in the radio and timer interrupts (ble_phy.c, mg_hal_timer.c). With MG_OTRCP (make
 * native-otrcp / rv32-otrcp) OpenThread's radio co-processor runs beside it as one event on the same loop. */
#include "os/os.h"
#include "os/os_cputime.h"
#include "nimble/transport.h"
#include "sdrsoc/arch.h"
#include "sdrsoc/net.h"
#ifdef MG_WDT_FEED
#include "sdrsoc/wdt.h"
#endif
#ifdef MG_OTRCP
#include "otrcp_regs.h"
#include "otrcp.h"
#endif

extern void os_mempool_module_init(void);
extern void os_msys_init(void);
extern void ble_ll_init(void);
extern void ble_ll_task(void *arg);

int main(void)
{
    mg_arch_init();
    os_mempool_module_init();
    os_msys_init();
    hal_timer_init(0, NULL);
    os_cputime_init(1000000);
    ble_ll_init();
    ble_transport_init();
    ble_transport_hs_init();
    ble_transport_ll_init();
    mg_net_init();              /* RA sender etc. on a network-capable SoC (src/mg_net.c); off without SocFrames */
#ifdef MG_OTRCP
    otrcp_init();               /* OpenThread's RCP as one event on the LL's queue (otrcp/src/system.c) */
#endif
#ifdef MG_WDT_FEED
    mg_wdt_init();              /* the transmitters' owner kick (src/mg_wdt.c), after everything it watches exists */
#endif
    ble_ll_task(NULL);          /* ble_phy_init, then the LL event loop; never returns */
    return 0;
}

void mg_ext_isr(void)
{
    uint32_t pend = mg_rd(MG_IRQ_PEND) & mg_rd(MG_IRQ_EN);
    if (pend & MG_IRQ_RX_HDR) ble_phy_isr_rx_hdr();
    if (pend & MG_IRQ_RX_END) ble_phy_isr_rx_end();
    if (pend & MG_IRQ_RX_WFR) ble_phy_isr_rx_wfr();
    if (pend & MG_IRQ_TX_RES) ble_phy_isr_tx_res();
    if (pend & (MG_IRQ_MBOX_RX | MG_IRQ_MBOX_TX)) hci_mbox_isr();
    if (pend & MG_X_IRQ_NET_RX) mg_net_isr();
#ifdef MG_OTRCP
    if (pend & OTRCP_IRQ_MASK) otrcp_isr(pend & OTRCP_IRQ_MASK);
#endif
}
