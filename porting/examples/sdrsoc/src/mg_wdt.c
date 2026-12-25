/* SPDX-License-Identifier: MIT */
/* The core's watchdog kick (make WDT_FEED=1 -> MG_WDT_FEED; nothing of this file is built otherwise).
 *
 * The radio gateware can gate its modem transmitters (BLE, 802.15.4) on a watchdog that the host OR this core feeds
 * (register MG_X_SYS_WDT_FEED, regs.h): the core is then the transmitters' owner while no host is there. A kick must
 * therefore mean "the link layer that owns the transmitter is alive", not "a timer interrupt still fires". So:
 *   - the kick is a callout on the LL's own event queue: it runs only when the LL task drains its queue (a wedged LL
 *     event, a dead timer interrupt or a stuck interrupt handler all stop it);
 *   - it is withheld while the HCI mailbox holds bytes that were already waiting at the previous kick (the mailbox
 *     interrupt drains it completely, so bytes that sit for a whole period mean that interrupt is dead);
 *   - with the OpenThread RCP in the image, it is withheld while the RCP's event has been queued for longer than
 *     MG_WDT_OWNER_US without running (otrcp_wdt_ok(), otrcp/src/system.c).
 * A withheld kick is counted; the gateware trips MegaPhy's watchdog after its timeout (2.0 s by default, eight
 * missed periods) unless the host feeds it. A core that kicks while misbehaving otherwise is the transmit guards'
 * business (TxGuard busy limits and duty ceiling, the RF permit), not this kick's.
 * On a SoC without the register (it reads 0: no "present" bit) the module stays off. */
#include "os/os.h"
#include "os/os_cputime.h"
#include "controller/ble_ll.h"
#include "sdrsoc/arch.h"
#include "sdrsoc/wdt.h"

#ifndef MG_WDT_PERIOD_US
#define MG_WDT_PERIOD_US 250000u          /* << the gateware's 2.0 s timeout and its 0.67 s "uninterrupted" gap */
#endif

struct mg_wdt_stats mg_wdt_stats;
static struct ble_npl_callout wdt_co;
static uint32_t mbx_prev;

static void wdt_kick(struct ble_npl_event *ev)
{
    (void)ev;
    uint32_t lvl = mg_rd(MG_MBX_RX_LEVEL);
    int ok = !(lvl != 0 && mbx_prev != 0);   /* bytes waiting now and a whole period ago: the mailbox ISR is dead */
#ifdef MG_OTRCP
    ok = ok && otrcp_wdt_ok(os_cputime_get32());
#endif
    mbx_prev = lvl;
    if (ok) {
        mg_wr(MG_X_SYS_WDT_FEED, 1u << MG_WDT_CORE_INDEX);   /* this core's bit: one kick for its index */
        mg_wdt_stats.kicks++;
    } else {
        mg_wdt_stats.withheld++;
    }
    ble_npl_callout_reset(&wdt_co, MG_WDT_PERIOD_US);
}

#ifdef MG_NATIVE
#include <stdio.h>
#include <stdlib.h>
static void wdt_at_exit(void)
{
    fprintf(stderr, "wdt: present %u kicks %u withheld %u\n", mg_wdt_stats.present, mg_wdt_stats.kicks,
            mg_wdt_stats.withheld);
}
#endif

int mg_wdt_init(void)
{
    if (!(mg_rd(MG_X_SYS_WDT_FEED) & MG_X_SYS_WDT_PRESENT)) {
        return 0;
    }
    mg_wdt_stats.present = 1;
#ifdef MG_NATIVE
    atexit(wdt_at_exit);
#endif
    ble_npl_callout_init(&wdt_co, &g_ble_ll_data.ll_evq, wdt_kick, NULL);
    ble_npl_callout_reset(&wdt_co, 1000);    /* first kick 1 ms after start: the core takes over at once */
    return 1;
}
