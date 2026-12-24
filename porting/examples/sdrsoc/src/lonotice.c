/* SPDX-License-Identifier: MIT */
/* The radio-away notice, vendor command 0xFFF5 (include/sdrsoc/lonotice.h): the window, held through NimBLE's
 * external-state API (BLE_LL_EXT + BLE_LL_EXT_SCHED_BLOCK, controller/ble_ll_ext.h).
 *
 * - ble_ll_ext_sched_blocked: the scheduler asks before each item starts, and before a central places a new
 *   connection's first event; an item whose [start, end) overlaps the window is kept off the air (dropped as if
 *   preempted: a connection moves on to its next event). One event at a time, so a CANCEL or a newer notice takes
 *   effect at the next event.
 * - at the window start (an LL timer) scanning / initiating stop and the link layer goes to BLE_LL_STATE_EXTERNAL,
 *   from which the scanner does not resume; a connection event already under way runs to its planned end first;
 * - at the window end (or CANCEL, a newer notice, HCI Reset) the link layer goes back to standby and the scanner
 *   resumes. */
#include <stdint.h>
#include "syscfg/syscfg.h"
#include "os/os.h"
#include "nimble/ble.h"
#include "nimble/hci_common.h"
#include "controller/ble_phy.h"
#include "controller/ble_ll.h"
#include "controller/ble_ll_tmr.h"
#include "controller/ble_ll_sched.h"
#include "controller/ble_ll_ext.h"
#include "controller/ble_ll_hci.h"
#include "controller/ble_ll_conn.h"
#include "controller/ble_ll_scan.h"
#include "controller/ble_ll_adv.h"
#include "ble/mg_phystat.h"
#include "sdrsoc/lonotice.h"

#if !MYNEWT_VAL(BLE_LL_EXT) || !MYNEWT_VAL(BLE_LL_EXT_SCHED_BLOCK) || !MYNEWT_VAL(BLE_LL_HCI_VS)
#error "the radio-away notice needs BLE_LL_EXT, BLE_LL_EXT_SCHED_BLOCK and BLE_LL_HCI_VS (cfg/syscfg.yml)"
#endif
/* the rules take controller ticks for microseconds */
_Static_assert(MYNEWT_VAL(OS_CPUTIME_FREQ) == 1000000, "lonotice.c assumes a 1 MHz os_cputime");

/* ble_ll_conn.c (ble_ll_conn_priv.h is not public) */
extern uint32_t ble_ll_conn_get_ce_end_time(void);
extern void ble_ll_conn_event_halt(void);

uint32_t g_mg_lon_skipped;

static struct {
    uint8_t held;                           /* a window is held (before or after its start) */
    uint8_t entered;                        /* its start passed and the link layer went to the external state */
    uint8_t seq;
    struct mg_lon_win w;
} lon;
static struct ble_ll_tmr lon_start_tmr, lon_end_tmr;
static struct ble_npl_event lon_resume_ev;

static void lon_resume(struct ble_npl_event *ev)
{
    (void)ev;
    ble_ll_scan_chk_resume();
}

/* end the window held, if any; interrupts off */
static void lon_clear(void)
{
    ble_ll_tmr_stop(&lon_start_tmr);
    ble_ll_tmr_stop(&lon_end_tmr);
    if (lon.entered && ble_ll_state_get() == BLE_LL_STATE_EXTERNAL) {
        ble_ll_state_set(BLE_LL_STATE_STANDBY);
        ble_ll_event_add(&lon_resume_ev);   /* scanning / initiating carry on */
    }
    lon.held = lon.entered = 0;
}

/* window start (timer interrupt) */
static void lon_start_cb(void *arg)
{
    (void)arg;
    if (!lon.held) {
        return;
    }
    switch (ble_ll_state_get()) {
    case BLE_LL_STATE_STANDBY:
    case BLE_LL_STATE_EXTERNAL:
        break;
    case BLE_LL_STATE_SCANNING:             /* as the scheduler stops it for an item (ble_ll_sched_execute_item) */
        ble_phy_disable();
        ble_ll_state_set(BLE_LL_STATE_STANDBY);
        ble_ll_scan_halt();
        break;
    case BLE_LL_STATE_CONNECTION: {
        /* an event that began before the notice (any later one overlapping the window was not started): it runs to
         * its planned end, which is what the reply's clear_in told the host */
        uint32_t ce_end = ble_ll_conn_get_ce_end_time();
        if (LL_TMR_GT(ce_end, ble_ll_tmr_get())) {
            ble_ll_tmr_start(&lon_start_tmr, ce_end);
            return;
        }
        ble_phy_disable();                  /* past its planned end: stop it */
        ble_ll_conn_event_halt();
        break;
    }
    case BLE_LL_STATE_ADV:                  /* an advertising event that began before the notice */
        ble_phy_disable();
        ble_ll_adv_halt();
        break;
    default:
        return;                             /* DTM: left alone */
    }
    ble_ll_state_set(BLE_LL_STATE_EXTERNAL);
    lon.entered = 1;
}

/* window end (timer interrupt) */
static void lon_end_cb(void *arg)
{
    (void)arg;
    lon_clear();
}

/* ---- NimBLE's external-state API (controller/ble_ll_ext.h) ------------------------------------------------- */
int ble_ll_ext_sched_blocked(struct ble_ll_sched_item *sch, int starting)
{
    if (!lon.held || !mg_lon_overlaps(&lon.w, sch->start_time, sch->end_time)) {
        return 0;
    }
    if (starting && sch->sched_type == BLE_LL_SCHED_TYPE_CONN) {
        g_mg_lon_skipped++;
        g_mg_role_stats.lon_skip++;
    }
    return 1;
}

/* an item that is not kept off the air starts while the link layer is still external (the window ended on the same
 * tick, before its timer ran): hand the radio back */
void ble_ll_ext_halt(void)
{
    ble_ll_state_set(BLE_LL_STATE_STANDBY);
}

void ble_ll_ext_reset(void)
{
    os_sr_t sr;
    OS_ENTER_CRITICAL(sr);
    lon_clear();                            /* ble_ll_reset already set standby */
    OS_EXIT_CRITICAL(sr);
}

/* the PHY is off in the external state: nothing to receive */
int ble_ll_ext_rx_isr_start(uint8_t pdu_type, struct ble_mbuf_hdr *rxhdr) { return -1; }
int ble_ll_ext_rx_isr_end(uint8_t *rxbuf, struct ble_mbuf_hdr *rxhdr) { return -1; }
void ble_ll_ext_rx_pkt_in(struct os_mbuf *rxpdu, struct ble_mbuf_hdr *rxhdr) { }      /* the LL frees it */
void ble_ll_ext_wfr_timer_exp(void) { }
void ble_ll_ext_sched_removed(struct ble_ll_sched_item *sch) { }   /* no external items are queued */

/* ---- vendor command 0xFFF5 --------------------------------------------------------------------------------- */
static int lon_vs_cmd(uint16_t ocf, const uint8_t *cmdbuf, uint8_t cmdlen, uint8_t *rspbuf, uint8_t *rsplen)
{
    struct mg_lon_req req;
    struct mg_lon_conn c[MYNEWT_VAL(BLE_MAX_CONNECTIONS)];
    int n = 0;
    os_sr_t sr;

    *rsplen = 0;
    uint8_t st = mg_lon_parse(cmdbuf, cmdlen, &req);
    if (st) {
        return st;
    }
    OS_ENTER_CRITICAL(sr);
    uint32_t now = ble_ll_tmr_get();
    for (uint16_t h = 1; h <= MYNEWT_VAL(BLE_MAX_CONNECTIONS); h++) {
        struct ble_ll_conn_sm *cs = ble_ll_conn_find_by_handle(h);
        if (!cs) {
            continue;
        }
        c[n].interval_us = cs->conn_itvl * 1250u;        /* units of 1.25 ms */
        c[n].supervision_us = cs->supervision_tmo * BLE_HCI_CONN_SPVN_TMO_UNITS * 1000u;
        c[n].anchor_us = cs->anchor_point;
        c[n].event_len_us = cs->ce_end_time - cs->anchor_point;
        c[n].last_rx_us = cs->last_rxd_pdu_cputime;
        n++;
    }
    lon_clear();
    uint32_t clear_in = 0;
    if (!(req.flags & MG_LON_F_CANCEL)) {
        lon.w.open = !!(req.flags & MG_LON_F_OPEN);
        lon.w.start = now + req.lead_us;
        lon.w.end = lon.w.start + (lon.w.open ? 0 : req.dur_us);
        lon.seq = req.seq;
        lon.held = 1;
        ble_ll_tmr_start(&lon_start_tmr, lon.w.start);
        if (!lon.w.open) {
            ble_ll_tmr_start(&lon_end_tmr, lon.w.end);
        }
        clear_in = mg_lon_clear_in(c, n, now, req.lead_us);
    }
    OS_EXIT_CRITICAL(sr);
    mg_lon_reply(rspbuf, req.seq, (uint8_t)n, clear_in, mg_lon_max_safe(c, n, now), g_mg_lon_skipped);
    *rsplen = MG_LON_REPLY_LEN;
    return 0;
}

static struct ble_ll_hci_vs_cmd lon_vs = BLE_LL_HCI_VS_CMD(MG_LON_OCF, lon_vs_cmd);

void ble_ll_ext_init(void)
{
    ble_ll_tmr_init(&lon_start_tmr, lon_start_cb, NULL);
    ble_ll_tmr_init(&lon_end_tmr, lon_end_cb, NULL);
    ble_npl_event_init(&lon_resume_ev, lon_resume, NULL);
    ble_ll_hci_vs_register(&lon_vs, 1);
}
