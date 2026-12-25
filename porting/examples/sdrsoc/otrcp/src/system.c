/* SPDX-License-Identifier: MIT */
/* OpenThread's radio co-processor (ot-rcp) on the soft core beside the NimBLE controller: the joint main loop,
 * time, alarms, the Spinel byte transport, entropy and reset. Registers: otrcp_regs.h (IO page 9).
 *
 * One core, one thread. NimBLE's link layer owns the thread (ble_ll_task's event loop) and everything time-critical
 * on both sides runs in interrupts that only latch and post. OpenThread runs as ONE event on the LL's NPL queue:
 * `ot_ev` = otSysProcessDrivers + otTaskletsProcess. Whatever has work for OpenThread (a tasklet posted, a platform
 * interrupt, an alarm expiry) puts `ot_ev` on the queue; an event already queued is not queued twice. So a BLE
 * interrupt pre-empts any OpenThread work at once (OpenThread never masks interrupts except for the few
 * instructions of a queue operation), and the LL's deferred events and OpenThread's take turns in FIFO order.
 *
 * otPlatReset resets OpenThread only (the pseudo-reset of examples/apps/ncp/main.c), never the core: a Spinel
 * RESET of either kind leaves NimBLE's connections up. */
#include <stdint.h>
#include <string.h>
#include <openthread/instance.h>
#include <openthread/ncp.h>
#include <openthread/tasklet.h>
#include <openthread/platform/alarm-micro.h>
#include <openthread/platform/alarm-milli.h>
#include <openthread/platform/entropy.h>
#include <openthread/platform/misc.h>
#include <openthread/platform/radio.h>
#include <openthread/platform/time.h>
#include "utils/uart.h"
#include "openthread-system.h"
#include "os/os.h"
#include "controller/ble_ll.h"
#include "hal/hal_timer.h"
#include "sdrsoc/arch.h"
#include "otrcp.h"

static otInstance *inst;
static struct ble_npl_event ot_ev;
static volatile uint8_t want_reset;
struct otrcp_stats otrcp_stats;

/* ---- the joint loop ------------------------------------------------------------------------------------------- */
#ifdef MG_WDT_FEED
/* the watchdog kick's owner check (src/mg_wdt.c): when the RCP's event was queued and whether it has run since */
#include "os/os_cputime.h"
#include "sdrsoc/wdt.h"
static volatile uint32_t ot_queued_us;
static volatile uint8_t ot_queued;
void otrcp_kick(void)
{
    uint32_t s = mg_irq_save();
    if (!ot_queued) { ot_queued = 1; ot_queued_us = os_cputime_get32(); }
    mg_irq_restore(s);
    ble_ll_event_add(&ot_ev);
}
int otrcp_wdt_ok(uint32_t now_us)
{
    return !ot_queued || (now_us - ot_queued_us) <= MG_WDT_OWNER_US;
}
#else
void otrcp_kick(void) { ble_ll_event_add(&ot_ev); }
#endif

void otTaskletsSignalPending(otInstance *aInstance)
{
    (void)aInstance;
    otrcp_kick();
}

void otrcp_irq_enable(uint32_t bits)
{
    uint32_t s = mg_irq_save();
    mg_wr(MG_IRQ_EN, mg_rd(MG_IRQ_EN) | bits);
    mg_irq_restore(s);
}

/* the NCP glue of examples/apps/ncp/ncp.c: HDLC over the "UART" */
static int ncp_send(const uint8_t *aBuf, uint16_t aBufLength)
{
    (void)otPlatUartSend(aBuf, aBufLength);
    return aBufLength;
}
void otPlatUartReceived(const uint8_t *aBuf, uint16_t aBufLength) { otNcpHdlcReceive(aBuf, aBufLength); }
void otPlatUartSendDone(void) { otNcpHdlcSendDone(); }

static void ot_start(void)
{
    otSysInit(0, NULL);
    inst = otInstanceInitSingle();
    (void)otPlatUartEnable();
    otNcpHdlcInit(inst, ncp_send);
}

static void ot_run(struct ble_npl_event *ev)
{
    (void)ev;
#ifdef MG_WDT_FEED
    ot_queued = 0;                            /* it ran: a kick re-queued below starts a new wait */
#endif
    uint32_t t0 = mg_rd(MG_X_OTR_CLK_LO);
    otSysProcessDrivers(inst);
    otTaskletsProcess(inst);
    if (otSysPseudoResetWasRequested()) {
        otInstanceFinalize(inst);
        otrcp_stats.resets++;
        ot_start();
        otrcp_kick();
    } else if (otTaskletsArePending(inst)) {
        otrcp_kick();                         /* after the LL's queued events */
    }
    uint32_t dt = mg_rd(MG_X_OTR_CLK_LO) - t0;
    otrcp_stats.runs++;
    if (dt > otrcp_stats.run_max_us) {
        otrcp_stats.run_max_us = dt;
    }
}

static void timers_init(void);

#ifdef MG_NATIVE
#include <stdio.h>
#include <stdlib.h>
#include "sdrsoc/rxcal.h"
static void stats_at_exit(void)
{
    const struct otrcp_stats *c = &otrcp_stats;
    fprintf(stderr, "otrcp: runs %u (longest %u us) resets %u | spinel in %u B, out %u B in %u chunks\n", c->runs,
            c->run_max_us, c->resets, c->spinel_rx_bytes, c->spinel_tx_bytes, c->spinel_tx_chunks);
    fprintf(stderr, "otrcp: rx frames %u bad %u forwarded %u filtered %u acks %u echo %u away %u\n", c->rx_frames,
            c->rx_bad_crc, c->rx_forwarded, c->rx_filtered, c->rx_acks, c->rx_echo, c->rx_away);
    fprintf(stderr, "otrcp: tx %u acked %u sent %u no-ack %u caf %u guard %u lost %u refused %u stray %u claim-retry %u "
            "away %u window %u lapse %u | events %u (other %u) energy scans %u\n", c->tx, c->tx_acked, c->tx_sent, c->tx_noack,
            c->tx_caf, c->tx_guard, c->tx_lost, c->tx_refused, c->tx_stray, c->tx_claim_retry, c->tx_away, c->tx_window, c->tx_lapse,
            c->ev_words, c->ev_other, c->energy_scans);
    fprintf(stderr, "otrcp: rx calibration: sets %u ref gain %u live gain %d delta %+.2f dB zoff %+.2f dB sensitivity %d dBm "
            "floor %d dBm | cca code %u (%d dBm)\n", g_mg_rxcal.sets, g_mg_rxcal.ref_gain, mg_rxcal_live_gain(),
            mg_rxcal_delta_q8() / 256.0, g_mg_rxcal.zoff_q8 / 256.0, mg_rxcal_sens_dbm(), mg_rxcal_floor_dbm(), c->cca_code,
            c->cca_dbm);
    fprintf(stderr, "otrcp: tx power rule: %s, %s, P_full %.1f dBm (%s) | frames %u would attenuate %u (mean %.1f dB) "
            "attenuated %u | last %u dB (rule %u) penalties %u ack tables %u\n",
            g_mg_ztx.active ? "active" : "inactive (no transmit scale)", mg_rxcal_tx_apply() ? "apply" : "observe",
            mg_rxcal_p_full_x10() / 10.0, g_mg_rxcal.p_full_x10 == MG_RXCAL_PFULL_BUILTIN ? "built-in" : "host",
            g_mg_ztx.frames, g_mg_ztx.would, g_mg_ztx.would ? (double)g_mg_ztx.would_db / g_mg_ztx.would : 0.0,
            g_mg_ztx.applied, c->tx_att_last, c->tx_att_rule, c->tx_att_penalty, c->ztx_tables);
    fprintf(stderr, "otrcp: rx stamps: SOF latency %u samples (%s), last frame's end of SFD at timer %u us, "
            "radio clock %llu us\n", c->sof_latency, c->sof_latency == MG_OTR_SOF_LATENCY_ZFOLD ? "folded receiver" : "channeliser",
            c->rx_last_tmr, (unsigned long long)c->rx_last_ts);
}
#endif

int otrcp_init(void)
{
    uint32_t caps = mg_rd(MG_X_OTR_CAPS);
    uint32_t need = MG_OTR_CAP_RX | MG_OTR_CAP_EV | MG_OTR_CAP_ED | MG_OTR_CAP_OWN | MG_OTR_CAP_LO | MG_OTR_CAP_SMBX;
    if (mg_rd(MG_X_OTR_ID) != MG_OTR_ID_VALUE || (caps & need) != need ||
        (caps >> 24) != MG_OTR_CONTRACT_VERSION) {
        return 0;                             /* no RCP block (or another contract): the Spinel port stays shut */
    }
    ble_npl_event_init(&ot_ev, ot_run, NULL);
    timers_init();
#ifdef MG_NATIVE
    atexit(stats_at_exit);
#endif
    /* the host-word guard and the event FIFO; a host-side RCP on the same MAC must already be off */
    mg_wr(MG_X_OTR_CTRL, MG_OTR_CTRL_RCP_ACTIVE | MG_OTR_CTRL_EVENTS);
    ot_start();
    otrcp_kick();
    return 1;
}

void otrcp_isr(uint32_t pend)
{
    bool work = otrcp_radio_isr(pend);
    uint32_t mbox = pend & (OTR_IRQ_SRX | OTR_IRQ_STX);
    if (mbox) {
        mg_wr(MG_IRQ_EN, mg_rd(MG_IRQ_EN) & ~mbox);   /* level sources: re-armed by the loop */
        work = true;
    }
    if (work) {
        otrcp_kick();
    }
}

/* ---- system ---------------------------------------------------------------------------------------------------- */
static void uart_process(void);
static void alarm_process(otInstance *aInstance);

void otSysInit(int argc, char *argv[])
{
    (void)argc;
    (void)argv;
    want_reset = 0;
    otrcp_radio_init();
}

bool otSysPseudoResetWasRequested(void) { return want_reset != 0; }

void otSysProcessDrivers(otInstance *aInstance)
{
    uart_process();
    otrcp_radio_process(aInstance);
    alarm_process(aInstance);
}

void otPlatReset(otInstance *aInstance)
{
    (void)aInstance;
    want_reset = 1;                           /* OpenThread only; the core and NimBLE keep running */
}

otPlatResetReason otPlatGetResetReason(otInstance *aInstance)
{
    (void)aInstance;
    return otrcp_stats.resets ? OT_PLAT_RESET_REASON_SOFTWARE : OT_PLAT_RESET_REASON_POWER_ON;
}

void otPlatWakeHost(void) {}

/* ---- time: the free-running 64-bit microsecond radio clock -----------------------------------------------------
 * OpenThread's radio time, milli and micro alarm clocks all come from CLK_LO/HI, which never stops (MG_TMR_US stops
 * with the samples). The alarms themselves are hal_timer entries on NimBLE's one compare register (MG_TMR_US
 * time): a target on the CLK axis is converted at arming time. If the samples stop, MG_TMR_US stops and so do the
 * alarms; the radio is then of no use anyway, and the next sample-clock restart fires everything overdue. */
uint64_t otrcp_clk64(void)
{
    uint32_t s = mg_irq_save();               /* CLK_LO latches CLK_HI: keep the pair together */
    uint32_t lo = mg_rd(MG_X_OTR_CLK_LO);
    uint32_t hi = mg_rd(MG_X_OTR_CLK_HI);
    mg_irq_restore(s);
    return ((uint64_t)hi << 32) | lo;
}

uint32_t otrcp_clk_to_tmr(uint32_t clk_us)
{
    uint32_t s = mg_irq_save();
    uint32_t c = mg_rd(MG_X_OTR_CLK_LO), t = mg_rd(MG_TMR_US);
    mg_irq_restore(s);
    return t + (uint32_t)(clk_us - c);
}

uint64_t otPlatTimeGet(void) { return otrcp_clk64(); }
otRadioTime64 otPlatRadioGetNow(otInstance *aInstance) { (void)aInstance; return otrcp_clk64(); }
uint32_t otPlatAlarmMilliGetNow(void) { return (uint32_t)(otrcp_clk64() / 1000u); }
uint32_t otPlatAlarmMicroGetNow(void) { return mg_rd(MG_X_OTR_CLK_LO); }

/* The callback runs in the timer interrupt: it marks the alarm fired and posts ot_ev; the Fired callback into
 * OpenThread runs in the loop. A milli alarm further out than the 32-bit us range wakes early and re-arms. */
static struct hal_timer milli_t, micro_t;
static volatile uint8_t milli_fired, micro_fired;
static uint8_t milli_on, micro_on;
static uint32_t milli_at;                     /* OpenThread's target, ms */

static void milli_cb(void *arg) { (void)arg; milli_fired = 1; otrcp_kick(); }
static void micro_cb(void *arg) { (void)arg; micro_fired = 1; otrcp_kick(); }

static void milli_arm(void)
{
    uint64_t now = otrcp_clk64();
    int32_t left_ms = (int32_t)(milli_at - (uint32_t)(now / 1000u));
    uint32_t left_us;
    if (left_ms <= 0) {
        left_us = 1;
    } else if (left_ms > 2000000) {
        left_us = 2000000000u;
    } else {
        left_us = (uint32_t)left_ms * 1000u - (uint32_t)(now % 1000u);
    }
    milli_fired = 0;
    hal_timer_start(&milli_t, left_us ? left_us : 1);
}

void otPlatAlarmMilliStartAt(otInstance *aInstance, uint32_t aT0, uint32_t aDt)
{
    (void)aInstance;
    milli_at = aT0 + aDt;
    milli_on = 1;
    milli_arm();
}

void otPlatAlarmMilliStop(otInstance *aInstance)
{
    (void)aInstance;
    milli_on = 0;
    hal_timer_stop(&milli_t);
}

void otPlatAlarmMicroStartAt(otInstance *aInstance, uint32_t aT0, uint32_t aDt)
{
    (void)aInstance;
    micro_on = 1;
    micro_fired = 0;
    hal_timer_start_at(&micro_t, otrcp_clk_to_tmr(aT0 + aDt));
}

void otPlatAlarmMicroStop(otInstance *aInstance)
{
    (void)aInstance;
    micro_on = 0;
    hal_timer_stop(&micro_t);
}

static void alarm_process(otInstance *aInstance)
{
    if (micro_on && micro_fired) {
        micro_on = 0;
        micro_fired = 0;
        otPlatAlarmMicroFired(aInstance);
    }
    if (milli_on && milli_fired) {
        milli_fired = 0;
        if ((int32_t)((uint32_t)(otrcp_clk64() / 1000u) - milli_at) >= 0) {
            milli_on = 0;
            otPlatAlarmMilliFired(aInstance);
        } else {
            milli_arm();                      /* woke early (long alarm, or the clocks drifted apart): again */
        }
    }
}

static void timers_init(void)
{
    hal_timer_set_cb(0, &milli_t, milli_cb, NULL);
    hal_timer_set_cb(0, &micro_t, micro_cb, NULL);
}

/* ---- entropy: the ring-oscillator TRNG (MG_RNG, von Neumann debiased) ---------------------------------------------- */
otError otPlatEntropyGet(uint8_t *aOutput, uint16_t aOutputLength)
{
    for (uint16_t i = 0; i < aOutputLength; i++) {
        uint32_t v, n = 0;
        while (!((v = mg_rd(MG_RNG)) & (1u << 31))) {
            if (++n > 1000000u) {
                return OT_ERROR_FAILED;       /* rings off or a dead TRNG: never hand out made-up bytes */
            }
        }
        aOutput[i] = (uint8_t)v;
    }
    return OT_ERROR_NONE;
}

/* ---- the "UART": the Spinel mailbox ------------------------------------------------------------------------------
 * Host -> core: bytes into otPlatUartReceived (OpenThread's HDLC decoder copes with frames split anywhere).
 * Core -> host: otPlatUartSend hands one chunk of HDLC frames (OPENTHREAD_CONFIG_NCP_HDLC_TX_CHUNK_SIZE <= 1280); it
 * goes out as the mailbox has room and ends with one EOP (one UDP datagram on the network image); then
 * otPlatUartSendDone. */
static const uint8_t *tx_buf;
static uint16_t tx_len, tx_pos;

otError otPlatUartEnable(void)
{
    tx_buf = NULL;
    tx_len = tx_pos = 0;
    otrcp_irq_enable(OTR_IRQ_SRX);
    return OT_ERROR_NONE;
}

otError otPlatUartDisable(void) { return OT_ERROR_NONE; }

otError otPlatUartSend(const uint8_t *aBuf, uint16_t aBufLength)
{
    if (tx_buf) {
        return OT_ERROR_BUSY;
    }
    tx_buf = aBuf;
    tx_len = aBufLength;
    tx_pos = 0;
    otrcp_stats.spinel_tx_chunks++;
    otrcp_kick();
    return OT_ERROR_NONE;
}

otError otPlatUartFlush(void)
{
    while (tx_buf) {
        uart_process();
    }
    return OT_ERROR_NONE;
}

static void uart_process(void)
{
    uint8_t b[64];
    uint16_t n = 0;
    uint32_t r;
    while (n < sizeof(b) && ((r = mg_rd(MG_X_SMBX_RX)) & MG_OTR_SMBX_VALID)) {
        b[n++] = (uint8_t)r;
    }
    if (n) {
        otrcp_stats.spinel_rx_bytes += n;
        otPlatUartReceived(b, n);
        otrcp_kick();                         /* maybe more bytes */
    } else {
        otrcp_irq_enable(OTR_IRQ_SRX);
    }
    if (tx_buf) {
        uint32_t space = mg_rd(MG_X_SMBX_TX_SPACE);
        while (space-- && tx_pos < tx_len) {
            mg_wr(MG_X_SMBX_TX, tx_buf[tx_pos++]);
        }
        if (tx_pos == tx_len) {
            mg_wr(MG_X_SMBX_TX_EOP, 1);
            otrcp_stats.spinel_tx_bytes += tx_len;
            tx_buf = NULL;
            otPlatUartSendDone();
        } else {
            otrcp_irq_enable(OTR_IRQ_STX);    /* wake when the host side drained some */
        }
    }
}
