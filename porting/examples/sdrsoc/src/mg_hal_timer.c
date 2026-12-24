/* SPDX-License-Identifier: MIT */
/* hal_timer on the SoC's 1 MHz counter (MG_TMR_US) with one compare register (MG_TMR_CMP -> mip.MTIP).
 * One timer (number 0) carries every NimBLE timer: os_cputime (the LL's scheduler and wfr helpers) and the NPL
 * callouts. Entries sit in a list sorted by expiry; the compare always holds the head's expiry. The compare is a
 * level comparison ((int32)(US - CMP) >= 0), so an expiry already in the past fires at once and none is lost. */
#include <stddef.h>
#include "os/queue.h"
#include "hal/hal_timer.h"
#include "sdrsoc/arch.h"

static TAILQ_HEAD(, hal_timer) q = TAILQ_HEAD_INITIALIZER(q);

int hal_timer_init(int n, void *cfg) { (void)n; (void)cfg; return 0; }
int hal_timer_deinit(int n) { (void)n; return 0; }
int hal_timer_config(int n, uint32_t f) { (void)n; return f == 1000000 ? 0 : -1; }
uint32_t hal_timer_get_resolution(int n) { (void)n; return 1000; /* ns */ }
uint32_t hal_timer_read(int n) { (void)n; return mg_rd(MG_TMR_US); }

int hal_timer_delay(int n, uint32_t ticks)
{
    uint32_t until = hal_timer_read(n) + ticks;
    while ((int32_t)(hal_timer_read(n) - until) < 0) {
    }
    return 0;
}

int hal_timer_set_cb(int n, struct hal_timer *t, hal_timer_cb fn, void *arg)
{
    (void)n;
    t->cb_func = fn;
    t->cb_arg = arg;
    t->bsp_timer = NULL;      /* NULL: not queued */
    return 0;
}

static void program(void)
{
    struct hal_timer *h = TAILQ_FIRST(&q);
    if (h) {
        mg_wr(MG_TMR_CMP, h->expiry);
        mg_wr(MG_TMR_CMP_EN, 1);
    } else {
        mg_wr(MG_TMR_CMP_EN, 0);
    }
}

int hal_timer_start_at(struct hal_timer *t, uint32_t tick)
{
    struct hal_timer *e;
    uint32_t s = mg_irq_save();
    if (t->bsp_timer) {
        TAILQ_REMOVE(&q, t, link);
    }
    t->expiry = tick;
    t->bsp_timer = (void *)1;
    TAILQ_FOREACH(e, &q, link) {
        if ((int32_t)(tick - e->expiry) < 0) {
            break;
        }
    }
    if (e) {
        TAILQ_INSERT_BEFORE(e, t, link);
    } else {
        TAILQ_INSERT_TAIL(&q, t, link);
    }
    program();
    mg_irq_restore(s);
    return 0;
}

int hal_timer_start(struct hal_timer *t, uint32_t ticks) { return hal_timer_start_at(t, hal_timer_read(0) + ticks); }

int hal_timer_stop(struct hal_timer *t)
{
    uint32_t s = mg_irq_save();
    if (t->bsp_timer) {
        TAILQ_REMOVE(&q, t, link);
        t->bsp_timer = NULL;
        program();
    }
    mg_irq_restore(s);
    return 0;
}

/* Machine timer interrupt. Runs every expired entry in order; a callback may re-arm timers. */
void mg_timer_isr(void)
{
    struct hal_timer *h;
    for (;;) {
        h = TAILQ_FIRST(&q);
        if (!h || (int32_t)(mg_rd(MG_TMR_US) - h->expiry) < 0) {
            break;
        }
        TAILQ_REMOVE(&q, h, link);
        h->bsp_timer = NULL;
        h->cb_func(h->cb_arg);
    }
    program();
}

/* os_cputime.c leaves these to the port when OS_CPUTIME_FREQ is 1 MHz */
uint32_t os_cputime_nsecs_to_ticks(uint32_t nsecs) { return (nsecs + 999) / 1000; }
uint32_t os_cputime_ticks_to_nsecs(uint32_t ticks) { return ticks * 1000; }
