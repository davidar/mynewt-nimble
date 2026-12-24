/* SPDX-License-Identifier: MIT */
/* NimBLE porting layer (NPL) for a bare-metal soft core: single thread + interrupts. See nimble_npl_os.h. */
#include <assert.h>
#include <stddef.h>
#include "os/os.h"
#include "os/os_cputime.h"
#include "nimble/nimble_npl.h"
#include "sdrsoc/arch.h"

#define TIMER_NUM 0

bool ble_npl_os_started(void) { return true; }
void *ble_npl_get_current_task_id(void) { return (void *)1; }

void ble_npl_eventq_init(struct ble_npl_eventq *evq) { STAILQ_INIT(&evq->head); }

static struct ble_npl_event *pop(struct ble_npl_eventq *evq)
{
    struct ble_npl_event *ev;
    uint32_t s = mg_irq_save();
    ev = STAILQ_FIRST(&evq->head);
    if (ev) {
        STAILQ_REMOVE_HEAD(&evq->head, next);
        ev->queued = 0;
    }
    mg_irq_restore(s);
    return ev;
}

struct ble_npl_event *ble_npl_eventq_get(struct ble_npl_eventq *evq, ble_npl_time_t tmo)
{
    struct ble_npl_event *ev;
    uint32_t until = os_cputime_get32() + tmo;

    for (;;) {
        ev = pop(evq);
        if (ev || tmo == 0) {
            return ev;
        }
        if (tmo != BLE_NPL_TIME_FOREVER && (int32_t)(os_cputime_get32() - until) >= 0) {
            return NULL;
        }
        /* Sleep with interrupts masked so that an event queued between the check and the wfi is not missed:
         * wfi wakes on a pending interrupt even when mstatus.MIE is 0; the ISR then runs at restore. */
        uint32_t s = mg_irq_save();
        if (STAILQ_EMPTY(&evq->head)) {
            mg_wfi();
        }
        mg_irq_restore(s);
    }
}

void ble_npl_eventq_put(struct ble_npl_eventq *evq, struct ble_npl_event *ev)
{
    uint32_t s = mg_irq_save();
    if (!ev->queued) {
        ev->queued = 1;
        STAILQ_INSERT_TAIL(&evq->head, ev, next);
    }
    mg_irq_restore(s);
}

void ble_npl_eventq_remove(struct ble_npl_eventq *evq, struct ble_npl_event *ev)
{
    uint32_t s = mg_irq_save();
    if (ev->queued) {
        STAILQ_REMOVE(&evq->head, ev, ble_npl_event, next);
        ev->queued = 0;
    }
    mg_irq_restore(s);
}

bool ble_npl_eventq_is_empty(struct ble_npl_eventq *evq) { return STAILQ_EMPTY(&evq->head); }

void ble_npl_event_init(struct ble_npl_event *ev, ble_npl_event_fn *fn, void *arg)
{
    ev->queued = 0;
    ev->fn = fn;
    ev->arg = arg;
}

bool ble_npl_event_is_queued(struct ble_npl_event *ev) { return ev->queued; }
void *ble_npl_event_get_arg(struct ble_npl_event *ev) { return ev->arg; }
void ble_npl_event_set_arg(struct ble_npl_event *ev, void *arg) { ev->arg = arg; }
void ble_npl_event_run(struct ble_npl_event *ev) { ev->fn(ev); }

/* One thread: a mutex is never contended; keep a level for nesting checks. */
ble_npl_error_t ble_npl_mutex_init(struct ble_npl_mutex *mu) { mu->level = 0; return BLE_NPL_OK; }
ble_npl_error_t ble_npl_mutex_pend(struct ble_npl_mutex *mu, ble_npl_time_t t) { (void)t; mu->level++; return BLE_NPL_OK; }
ble_npl_error_t ble_npl_mutex_release(struct ble_npl_mutex *mu)
{
    if (!mu->level) {
        return BLE_NPL_BAD_MUTEX;
    }
    mu->level--;
    return BLE_NPL_OK;
}

ble_npl_error_t ble_npl_sem_init(struct ble_npl_sem *sem, uint16_t tokens) { sem->tokens = tokens; return BLE_NPL_OK; }
ble_npl_error_t ble_npl_sem_pend(struct ble_npl_sem *sem, ble_npl_time_t timeout)
{
    uint32_t until = os_cputime_get32() + timeout;
    for (;;) {
        uint32_t s = mg_irq_save();
        if (sem->tokens) {
            sem->tokens--;
            mg_irq_restore(s);
            return BLE_NPL_OK;
        }
        if (timeout == 0 || (timeout != BLE_NPL_TIME_FOREVER && (int32_t)(os_cputime_get32() - until) >= 0)) {
            mg_irq_restore(s);
            return BLE_NPL_TIMEOUT;
        }
        mg_wfi();
        mg_irq_restore(s);
    }
}
ble_npl_error_t ble_npl_sem_release(struct ble_npl_sem *sem)
{
    uint32_t s = mg_irq_save();
    sem->tokens++;
    mg_irq_restore(s);
    return BLE_NPL_OK;
}
uint16_t ble_npl_sem_get_count(struct ble_npl_sem *sem) { return sem->tokens; }

/* Callouts: a hal_timer whose callback (timer ISR) queues the event. */
static void callout_fire(void *arg)
{
    struct ble_npl_callout *co = arg;
    co->active = 0;
    ble_npl_eventq_put(co->evq, &co->ev);
}

void ble_npl_callout_init(struct ble_npl_callout *co, struct ble_npl_eventq *evq, ble_npl_event_fn *ev_cb,
                          void *ev_arg)
{
    co->evq = evq;
    co->active = 0;
    ble_npl_event_init(&co->ev, ev_cb, ev_arg);
    hal_timer_set_cb(TIMER_NUM, &co->t, callout_fire, co);
}

ble_npl_error_t ble_npl_callout_reset(struct ble_npl_callout *co, ble_npl_time_t ticks)
{
    uint32_t s = mg_irq_save();
    hal_timer_stop(&co->t);
    co->active = 1;
    hal_timer_start(&co->t, ticks ? ticks : 1);
    mg_irq_restore(s);
    return BLE_NPL_OK;
}

void ble_npl_callout_stop(struct ble_npl_callout *co)
{
    uint32_t s = mg_irq_save();
    hal_timer_stop(&co->t);
    co->active = 0;
    mg_irq_restore(s);
}

bool ble_npl_callout_is_active(struct ble_npl_callout *co) { return co->active; }
ble_npl_time_t ble_npl_callout_get_ticks(struct ble_npl_callout *co) { return co->t.expiry; }
ble_npl_time_t ble_npl_callout_remaining_ticks(struct ble_npl_callout *co, ble_npl_time_t now)
{
    int32_t d = (int32_t)(co->t.expiry - now);
    return d > 0 ? (ble_npl_time_t)d : 0;
}
void ble_npl_callout_set_arg(struct ble_npl_callout *co, void *arg) { co->ev.arg = arg; }

/* Time: NPL ticks are the 1 MHz cputime. */
ble_npl_time_t ble_npl_time_get(void) { return os_cputime_get32(); }
ble_npl_error_t ble_npl_time_ms_to_ticks(uint32_t ms, ble_npl_time_t *out) { *out = ms * 1000u; return BLE_NPL_OK; }
ble_npl_error_t ble_npl_time_ticks_to_ms(ble_npl_time_t t, uint32_t *out) { *out = t / 1000u; return BLE_NPL_OK; }
ble_npl_time_t ble_npl_time_ms_to_ticks32(uint32_t ms) { return ms * 1000u; }
uint32_t ble_npl_time_ticks_to_ms32(ble_npl_time_t t) { return t / 1000u; }
void ble_npl_time_delay(ble_npl_time_t ticks) { os_cputime_delay_ticks(ticks); }

void ble_npl_hw_set_isr(int irqn, void (*addr)(void)) { (void)irqn; (void)addr; }

static volatile uint32_t crit_depth;
uint32_t ble_npl_hw_enter_critical(void)
{
    uint32_t s = mg_irq_save();
    crit_depth++;
    return s;
}
void ble_npl_hw_exit_critical(uint32_t ctx)
{
    crit_depth--;
    mg_irq_restore(ctx);
}
bool ble_npl_hw_is_in_critical(void) { return crit_depth != 0 || !mg_irq_enabled(); }
