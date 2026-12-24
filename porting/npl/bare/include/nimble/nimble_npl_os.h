/* SPDX-License-Identifier: MIT */
/* Bare-metal NPL: one thread of control (the LL "task" is main's loop) plus interrupts. Events are queued
 * by ISRs and run by the loop; callouts are hal_timer entries on the same 1 MHz timer the LL uses, so NPL ticks
 * are microseconds. No mutexes or semaphores are ever contended (one thread), so they are counters. */
#ifndef _NIMBLE_NPL_OS_H_
#define _NIMBLE_NPL_OS_H_
#include <stdint.h>
#include <stdbool.h>
#include "os/queue.h"
#include "hal/hal_timer.h"
#include "nimble/nimble_npl_atomic_builtin.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BLE_NPL_OS_ALIGNMENT    4
#define BLE_NPL_TIME_FOREVER    UINT32_MAX

typedef uint32_t ble_npl_time_t;
typedef int32_t ble_npl_stime_t;

struct ble_npl_event {
    uint8_t queued;
    ble_npl_event_fn *fn;
    void *arg;
    STAILQ_ENTRY(ble_npl_event) next;
};

struct ble_npl_eventq {
    STAILQ_HEAD(, ble_npl_event) head;
};

struct ble_npl_callout {
    struct hal_timer t;
    struct ble_npl_eventq *evq;
    struct ble_npl_event ev;
    uint8_t active;
};

struct ble_npl_mutex {
    uint16_t level;
};

struct ble_npl_sem {
    uint16_t tokens;
};

#ifdef __cplusplus
}
#endif
#endif
