# Bare-metal single-thread NPL

A NimBLE porting layer (NPL) for a machine with no RTOS: one thread of control plus interrupts. It was
written for the controller-only build in `porting/examples/sdrsoc`, where the link layer is the only task and
the host stack runs elsewhere over HCI. The port files are MIT licensed (SPDX headers in each file).

## What it provides

- **Events and event queues.** `ble_npl_eventq_put` may be called from interrupt handlers.
  `ble_npl_eventq_get` runs on the one thread, with a timeout of 0, a finite number of ticks or
  `BLE_NPL_TIME_FOREVER`. It masks interrupts between the empty check and the sleep, then waits for an
  interrupt, so a wake-up cannot be lost.
- **Callouts.** Each callout is a `hal_timer` entry on timer 0, the same timer `os_cputime` uses. NPL ticks are
  therefore the timer's unit: microseconds at 1 MHz. Callouts reach about 35 minutes, longer than any
  link-layer timer (the longest is the 655 s authenticated-payload timeout).
- **Time.** `ble_npl_time_*` read the same timer. The millisecond conversions are hard-coded for a 1 MHz timer.
- **Mutexes and semaphores.** Mutexes are nesting counters: with one thread nothing can contend for them.
  Semaphores count tokens. A pend with no token sleeps until an interrupt handler releases one or the timeout
  passes.
- **Critical sections.** `ble_npl_hw_enter_critical` and `ble_npl_hw_exit_critical` save, mask and restore
  the interrupt enable.

## What it does not provide

- No second task and no scheduler. There is no task creation, and `ble_npl_get_current_task_id` always
  returns the same value. A host stack on the same core needs a different NPL (FreeRTOS, for example).
- No heap.
- `ble_npl_hw_set_isr` does nothing. Interrupt dispatch is the platform's job (`mg_ext_isr` in the example).
- `ble_npl_hw_is_in_critical` reports masked interrupts. There is no separate "in interrupt handler" query.

## What it needs from the platform

The layer calls these hooks, which `porting/examples/sdrsoc/include/sdrsoc/arch.h` declares:

| hook | meaning |
|---|---|
| `mg_irq_save()`, `mg_irq_restore(s)`, `mg_irq_enabled()` | mask interrupts and return the previous state; restore it; query it |
| `mg_wfi()` | sleep until an interrupt is pending, also when interrupts are masked (RISC-V `wfi` semantics) |
| `hal_timer_*` on timer 0 | a free-running counter with one compare interrupt (`mg_hal_timer.c` in the example) |

The hook names come from the SDR soft-core port. A generic version would rename them, for example to
`ble_npl_bare_irq_save`, and take them from a small platform header.

## Cost

NPL, `hal_timer` and the example's `main` together take 1,008 bytes of RV32IMC code. FreeRTOS would add a kernel
of typically 5 to 8 KB, a stack per task and a tick interrupt.
