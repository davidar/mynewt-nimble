/* SPDX-License-Identifier: MIT */
#include <stdint.h>
#include "sdrsoc/arch.h"

#define MSTATUS_MIE (1u << 3)
#define MIE_MTIE (1u << 7)
#define MIE_MEIE (1u << 11)

uint32_t mg_irq_save(void)
{
    uint32_t s;
    __asm__ volatile("csrrc %0, mstatus, %1" : "=r"(s) : "r"(MSTATUS_MIE) : "memory");
    return s & MSTATUS_MIE;
}

void mg_irq_restore(uint32_t s)
{
    if (s) {
        __asm__ volatile("csrs mstatus, %0" ::"r"(MSTATUS_MIE) : "memory");
    }
}

int mg_irq_enabled(void)
{
    uint32_t s;
    __asm__ volatile("csrr %0, mstatus" : "=r"(s));
    return (s & MSTATUS_MIE) != 0;
}

void mg_wfi(void) { __asm__ volatile("wfi" ::: "memory"); }

void mg_arch_init(void)
{
    mg_wr(MG_IRQ_EN, 0);
    mg_wr(MG_TMR_CMP_EN, 0);
    __asm__ volatile("csrs mie, %0" ::"r"(MIE_MTIE | MIE_MEIE));
    __asm__ volatile("csrs mstatus, %0" ::"r"(MSTATUS_MIE));
}

void mg_trap(uint32_t mcause, uint32_t mepc)
{
    if (mcause == 0x80000007u) {
        mg_timer_isr();
    } else if (mcause == 0x8000000Bu) {
        mg_ext_isr();
    } else {
        mg_panic("trap", mcause, mepc);
    }
}

void mg_panic(const char *what, uint32_t a, uint32_t b)
{
    (void)what;
    mg_wr(MG_SYS_SCRATCH, a);
    mg_irq_save();
    for (;;) {
        (void)b;
        mg_wfi();
    }
}

/* assert() from picolibc lands here */
void __assert_func(const char *file, int line, const char *func, const char *expr)
{
    (void)file; (void)func; (void)expr;
    mg_panic("assert", (uint32_t)line, 0);
}
