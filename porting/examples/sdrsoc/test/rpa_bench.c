/* SPDX-License-Identifier: MIT */
/* Entry points for tools/rv32sim.py: the resolving list of nimble/drivers/sdrsoc/src/ble_hw.c as the RX path drives
 * it (mg_rpa_rx, then ble_hw_resolv_list_match), timed and checked by test/rpa_bench.py. Freestanding (no libc). */
#include <stddef.h>
#include <stdint.h>
#include "syscfg/syscfg.h"
#include "nimble/ble.h"
#include "controller/ble_hw.h"
#include "ble/mg_rpa.h"

void *memcpy(void *d, const void *s, size_t n) { uint8_t *a = d; const uint8_t *b = s; while (n--) *a++ = *b++; return d; }
void *memmove(void *d, const void *s, size_t n)
{
    uint8_t *a = d; const uint8_t *b = s;
    if (a < b) { while (n--) *a++ = *b++; } else { while (n--) a[n] = b[n]; }
    return d;
}
void *memset(void *d, int v, size_t n) { uint8_t *a = d; while (n--) *a++ = (uint8_t)v; return d; }
int memcmp(const void *x, const void *y, size_t n)
{
    const uint8_t *a = x, *b = y;
    for (; n--; a++, b++) if (*a != *b) return *a - *b;
    return 0;
}

/* no CSRs in tools/rv32sim.py: interrupts on/off are plain calls here (one CSR instruction each in arch/rv32/arch.c) */
uint32_t mg_irq_save(void) { return 0; }
void mg_irq_restore(uint32_t s) { (void)s; }
void mg_panic(const char *what, uint32_t a, uint32_t b) { (void)what; (void)a; (void)b; for (;;) { } }

uint8_t g_irk[16];          /* the IRK b_add adds (as ecb.key: most significant byte first) */
uint8_t g_pdu[2 + 37];      /* the received PDU b_rx offers */

void b_clear(void) { ble_hw_resolv_list_clear(); }
int b_add(void) { return ble_hw_resolv_list_add(g_irk); }
void b_rmv(int i) { ble_hw_resolv_list_rmv(i); }
void b_enable(int on) { mg_rpa_enable(on); }
/* one received PDU as ble_phy.c's RX end and the LL's handlers see it: offer it, then ask twice (the LL may) */
int b_rx(void)
{
    mg_rpa_rx(g_pdu, 1);
    int a = ble_hw_resolv_list_match();
    int b = ble_hw_resolv_list_match();
    return a == b ? a : -100;
}
