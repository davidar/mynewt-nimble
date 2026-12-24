/* SPDX-License-Identifier: MIT */
/* Just enough of arch/native for test/ccm_vec.c in the MG_AES_HW build: the AES registers (arch/native/aes_model.c),
 * interrupts as a flag, panic. Counts the register accesses for test_ccm.py's report. */
#include <stdio.h>
#include <stdlib.h>
#include "sdrsoc/arch.h"
#include "aes_model.h"

unsigned long mg_stub_rd, mg_stub_wr;
static int irq_on = 1;
uint32_t mg_rd(uint32_t off) { mg_stub_rd++; return mg_aes_owns(off) ? mg_aes_rd(off) : 0; }
void mg_wr(uint32_t off, uint32_t v) { mg_stub_wr++; if (mg_aes_owns(off)) mg_aes_wr(off, v); }
uint32_t mg_irq_save(void) { uint32_t s = (uint32_t)irq_on; irq_on = 0; return s; }
void mg_irq_restore(uint32_t s) { irq_on = (int)s; }
int mg_irq_enabled(void) { return irq_on; }
void mg_panic(const char *what, uint32_t a, uint32_t b) { fprintf(stderr, "panic: %s %08x %08x\n", what, a, b); abort(); }
