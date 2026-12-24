/* SPDX-License-Identifier: MIT */
/* Entry points for tools/rv32sim.py: time AES-128 and BLE CCM on RV32IM. Freestanding (no libc). */
#include <stddef.h>
#include <stdint.h>
#include "ble_ccm.h"

void *memcpy(void *d, const void *s, size_t n) { uint8_t *a = d; const uint8_t *b = s; while (n--) *a++ = *b++; return d; }
void *memset(void *d, int v, size_t n) { uint8_t *a = d; while (n--) *a++ = (uint8_t)v; return d; }

#ifdef MG_AES_HW
/* src/ccm_hw.c's machine hooks: no CSRs in tools/rv32sim.py, so interrupts on/off are plain calls here (the real
 * ones in arch/rv32/arch.c are one CSR instruction each) */
#include "sdrsoc/arch.h"
uint32_t mg_irq_save(void) { return 0; }
void mg_irq_restore(uint32_t s) { (void)s; }
void mg_panic(const char *what, uint32_t a, uint32_t b) { (void)what; (void)a; (void)b; for (;;) { } }
#endif

struct aes128 g_aes;
uint8_t g_buf[260], g_mic[4], g_nonce[13], g_key[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
uint8_t g_iv[8] = {0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4};

void b_init(void) { aes128_init(&g_aes, g_key); }
void b_block(void) { aes128_encrypt(&g_aes, g_buf, g_buf); }
void b_enc(unsigned len) { ble_ccm_nonce(g_nonce, 5, 1, g_iv); ble_ccm_encrypt(&g_aes, g_nonce, 0x02, g_buf, len, g_mic); }
int b_dec(unsigned len) { ble_ccm_nonce(g_nonce, 5, 1, g_iv); return ble_ccm_decrypt(&g_aes, g_nonce, 0x02, g_buf, len, g_mic); }
