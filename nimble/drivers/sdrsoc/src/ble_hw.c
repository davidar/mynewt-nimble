/* SPDX-License-Identifier: MIT */
/* controller/ble_hw.h for the SDR soft core: AES-128 through aes128.h (the fabric block, or software with AES=sw), random
 * bytes from the fabric's ring-oscillator TRNG (MG_RNG: von Neumann debiased bits), filter accept list and resolving list in software
 * (BLE_HW_WHITELIST_ENABLE = 0, privacy off), no factory address. */
#include <stdint.h>
#include <string.h>
#include "syscfg/syscfg.h"
#include "nimble/ble.h"
#include "controller/ble_hw.h"
#include "sdrsoc/arch.h"
#include "aes128.h"

int ble_hw_encrypt_block(struct ble_encryption_block *ecb)
{
    struct aes128 c;
    aes128_init(&c, ecb->key);
    aes128_encrypt(&c, ecb->plain_text, ecb->cipher_text);
    return 0;
}

static ble_rng_isr_cb_t rng_cb;
static volatile int rng_on;

/* Decimation 6 (one raw bit per 64 clocks) is the first setting at which the board's raw bits passed every
 * statistic of NIST SP 800-90B's IID tests; the gateware resets to it as well, and to a 128-bit discard after
 * every ring enable. Written here so a debug image or an earlier loader that changed it cannot leave NimBLE on
 * another setting. Throughput at dec 6: 120 MHz / 64 = 1.875 Mbit/s raw, about a quarter of it survives von
 * Neumann, so ~58 kB/s, one byte per ~17 us; the 64-byte FIFO fills in ~1.1 ms while idle. NimBLE draws at most a
 * few dozen bytes per event (BLE_LL_RNG_BUFSIZE 32, LE Rand 8, encryption start 12), served from the FIFO. */
int ble_hw_rng_init(ble_rng_isr_cb_t cb, int bias)
{
    (void)bias;
    rng_cb = cb;
    mg_wr(MG_RNG_DEC, MG_RNG_DEC_DEFAULT);
    return 0;
}

uint8_t ble_hw_rng_read(void)
{
    uint32_t r;
    while (!((r = mg_rd(MG_RNG)) & (1u << 31))) {
    }
    return (uint8_t)r;
}

/* The LL's rand buffer asks for bytes through the callback until it calls ble_hw_rng_stop. The fabric's TRNG delivers
 * a debiased byte about every 17 us at dec 6 (64-byte FIFO, normally full), so this runs synchronously instead of
 * from an interrupt: a 32-byte refill from a full FIFO is immediate, from an empty one ~0.55 ms. The bytes are
 * debiased, not conditioned: a DRBG seeded from them is the planned next step. */
int ble_hw_rng_start(void)
{
    rng_on = 1;
    while (rng_on && rng_cb) {
        rng_cb(ble_hw_rng_read());
    }
    return 0;
}

int ble_hw_rng_stop(void) { rng_on = 0; return 0; }

/* hardware filter list: not used (software list in ble_ll_whitelist.c) */
uint8_t ble_hw_whitelist_size(void) { return 0; }
void ble_hw_whitelist_clear(void) {}
void ble_hw_whitelist_rmv(const uint8_t *addr, uint8_t t) { (void)addr; (void)t; }
int ble_hw_whitelist_add(const uint8_t *addr, uint8_t t) { (void)addr; (void)t; return BLE_ERR_MEM_CAPACITY; }
void ble_hw_whitelist_enable(void) {}
void ble_hw_whitelist_disable(void) {}
int ble_hw_whitelist_match(void) { return 0; }

void ble_hw_resolv_list_clear(void) {}
int ble_hw_resolv_list_add(uint8_t *irk) { (void)irk; return BLE_ERR_MEM_CAPACITY; }
void ble_hw_resolv_list_rmv(int i) { (void)i; }
uint8_t ble_hw_resolv_list_size(void) { return 0; }
int ble_hw_resolv_list_match(void) { return -1; }

int ble_hw_get_public_addr(ble_addr_t *addr) { (void)addr; return -1; }
int ble_hw_get_static_addr(ble_addr_t *addr) { (void)addr; return -1; }
