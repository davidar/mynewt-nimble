/* SPDX-License-Identifier: MIT */
/* controller/ble_hw.h for the SDR soft core: AES-128 through aes128.h (the fabric block, or software with AES=sw), random
 * bytes from the fabric's ring-oscillator TRNG (MG_RNG: von Neumann debiased bits), filter accept list in software
 * (BLE_HW_WHITELIST_ENABLE = 0), resolving list in software with a per-address cache (include/ble/mg_rpa.h), no
 * factory address. */
#include <stdint.h>
#include <string.h>
#include "syscfg/syscfg.h"
#include "nimble/ble.h"
#include "controller/ble_hw.h"
#include "sdrsoc/arch.h"
#include "aes128.h"
#include "ble/mg_rpa.h"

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

#if MYNEWT_VAL(BLE_LL_CFG_FEAT_LL_PRIVACY)
/* ---- resolving list (include/ble/mg_rpa.h) -------------------------------------------------------------------
 * The LL keeps its own list (ble_ll_resolv.c) and mirrors the peer IRKs here in the same order, so an index here is
 * an index there. Cost on the AES block: one block per IRK, the key loaded each time (MG_AES_CTRL_INIT), a few us
 * per IRK at 120 MHz; the cache makes that a once-per-RPA cost (README.md "Timing budget"). The cache holds misses
 * too: most RPAs heard in a home or office belong to phones that are not on the list. Any change to the list empties it. */
#define RL_SIZE MYNEWT_VAL(BLE_LL_RESOLV_LIST_SIZE)
#define RC_SIZE MYNEWT_VAL(MG_RPA_CACHE_SIZE)

#ifdef MG_AES_HW
static uint8_t rl_irk[RL_SIZE][16];     /* the block takes the key as is: nothing to expand ahead */
#else
static struct aes128 rl_aes[RL_SIZE];   /* software AES: the round keys, expanded once at add */
#endif
static uint8_t rl_cnt;

static struct {
    uint8_t addr[6];
    int8_t idx;                         /* list index, -1 = on no IRK */
    uint8_t used;
} rc[RC_SIZE];
static uint8_t rc_next;

static struct {
    uint8_t on;                         /* ble_phy_resolv_list_enable */
    uint8_t state;                      /* 0 nothing to resolve, 1 address waiting, 2 answered */
    int8_t idx;
    uint8_t addr[6];
} rx;

struct mg_rpa_stats g_mg_rpa_stats;

static void rc_flush(void)
{
    memset(rc, 0, sizeof(rc));
    rc_next = 0;
    rx.state = 0;
}

/* list changes come from HCI commands in task context; the RX ISR reads the list: change it with interrupts off */
void ble_hw_resolv_list_clear(void)
{
    uint32_t s = mg_irq_save();
    rl_cnt = 0;
    rc_flush();
    mg_irq_restore(s);
}

int ble_hw_resolv_list_add(uint8_t *irk)
{
    if (rl_cnt >= RL_SIZE) {
        return BLE_ERR_MEM_CAPACITY;
    }
    uint32_t s = mg_irq_save();
#ifdef MG_AES_HW
    memcpy(rl_irk[rl_cnt], irk, 16);
#else
    aes128_init(&rl_aes[rl_cnt], irk);
#endif
    rl_cnt++;
    rc_flush();
    mg_irq_restore(s);
    return BLE_ERR_SUCCESS;
}

void ble_hw_resolv_list_rmv(int i)
{
    if (i < 0 || i >= rl_cnt) {
        return;
    }
    uint32_t s = mg_irq_save();
    rl_cnt--;
#ifdef MG_AES_HW
    memmove(rl_irk[i], rl_irk[i + 1], (size_t)(rl_cnt - i) * sizeof(rl_irk[0]));
#else
    memmove(&rl_aes[i], &rl_aes[i + 1], (size_t)(rl_cnt - i) * sizeof(rl_aes[0]));
#endif
    rc_flush();
    mg_irq_restore(s);
}

uint8_t ble_hw_resolv_list_size(void) { return RL_SIZE; }

/* ah(IRK, prand) = e(IRK, 0^104 || prand) mod 2^24 (Core Vol 3 Part H 2.2.2); addr is the PDU's byte order
 * (hash in [0..2], prand in [3..5]), the AES block's byte order is most significant first, as in
 * ble_ll_resolv_rpa(). */
int mg_rpa_resolve(const uint8_t addr[6])
{
    uint8_t pt[16] = {0}, ct[16];
    pt[13] = addr[5];
    pt[14] = addr[4];
    pt[15] = addr[3];
    for (int i = 0; i < rl_cnt; i++) {
#ifdef MG_AES_HW
        struct aes128 k;
        aes128_init(&k, rl_irk[i]);     /* this build: four word loads, the block expands the key */
        aes128_encrypt(&k, pt, ct);
#else
        aes128_encrypt(&rl_aes[i], pt, ct);
#endif
        g_mg_rpa_stats.aes_blocks++;
        if (ct[15] == addr[0] && ct[14] == addr[1] && ct[13] == addr[2]) {
            return i;
        }
    }
    return -1;
}

static int resolve_cached(const uint8_t addr[6])
{
    for (int k = 0; k < RC_SIZE; k++) {
        if (rc[k].used && !memcmp(rc[k].addr, addr, 6)) {
            g_mg_rpa_stats.cache_hits++;
            return rc[k].idx;
        }
    }
    int idx = mg_rpa_resolve(addr);
    memcpy(rc[rc_next].addr, addr, 6);
    rc[rc_next].idx = (int8_t)idx;
    rc[rc_next].used = 1;
    rc_next = (uint8_t)((rc_next + 1) % RC_SIZE);
    return idx;
}

void mg_rpa_enable(int on)
{
    rx.on = (uint8_t)(on != 0);
    rx.state = 0;
}

/* Legacy PDUs only (BLE_EXT_ADV is 0): every legacy advertising-channel PDU starts its payload with the address
 * TxAdd describes. Only random addresses with the RPA mark (top bits 01) are worth an AES block. */
void mg_rpa_rx(const uint8_t *pdu, int offer)
{
    rx.state = 0;
    if (!rx.on || !offer || !rl_cnt || !(pdu[0] & 0x40) || (pdu[0] & 0x0F) == 0x07 || pdu[1] < 6 ||
        (pdu[2 + 5] & 0xC0) != 0x40) {
        return;
    }
    memcpy(rx.addr, pdu + 2, 6);
    rx.state = 1;
    g_mg_rpa_stats.pdus++;
}

/* called from the LL's RX-end handlers, possibly more than once per PDU: resolve on the first call */
int ble_hw_resolv_list_match(void)
{
    if (rx.state == 1) {
        rx.idx = (int8_t)resolve_cached(rx.addr);
        rx.state = 2;
        if (rx.idx >= 0) {
            g_mg_rpa_stats.resolved++;
        }
    }
    return rx.state == 2 ? rx.idx : -1;
}
#else
void ble_hw_resolv_list_clear(void) {}
int ble_hw_resolv_list_add(uint8_t *irk) { (void)irk; return BLE_ERR_MEM_CAPACITY; }
void ble_hw_resolv_list_rmv(int i) { (void)i; }
uint8_t ble_hw_resolv_list_size(void) { return 0; }
int ble_hw_resolv_list_match(void) { return -1; }
void mg_rpa_enable(int on) { (void)on; }
void mg_rpa_rx(const uint8_t *pdu, int offer) { (void)pdu; (void)offer; }
#endif

int ble_hw_get_public_addr(ble_addr_t *addr) { (void)addr; return -1; }
int ble_hw_get_static_addr(ble_addr_t *addr) { (void)addr; return -1; }
