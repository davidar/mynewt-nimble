/* SPDX-License-Identifier: MIT */
/* BLE AES-CCM (and the plain AES-128 entry points) on the fabric's AES-128 block (the SDR SoC, registers
 * MG_AES_* in sdrsoc/regs.h). Built when MG_AES_HW is defined; otherwise aes128.c + ble_ccm.c are the
 * software implementation. CCM itself stays here in C: the block only does E(K, block).
 *
 * Same construction as ble_ccm.c (RFC 3610, M = 4, L = 2, 13-byte nonce, one AAD byte), arranged for the block:
 * - 16-byte values move as four 32-bit words: register word i = bytes 4i..4i+3, little-endian, so a counter block
 *   is four stores and only word 3 (the counter) changes from one counter block to the next;
 * - CBC-MAC is serial; the next plaintext words are fetched while the block computes;
 * - CTR is pipelined: counter block i+1 is started before keystream i is XORed into the payload.
 * Each call runs with interrupts disabled from its first register write to its last read, so an interrupt handler
 * that also uses the block (ble_phy's T_IFS path) cannot interleave with a task-context caller. The key is reloaded
 * only when it differs from the one last expanded (a 4-word compare). Cost at 120 MHz: see porting/examples/sdrsoc/README.md. */
#ifdef MG_AES_HW
#include <stdint.h>
#include <string.h>
#include "aes128.h"
#include "ble_ccm.h"
#include "sdrsoc/arch.h"

static uint32_t loaded[4];
static int loaded_ok;

static inline uint32_t ld32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
static inline void st32(uint8_t *p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }

/* k bytes (1..16) of p as four words, zero padded */
static void ld_blk(const uint8_t *p, unsigned k, uint32_t w[4])
{
    if (k == 16) {
        for (int i = 0; i < 4; i++) {
            w[i] = ld32(p + 4 * i);
        }
        return;
    }
    w[0] = w[1] = w[2] = w[3] = 0;
    for (unsigned j = 0; j < k; j++) {
        w[j >> 2] |= (uint32_t)p[j] << (8 * (j & 3));
    }
}

static void xor_blk(uint8_t *p, unsigned k, const uint32_t s[4])
{
    if (k == 16) {
        for (int i = 0; i < 4; i++) {
            st32(p + 4 * i, ld32(p + 4 * i) ^ s[i]);
        }
        return;
    }
    for (unsigned j = 0; j < k; j++) {
        p[j] ^= (uint8_t)(s[j >> 2] >> (8 * (j & 3)));
    }
}

static inline void hw_key(const uint32_t k[4])
{
    if (loaded_ok && loaded[0] == k[0] && loaded[1] == k[1] && loaded[2] == k[2] && loaded[3] == k[3]) {
        return;
    }
    if (!loaded_ok && mg_rd(MG_AES_ID) != 0x41455331u) {
        mg_panic("no AES block at MG_AES_*", mg_rd(MG_AES_ID), 0);   /* a SoC without Aes128: build with AES=sw */
    }
    /* the block is idle here: every user waits for VALID before it returns */
    for (int i = 0; i < 4; i++) {
        mg_wr(MG_AES_KEY0 + 4 * i, k[i]);
        loaded[i] = k[i];
    }
    loaded_ok = 1;
    mg_wr(MG_AES_CTRL, MG_AES_CTRL_INIT);        /* a NEXT written now waits for the expansion */
}

static inline void hw_block(const uint32_t b[4])
{
    for (int i = 0; i < 4; i++) {
        mg_wr(MG_AES_BLOCK0 + 4 * i, b[i]);
    }
}

static inline void hw_go(void) { mg_wr(MG_AES_CTRL, MG_AES_CTRL_NEXT); }

static inline void hw_wait(void)
{
    while (!(mg_rd(MG_AES_STATUS) & MG_AES_ST_VALID)) {
    }
}

static inline void hw_result(uint32_t r[4])
{
    for (int i = 0; i < 4; i++) {
        r[i] = mg_rd(MG_AES_RESULT0 + 4 * i);
    }
}

void aes128_init(struct aes128 *c, const uint8_t key[16])
{
    for (int i = 0; i < 4; i++) {
        c->rk[i] = ld32(key + 4 * i);
    }
}

void aes128_encrypt(const struct aes128 *c, const uint8_t in[16], uint8_t out[16])
{
    uint32_t w[4];
    ld_blk(in, 16, w);
    uint32_t s = mg_irq_save();
    hw_key(c->rk);
    hw_block(w);
    hw_go();
    hw_wait();
    hw_result(w);
    mg_irq_restore(s);
    for (int i = 0; i < 4; i++) {
        st32(out + 4 * i, w[i]);
    }
}

/* nonce words: the B0 / A_i layout is flags, n[0..12], two length/counter bytes (big-endian) */
struct nw { uint32_t w0, w1, w2, w3; };       /* w0 without the flags byte, w3 without the two last bytes */

static void nonce_words(const uint8_t n[13], struct nw *v)
{
    v->w0 = (uint32_t)n[0] << 8 | (uint32_t)n[1] << 16 | (uint32_t)n[2] << 24;
    v->w1 = ld32(n + 3);
    v->w2 = ld32(n + 7);
    v->w3 = (uint32_t)n[11] | (uint32_t)n[12] << 8;
}

static inline uint32_t ctr_w3(const struct nw *v, unsigned i) { return v->w3 | (i >> 8 & 0xff) << 16 | (i & 0xff) << 24; }

/* CBC-MAC over B0, the AAD block and p[0..len); x = the last chaining value (T = x truncated) */
static void cbc_mac(const struct nw *v, uint8_t aad, const uint8_t *p, unsigned len, uint32_t x[4])
{
    uint32_t b[4] = {v->w0 | 0x49, v->w1, v->w2, v->w3 | (len >> 8 & 0xff) << 16 | (len & 0xff) << 24};
    hw_block(b);
    hw_go();
    hw_wait();
    hw_result(x);
    x[0] ^= 0x0100u | (uint32_t)aad << 16;       /* B1 = 00 01 aad 00..00 (l(a) = 1) */
    hw_block(x);
    hw_go();
    unsigned k = len < 16 ? len : 16;
    if (len) {
        ld_blk(p, k, b);                          /* fetched while the block computes */
    }
    hw_wait();
    while (len) {
        hw_result(x);
        for (int i = 0; i < 4; i++) {
            x[i] ^= b[i];
        }
        hw_block(x);
        hw_go();
        p += k;
        len -= k;
        k = len < 16 ? len : 16;
        if (len) {
            ld_blk(p, k, b);
        }
        hw_wait();
    }
    hw_result(x);
}

/* s0 = E(A0); p[0..len) ^= E(A1), E(A2), ... */
static void ctr(const struct nw *v, uint8_t *p, unsigned len, uint32_t s0[4])
{
    uint32_t a[4] = {v->w0 | 0x01, v->w1, v->w2, ctr_w3(v, 0)}, s[4];
    hw_block(a);
    hw_go();
    hw_wait();
    hw_result(s0);
    if (!len) {
        return;
    }
    mg_wr(MG_AES_BLOCK0 + 12, ctr_w3(v, 1));     /* words 0-2 of A_i stay in BLOCK */
    hw_go();
    for (unsigned i = 1; len; i++) {
        unsigned k = len < 16 ? len : 16;
        hw_wait();
        hw_result(s);
        if (len > 16) {                           /* start A_{i+1} before using keystream i */
            mg_wr(MG_AES_BLOCK0 + 12, ctr_w3(v, i + 1));
            hw_go();
        }
        xor_blk(p, k, s);
        p += k;
        len -= k;
    }
}

void ble_ccm_encrypt(const struct aes128 *aes, const uint8_t n[13], uint8_t aad, uint8_t *p, unsigned len,
                     uint8_t mic[4])
{
    struct nw v;
    uint32_t x[4], s0[4];
    nonce_words(n, &v);
    uint32_t s = mg_irq_save();
    hw_key(aes->rk);
    cbc_mac(&v, aad, p, len, x);
    ctr(&v, p, len, s0);
    mg_irq_restore(s);
    st32(mic, x[0] ^ s0[0]);
}

int ble_ccm_decrypt(const struct aes128 *aes, const uint8_t n[13], uint8_t aad, uint8_t *p, unsigned len,
                    const uint8_t mic[4])
{
    struct nw v;
    uint32_t x[4], s0[4];
    nonce_words(n, &v);
    uint32_t s = mg_irq_save();
    hw_key(aes->rk);
    ctr(&v, p, len, s0);
    cbc_mac(&v, aad, p, len, x);
    mg_irq_restore(s);
    return (x[0] ^ s0[0]) == ld32(mic) ? 0 : -1;
}
/* ---- AesCcm's whole-PDU engine (MG_CCM_*, sdrsoc/regs.h) ----------------------------------------------------------
 * The same block as above when CAPS reads "CCM1": key (hw_key, shared with the ECB path), counter, IV and header mask
 * go to registers, the PDU words into BUF, one START, poll BUSY, words back. Measured on VexRiscv in a Verilator
 * simulation of the SoC (the same sequence): 251 bytes ~25.8 us per direction, 27 bytes ~5.1 us. */
int mg_ccm_engine(void)
{
    return mg_rd(MG_AES_ID) == MG_CCM_ID_AES1 && mg_rd(MG_CCM_CAPS) == MG_CCM_ID_CCM1;
}

uint32_t mg_ccm_pdu(const struct aes128 *aes, const uint8_t iv[8], uint64_t counter, int dir, uint8_t hdr_mask,
                    uint8_t *pdu, int decrypt)
{
    uint32_t *w = (uint32_t *)pdu;
    unsigned len = pdu[1];
    unsigned nin = (len + 2 + 3) >> 2, nout = ((decrypt ? len - 4 : len + 4) + 2 + 3) >> 2;
    uint32_t st, s = mg_irq_save();
    hw_key(aes->rk);
    mg_wr(MG_CCM_CNT0, (uint32_t)counter);
    mg_wr(MG_CCM_CNT1, ((uint32_t)(counter >> 32) & 0x7F) | (dir ? 0x80u : 0));
    mg_wr(MG_CCM_IV0, ld32(iv));
    mg_wr(MG_CCM_IV1, ld32(iv + 4));
    mg_wr(MG_CCM_HMASK, hdr_mask);
    for (unsigned i = 0; i < nin; i++) {
        mg_wr(MG_CCM_BUF + 4 * i, w[i]);
    }
    mg_wr(MG_CCM_CTRL, MG_CCM_CTRL_START | MG_CCM_CTRL_LENUPD | (decrypt ? MG_CCM_CTRL_DECRYPT : 0));
    while ((st = mg_rd(MG_CCM_STATUS)) & MG_CCM_ST_BUSY) {
    }
    if (!(st & MG_CCM_ST_LEN_ERR)) {
        for (unsigned i = 0; i < nout; i++) {
            w[i] = mg_rd(MG_CCM_BUF + 4 * i);
        }
    }
    mg_irq_restore(s);
    return st;
}
#endif /* MG_AES_HW */
