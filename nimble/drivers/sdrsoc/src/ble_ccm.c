/* SPDX-License-Identifier: MIT */
#include <string.h>
#include "ble_ccm.h"

void ble_ccm_nonce(uint8_t n[13], uint64_t counter, int dir, const uint8_t iv[8])
{
    for (int i = 0; i < 5; i++) {
        n[i] = (uint8_t)(counter >> (8 * i));
    }
    n[4] = (n[4] & 0x7f) | (dir ? 0x80 : 0);
    memcpy(n + 5, iv, 8);
}

#ifndef MG_AES_HW
/* software build; the MG_AES_HW build has these in src/ccm_hw.c (AES block in fabric) */
static void cbc_mac(const struct aes128 *aes, const uint8_t n[13], uint8_t aad, const uint8_t *p, unsigned len,
                    uint8_t x[16])
{
    uint8_t b[16];
    b[0] = 0x49;                       /* Adata, M' = (4-2)/2 = 1, L' = 1 */
    memcpy(b + 1, n, 13);
    b[14] = (uint8_t)(len >> 8);
    b[15] = (uint8_t)len;
    aes128_encrypt(aes, b, x);
    memset(b, 0, 16);
    b[1] = 1;                          /* l(a) = 1 */
    b[2] = aad;
    for (int i = 0; i < 16; i++) {
        b[i] ^= x[i];
    }
    aes128_encrypt(aes, b, x);
    while (len) {
        unsigned k = len < 16 ? len : 16;
        for (unsigned i = 0; i < k; i++) {
            x[i] ^= p[i];
        }
        aes128_encrypt(aes, x, x);
        p += k;
        len -= k;
    }
}

static void ctr(const struct aes128 *aes, const uint8_t n[13], uint8_t *p, unsigned len, uint8_t s0[16])
{
    uint8_t a[16], s[16];
    a[0] = 0x01;                       /* L' = 1 */
    memcpy(a + 1, n, 13);
    a[14] = 0;
    a[15] = 0;
    aes128_encrypt(aes, a, s0);
    for (unsigned i = 1; len; i++) {
        unsigned k = len < 16 ? len : 16;
        a[14] = (uint8_t)(i >> 8);
        a[15] = (uint8_t)i;
        aes128_encrypt(aes, a, s);
        for (unsigned j = 0; j < k; j++) {
            p[j] ^= s[j];
        }
        p += k;
        len -= k;
    }
}

void ble_ccm_encrypt(const struct aes128 *aes, const uint8_t n[13], uint8_t aad, uint8_t *p, unsigned len,
                     uint8_t mic[4])
{
    uint8_t x[16], s0[16];
    cbc_mac(aes, n, aad, p, len, x);
    ctr(aes, n, p, len, s0);
    for (int i = 0; i < 4; i++) {
        mic[i] = x[i] ^ s0[i];
    }
}

int ble_ccm_decrypt(const struct aes128 *aes, const uint8_t n[13], uint8_t aad, uint8_t *p, unsigned len,
                    const uint8_t mic[4])
{
    uint8_t x[16], s0[16], d = 0;
    ctr(aes, n, p, len, s0);
    cbc_mac(aes, n, aad, p, len, x);
    for (int i = 0; i < 4; i++) {
        d |= (uint8_t)(mic[i] ^ x[i] ^ s0[i]);
    }
    return d ? -1 : 0;
}
#endif /* !MG_AES_HW */
