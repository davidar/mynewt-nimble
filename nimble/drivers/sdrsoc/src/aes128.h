/* SPDX-License-Identifier: MIT */
#ifndef MG_AES128_H
#define MG_AES128_H
#include <stdint.h>
/* Software build: rk = the 44 round-key words. MG_AES_HW build (src/ccm_hw.c): rk[0..3] = the key as the AES
 * block's KEY registers take it (word i = key bytes 4i..4i+3, little-endian); the rest is unused. */
struct aes128 { uint32_t rk[44]; };
void aes128_init(struct aes128 *c, const uint8_t key[16]);
void aes128_encrypt(const struct aes128 *c, const uint8_t in[16], uint8_t out[16]);
/* the table-driven software implementation, present in both builds (the native AES register model uses it) */
void aes128_sw_init(struct aes128 *c, const uint8_t key[16]);
void aes128_sw_encrypt(const struct aes128 *c, const uint8_t in[16], uint8_t out[16]);
#endif
