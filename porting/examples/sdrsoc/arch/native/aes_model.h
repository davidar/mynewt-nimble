/* SPDX-License-Identifier: MIT */
#ifndef MG_AES_MODEL_H
#define MG_AES_MODEL_H
#include <stdint.h>
int mg_aes_owns(uint32_t off);
uint32_t mg_aes_rd(uint32_t off);
void mg_aes_wr(uint32_t off, uint32_t v);
#endif
