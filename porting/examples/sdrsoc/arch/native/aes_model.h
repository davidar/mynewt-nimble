/* SPDX-License-Identifier: MIT */
#ifndef MG_AES_MODEL_H
#define MG_AES_MODEL_H
#include <stdint.h>
int mg_aes_owns(uint32_t off);
uint32_t mg_aes_rd(uint32_t off);
void mg_aes_wr(uint32_t off, uint32_t v);
/* 1: the page is AesCcm (CAPS "CCM1", the MG_CCM_* engine modelled); 0: Aes128 only (CAPS and the rest read 0).
 * Default: the environment variable MG_SIM_AESCCM (set = AesCcm), read on the first access. */
void mg_aes_model_ccm(int on);
/* operations the CCM engine model has run (tests check the path taken) */
extern unsigned mg_aes_model_ccm_runs;
#endif
