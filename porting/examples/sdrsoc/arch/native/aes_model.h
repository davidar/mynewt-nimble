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
/* the CPU-time cost model (arch/native/sim.c, MG_SIM_COST): virtual time each operation takes on the core.
 * mg_sim_spend_ns advances the air-mode clock; a build without sim.c (enc_test) links a no-op. */
void mg_sim_spend_ns(uint64_t ns);
extern uint64_t mg_sim_cost_aes_next_ns, mg_sim_cost_ccm_base_ns, mg_sim_cost_ccm_byte_ns;
#endif
