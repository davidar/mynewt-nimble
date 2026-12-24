/* SPDX-License-Identifier: MIT */
/* The AES-128 block's registers (MG_AES_*, sdrsoc/regs.h) modelled with the software AES, for native builds
 * with MG_AES_HW. Behaviour as in the gateware except time: requests complete at once (the gateware takes 15
 * clocks for INIT and 53 for NEXT), so READY and VALID are never seen low by a later read. */
#include <stdint.h>
#include "aes128.h"
#include "sdrsoc/arch.h"
#include "aes_model.h"

static uint32_t key[4], blk[4], res[4];
static int valid;
static struct aes128 ks;

static void wbytes(const uint32_t w[4], uint8_t b[16])
{
    for (int i = 0; i < 16; i++) {
        b[i] = (uint8_t)(w[i >> 2] >> (8 * (i & 3)));
    }
}

int mg_aes_owns(uint32_t off) { return off >= MG_AES_KEY0 && off < MG_AES_KEY0 + MG_AES_SIZE; }

uint32_t mg_aes_rd(uint32_t off)
{
    if (off >= MG_AES_BLOCK0 && off < MG_AES_BLOCK0 + 16) return blk[(off - MG_AES_BLOCK0) >> 2];
    if (off >= MG_AES_RESULT0 && off < MG_AES_RESULT0 + 16) return valid ? res[(off - MG_AES_RESULT0) >> 2] : 0;
    if (off == MG_AES_STATUS) return MG_AES_ST_READY | (valid ? MG_AES_ST_VALID : 0);
    if (off == MG_AES_ID) return 0x41455331;
    return 0;
}

void mg_aes_wr(uint32_t off, uint32_t v)
{
    if (off >= MG_AES_KEY0 && off < MG_AES_KEY0 + 16) key[(off - MG_AES_KEY0) >> 2] = v;
    else if (off >= MG_AES_BLOCK0 && off < MG_AES_BLOCK0 + 16) blk[(off - MG_AES_BLOCK0) >> 2] = v;
    else if (off == MG_AES_CTRL) {
        uint8_t k[16], b[16], o[16];
        if (v & MG_AES_CTRL_INIT) {
            wbytes(key, k);
            aes128_sw_init(&ks, k);
            valid = 0;
        }
        if (v & MG_AES_CTRL_NEXT) {
            wbytes(blk, b);
            aes128_sw_encrypt(&ks, b, o);
            for (int i = 0; i < 4; i++) {
                res[i] = o[4 * i] | o[4 * i + 1] << 8 | o[4 * i + 2] << 16 | (uint32_t)o[4 * i + 3] << 24;
            }
            valid = 1;
        }
    }
}
