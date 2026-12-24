/* SPDX-License-Identifier: MIT */
/* IO page 7 (MG_AES_* / MG_CCM_*, sdrsoc/regs.h) modelled with the software AES, for native builds with MG_AES_HW.
 * Aes128: KEY / BLOCK / CTRL / STATUS / ID / RESULT. AesCcm (the MG_CCM_* registers), when mg_aes_model_ccm(1)
 * or MG_SIM_AESCCM is set: the same ECB registers (CTRL INIT accepted,
 * no effect) plus CAPS "CCM1" and the whole-PDU CCM engine on the 128-word BUF, written here from the register
 * description (RFC 3610 M = 4, L = 2, BLE nonce), not from the gateware or from ccm_hw.c.
 * Behaviour as in the gateware except time: requests complete at once (Aes128 takes 15 clocks for INIT and 53 for
 * NEXT; AesCcm 51 per block and n (2L + 3) + 3L + 22 clocks per CCM run, L = 51, which CCM_STATUS [31:16] reports
 * as the gateware does), so READY / VALID are never seen low and BUSY never high by a later read. In air mode
 * with MG_SIM_COST (sim.c) each NEXT and each CCM run advance the simulated clock by what the core's whole call
 * takes (mg_sim_cost_*: register traffic and the copies included, the measured figures in sim.c), so the driver's
 * own timing counters read plausible values; the registers still answer at once. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "aes128.h"
#include "sdrsoc/arch.h"
#include "aes_model.h"

uint64_t mg_sim_cost_aes_next_ns, mg_sim_cost_ccm_base_ns, mg_sim_cost_ccm_byte_ns;
__attribute__((weak)) void mg_sim_spend_ns(uint64_t ns) { (void)ns; }
static uint32_t key[4], blk[4], res[4];
static int valid;
static struct aes128 ks;
static int ccm = -1;                       /* -1: not decided yet (MG_SIM_AESCCM) */
static uint32_t cnt0, cnt1, iv0, iv1, hmask = 0xE3, irq_en, ccm_status, buf[MG_CCM_BUF_WORDS];
unsigned mg_aes_model_ccm_runs;

static void wbytes(const uint32_t w[4], uint8_t b[16])
{
    for (int i = 0; i < 16; i++) {
        b[i] = (uint8_t)(w[i >> 2] >> (8 * (i & 3)));
    }
}

static int is_ccm(void)
{
    if (ccm < 0) {
        ccm = getenv("MG_SIM_AESCCM") != NULL;
    }
    return ccm;
}

void mg_aes_model_ccm(int on)
{
    ccm = on;
    hmask = 0xE3;
    ccm_status = 0;
}

int mg_aes_owns(uint32_t off) { return off >= MG_AES_KEY0 && off < MG_AES_KEY0 + 0x1000; }

static uint8_t bb(unsigned i) { return (uint8_t)(buf[(i >> 2) & 127] >> (8 * (i & 3))); }
static void bset(unsigned i, uint8_t v)
{
    uint32_t *w = &buf[(i >> 2) & 127];
    *w = (*w & ~(0xFFu << (8 * (i & 3)))) | (uint32_t)v << (8 * (i & 3));
}

/* START: one CCM operation on BUF, as the MG_CCM_* register description in sdrsoc/regs.h defines it */
static void ccm_run(uint32_t ctrl)
{
    uint8_t k[16], n[13], b[16], x[16], s[16];
    struct aes128 a;
    int dec = (ctrl & MG_CCM_CTRL_DECRYPT) != 0;
    unsigned len = bb(1), plen;
    mg_aes_model_ccm_runs++;
    valid = 0;                              /* the ECB result is cleared when a CCM run starts */
    if (dec ? (len >= 1 && len <= 3) : len > MG_CCM_MAX_ENC_LEN) {
        ccm_status = MG_CCM_ST_DONE | MG_CCM_ST_LEN_ERR;
        return;
    }
    plen = dec ? (len ? len - 4 : 0) : len;
    if (len == 0) {
        ccm_status = MG_CCM_ST_DONE;
        return;
    }
    wbytes(key, k);
    aes128_sw_init(&a, k);
    for (int i = 0; i < 4; i++) {
        n[i] = (uint8_t)(cnt0 >> (8 * i));
        n[5 + i] = (uint8_t)(iv0 >> (8 * i));
        n[9 + i] = (uint8_t)(iv1 >> (8 * i));
    }
    n[4] = (uint8_t)cnt1;                  /* [6:0] counter[38:32], [7] direction */
    /* CBC-MAC over the plaintext: decrypt first when decrypting */
    uint8_t pt[MG_CCM_MAX_ENC_LEN];
    for (unsigned i = 0; i < plen; i++) {
        pt[i] = bb(2 + i);
    }
    for (unsigned i = 0, blkn = 1; i < plen; blkn++) {
        b[0] = 1; memcpy(b + 1, n, 13); b[14] = 0; b[15] = (uint8_t)blkn;
        aes128_sw_encrypt(&a, b, s);
        for (unsigned j = 0; j < 16 && i < plen; j++, i++) {
            uint8_t o = pt[i] ^ s[j];
            bset(2 + i, o);
            if (dec) {
                pt[i] = o;
            }
        }
    }
    b[0] = 0x49; memcpy(b + 1, n, 13); b[14] = 0; b[15] = (uint8_t)plen;
    aes128_sw_encrypt(&a, b, x);
    memset(b, 0, 16); b[1] = 1; b[2] = (uint8_t)(bb(0) & hmask);
    for (int i = 0; i < 16; i++) x[i] ^= b[i];
    aes128_sw_encrypt(&a, x, x);
    for (unsigned off = 0; off < plen; off += 16) {
        for (unsigned i = 0; i < 16 && off + i < plen; i++) x[i] ^= pt[off + i];
        aes128_sw_encrypt(&a, x, x);
    }
    b[0] = 1; memcpy(b + 1, n, 13); b[14] = 0; b[15] = 0;
    aes128_sw_encrypt(&a, b, s);
    unsigned nb = (plen + 15) / 16;
    mg_sim_spend_ns(mg_sim_cost_ccm_base_ns + plen * mg_sim_cost_ccm_byte_ns);
    uint32_t clocks = nb * (2 * 51 + 3) + 3 * 51 + 22 - (dec ? 6 : 0);
    ccm_status = MG_CCM_ST_DONE | clocks << 16;
    if (dec) {
        int ok = 1;
        for (int i = 0; i < 4; i++) ok &= bb(2 + plen + i) == (uint8_t)(x[i] ^ s[i]);
        ccm_status |= ok ? MG_CCM_ST_MIC_OK : MG_CCM_ST_MIC_FAIL;
    } else {
        for (int i = 0; i < 4; i++) bset(2 + plen + i, x[i] ^ s[i]);
    }
    if (ctrl & MG_CCM_CTRL_LENUPD) {
        bset(1, (uint8_t)(dec ? len - 4 : len + 4));
    }
}

uint32_t mg_aes_rd(uint32_t off)
{
    if (off >= MG_AES_BLOCK0 && off < MG_AES_BLOCK0 + 16) return blk[(off - MG_AES_BLOCK0) >> 2];
    if (off >= MG_AES_RESULT0 && off < MG_AES_RESULT0 + 16) return valid ? res[(off - MG_AES_RESULT0) >> 2] : 0;
    if (off == MG_AES_STATUS) return MG_AES_ST_READY | (valid ? MG_AES_ST_VALID : 0);
    if (off == MG_AES_ID) return 0x41455331;
    if (!is_ccm()) return 0;
    if (off == MG_CCM_CAPS) return MG_CCM_ID_CCM1;
    if (off == MG_CCM_CNT0) return cnt0;
    if (off == MG_CCM_CNT1) return cnt1;
    if (off == MG_CCM_IV0) return iv0;
    if (off == MG_CCM_IV1) return iv1;
    if (off == MG_CCM_STATUS) return ccm_status;
    if (off == MG_CCM_HMASK) return hmask;
    if (off == MG_CCM_IRQ_EN) return irq_en;
    if (off >= MG_CCM_BUF && off < MG_CCM_BUF + 4 * MG_CCM_BUF_WORDS) return buf[(off - MG_CCM_BUF) >> 2];
    return 0;
}

void mg_aes_wr(uint32_t off, uint32_t v)
{
    if (off >= MG_AES_KEY0 && off < MG_AES_KEY0 + 16) key[(off - MG_AES_KEY0) >> 2] = v;
    else if (off >= MG_AES_BLOCK0 && off < MG_AES_BLOCK0 + 16) blk[(off - MG_AES_BLOCK0) >> 2] = v;
    else if (off == MG_AES_CTRL) {
        uint8_t k[16], b[16], o[16];
        if (v & MG_AES_CTRL_INIT) {        /* Aes128: expands KEY; AesCcm: no effect (KEY is used as it stands) */
            if (!is_ccm()) {
                wbytes(key, k);
                aes128_sw_init(&ks, k);
            }
            valid = 0;
        }
        if (v & MG_AES_CTRL_NEXT) {
            if (is_ccm()) {                /* AesCcm has no expansion step: the key is whatever KEY holds now */
                wbytes(key, k);
                aes128_sw_init(&ks, k);
            }
            wbytes(blk, b);
            aes128_sw_encrypt(&ks, b, o);
            mg_sim_spend_ns(mg_sim_cost_aes_next_ns);
            for (int i = 0; i < 4; i++) {
                res[i] = o[4 * i] | o[4 * i + 1] << 8 | o[4 * i + 2] << 16 | (uint32_t)o[4 * i + 3] << 24;
            }
            valid = 1;
        }
    } else if (!is_ccm()) {
        return;
    } else if (off == MG_CCM_CNT0) cnt0 = v;
    else if (off == MG_CCM_CNT1) cnt1 = v & 0xFF;
    else if (off == MG_CCM_IV0) iv0 = v;
    else if (off == MG_CCM_IV1) iv1 = v;
    else if (off == MG_CCM_HMASK) hmask = v & 0xFF;
    else if (off == MG_CCM_IRQ_EN) irq_en = v & 1;
    else if (off == MG_CCM_CTRL) {
        if (v & MG_CCM_CTRL_START) ccm_run(v);
    } else if (off >= MG_CCM_BUF && off < MG_CCM_BUF + 4 * MG_CCM_BUF_WORDS) buf[(off - MG_CCM_BUF) >> 2] = v;
}
