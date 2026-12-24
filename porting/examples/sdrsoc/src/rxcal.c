/* SPDX-License-Identifier: MIT */
/* The receive calibration block (include/sdrsoc/rxcal.h) and vendor command 0xFFF4. */
#include <stdint.h>
#include "sdrsoc/arch.h"
#include "sdrsoc/rxcal.h"
#include "otrcp_regs.h"

#define RXCAL_DEFAULT { \
    .flags = MG_RXCAL_FOLLOW_HW, .ref_gain = 40, .gain_q8 = -256, .delta_min_q8 = -37 * 256, \
    .delta_max_q8 = 127 * 256, .zoff_q8 = 0, .zch = {0}, .floor_dbm = -66, .sens_dbm = -68 }

/* ref_gain 40, -1 dB per gain step: the noise figure at the built-in scales' gain falls about dB for dB as the gain
 * rises, down to the chip's own figure (37 dB below it); floor -66 dBm and sensitivity 2 dB below it on channel 13 */
struct mg_rxcal g_mg_rxcal = RXCAL_DEFAULT;

static int8_t hw_present = -1;              /* page 9 identified: -1 not yet looked */

uint8_t mg_rxcal_hw(void)
{
    if (hw_present < 0) {
        hw_present = mg_rd(MG_X_OTR_ID) == MG_OTR_ID_VALUE;
    }
    if (!hw_present) {
        return 0;
    }
    uint32_t r = mg_rd(MG_X_OTR_RXGAIN);
    return (r & MG_OTR_RXGAIN_VALID) ? (uint8_t)(0x80u | (r & MG_OTR_RXGAIN_MASK)) : 0;
}

int mg_rxcal_live_gain(void)
{
    if (!(g_mg_rxcal.flags & MG_RXCAL_FOLLOW_HW)) {
        return -1;
    }
    uint8_t h = mg_rxcal_hw();
    return (h & 0x80u) ? (int)(h & 0x7Fu) : -1;
}

int32_t mg_rxcal_delta_q8(void)
{
    int g = mg_rxcal_live_gain();
    if (g < 0) {
        return 0;
    }
    int32_t d = (int32_t)g_mg_rxcal.gain_q8 * (g - (int)g_mg_rxcal.ref_gain);
    return d < g_mg_rxcal.delta_min_q8 ? g_mg_rxcal.delta_min_q8 : d > g_mg_rxcal.delta_max_q8 ? g_mg_rxcal.delta_max_q8 : d;
}

int32_t mg_rxcal_z_q8(unsigned ch)
{
    unsigned k = (ch >= 11 && ch <= 21 ? ch : 13) - 11;
    return g_mg_rxcal.zoff_q8 + 256 * (int32_t)g_mg_rxcal.zch[k] + mg_rxcal_delta_q8();
}

static int dbm_plus(int dbm, int32_t q8)
{
    int32_t v = 256 * dbm + q8;
    v = v >= 0 ? (v + 128) / 256 : -((-v + 128) / 256);
    return v < -127 ? -127 : v > 0 ? 0 : (int)v;
}

int mg_rxcal_sens_dbm(void) { return dbm_plus(g_mg_rxcal.sens_dbm, mg_rxcal_delta_q8()); }
int mg_rxcal_floor_dbm(void) { return dbm_plus(g_mg_rxcal.floor_dbm, mg_rxcal_delta_q8()); }

static int16_t le16(const uint8_t *p) { return (int16_t)(p[0] | p[1] << 8); }
static void put16(uint8_t *p, int32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }

/* the block in the set command's layout (23 bytes) */
static void block_bytes(const struct mg_rxcal *c, uint8_t *p)
{
    p[0] = c->flags;
    p[1] = c->ref_gain;
    put16(&p[2], c->gain_q8);
    put16(&p[4], c->delta_min_q8);
    put16(&p[6], c->delta_max_q8);
    put16(&p[8], c->zoff_q8);
    for (unsigned k = 0; k < MG_RXCAL_N_ZCH; k++) {
        p[10 + k] = (uint8_t)c->zch[k];
    }
    p[21] = (uint8_t)c->floor_dbm;
    p[22] = (uint8_t)c->sens_dbm;
}

/* Vendor command 0xFFF4 (README "Receive calibration"). Parameters: none (read); one byte 0xFF (built-in defaults);
 * or the block, 23 bytes: [0] flags (bit 0 FOLLOW_HW, others 0), [1] ref_gain 0..127, [2..3] gain_q8 (int16 LE,
 * -1024..1024), [4..5] delta_min_q8 (<= 0), [6..7] delta_max_q8 (>= 0), [8..9] zoff_q8 (-16384..16384), [10..20] zch
 * (int8, -32..32, channels 11-21), [21] floor dBm, [22] sensitivity dBm (int8, -127..0). Anything else, or a value out
 * of range: 0x12, nothing changes. Return parameters (34 bytes): [0] version, [1..23] the block as stored, [24] the
 * gateware's gain register ([7] valid, [6:0] gain; 0 = none), [25] the live gain in use (0xFF = unknown: delta 0),
 * [26..27] delta_q8 now (int16 LE), [28] sensitivity now, [29] channel-13 floor now (dBm), [30..33] sets (uint32 LE). */
uint8_t mg_rxcal_vs_cmd(const uint8_t *in, uint8_t len, uint8_t *out, uint8_t *out_len)
{
    uint8_t status = 0;
    if (len == 1 && in[0] == MG_RXCAL_DEFAULTS) {
        uint32_t sets = g_mg_rxcal.sets, seq = g_mg_rxcal.seq;
        g_mg_rxcal = (struct mg_rxcal)RXCAL_DEFAULT;
        g_mg_rxcal.sets = sets + 1;
        g_mg_rxcal.seq = seq + 1;
    } else if (len == MG_RXCAL_SET_LEN) {
        struct mg_rxcal c = g_mg_rxcal;
        c.flags = in[0];
        c.ref_gain = in[1];
        c.gain_q8 = le16(&in[2]);
        c.delta_min_q8 = le16(&in[4]);
        c.delta_max_q8 = le16(&in[6]);
        c.zoff_q8 = le16(&in[8]);
        int ok = (c.flags & ~MG_RXCAL_FOLLOW_HW) == 0 && c.ref_gain <= 127 && c.gain_q8 >= -1024 && c.gain_q8 <= 1024 &&
                 c.delta_min_q8 <= 0 && c.delta_max_q8 >= 0 && c.zoff_q8 >= -16384 && c.zoff_q8 <= 16384;
        for (unsigned k = 0; k < MG_RXCAL_N_ZCH; k++) {
            c.zch[k] = (int8_t)in[10 + k];
            ok = ok && c.zch[k] >= -32 && c.zch[k] <= 32;
        }
        c.floor_dbm = (int8_t)in[21];
        c.sens_dbm = (int8_t)in[22];
        ok = ok && c.floor_dbm <= 0 && c.floor_dbm >= -127 && c.sens_dbm <= 0 && c.sens_dbm >= -127;
        if (ok) {
            c.sets++;
            c.seq++;
            g_mg_rxcal = c;
        } else {
            status = 0x12;
        }
    } else if (len != 0) {
        status = 0x12;
    }
    out[0] = MG_RXCAL_VERSION;
    block_bytes(&g_mg_rxcal, &out[1]);
    out[24] = mg_rxcal_hw();
    int g = mg_rxcal_live_gain();
    out[25] = g < 0 ? 0xFF : (uint8_t)g;
    put16(&out[26], mg_rxcal_delta_q8());
    out[28] = (uint8_t)(int8_t)mg_rxcal_sens_dbm();
    out[29] = (uint8_t)(int8_t)mg_rxcal_floor_dbm();
    for (unsigned k = 0; k < 4; k++) {
        out[30 + k] = (uint8_t)(g_mg_rxcal.sets >> (8 * k));
    }
    *out_len = MG_RXCAL_REPLY_LEN;
    return status;
}
