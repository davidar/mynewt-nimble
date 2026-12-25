/* SPDX-License-Identifier: MIT */
/* The RfCat endpoint's frame builder: a CC2511-shaped register image + an XMIT request -> the bytes and the
 * CMD_GO_RAW word for the SoC's raw GFSK path. No SoC access (host tests: test/rfcat_test.c).
 *
 * What a CC11xx sends (TI SWRS055G, CC2510Fx/CC2511Fx data sheet; section numbers below are its):
 *   - preamble: MDMCFG1.NUM_PREAMBLE bytes (2/3/4/6/8/12/16/24) of 1010... (13.8.2), then the sync word SYNC1 SYNC0,
 *     sent twice for SYNC_MODE 3 / 7; SYNC_MODE 0 / 4 send neither preamble nor sync (13.18, MDMCFG2);
 *   - the length byte in variable length mode (PKTCTRL0.LENGTH_CONFIG = 1), the data, and with PKTCTRL0.CRC_EN the
 *     CRC-16 over the length byte and the data, x16 + x15 + x2 + 1 from 0xFFFF, MSB first, sent MSB first (TI DN502);
 *   - with PKTCTRL0.WHITE_DATA everything after the sync word, CRC included, is XORed with the PN9 sequence (x9 + x5 +
 *     1 from all ones, the 8 LSBs per byte, then 8 shifts: TI DN509; 13.8.1, 13.8.4);
 *   - bytes go on air MSB first; GFSK '1' = +deviation (13.9.1, Table 66).
 * The rest is the sender's (rfcat firmware XMIT behaviour, read for facts): a non-zero XMIT length is the data length
 * (fixed length mode: it overrides PKTLEN; variable mode: the length byte is inserted in front); length 0 means the
 * first data byte is the length (variable mode: that byte is sent; fixed mode: it is skipped); `repeat` sends the
 * data then (data from `offset`) `repeat` more times back to back in the same packet (fixed length only here);
 * 65535 = forever (refused).
 * Our modulator (the gateware's raw GFSK framer): `lead` symbols of unmodulated carrier, then the bytes LSB first
 * (each byte is bit-reversed here), Gaussian BT 0.5 (the CC2511's GFSK is BT 1: the same format, a narrower filter),
 * 250 k / 500 k / 1 M / 2 M symbols/s, deviation in 250/64 kHz steps, carrier = LO + a whole MHz (GO_RAW [5:0]).
 * Not decidable from TI's documents, so chosen and switchable: Manchester's polarity (RFC_X_FLAGS [0]; default a 1 is
 * 10), and that Manchester codes the whole bit stream, preamble and sync included (the modulator does it). */
#include <string.h>
#include "sdrsoc/rfcat.h"

static const uint8_t preamble_bytes[8] = {2, 3, 4, 6, 8, 12, 16, 24};
static const uint32_t rate_bps[4] = {1000000u, 2000000u, 500000u, 250000u};
/* dev codes below these give h = 2 dev / rate < 0.25 (include/sdrsoc/rfcat_limits.h, generated) */
static const uint8_t cw_dev_min[4] = {RFC_CW_DEV_MIN_0, RFC_CW_DEV_MIN_1, RFC_CW_DEV_MIN_2, RFC_CW_DEV_MIN_3};

static const char *const names[RFC_R_N] = {
    "ok", "carrier not a whole MHz", "carrier outside the LO window", "outside 2400-2483.5 MHz", "symbol rate",
    "deviation", "modulation (no ASK/OOK/4-FSK)", "FEC", "packet format", "length", "too many bytes", "too long on air",
    "CW-like", "repeat", "transmitter busy", "LO away", "no transmit-buffer owner on this SoC", "guard cut",
    "lost", "transmit time", "empty", "unsupported"};

int rfc_lead_ok(unsigned lead, unsigned rate)
{
    return rate < 4 && (uint64_t)lead * 1000000u < (uint64_t)RFC_CW_RUN_US * rate_bps[rate];
}

int rfc_rate_code(const uint8_t *img, const struct rfc_ext *x)
{
    if (x->rate) return x->rate <= 4 ? x->rate - 1 : -1;
    uint64_t bps = ((uint64_t)(256u + img[RFC_MDMCFG3]) << (img[RFC_MDMCFG4] & 15u)) * 24000000u >> 28;
    for (int k = 0; k < 4; k++) {
        uint64_t r = rate_bps[k];
        if (bps * 100 >= r * 99 && bps * 100 <= r * 101) return k;
    }
    return -1;
}

const char *rfc_reason_name(int r) { return (r >= 0 && r < RFC_R_N) ? names[r] : "?"; }

void rfc_image_reset(uint8_t *img)
{
    /* SWRS055G 13.18 reset values; PARTNUM 0x91 (CC2511Fx) so a client computes with a 24 MHz reference */
    static const uint8_t reset[RFC_IMG_LEN] = {
        0xD3, 0x91, 0xFF, 0x04, 0x45, 0x00, 0x00, 0x0F, 0x00, 0x5E, 0xC4, 0xEC, 0x8C, 0x22, 0x02, 0x22,   /* 00-0F */
        0xF8, 0x47, 0x07, 0x30, 0x04, 0x76, 0x6C, 0x03, 0x40, 0x91, 0x56, 0x10, 0xA9, 0x0A, 0x20, 0x0D,   /* 10-1F */
        0x00, 0x00, 0x00, 0x88, 0x11, 0x0B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,   /* 20-2F */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, RFC_PARTNUM_CC2511, 0x04, 0x00, 0x00, 0x80, RFC_MARC_IDLE, 0x00, 0x00};
    memcpy(img, reset, RFC_IMG_LEN);
}

uint16_t rfc_crc16(const uint8_t *p, uint32_t n, uint16_t crc)
{
    for (uint32_t i = 0; i < n; i++) {
        crc ^= (uint16_t)p[i] << 8;
        for (int b = 0; b < 8; b++) {
            crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x8005u) : (uint16_t)(crc << 1);
        }
    }
    return crc;
}

void rfc_pn9(uint8_t *p, uint32_t n)
{
    uint32_t r = 0x1FF;
    for (uint32_t i = 0; i < n; i++) {
        p[i] ^= (uint8_t)r;
        for (int b = 0; b < 8; b++) {
            r = (r >> 1) | (((r ^ (r >> 5)) & 1u) << 8);
        }
    }
}

/* the bit stream, MSB first per byte, before bit reversal */
struct bits {
    uint8_t b[RFC_MAX_AIR_BYTES];
    uint32_t n;                       /* bits */
    int over;
};
static void put_bit(struct bits *s, unsigned v)
{
    if (s->n >= 8u * RFC_MAX_AIR_BYTES) {
        s->over = 1;
        return;
    }
    if (v) s->b[s->n >> 3] |= (uint8_t)(0x80u >> (s->n & 7));
    s->n++;
}
static void put_byte(struct bits *s, uint8_t v, int manch, unsigned pol)
{
    for (int k = 7; k >= 0; k--) {
        unsigned bit = (v >> k) & 1u;
        if (manch) {
            unsigned first = bit ^ pol;   /* pol 0: 1 -> 10, 0 -> 01 */
            put_bit(s, first);
            put_bit(s, first ^ 1u);
        } else {
            put_bit(s, bit);
        }
    }
}

static uint8_t rev8(uint8_t v)
{
    v = (uint8_t)((v & 0xF0u) >> 4 | (v & 0x0Fu) << 4);
    v = (uint8_t)((v & 0xCCu) >> 2 | (v & 0x33u) << 2);
    return (uint8_t)((v & 0xAAu) >> 1 | (v & 0x55u) << 1);
}

int rfc_build(const uint8_t *img, const struct rfc_ext *x, int32_t lo_mhz, const uint8_t *data, uint32_t dlen,
              uint32_t len, uint32_t repeat, uint32_t offset, struct rfc_frame *out)
{
    memset(out, 0, sizeof *out);
    uint8_t mdmcfg2 = img[RFC_MDMCFG2], mdmcfg1 = img[RFC_MDMCFG1], pkt0 = img[RFC_PKTCTRL0];
    unsigned mod = (mdmcfg2 >> 4) & 7u;
    /* ---- format */
    if (mod == 1) {
        /* GFSK */
    } else if (mod == 0 || mod == 7) {
        if (x->flags & RFC_XF_STRICT) return RFC_R_MOD;
        out->approx = 1;              /* 2-FSK: sent shaped; MSK: GFSK at h = 0.5 */
    } else {
        return RFC_R_MOD;
    }
    if (mdmcfg1 & 0x80u) return RFC_R_FEC;
    if ((pkt0 & 0x30u) || (pkt0 & 0x08u)) return RFC_R_FORMAT;
    unsigned lcfg = pkt0 & 3u;
    if (lcfg > 1) return RFC_R_LENGTH;

    /* ---- carrier: units of fref / 2^18 (24 MHz / 262144 = 91.55 Hz): FREQ (13.13) + CHANNR x CHANSPC + FREQOFF */
    uint32_t freq = (uint32_t)img[RFC_FREQ2] << 16 | (uint32_t)img[RFC_FREQ1] << 8 | img[RFC_FREQ0];
    uint32_t chanspc = (256u + img[RFC_MDMCFG0]) << (mdmcfg1 & 3u);
    int64_t fu = (int64_t)freq * 4 + (int64_t)img[RFC_CHANNR] * chanspc + (int64_t)(int8_t)img[RFC_FSCTRL0] * 16;
    int64_t hz = (fu * 24000000 + (1 << 17)) >> 18;
    int32_t mhz = (int32_t)((hz + 500000) / 1000000);
    int64_t err = hz - (int64_t)mhz * 1000000;
    if (err > RFC_FREQ_TOL_HZ || err < -RFC_FREQ_TOL_HZ) return RFC_R_FREQ;
    int32_t off = mhz - lo_mhz;
    if (off > RFC_WINDOW_MHZ || off < -RFC_WINDOW_MHZ) return RFC_R_WINDOW;
    out->mhz = mhz;
    out->step = (uint8_t)(((off % 60) + 60) % 60);

    /* ---- symbol rate: (256 + DRATE_M) 2^DRATE_E fref / 2^28 (13.5), or the extension */
    unsigned rate;
    if (x->rate) {
        if (x->rate > 4) return RFC_R_RATE;
        rate = x->rate - 1u;
    } else {
        uint64_t bps = ((uint64_t)(256u + img[RFC_MDMCFG3]) << (img[RFC_MDMCFG4] & 15u)) * 24000000u >> 28;
        rate = 4;
        for (unsigned k = 0; k < 4; k++) {
            uint64_t r = rate_bps[k];
            if (bps * 100 >= r * 99 && bps * 100 <= r * 101) rate = k;
        }
        if (rate > 3) return RFC_R_RATE;
    }
    out->rate = (uint8_t)rate;

    /* ---- deviation: fref / 2^17 (8 + DEVIATION_M) 2^DEVIATION_E (13.9.1); MSK: h = 0.5; or the extension */
    uint32_t dev_mhz;                 /* mHz */
    unsigned dev;
    if (x->dev) {
        dev = x->dev;
        dev_mhz = dev * RFC_DEV_UNIT_MHZ;
    } else {
        if (mod == 7) {
            dev_mhz = rate_bps[rate] / 4u * 1000u;
        } else {
            uint8_t d = img[RFC_DEVIATN];
            dev_mhz = (uint32_t)((((uint64_t)(8u + (d & 7u)) << ((d >> 4) & 7u)) * 24000000000ull) >> 17);
        }
        dev = (dev_mhz + RFC_DEV_UNIT_MHZ / 2) / RFC_DEV_UNIT_MHZ;
        if (dev < 1 || dev > 255) return RFC_R_DEV;
    }
    out->dev = (uint8_t)dev;
    /* the occupied band (2 dev + rate) inside the RF permit's 2.4 GHz band */
    uint64_t half_hz = (uint64_t)dev_mhz / 1000u + rate_bps[rate] / 2u;
    uint64_t lo_edge = (uint64_t)mhz * 1000000u - half_hz, hi_edge = (uint64_t)mhz * 1000000u + half_hz;
    if (lo_edge < (uint64_t)RFC_BAND_LO_KHZ * 1000u || hi_edge > (uint64_t)RFC_BAND_HI_KHZ * 1000u) return RFC_R_BAND;

    /* ---- the data field as the sender assembles it */
    uint8_t pay[RFC_MAX_AIR_BYTES + 2];
    uint32_t np = 0;
    if (repeat == 0xFFFFu) return RFC_R_REPEAT;
    if (len == 0) {
        if (dlen == 0) return RFC_R_EMPTY;
        uint32_t l = data[0];
        if (repeat) return RFC_R_REPEAT;
        if (lcfg == 1) {              /* variable: the length byte is sent */
            if (l + 1 > dlen) return RFC_R_LENGTH;
            if (l + 1 > RFC_MAX_AIR_BYTES) return RFC_R_BIG;
            memcpy(pay, data, l + 1);
            np = l + 1;
        } else {                      /* fixed: it is skipped */
            if (l + 1 > dlen) return RFC_R_LENGTH;
            if (l > RFC_MAX_AIR_BYTES) return RFC_R_BIG;
            memcpy(pay, data + 1, l);
            np = l;
        }
    } else {
        if (len > dlen || offset > len) return RFC_R_LENGTH;
        if (lcfg == 1) {
            if (repeat) return RFC_R_REPEAT;
            if (len > 255 || len + 1 > RFC_MAX_AIR_BYTES) return RFC_R_BIG;
            pay[0] = (uint8_t)len;
            memcpy(pay + 1, data, len);
            np = len + 1;
        } else {
            uint64_t total = len + (uint64_t)(len - offset) * repeat;
            if (total > RFC_MAX_AIR_BYTES) return RFC_R_BIG;
            memcpy(pay, data, len);
            np = len;
            for (uint32_t k = 0; k < repeat; k++) {
                memcpy(pay + np, data + offset, len - offset);
                np += len - offset;
            }
        }
    }
    if (np == 0) return RFC_R_EMPTY;
    if (pkt0 & 0x04u) {
        uint16_t c = rfc_crc16(pay, np, 0xFFFFu);
        if (np + 2 > sizeof pay) return RFC_R_BIG;
        pay[np++] = (uint8_t)(c >> 8);
        pay[np++] = (uint8_t)c;
    }
    if (pkt0 & 0x40u) rfc_pn9(pay, np);

    /* ---- the bit stream: preamble + sync (unless SYNC_MODE 0 / 4), the data field; Manchester over all of it */
    struct bits s;
    memset(&s, 0, sizeof s);
    int manch = (mdmcfg2 & 0x08u) != 0;
    unsigned pol = (x->flags & RFC_XF_MANCH_01) ? 1u : 0u;
    unsigned sm = mdmcfg2 & 3u;      /* SYNC_MODE [1:0]; [2] is carrier sense (RX only) */
    if (sm) {
        for (unsigned k = 0; k < preamble_bytes[(mdmcfg1 >> 4) & 7u]; k++) put_byte(&s, 0xAA, manch, pol);
        for (unsigned k = 0; k < (sm == 3 ? 2u : 1u); k++) {
            put_byte(&s, img[RFC_SYNC1], manch, pol);
            put_byte(&s, img[RFC_SYNC0], manch, pol);
        }
    }
    for (uint32_t k = 0; k < np; k++) put_byte(&s, pay[k], manch, pol);
    if (s.over) return RFC_R_BIG;
    uint32_t nbytes = (s.n + 7u) / 8u;   /* a partial last byte only if the stream were not whole bytes (never) */

    /* ---- lead, on-air time, CW class (as the gateware's RF permit judges it: the longest run of one symbol, lead counted as carrier) */
    unsigned lead = x->lead < 2 ? 2u : x->lead;
    out->lead = (uint8_t)lead;
    uint32_t bps = rate_bps[rate];
    uint64_t syms = lead + (uint64_t)8 * nbytes;
    out->air_us = (uint32_t)((syms * 1000000u + bps - 1) / bps);
    if (out->air_us > RFC_MAX_AIR_US) return RFC_R_AIRTIME;
    uint32_t run = lead, best = lead;
    int prev = -1;                    /* -1: carrier */
    for (uint32_t k = 0; k < s.n; k++) {
        int b = (s.b[k >> 3] >> (7 - (k & 7))) & 1;
        run = (b == prev) ? run + 1 : 1;
        prev = b;
        if (run > best) best = run;
    }
    /* the lead alone must stay below the limit (rfc_lead_ok); a run including it may not exceed it (the permit's rule) */
    if (!rfc_lead_ok(lead, rate) || (uint64_t)best * 1000000u > (uint64_t)RFC_CW_RUN_US * bps ||
        dev < cw_dev_min[rate]) {
        out->cw = 1;
        return RFC_R_CW;
    }

    /* ---- bytes LSB first, and the GO_RAW word: [23:16] deviation (0 = 64, written so at 1 Mbit/s as the host's raw
     * path does), [15:8] lead, [7:6] rate, [5:0] carrier step */
    for (uint32_t k = 0; k < nbytes; k++) out->bytes[k] = rev8(s.b[k]);
    out->n = (uint16_t)nbytes;
    unsigned devf = (dev == 64 && rate == 0) ? 0u : dev;
    out->go = (0x22u << 24) | devf << 16 | lead << 8 | rate << 6 | out->step;
    return RFC_OK;
}
