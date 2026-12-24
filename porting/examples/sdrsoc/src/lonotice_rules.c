/* SPDX-License-Identifier: MIT */
/* The radio-away notice's rules (include/sdrsoc/lonotice.h): validation, the window test and the two reply figures.
 * No link-layer dependency, so test/lonotice_test.c checks them on the host. */
#include <stdint.h>
#include "sdrsoc/lonotice.h"

static uint32_t get32(const uint8_t *p) { return p[0] | p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint8_t *put32(uint8_t *o, uint32_t v) { o[0] = v; o[1] = v >> 8; o[2] = v >> 16; o[3] = v >> 24; return o + 4; }

uint8_t mg_lon_parse(const uint8_t *p, uint8_t len, struct mg_lon_req *req)
{
    if (len != MG_LON_PARAMS_LEN || p[0] != MG_LON_VERSION || (p[1] & ~(MG_LON_F_CANCEL | MG_LON_F_OPEN)) || p[3]) {
        return 0x12;
    }
    req->flags = p[1];
    req->seq = p[2];
    req->lead_us = get32(p + 4);
    req->dur_us = get32(p + 8);
    if (req->flags & MG_LON_F_CANCEL) {
        return 0;                           /* lead and dur ignored */
    }
    if (req->lead_us > MG_LON_LEAD_MAX_US) {
        return 0x12;
    }
    if (!(req->flags & MG_LON_F_OPEN) && (req->dur_us < 1 || req->dur_us > MG_LON_DUR_MAX_US)) {
        return 0x12;
    }
    return 0;
}

int mg_lon_overlaps(const struct mg_lon_win *w, uint32_t start, uint32_t end)
{
    return (int32_t)(end - w->start) > 0 && (w->open || (int32_t)(w->end - start) > 0);
}

/* Times relative to now (the arguments stay far below 2^31 us: lead <= 1 s, intervals <= 4 s). The event under way
 * (it cannot be stopped, and may run past now + lead) and the events due before now + lead that also end before it
 * count; an event that would overlap the window is skipped instead and does not. */
uint32_t mg_lon_clear_in(const struct mg_lon_conn *c, int n, uint32_t now, uint32_t lead_us)
{
    int32_t end = 0, start = (int32_t)lead_us;
    for (int k = 0; k < n; k++) {
        int32_t itvl = (int32_t)c[k].interval_us, len = (int32_t)c[k].event_len_us;
        if (itvl <= 0) {
            continue;
        }
        int32_t a = (int32_t)(c[k].anchor_us - now);
        while (a - itvl + len > 0) {
            a -= itvl;                      /* back to the event under way, if any */
        }
        for (; a < start; a += itvl) {
            int32_t e = a + len;
            if (e > 0 && (a <= 0 || e <= start) && e > end) {
                end = e;
            }
        }
    }
    return (uint32_t)end;
}

uint32_t mg_lon_max_safe(const struct mg_lon_conn *c, int n, uint32_t now)
{
    if (n == 0) {
        return MG_LON_NO_CONN;
    }
    int32_t best = INT32_MAX;
    for (int k = 0; k < n; k++) {
        int32_t since = (int32_t)(now - c[k].last_rx_us);
        if (since < 0) {
            since = 0;                      /* the supervision timer restarts at a future anchor (an update's instant) */
        }
        int32_t v = (int32_t)c[k].supervision_us - since - (int32_t)c[k].interval_us;
        if (v < best) {
            best = v;
        }
    }
    return best < 0 ? 0 : (uint32_t)best;
}

void mg_lon_reply(uint8_t *out, uint8_t seq, uint8_t n_conn, uint32_t clear_in, uint32_t max_safe, uint32_t skipped)
{
    out[0] = MG_LON_VERSION;
    out[1] = seq;
    out[2] = n_conn;
    put32(put32(put32(out + 3, clear_in), max_safe), skipped);
}
