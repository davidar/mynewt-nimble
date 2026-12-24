/* SPDX-License-Identifier: MIT */
/* The radio-away notice's rules (src/lonotice_rules.c): validation, the window test, clear_in and max_safe, on the
 * cases of the host's reference model (an executable spec of the controller side). Run: make lonotice-test */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "sdrsoc/lonotice.h"

static int fails;
#define CHECK(c, ...) do { int ok_ = !!(c); printf("%s ", ok_ ? "PASS" : "FAIL"); printf(__VA_ARGS__); printf("\n"); \
                           fails += !ok_; } while (0)

static uint8_t *params(uint8_t *p, uint8_t ver, uint8_t flags, uint8_t seq, uint8_t res, uint32_t lead, uint32_t dur)
{
    p[0] = ver; p[1] = flags; p[2] = seq; p[3] = res;
    for (int k = 0; k < 4; k++) { p[4 + k] = lead >> (8 * k); p[8 + k] = dur >> (8 * k); }
    return p;
}

/* the controller's window for a notice received at now */
static struct mg_lon_win win(const struct mg_lon_req *r, uint32_t now)
{
    struct mg_lon_win w = { .open = !!(r->flags & MG_LON_F_OPEN), .start = now + r->lead_us };
    w.end = w.start + (w.open ? 0 : r->dur_us);
    return w;
}

static int skips(const struct mg_lon_win *w, const struct mg_lon_conn *c, uint32_t anchor)
{
    return mg_lon_overlaps(w, anchor, anchor + c->event_len_us);
}

static void run(uint32_t base)    /* base shifts every time: the same answers across the u32 wrap */
{
    uint8_t p[16];
    struct mg_lon_req r;
    printf("-- clock base %u\n", base);

    /* a 30 ms connection, supervision 1 s, an event every 30 ms from 10 ms, 2.5 ms long, last heard at 0 */
    struct mg_lon_conn c = { 30000, 1000000, base + 10000, 2500, base + 0 };
    uint32_t now = base + 9000;                                 /* 1 ms before an anchor */
    CHECK(mg_lon_parse(params(p, 1, 0, 1, 0, 20000, 100000), 12, &r) == 0 && r.seq == 1, "notice 20 ms ahead for 100 ms");
    struct mg_lon_win w = win(&r, now);
    CHECK(mg_lon_clear_in(&c, 1, now, r.lead_us) == 3500, "clear_in 3.5 ms: the 10 ms event runs and ends at 12.5 ms (%u)",
          mg_lon_clear_in(&c, 1, now, r.lead_us));
    CHECK(mg_lon_max_safe(&c, 1, now) == 1000000 - 9000 - 30000, "max_safe = supervision - since last rx - interval (%u)",
          mg_lon_max_safe(&c, 1, now));
    int s[5], n = 0;
    for (int k = 0; k < 5; k++) {
        s[k] = skips(&w, &c, base + 10000 + 30000 * k);
        n += s[k];
    }
    CHECK(!s[0] && s[1] && s[2] && s[3] && !s[4] && n == 3, "window [29 ms, 129 ms): 40 / 70 / 100 ms skipped, 10 and 130 ms run");

    /* an event that would straddle the window start is skipped too */
    struct mg_lon_conn c2 = { 30000, 1000000, base + 28000, 2500, base };
    mg_lon_parse(params(p, 1, 0, 0, 0, 20000, 50000), 12, &r);
    w = win(&r, base + 9000);
    CHECK(mg_lon_clear_in(&c2, 1, base + 9000, r.lead_us) == 0 && skips(&w, &c2, base + 28000),
          "an event straddling the window start: skipped, not in clear_in");

    /* an event already under way past the lead holds the move: clear_in > lead */
    struct mg_lon_conn c3 = { 7500, 720000, base + 7500, 7000, base };
    CHECK(mg_lon_clear_in(&c3, 1, base + 8000, 1000) == 7500 + 7000 - 8000, "event under way: clear_in to its end (%u)",
          mg_lon_clear_in(&c3, 1, base + 8000, 1000));

    /* the next event given as the anchor (between events): the one due before the window counts */
    struct mg_lon_conn c4 = { 7500, 720000, base + 12000, 3000, base };
    CHECK(mg_lon_clear_in(&c4, 1, base + 8000, 20000) == 12000 + 7500 + 3000 - 8000,
          "events due before the window: clear_in to the last one's end (%u)", mg_lon_clear_in(&c4, 1, base + 8000, 20000));

    /* two connections: max_safe is the smaller margin; none: 0xFFFFFFFF; a connection already past it: 0 */
    struct mg_lon_conn two[2] = { c, { 7500, 100000, base + 9000, 1000, base + 5000 } };
    CHECK(mg_lon_max_safe(two, 2, now) == 100000 - 4000 - 7500, "two connections: the smaller margin (%u)",
          mg_lon_max_safe(two, 2, now));
    CHECK(mg_lon_max_safe(two, 0, now) == MG_LON_NO_CONN, "no connection: max_safe 0xFFFFFFFF");
    CHECK(mg_lon_max_safe(&two[1], 1, base + 200000) == 0, "supervision already overdue: 0");
    struct mg_lon_conn fut = { 7500, 100000, base + 9000, 1000, base + 20000 };
    CHECK(mg_lon_max_safe(&fut, 1, now) == 100000 - 7500, "supervision timer restarting at a future instant: full margin");

    /* an open window has no end */
    CHECK(mg_lon_parse(params(p, 1, MG_LON_F_OPEN, 3, 0, 0, 0), 12, &r) == 0, "OPEN with dur 0 accepted");
    w = win(&r, base + 50000);
    CHECK(skips(&w, &c, base + 10000000) && !skips(&w, &c, base + 40000), "open window: an event 10 s on is skipped, one before it is not");

    /* validation (lonotice.check_params) */
    CHECK(mg_lon_parse(params(p, 1, 0x80, 0, 0, 0, 0), 12, &r) == 0x12, "flag bit 7 refused");
    CHECK(mg_lon_parse(params(p, 2, 0, 0, 0, 0, 1000), 12, &r) == 0x12, "version 2 refused");
    CHECK(mg_lon_parse(params(p, 1, 0, 0, 1, 0, 1000), 12, &r) == 0x12, "reserved byte refused");
    CHECK(mg_lon_parse(params(p, 1, 0, 0, 0, 1000001, 1000), 12, &r) == 0x12, "lead > 1 s refused");
    CHECK(mg_lon_parse(params(p, 1, 0, 0, 0, 1000000, 10000000), 12, &r) == 0, "lead 1 s, dur 10 s accepted");
    CHECK(mg_lon_parse(params(p, 1, 0, 0, 0, 0, 0), 12, &r) == 0x12, "dur 0 refused");
    CHECK(mg_lon_parse(params(p, 1, 0, 0, 0, 0, 10000001), 12, &r) == 0x12, "dur > 10 s refused");
    CHECK(mg_lon_parse(params(p, 1, 0, 0, 0, 0, 1000), 11, &r) == 0x12 && mg_lon_parse(p, 13, &r) == 0x12, "length != 12 refused");
    CHECK(mg_lon_parse(params(p, 1, MG_LON_F_CANCEL, 5, 0, 0xFFFFFFFF, 0), 12, &r) == 0 && r.seq == 5,
          "CANCEL: lead / dur not checked");

    /* reply layout */
    uint8_t out[MG_LON_REPLY_LEN];
    mg_lon_reply(out, 9, 2, 0x01020304, 0xA0B0C0D0, 7);
    static const uint8_t want[MG_LON_REPLY_LEN] = { 1, 9, 2, 4, 3, 2, 1, 0xD0, 0xC0, 0xB0, 0xA0, 7, 0, 0, 0 };
    CHECK(memcmp(out, want, sizeof(want)) == 0, "reply: version, seq, n_conn, clear_in, max_safe, skipped (LE)");
}

int main(void)
{
    run(0);
    run(0xFFFF0000u);               /* the window and the events straddle the u32 wrap */
    printf(fails ? "FAILURES: %d\n" : "all passed\n", fails);
    return fails != 0;
}
