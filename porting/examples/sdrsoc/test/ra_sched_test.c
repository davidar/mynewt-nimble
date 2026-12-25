/* SPDX-License-Identifier: MIT */
/* src/ra_sched.c against RFC 4861 6.2.4 / 6.2.6 (make ra-test): a simulated day on a 1 ms step clock. */
#include <stdio.h>
#include <string.h>
#include "sdrsoc/ra_sched.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static const uint8_t mac_a[6] = {0x46, 0x12, 0xf8, 0x3f, 0x19, 0xcf}, mac_b[6] = {0x46, 0x12, 0xf8, 0x3f, 0x19, 0xd0};
static const uint8_t ll_a[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x44, 0x12, 0xf8, 0xff, 0xfe, 0x3f, 0x19, 0xcf};
static const uint8_t ll_b[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x44, 0x12, 0xf8, 0xff, 0xfe, 0x3f, 0x19, 0xd0};
static const uint8_t unspec[16];

/* run until `until`, sending whatever is due (tx_ok decides whether the FIFO took it); log multicast / unicast times */
static uint32_t mc_t[4096], uc_t[64];
static int n_mc, n_uc;
static void run(struct mg_ra *r, uint32_t *now, uint32_t until, int tx_ok)
{
    for (; (int32_t)(*now - until) < 0; *now += 1000u) {
        int k;
        while ((k = mg_ra_due(r, *now)) != MG_RA_NONE) {
            mg_ra_sent(r, *now, k, tx_ok);
            if (!tx_ok) {
                break;
            }
            if (k == MG_RA_MULTICAST && n_mc < 4096) {
                mc_t[n_mc++] = *now;
            } else if (k == MG_RA_UNICAST && n_uc < 64) {
                uc_t[n_uc++] = *now;
            }
        }
        uint32_t d = mg_ra_deadline(r);
        CHECK(mg_ra_due(r, *now) == MG_RA_NONE ? (int32_t)(d - *now) > 0 || !tx_ok : 1, "deadline in the past");
    }
}

int main(void)
{
    struct mg_ra r;
    uint32_t t0 = 0xFFF00000u, now;     /* start just before the 32-bit wrap */

    /* 6.2.4: first at 0.5 s, the first three <= 16 s apart, then uniformly in [Min, Max]; a day of them */
    /* (a day is 86.4e9 us, longer than the 32-bit clock's span: run it in chunks) */
    {
        uint32_t left = 86400u;
        n_mc = 0; now = t0; mg_ra_init(&r, now, 0x1234567u);
        while (left) {
            uint32_t s = left > 1000u ? 1000u : left;   /* (int32_t) time compares span < 2147 s */
            run(&r, &now, now + s * 1000000u, 1);
            left -= s;
        }
    }
    CHECK(n_mc > 3 && mc_t[0] - t0 == MG_NET_RA_FIRST_US, "first RA at %u us", n_mc ? mc_t[0] - t0 : 0);
    CHECK(mc_t[1] - mc_t[0] <= MG_RA_MAX_INITIAL_RTR_ADVERT_INTERVAL_US &&
          mc_t[2] - mc_t[1] <= MG_RA_MAX_INITIAL_RTR_ADVERT_INTERVAL_US, "initial gaps %u %u", mc_t[1] - mc_t[0],
          mc_t[2] - mc_t[1]);
    uint32_t lo = 0xFFFFFFFFu, hi = 0;
    for (int i = 3; i < n_mc; i++) {
        uint32_t g = mc_t[i] - mc_t[i - 1];
        lo = g < lo ? g : lo; hi = g > hi ? g : hi;
    }
    CHECK(lo >= MG_NET_RA_MIN_US && hi <= MG_NET_RA_MAX_US, "intervals %u..%u us", lo, hi);
    CHECK(hi - lo > (MG_NET_RA_MAX_US - MG_NET_RA_MIN_US) / 2, "intervals not spread: %u..%u", lo, hi);
    printf("a day: %d multicast RAs (was 21600 at a fixed 4 s), intervals after the first three %.1f..%.1f s\n",
           n_mc, lo / 1e6, hi / 1e6);
    CHECK(n_mc > 86400 / 200 && n_mc < 86400 / 66 + 4, "RAs per day %d", n_mc);

    /* 6.2.6 unicast: a host's RS gets a unicast RA 0..0.5 s later, never at once on every seed; no multicast */
    int zero_delay = 0;
    for (uint32_t seed = 1; seed <= 200; seed++) {
        now = t0; n_mc = n_uc = 0;
        mg_ra_init(&r, now, seed * 2654435761u);
        run(&r, &now, t0 + 40000000u, 1);              /* past the initial three */
        int mc0 = n_mc;
        uint32_t ts = now;
        mg_ra_solicit(&r, now, mac_a, ll_a);
        mg_ra_solicit(&r, now + 1000u, mac_a, ll_a);   /* the same host again: one answer */
        run(&r, &now, ts + 1000000u, 1);
        CHECK(n_uc == 1 && uc_t[0] - ts <= MG_RA_MAX_RA_DELAY_TIME_US, "seed %u: %d unicast, delay %u", seed, n_uc,
              n_uc ? uc_t[0] - ts : 0);
        CHECK(n_mc == mc0, "seed %u: multicast for a host RS", seed);
        CHECK(!memcmp(r.uc_mac, mac_a, 6) && !memcmp(r.uc_ip, ll_a, 16), "unicast destination");
        zero_delay += n_uc && uc_t[0] == ts;
    }
    CHECK(zero_delay < 10, "delays not random: %d of 200 at 0", zero_delay);

    /* 6.2.6 multicast: an RS from :: right after a multicast RA -> rate limited to 3 s + 0..0.5 s after it; the
     * interval timer restarts from the solicited RA */
    now = t0; n_mc = n_uc = 0;
    mg_ra_init(&r, now, 99u);
    run(&r, &now, t0 + 600000u, 1);                    /* the first RA at 0.5 s */
    CHECK(n_mc == 1, "first RA");
    mg_ra_solicit(&r, now, mac_a, unspec);
    mg_ra_solicit(&r, now + 1000u, mac_b, unspec);     /* a second solicitation: answered by the same RA */
    run(&r, &now, t0 + 4500000u, 1);
    CHECK(n_mc == 2 && mc_t[1] - mc_t[0] >= MG_RA_MIN_DELAY_BETWEEN_RAS_US &&
          mc_t[1] - mc_t[0] <= MG_RA_MIN_DELAY_BETWEEN_RAS_US + MG_RA_MAX_RA_DELAY_TIME_US,
          "solicited multicast %d at +%u us", n_mc, n_mc > 1 ? mc_t[1] - mc_t[0] : 0);
    CHECK(n_uc == 0, "unicast for :: RS");
    CHECK(r.next - mc_t[1] <= MG_RA_MAX_INITIAL_RTR_ADVERT_INTERVAL_US, "timer reset after the solicited RA");

    /* a second host while a unicast answer is pending -> multicast; the multicast cancels the pending unicast */
    now = t0; n_mc = n_uc = 0;
    mg_ra_init(&r, now, 7u);
    run(&r, &now, t0 + 40000000u, 1);
    int mc0 = n_mc;
    mg_ra_solicit(&r, now, mac_a, ll_a);
    mg_ra_solicit(&r, now, mac_b, ll_b);
    run(&r, &now, now + 1000000u, 1);
    CHECK(n_mc == mc0 + 1 && n_uc <= 1, "two hosts: %d multicast %d unicast", n_mc - mc0, n_uc);

    /* RS from :: just before the next scheduled multicast RA: that RA answers, no extra one */
    now = t0; n_mc = n_uc = 0;
    mg_ra_init(&r, now, 5u);
    run(&r, &now, t0 + 40000000u, 1);
    mc0 = n_mc;
    uint32_t nx = r.next;
    run(&r, &now, nx - 100000u, 1);                    /* 0.1 s before it */
    mg_ra_solicit(&r, now, mac_a, unspec);
    run(&r, &now, nx + 1000000u, 1);
    CHECK(n_mc == mc0 + 1 && mc_t[n_mc - 1] - nx < 1000u, "scheduled RA answers: %d", n_mc - mc0);

    /* TX FIFO full: retried 10 ms later, then the schedule continues */
    now = t0; n_mc = n_uc = 0;
    mg_ra_init(&r, now, 3u);
    run(&r, &now, t0 + 600000u, 0);
    run(&r, &now, t0 + 700000u, 1);
    CHECK(n_mc == 1 && mc_t[0] == t0 + 600000u, "retry after a full FIFO: %d at %u", n_mc, n_mc ? mc_t[0] - t0 : 0);

    printf(fails ? "ra-test: %d FAILED\n" : "ra-test: all passed\n", fails);
    return fails != 0;
}
