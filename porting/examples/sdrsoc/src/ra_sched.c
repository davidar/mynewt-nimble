/* SPDX-License-Identifier: MIT */
/* Router Advertisement timing (include/sdrsoc/ra_sched.h), RFC 4861:
 *  - 6.2.4: unsolicited multicast RAs at a uniformly random interval in [MinRtrAdvInterval, MaxRtrAdvInterval]
 *    (200 s / 66 s here, 6.2.1; the RA content, router lifetime 0 included, is the caller's), the timer reset after
 *    every multicast RA; the first MAX_INITIAL_RTR_ADVERTISEMENTS (3) at most MAX_INITIAL_RTR_ADVERT_INTERVAL (16 s)
 *    apart (SHOULD), the first MG_NET_RA_FIRST_US after start-up.
 *  - 6.2.6: every RA answering a solicitation is delayed by a random 0..MAX_RA_DELAY_TIME (0.5 s), relative to the
 *    first solicitation when one RA answers several. A solicitation from a host address gets a unicast RA (MAY); a
 *    second host soliciting while that one is pending, or a solicitation from ::, gets a multicast RA, rate limited
 *    to one per MIN_DELAY_BETWEEN_RAS (3 s) after the previous multicast RA (MUST); if the random time falls after
 *    the next scheduled multicast RA, that one answers instead. A solicited multicast RA resets the interval timer
 *    "as if an unsolicited advertisement had just been sent".
 * A host that comes up between RAs solicits (RFC 4861 6.3.7) and has its answer within 0.5 s; the valid / preferred
 * lifetimes in the RA (2 h / 1 h) are far longer than the 200 s maximum interval. */
#include "sdrsoc/ra_sched.h"
#include <string.h>

static int after(uint32_t now, uint32_t t) { return (int32_t)(now - t) >= 0; }

static uint32_t rnd(struct mg_ra *r)
{
    uint32_t x = r->rnd;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return r->rnd = x;
}

/* uniform-enough in [0, n] (n far below 2^32: the modulo bias is < n / 2^32) */
static uint32_t upto(struct mg_ra *r, uint32_t n) { return rnd(r) % (n + 1u); }

void mg_ra_init(struct mg_ra *r, uint32_t now, uint32_t seed)
{
    memset(r, 0, sizeof(*r));
    r->rnd = seed ? seed : 0x6d67u;
    r->next = now + MG_NET_RA_FIRST_US;
    r->last_mc = now - MG_RA_MIN_DELAY_BETWEEN_RAS_US;
}

void mg_ra_solicit(struct mg_ra *r, uint32_t now, const uint8_t mac[6], const uint8_t ip[16])
{
    static const uint8_t zero[16];
    uint32_t d = upto(r, MG_RA_MAX_RA_DELAY_TIME_US);
    if (memcmp(ip, zero, 16)) {
        if (!r->uc_req) {
            r->uc_req = 1;
            r->uc_at = now + d;
            memcpy(r->uc_mac, mac, 6);
            memcpy(r->uc_ip, ip, 16);
            return;
        }
        if (!memcmp(r->uc_ip, ip, 16) && !memcmp(r->uc_mac, mac, 6)) {
            return;                                     /* the same host again: one RA answers both */
        }
    }
    if (r->mc_req) {
        return;                                         /* already scheduled: the delay counts from the first */
    }
    uint32_t t = now + d;
    if (!after(now, r->last_mc + MG_RA_MIN_DELAY_BETWEEN_RAS_US)) {
        t = r->last_mc + MG_RA_MIN_DELAY_BETWEEN_RAS_US + d;
    }
    if (after(t, r->next)) {
        return;                                         /* the scheduled multicast RA comes first and answers it */
    }
    r->mc_req = 1;
    r->mc_at = t;
}

int mg_ra_due(const struct mg_ra *r, uint32_t now)
{
    if (after(now, r->next) || (r->mc_req && after(now, r->mc_at))) {
        return MG_RA_MULTICAST;
    }
    if (r->uc_req && after(now, r->uc_at)) {
        return MG_RA_UNICAST;
    }
    return MG_RA_NONE;
}

void mg_ra_sent(struct mg_ra *r, uint32_t now, int kind, int ok)
{
    if (kind == MG_RA_UNICAST) {
        if (ok) {
            r->uc_req = 0;
        } else {
            r->uc_at = now + MG_RA_RETRY_US;
        }
        return;
    }
    if (kind != MG_RA_MULTICAST) {
        return;
    }
    if (!ok) {
        r->next = now + MG_RA_RETRY_US;                 /* mc_req stays: the retry answers it */
        return;
    }
    uint32_t iv = MG_NET_RA_MIN_US + upto(r, MG_NET_RA_MAX_US - MG_NET_RA_MIN_US);
    if (r->initial < MG_RA_MAX_INITIAL_RTR_ADVERTISEMENTS) {
        r->initial++;
        if (r->initial < MG_RA_MAX_INITIAL_RTR_ADVERTISEMENTS && iv > MG_RA_MAX_INITIAL_RTR_ADVERT_INTERVAL_US) {
            iv = MG_RA_MAX_INITIAL_RTR_ADVERT_INTERVAL_US;
        }
    }
    r->last_mc = now;
    r->next = now + iv;
    r->mc_req = 0;
    /* a host answered by this multicast RA needs no unicast one (6.2.6: one RA may answer several solicitations) */
    r->uc_req = 0;
}

uint32_t mg_ra_deadline(const struct mg_ra *r)
{
    uint32_t t = r->next;
    if (r->mc_req && after(t, r->mc_at)) {
        t = r->mc_at;
    }
    if (r->uc_req && after(t, r->uc_at)) {
        t = r->uc_at;
    }
    return t;
}
