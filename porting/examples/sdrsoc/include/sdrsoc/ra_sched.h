/* SPDX-License-Identifier: MIT */
/* When the soft core sends Router Advertisements (src/ra_sched.c): the RFC 4861 6.2.4 / 6.2.6 timing shared by
 * src/mg_net.c and src/net_lwip.c. Pure logic on a 32-bit microsecond clock (wraps every 71 min; every interval here is
 * far shorter), no hardware: the callers build and send the frames. */
#ifndef SDRSOC_RA_SCHED_H
#define SDRSOC_RA_SCHED_H
#include <stdint.h>

/* RFC 4861 10 (protocol constants) and 6.2.1 (configuration variables), microseconds */
#define MG_RA_MAX_INITIAL_RTR_ADVERTISEMENTS 3u
#define MG_RA_MAX_INITIAL_RTR_ADVERT_INTERVAL_US 16000000u
#define MG_RA_MIN_DELAY_BETWEEN_RAS_US 3000000u
#ifndef MG_RA_MAX_RA_DELAY_TIME_US                 /* (overridable for short simulation runs only) */
#define MG_RA_MAX_RA_DELAY_TIME_US 500000u
#endif
#ifndef MG_NET_RA_MAX_US
#ifdef MG_NET_RA_PERIOD_US                          /* a fixed short period (simulation builds, NET_DEFS) */
#define MG_NET_RA_MAX_US MG_NET_RA_PERIOD_US
#else
#define MG_NET_RA_MAX_US 200000000u                 /* MaxRtrAdvInterval 200 s (6.2.1: 4..1800 s, default 600) */
#endif
#endif
#ifndef MG_NET_RA_MIN_US
#if MG_NET_RA_MAX_US >= 9000000u
#define MG_NET_RA_MIN_US (MG_NET_RA_MAX_US / 100u * 33u) /* MinRtrAdvInterval default 0.33 * Max (6.2.1) */
#else
#define MG_NET_RA_MIN_US MG_NET_RA_MAX_US           /* 6.2.1: Max < 9 s -> Min = Max */
#endif
#endif
#ifndef MG_NET_RA_FIRST_US
#define MG_NET_RA_FIRST_US 500000u                  /* the first RA after start-up */
#endif
#define MG_RA_RETRY_US 10000u                       /* the frame did not fit the TX FIFO: try again this much later */

enum { MG_RA_NONE = 0, MG_RA_MULTICAST = 1, MG_RA_UNICAST = 2 };

struct mg_ra {
    uint32_t next;          /* the next unsolicited multicast RA (6.2.4's interface timer) */
    uint32_t last_mc;       /* the last multicast RA (solicited or not) */
    uint32_t mc_at, uc_at;  /* a solicited multicast / unicast RA is due at */
    uint32_t rnd;
    uint8_t mc_req, uc_req;
    uint8_t initial;        /* multicast RAs sent since start-up, counted up to MAX_INITIAL_RTR_ADVERTISEMENTS */
    uint8_t uc_mac[6], uc_ip[16];
};

void mg_ra_init(struct mg_ra *r, uint32_t now, uint32_t seed);
/* a valid Router Solicitation from mac / ip (ip all-zero: from the unspecified address -> a multicast answer) */
void mg_ra_solicit(struct mg_ra *r, uint32_t now, const uint8_t mac[6], const uint8_t ip[16]);
/* which RA is due now (MG_RA_UNICAST: to r->uc_mac / r->uc_ip) */
int mg_ra_due(const struct mg_ra *r, uint32_t now);
/* the caller tried to send kind; ok = it left */
void mg_ra_sent(struct mg_ra *r, uint32_t now, int kind, int ok);
/* the earliest time anything is due */
uint32_t mg_ra_deadline(const struct mg_ra *r);
#endif
