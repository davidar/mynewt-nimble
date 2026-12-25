/* SPDX-License-Identifier: MIT */
/* The soft core's network presence on a SoC with the SocFrames page (sdrsoc/regs.h): plug and play IPv6 on the board's CDC-NCM link with no host configuration.
 *
 *  - Router Advertisements (RFC 4861 4.2, 6.2) from the link-local address (modified EUI-64 of MG_NET_MAC) to ff02::1
 *    on RFC 4861's schedule (src/ra_sched.c): the first 0.5 s after start-up, the first three at most 16 s apart
 *    (6.2.4), then every 66-200 s at random (MinRtrAdvInterval / MaxRtrAdvInterval, 6.2.1); hop limit 255, router
 *    lifetime 0 (never a default router), cur hop limit / reachable / retrans 0 (unspecified), M = O = 0 (no DHCPv6),
 *    Source Link-Layer Address option, Prefix Information MG_NET_ULA_PREFIX::/64 with L = A = 1, valid 2 h, preferred
 *    1 h. The host's SLAAC gives it an address in the prefix and the on-link route; NetworkManager's default
 *    `ipv6.method auto` profile activates on that. (Until 25 Dec 2026 an RA left every 4 s for life: dhcpcd ran its
 *    hook script ~21,600 times a day.)
 *  - Router Solicitation (6.2.6): answered 0..0.5 s later (random, MAX_RA_DELAY_TIME): a unicast RA to a soliciting
 *    host address; from :: (or a second host while one answer is pending) a multicast RA, never sooner than 3 s
 *    (MIN_DELAY_BETWEEN_RAS) after the previous multicast RA.
 *  - Neighbour Solicitation for <prefix>::1 (to it or to ff02::1:ff00:1; RFC 4861 7.2.3-7.2.4): Neighbour
 *    Advertisement with S = 1 (or to ff02::1 with S = 0 for DAD from ::), O = 1, R = 1 (4.4: this node sends RAs, so
 *    it is a router to the host; an NA with R = 0 clears the host's IsRouter mark, 7.2.5; the gateware responder sets
 *    R for the link-local address the same way), and the Target Link-Layer Address option.
 *  - ICMPv6 echo to <prefix>::1 (RFC 4443): echo reply, hop limit 64 (the gateware answers the link-local one and
 *    echo to ff02::1; frames to ff02::1 reach this code too and are ignored here, so one reply leaves).
 *
 * Runs in the lowest-priority context there is on this core: the LL task's event queue (the one thread; everything
 * time-critical in the LL runs in the radio and timer interrupts). The SocFrames interrupt (MG_X_IRQ_NET_RX, level)
 * only masks itself and posts an event; each event handles at most one received frame and at most one transmitted
 * one, then re-posts itself if more frames wait, so LL events interleave frame by frame. Static buffers only.
 * A SoC without the SocFrames page (MG_X_NET_ID reads 0) leaves all of this off. */
#include <stdint.h>
#include <string.h>
#include "os/os.h"
#include "os/os_cputime.h"
#include "nimble/nimble_npl.h"
#include "controller/ble_ll.h"
#include "sdrsoc/arch.h"
#include "sdrsoc/net.h"
#include "sdrsoc/ra_sched.h"
#ifdef MG_RFCAT
#include "sdrsoc/rfcat.h"
#endif

#define RA_VALID_S 7200u
#define RA_PREFERRED_S 3600u

#define MAX_FRAME 1514u
#define MAX_WORDS ((MAX_FRAME + 2u + 3u) / 4u)

/* The board's addresses are build options (Makefile NET_MAC, NET_ULA). MG_NET_MAC must be the Ethernet address the
 * gateware's own responder answers on; MG_NET_ULA_PREFIX is the /64 to advertise (RFC 4193: a random 40-bit global
 * ID per site). The defaults are placeholders. The link-local address is the MAC's modified EUI-64 (RFC 4291
 * appendix A), the address the gateware answers for. */
#ifndef MG_NET_MAC
#define MG_NET_MAC 0x02, 0x00, 0x00, 0x00, 0x00, 0x01
#endif
#ifndef MG_NET_ULA_PREFIX
#define MG_NET_ULA_PREFIX 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
#endif
static const uint8_t own_mac[6] = {MG_NET_MAC};
static uint8_t ll_addr[16] = {0xfe, 0x80};     /* interface identifier filled in by mg_net_init */
static const uint8_t ula_addr[16] = {MG_NET_ULA_PREFIX, 0, 0, 0, 0, 0, 0, 0, 1};
static const uint8_t ula_sn[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, 1};
static const uint8_t all_nodes[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
static const uint8_t all_routers[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
static const uint8_t mc_all_nodes[6] = {0x33, 0x33, 0, 0, 0, 1};

struct mg_net_stats mg_net_stats;

/* frames as the SocFrames FIFOs carry them: 2 zero bytes, then the frame (so the IPv6 header is word aligned) */
static uint32_t rxw[MAX_WORDS];
static uint32_t txw[MAX_WORDS];
#define RXF ((uint8_t *)rxw + 2)
#define TXF ((uint8_t *)txw + 2)

static struct ble_npl_event net_ev;
static struct ble_npl_callout net_co;
static uint8_t net_on;
static struct mg_ra ra;             /* when RAs are due (src/ra_sched.c) */

static uint32_t sum16(const uint8_t *p, uint32_t n, uint32_t s)
{
    for (; n > 1; n -= 2, p += 2) {
        s += ((uint32_t)p[0] << 8) | p[1];
    }
    if (n) {
        s += (uint32_t)p[0] << 8;
    }
    return s;
}

static uint16_t fold(uint32_t s)
{
    while (s >> 16) {
        s = (s & 0xFFFFu) + (s >> 16);
    }
    return (uint16_t)s;
}

/* ones-complement sum of the IPv6 pseudo header (RFC 8200 8.1) and the ICMPv6 message, unfolded */
static uint32_t icmp6_sum(const uint8_t *src, const uint8_t *dst, const uint8_t *msg, uint32_t len)
{
    uint32_t s = sum16(src, 16, 0);
    s = sum16(dst, 16, s);
    s += len + 58u;
    return sum16(msg, len, s);
}

static void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { put16(p, v >> 16); put16(p + 2, v); }

/* Ethernet + IPv6 header into TXF; the ICMPv6 message (len bytes) is already at TXF + 54 with a zero checksum */
static uint32_t icmp6_finish(const uint8_t *dmac, const uint8_t *sip, const uint8_t *dip, uint32_t len, uint8_t hop)
{
    uint8_t *f = TXF;
    memcpy(f, dmac, 6);
    memcpy(f + 6, own_mac, 6);
    f[12] = 0x86; f[13] = 0xdd;
    put32(f + 14, 0x60000000u);
    put16(f + 18, len);
    f[20] = 58; f[21] = hop;
    memcpy(f + 22, sip, 16);
    memcpy(f + 38, dip, 16);
    put16(f + 54 + 2, (uint16_t)~fold(icmp6_sum(sip, dip, f + 54, len)));
    return 54 + len;
}

/* hand TXF (len bytes) to SocFrames; 0 if the TX FIFO has no room now */
static int tx(uint32_t len)
{
    uint32_t n = (len + 2u + 3u) / 4u;
    uint32_t sp = mg_rd(MG_X_NET_TX_SPACE);
    if (!(sp & (1u << 31)) || (sp & 0xFFFFu) < n) {
        mg_net_stats.tx_busy++;
        return 0;
    }
    ((uint8_t *)txw)[0] = 0; ((uint8_t *)txw)[1] = 0;
    for (uint32_t k = 0; k < n; k++) {
        mg_wr(MG_X_NET_TX_DATA, txw[k]);
    }
    mg_wr(MG_X_NET_TX_COMMIT, len);
    return 1;
}

#ifdef MG_RFCAT
int mg_net_frame_out(const uint32_t *words, uint32_t len)
{
    uint32_t n = (len + 2u + 3u) / 4u;
    uint32_t sp = mg_rd(MG_X_NET_TX_SPACE);
    if (!(sp & (1u << 31)) || (sp & 0xFFFFu) < n) {
        mg_net_stats.tx_busy++;
        return 0;
    }
    for (uint32_t k = 0; k < n; k++) {
        mg_wr(MG_X_NET_TX_DATA, words[k]);
    }
    mg_wr(MG_X_NET_TX_COMMIT, len);
    return 1;
}
#endif

static int send_ra(const uint8_t *dmac, const uint8_t *dip)
{
    uint8_t *m = TXF + 54;
    memset(m, 0, 56);
    m[0] = 134;                     /* type; code 0; cur hop limit 0; M = O = 0; router lifetime 0; timers 0 */
    m[16] = 1; m[17] = 1;           /* Source Link-Layer Address */
    memcpy(m + 18, own_mac, 6);
    m[24] = 3; m[25] = 4;           /* Prefix Information */
    m[26] = 64; m[27] = 0xC0;       /* /64, L | A */
    put32(m + 28, RA_VALID_S);
    put32(m + 32, RA_PREFERRED_S);
    memcpy(m + 40, ula_addr, 8);    /* the /64 prefix */
    int ok = tx(icmp6_finish(dmac, ll_addr, dip, 56, 255));
    if (ok) {
        mg_net_stats.ra_sent++;
    }
    return ok;
}

static int is_zero16(const uint8_t *a)
{
    for (int i = 0; i < 16; i++) {
        if (a[i]) {
            return 0;
        }
    }
    return 1;
}

/* one received frame in RXF (len bytes): RS, NS for the ULA, echo to the ULA; anything else is ignored */
static void rx_frame(uint32_t len, uint32_t now)
{
    const uint8_t *f = RXF;
    uint32_t plen;
#ifdef MG_RFCAT
    if (mg_udp_input(f, len)) {
        return;
    }
#endif
    if (len < 54 + 4 || f[12] != 0x86 || f[13] != 0xdd || (f[14] >> 4) != 6 || f[20] != 58) {
        mg_net_stats.rx_ignored++;
        return;
    }
    plen = ((uint32_t)f[18] << 8) | f[19];
    if (54 + plen > len) {
        mg_net_stats.rx_bad++;
        return;
    }
    const uint8_t *src = f + 22, *dst = f + 38, *m = f + 54;
    uint8_t type = m[0], hop = f[21];
    if (type != 133 && type != 135 && type != 128) {
        mg_net_stats.rx_ignored++;
        return;
    }
    if (fold(icmp6_sum(src, dst, m, plen)) != 0xFFFFu || m[1] != 0) {
        mg_net_stats.rx_bad++;
        return;
    }
    if (type == 133) {                                                   /* Router Solicitation */
        if (hop != 255 || plen < 8) {
            mg_net_stats.rx_bad++;
            return;
        }
        mg_net_stats.rs_seen++;
        mg_ra_solicit(&ra, now, f + 6, src);
    } else if (type == 135) {                                            /* Neighbour Solicitation */
        if (hop != 255 || plen < 24 || memcmp(m + 8, ula_addr, 16) ||
            (memcmp(dst, ula_addr, 16) && memcmp(dst, ula_sn, 16))) {
            mg_net_stats.rx_ignored++;
            return;
        }
        int dad = is_zero16(src);
        uint8_t dmac[6], dip[16];
        memcpy(dmac, dad ? mc_all_nodes : f + 6, 6);
        memcpy(dip, dad ? all_nodes : src, 16);
        uint8_t *r = TXF + 54;
        memset(r, 0, 32);
        r[0] = 136;
        r[4] = dad ? 0xA0 : 0xE0;                                        /* R | S (unless DAD) | O */
        memcpy(r + 8, ula_addr, 16);
        r[24] = 2; r[25] = 1;                                            /* Target Link-Layer Address */
        memcpy(r + 26, own_mac, 6);
        if (tx(icmp6_finish(dmac, ula_addr, dip, 32, 255))) {
            mg_net_stats.na_sent++;
        }
    } else {                                                             /* echo request */
        if (memcmp(dst, ula_addr, 16)) {
            mg_net_stats.rx_ignored++;
            return;
        }
        /* same message with type 129: the pseudo header sums the same address pair, so the checksum is the
         * request's with the type word changed (RFC 1624: HC' = ~(~HC + ~m + m')) */
        uint8_t dmac[6], dip[16];
        memcpy(dmac, f + 6, 6);
        memcpy(dip, src, 16);
        uint32_t hc = ((uint32_t)m[2] << 8) | m[3];
        memcpy(TXF + 54, m, plen);
        TXF[54] = 129;
        uint8_t *t = TXF;
        memcpy(t, dmac, 6);
        memcpy(t + 6, own_mac, 6);
        t[12] = 0x86; t[13] = 0xdd;
        put32(t + 14, 0x60000000u);
        put16(t + 18, plen);
        t[20] = 58; t[21] = 64;
        memcpy(t + 22, ula_addr, 16);
        memcpy(t + 38, dip, 16);
        put16(t + 56, (uint16_t)~fold((~hc & 0xFFFFu) + 0x7FFFu + 0x8100u));
        if (tx(54 + plen)) {
            mg_net_stats.echo_sent++;
        }
    }
}

static void arm(uint32_t now)
{
    int32_t d = (int32_t)(mg_ra_deadline(&ra) - now);
    ble_npl_callout_reset(&net_co, d > 0 ? (ble_npl_time_t)d : 1);
}

static void net_poll(struct ble_npl_event *ev)
{
    (void)ev;
    uint32_t now = os_cputime_get32();
    mg_net_stats.polls++;
    /* timers: a due RA (periodic, or answering a solicitation) */
    int due = mg_ra_due(&ra, now);
    if (due == MG_RA_MULTICAST) {
        mg_ra_sent(&ra, now, due, send_ra(mc_all_nodes, all_nodes));
    } else if (due == MG_RA_UNICAST) {
        mg_ra_sent(&ra, now, due, send_ra(ra.uc_mac, ra.uc_ip));
    }
    /* one received frame */
    uint32_t st = mg_rd(MG_X_NET_RX_STAT);
    if (st & (1u << 31)) {
        uint32_t len = st & 0xFFFFu;
        uint32_t n = (len + 2u + 3u) / 4u;
        if (len <= MAX_FRAME) {
            for (uint32_t k = 0; k < n; k++) {
                rxw[k] = mg_rd(MG_X_NET_RX_DATA);
            }
        }
        mg_wr(MG_X_NET_RX_DONE, 1);
        mg_net_stats.rx_frames++;
        if (len <= MAX_FRAME) {
            rx_frame(len, now);
        }
    }
    if (mg_rd(MG_X_NET_RX_STAT) & (1u << 31)) {
        ble_ll_event_add(&net_ev);                       /* more waiting: after the LL's queued events */
    } else {
        uint32_t s = mg_irq_save();
        mg_wr(MG_IRQ_EN, mg_rd(MG_IRQ_EN) | MG_X_IRQ_NET_RX);
        mg_irq_restore(s);
    }
    arm(now);
}

void mg_net_isr(void)
{
    mg_wr(MG_IRQ_EN, mg_rd(MG_IRQ_EN) & ~MG_X_IRQ_NET_RX);  /* level source: masked until the queue is polled */
    ble_ll_event_add(&net_ev);
}

int mg_net_init(void)
{
    if (mg_rd(MG_X_NET_ID) != MG_X_NET_ID_VALUE) {
        return 0;
    }
    net_on = 1;
    memcpy(ll_addr + 8, own_mac, 3);
    ll_addr[8] ^= 0x02;                         /* universal/local bit inverted */
    ll_addr[11] = 0xff;
    ll_addr[12] = 0xfe;
    memcpy(ll_addr + 13, own_mac + 3, 3);
#ifdef MG_RFCAT
    mg_udp_init(own_mac, ll_addr, ula_addr);
#endif
    ble_npl_event_init(&net_ev, net_poll, NULL);
    ble_npl_callout_init(&net_co, &g_ble_ll_data.ll_evq, net_poll, NULL);
    uint32_t now = os_cputime_get32();
    /* the RA timer's random intervals: seeded from the MAC (distinct per board) and the clock; RFC 4861 6.2.4 asks
     * only that two routers on a link do not synchronise */
    uint32_t seed = now ^ ((uint32_t)own_mac[2] << 24 | (uint32_t)own_mac[3] << 16 | (uint32_t)own_mac[4] << 8 | own_mac[5]);
    uint32_t rb = mg_rd(MG_RNG);
    if (rb & (1u << 31)) {
        seed ^= (rb & 0xFFu) << 8;              /* one TRNG byte when one is waiting (never waits for it) */
    }
    mg_ra_init(&ra, now, seed);
    ble_npl_callout_reset(&net_co, MG_NET_RA_FIRST_US);
    uint32_t s = mg_irq_save();
    mg_wr(MG_IRQ_EN, mg_rd(MG_IRQ_EN) | MG_X_IRQ_NET_RX);
    mg_irq_restore(s);
    return 1;
}
