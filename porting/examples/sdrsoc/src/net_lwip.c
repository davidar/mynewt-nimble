/* SPDX-License-Identifier: MIT */
/* The soft core's IPv6 presence on lwIP: the same plug and play behaviour as src/mg_net.c, with lwIP (BSD-3-Clause,
 * https://savannah.nongnu.org/projects/lwip, an external tree: Makefile LWIP_SRC) doing the host-side protocols.
 *
 * Ours (lwIP has no router-side neighbour discovery):
 *  - Router Advertisements, byte for byte and on the same schedule as src/mg_net.c sends them (src/ra_sched.c,
 *    RFC 4861 6.2.4-6.2.6): from the link-local address to ff02::1, the first 0.5 s after start-up, the first three
 *    at most 16 s apart, then every 66-200 s at random; router lifetime 0, Source Link-Layer Address, Prefix
 *    Information <ula>::/64 L = A = 1, valid 2 h, preferred 1 h; a solicitation answered 0..0.5 s later, unicast to a
 *    soliciting host address, multicast for one from :: (never sooner than 3 s after the previous multicast RA).
 *  - The input filter in front of lwIP: Router Solicitations come here; Router Advertisements are dropped (we are the
 *    advertiser); echo requests to the link-local address or to a multicast group (ff02::1: the fabric answers it,
 *    RFC 4443 4.2; lwIP would drop it anyway, LWIP_MULTICAST_PING 0) and solicitations for the link-local address are
 *    dropped because the fabric's responder answers those from the same frames, and a second answer must never leave.
 *  - The R flag in lwIP's Neighbour Advertisements: lwIP's nd6 has no router setting and sends R = 0; this node sends
 *    RAs, so linkoutput sets R (RFC 4861 4.4; R = 0 would clear the host's IsRouter mark, 7.2.5) and re-sums.
 * lwIP's (lwipopts.h):
 *  - NS for <ula>::1 -> NA (S | O, Target Link-Layer Address; DAD from :: -> ff02::1 with O only), echo to <ula>::1
 *    -> reply with hop limit 64, MLDv1 reports for the groups it joins, UDP, and with MG_NET_MDNS the mDNS / DNS-SD
 *    responder (RFC 6762 / 6763): "<host>.local" AAAA for both addresses and one SRV / TXT / PTR set per service.
 * No OS: everything runs from the caller's one context (netl_input / netl_poll); lwIP's timers ride netl_poll. */
#include <stdint.h>
#include <string.h>
#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/timeouts.h"
#include "lwip/ethip6.h"
#include "lwip/ip6_addr.h"
#include "netif/ethernet.h"
#ifdef MG_NET_MDNS
#include "lwip/apps/mdns.h"
#include "lwip/apps/mdns_priv.h"
#include "lwip/apps/mdns_out.h"
#include "lwip/prot/dns.h"
#include "lwip/prot/iana.h"
#endif
#include "sdrsoc/net_lwip.h"
#include "sdrsoc/ra_sched.h"
#ifdef MG_RFCAT
#include "sdrsoc/rfcat.h"
#endif

#define RA_VALID_S 7200u
#define RA_PREFERRED_S 3600u

struct netl_stats netl_stats;

static struct netif nif;
static uint8_t own_mac[6];
static uint8_t ll_addr[16];
static uint8_t ula_addr[16];
static const uint8_t all_nodes[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
static const uint8_t mc_all_nodes[6] = {0x33, 0x33, 0, 0, 0, 1};

static uint32_t ow[NETL_MAX_WORDS];     /* outgoing frame: 2 zero bytes, then the frame */
#define OF ((uint8_t *)ow + 2)

static struct mg_ra ra;             /* when RAs are due (src/ra_sched.c) */
static uint8_t slice_busy;      /* a frame left since the last netl_poll returned (or the chunk queue was filled) */

/* lwIP's millisecond clock from the caller's 32-bit microsecond clock (wraps every 71 min; this one does not) */
static uint32_t clk_us, clk_ms, clk_frac;
static void clock_at(uint32_t now)
{
    uint32_t d = now - clk_us;
    clk_us = now;
    clk_frac += d;
    clk_ms += clk_frac / 1000u;
    clk_frac %= 1000u;
}
u32_t sys_now(void) { return clk_ms; }

static uint32_t rnd = 0x6d67u;
uint32_t netl_rand(void)
{
    rnd ^= rnd << 13; rnd ^= rnd >> 17; rnd ^= rnd << 5;
    return rnd;
}

#ifdef MG_NET_MDNS
static int after(uint32_t now, uint32_t t) { return (int32_t)(now - t) >= 0; }
#endif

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

static uint32_t icmp6_sum(const uint8_t *src, const uint8_t *dst, const uint8_t *msg, uint32_t len)
{
    uint32_t s = sum16(src, 16, 0);
    s = sum16(dst, 16, s);
    s += len + 58u;
    return sum16(msg, len, s);
}

static void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { put16(p, v >> 16); put16(p + 2, v); }

static int out(uint32_t len)
{
    ((uint8_t *)ow)[0] = 0; ((uint8_t *)ow)[1] = 0;
    for (uint32_t k = len + 2; k & 3; k++) {
        ((uint8_t *)ow)[k] = 0;
    }
    if (!netl_output(ow, len)) {
        netl_stats.tx_busy++;
        return 0;
    }
    netl_stats.tx_frames++;
    slice_busy = 1;
    return 1;
}

/* the RA, as src/mg_net.c's send_ra builds it */
static int send_ra(const uint8_t *dmac, const uint8_t *dip)
{
    uint8_t *f = OF, *m = OF + 54;
    memset(m, 0, 56);
    m[0] = 134;
    m[16] = 1; m[17] = 1;
    memcpy(m + 18, own_mac, 6);
    m[24] = 3; m[25] = 4;
    m[26] = 64; m[27] = 0xC0;
    put32(m + 28, RA_VALID_S);
    put32(m + 32, RA_PREFERRED_S);
    memcpy(m + 40, ula_addr, 8);
    memcpy(f, dmac, 6);
    memcpy(f + 6, own_mac, 6);
    f[12] = 0x86; f[13] = 0xdd;
    put32(f + 14, 0x60000000u);
    put16(f + 18, 56);
    f[20] = 58; f[21] = 255;
    memcpy(f + 22, ll_addr, 16);
    memcpy(f + 38, dip, 16);
    put16(m + 2, (uint16_t)~fold(icmp6_sum(ll_addr, dip, m, 56)));
    int ok = out(54 + 56);
    if (ok) {
        netl_stats.ra_sent++;
    }
    return ok;
}

/* Router Solicitation (checked: hop limit 255, checksum, code 0) */
static void rs_input(const uint8_t *f, uint32_t plen, uint32_t now)
{
    const uint8_t *src = f + 22, *m = f + 54;
    if (f[21] != 255 || plen < 8 || m[1] != 0 || fold(icmp6_sum(src, f + 38, m, plen)) != 0xFFFFu) {
        netl_stats.rx_bad++;
        return;
    }
    netl_stats.rs_seen++;
    mg_ra_solicit(&ra, now, f + 6, src);
}

static void lwip_feed(const uint8_t *f, uint32_t len)
{
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_POOL);
    if (p == NULL) {
        netl_stats.rx_bad++;
        return;
    }
    pbuf_take(p, f, (u16_t)len);
    netl_stats.rx_lwip++;
    if (nif.input(p, &nif) != ERR_OK) {
        pbuf_free(p);
    }
}

#ifdef MG_NET_MDNS
static void seen_output(const uint8_t *f, uint32_t len);
static int mdns_hold(const uint8_t *f, uint32_t len);
static void mdns_nsec(const uint8_t *f, uint32_t len, uint32_t now);
#endif

void netl_input(const uint8_t *f, uint32_t len, uint32_t now)
{
    clock_at(now);
    sys_check_timeouts();           /* overdue timers first: a frame must meet the state they leave (mDNS rate limits) */
    netl_stats.rx_frames++;
    if (len < 54 || len > NETL_MAX_FRAME || f[12] != 0x86 || f[13] != 0xdd || (f[14] >> 4) != 6) {
        netl_stats.rx_ignored++;
        return;
    }
    uint32_t plen = ((uint32_t)f[18] << 8) | f[19];
    if (54 + plen > len) {
        netl_stats.rx_bad++;
        return;
    }
#ifdef MG_RFCAT
    if (mg_udp_input(f, len)) {     /* the RfCat ports: src/mg_udp.c, not lwIP (the same code as without lwIP) */
        return;
    }
#endif
    if (f[20] == 58 && plen >= 4) {
        uint8_t type = f[54];
        if (type == 133) {
            rs_input(f, plen, now);
            return;
        }
        if (type == 134 ||                                              /* RA: ours to send, not to learn */
            (type == 128 && !memcmp(f + 38, ll_addr, 16)) ||            /* echo to the link-local: the fabric's */
            (type == 128 && f[38] == 0xff) ||                           /* echo to ff02::1 (multicast): the fabric's */
            (type == 135 && plen >= 24 && !memcmp(f + 62, ll_addr, 16))) {  /* NS for the link-local: the fabric's */
            netl_stats.rx_fabric++;
            return;
        }
    }
#ifdef MG_NET_MDNS
    mdns_nsec(f, len, now);             /* before holding: a held query's NSEC is not held with it */
    if (mdns_hold(f, len)) {
        return;
    }
#endif
    lwip_feed(f, len);
}

static err_t linkoutput(struct netif *n, struct pbuf *p)
{
    (void)n;
    if (p->tot_len > NETL_MAX_FRAME) {
        netl_stats.tx_drop++;
        return ERR_IF;
    }
    pbuf_copy_partial(p, OF, p->tot_len, 0);
    if (p->tot_len >= 54 + 24 && OF[12] == 0x86 && OF[13] == 0xdd && OF[20] == 58 && OF[54] == 136 && !(OF[58] & 0x80)) {
        /* NA: set R (RFC 1624 incremental checksum: HC' = ~(~HC + ~m + m'), m = the flags word) */
        uint32_t w = ((uint32_t)OF[58] << 8) | OF[59], hc = ((uint32_t)OF[56] << 8) | OF[57];
        OF[58] |= 0x80;
        put16(OF + 56, (uint16_t)~fold((~hc & 0xFFFFu) + (~w & 0xFFFFu) + (w | 0x8000u)));
    }
    if (!out(p->tot_len)) {
        netl_stats.tx_drop++;
        return ERR_IF;
    }
#ifdef MG_NET_MDNS
    seen_output(OF, p->tot_len);
#endif
    return ERR_OK;
}

static err_t if_init(struct netif *n)
{
    n->name[0] = 'n'; n->name[1] = 'c';
    n->linkoutput = linkoutput;
    n->output_ip6 = ethip6_output;
    n->mtu = 1500;
    n->hwaddr_len = 6;
    memcpy(n->hwaddr, own_mac, 6);
    n->flags = NETIF_FLAG_ETHERNET | NETIF_FLAG_MLD6;
    return ERR_OK;
}

#ifdef MG_NET_MDNS
static char mdns_name[64];

static void no_txt(struct mdns_service *service, void *data)
{
    (void)data;
    mdns_resp_add_service_txtitem(service, "", 0);
}

/* "<service>.<_udp|_tcp>:<port> ..." -> one mDNS service each (malformed entries are skipped) */
static void add_services(const char *s)
{
    while (s && *s) {
        while (*s == ' ') {
            s++;
        }
        const char *e = s;
        while (*e && *e != ' ') {
            e++;
        }
        const char *colon = memchr(s, ':', (size_t)(e - s));
        const char *dot = colon ? memchr(s, '.', (size_t)(colon - s)) : NULL;
        if (dot && dot > s && colon - dot == 5 && dot[1] == '_') {
            char svc[32];
            uint32_t port = 0;
            size_t n = (size_t)(dot - s);
            for (const char *q = colon + 1; q < e && *q >= '0' && *q <= '9'; q++) {
                port = port * 10u + (uint32_t)(*q - '0');
            }
            if (n < sizeof(svc) && port && port < 65536u) {
                memcpy(svc, s, n);
                svc[n] = 0;
                enum mdns_sd_proto proto = !memcmp(dot + 1, "_tcp", 4) ? DNSSD_PROTO_TCP : DNSSD_PROTO_UDP;
                mdns_resp_add_service(&nif, mdns_name, svc, proto, (u16_t)port, no_txt, NULL);
            }
        }
        s = e;
    }
}

/* Probes and announcements in slices.
 * lwIP sends a probe (RFC 6762 8.1) and an announcement (8.3) as one packet carrying every record: the host's AAAA
 * records, one reverse-mapping PTR per address (34 labels each) and four records per service. Building it costs
 * ~4 ms on the soft core for the announcement (name compression reads every earlier name back out of the packet),
 * and all of it runs in the link layer's event queue, so LL work and OpenThread tasklets wait that long, twice
 * after boot. Here the message is split into one packet per record set, queued, and netl_poll sends one packet per
 * call, only in a call that sent nothing else, MG_NET_MDNS_GAP_US apart. The records and their contents are lwIP's;
 * only the packing changes. RFC 6762 allows records of one response in several packets (section 17 for size; a
 * cache-flush applies per name, type and class, and every rrset stays in one packet: both AAAA records together).
 *   announcement: [AAAA x addresses] [PTR <reverse of address k>] per address, [PTR _services, PTR instance, SRV,
 *                 TXT] per service (lwIP adds the AAAA records to a service packet as additional records, as it does
 *                 for any SRV answer)
 *   probe:        [question <host> ANY + AAAA in the authority section] [question <instance> ANY + SRV + TXT] per
 *                 service: each name's question travels with its own records, so tiebreaking (8.2) is unchanged
 * Every other message (answers to queries) is sent whole, as lwIP built it. The linker routes lwIP's calls here
 * (Makefile: -Wl,--wrap=mdns_send_outpacket); mdns_out.c's own calls (delayed answers) are not wrapped. */
#ifndef MG_NET_MDNS_GAP_US
#define MG_NET_MDNS_GAP_US 2000u
#endif
#define MDNS_ALL_SERV (REPLY_SERVICE_TYPE_PTR | REPLY_SERVICE_NAME_PTR | REPLY_SERVICE_SRV | REPLY_SERVICE_TXT)
#define CHUNK_Q 16u

err_t __real_mdns_send_outpacket(struct mdns_outmsg *msg, struct netif *netif);

static struct mdns_outmsg chunk_q[CHUNK_Q];
static uint8_t chunk_head, chunk_n;

static int is_announcement(const struct mdns_outmsg *m)
{
    if (m->flags != (DNS_FLAG1_RESPONSE | DNS_FLAG1_AUTHORATIVE) || !m->cache_flush || m->tx_id || m->legacy_query ||
        m->unicast_reply_requested || m->probe_query_recv || m->host_questions || m->dest_port != LWIP_IANA_PORT_MDNS) {
        return 0;
    }
    for (int i = 0; i < MDNS_MAX_SERVICES; i++) {
        if (m->serv_questions[i] || (m->serv_replies[i] && m->serv_replies[i] != MDNS_ALL_SERV)) {
            return 0;
        }
    }
    return 1;
}

static int is_probe(const struct mdns_outmsg *m)
{
    return !(m->flags & DNS_FLAG1_RESPONSE) && m->host_questions == QUESTION_PROBE_HOST_ANY && !m->tx_id &&
           !m->legacy_query && m->dest_port == LWIP_IANA_PORT_MDNS;
}

/* the message's own fields (flags, destination, cache flush) with no questions and no records */
static struct mdns_outmsg *chunk_new(const struct mdns_outmsg *m, uint32_t k)
{
    struct mdns_outmsg *c = &chunk_q[(chunk_head + chunk_n + k) % CHUNK_Q];
    memset(c, 0, sizeof(*c));
    c->tx_id = m->tx_id;
    c->flags = m->flags;
    SMEMCPY(&c->dest_addr, &m->dest_addr, sizeof(c->dest_addr));
    c->dest_port = m->dest_port;
    c->cache_flush = m->cache_flush;
    return c;
}

/* split m into chunk_q (after the queued ones); returns the number of packets, 0 if not split */
static uint32_t chunk_split(const struct mdns_outmsg *m)
{
    int probe = is_probe(m);
    if (!probe && !is_announcement(m)) {
        return 0;
    }
    uint32_t n = 0, cap = CHUNK_Q - chunk_n;
    struct mdns_outmsg *c;
    if (m->host_questions || (m->host_replies & (REPLY_HOST_A | REPLY_HOST_AAAA))) {
        if (n == cap) return 0;
        c = chunk_new(m, n++);
        c->host_questions = m->host_questions;
        c->host_replies = m->host_replies & (REPLY_HOST_A | REPLY_HOST_AAAA);
    }
    if (m->host_replies & REPLY_HOST_PTR_V4) {
        if (n == cap) return 0;
        c = chunk_new(m, n++);
        c->host_replies = REPLY_HOST_PTR_V4;
    }
    if (m->host_replies & REPLY_HOST_PTR_V6) {
        for (int k = 0; k < 8; k++) {
            if (m->host_reverse_v6_replies & (1u << k)) {
                if (n == cap) return 0;
                c = chunk_new(m, n++);
                c->host_replies = REPLY_HOST_PTR_V6;
                c->host_reverse_v6_replies = (u8_t)(1u << k);
            }
        }
    }
    for (int i = 0; i < MDNS_MAX_SERVICES; i++) {
        if (m->serv_questions[i] || m->serv_replies[i]) {
            if (n == cap) return 0;
            c = chunk_new(m, n++);
            c->serv_questions[i] = m->serv_questions[i];
            c->serv_replies[i] = m->serv_replies[i];
        }
    }
    return n;
}

err_t __wrap_mdns_send_outpacket(struct mdns_outmsg *msg, struct netif *netif)
{
    uint32_t n = chunk_split(msg);
    if (n > 1) {
        chunk_n = (uint8_t)(chunk_n + n);
        netl_stats.mdns_split++;
        slice_busy = 1;                 /* the first packet goes at the next netl_poll, not in this call */
        return ERR_OK;
    }
    if (is_probe(msg) || is_announcement(msg)) {
        netl_stats.mdns_whole += n == 0;    /* no room in the queue (one record set is sent whole as well) */
    }
    return __real_mdns_send_outpacket(msg, netif);
}

/* one queued packet, if this call is otherwise idle */
static void chunk_poll(void)
{
    if (!chunk_n || slice_busy) {
        return;
    }
    struct mdns_outmsg *c = &chunk_q[chunk_head];
    if (__real_mdns_send_outpacket(c, &nif) == ERR_OK) {
        chunk_head = (uint8_t)((chunk_head + 1u) % CHUNK_Q);
        chunk_n--;
        netl_stats.mdns_chunks++;
    } else {
        netl_stats.mdns_tx_err++;
    }
    /* a packet the transmitter could not take is tried again at the next call (lwIP counts nothing for it) */
}

/* Two gaps in lwIP 2.2.1's responder, found by putting this code in front of Avahi, systemd-resolved and
 * python-zeroconf (each one is a deviation from RFC 6762 that a real querier notices):
 *
 * Held queries. RFC 6762 section 6 limits how often each RECORD is multicast (once a second). lwIP keeps one timer
 * per interface instead: for a second after any multicast answer it drops every question it would answer by
 * multicast ("we just multicasted, ignore question" in mdns.c), whatever records the question is about, and never
 * answers it later. A querier that asks two things in quick succession (avahi-browse -a: the service types, then
 * each type; systemd-resolved: SRV, then the address) gets the second answer only from its own retransmission a
 * second later, or not at all (avahi-browse -t stops at "all for now"). Here the second is kept per record: every
 * multicast mDNS packet lwIP sends is read back (linkoutput) into a table of owner name + type + time. A query
 * (multicast, from port 5353, no QU question, not a probe) none of whose questions was answered by multicast in the
 * last second goes to lwIP at once with lwIP's interface timer cancelled; one that was is held and given to lwIP
 * when its records' second has passed. lwIP then answers as usual (20-120 ms delay for shared records, known-answer
 * suppression with the query's own known answers) and restarts its timer when it sends.
 *
 * Negative answers. lwIP sends no NSEC (its TODO). RFC 6762 section 6.1: a responder MUST assert the nonexistence
 * of a type its unique name lacks. This build has no IPv4 (lwipopts.h), so an A question for <host>.local gets the
 * restricted-form NSEC naming AAAA as the only type: queriers (getaddrinfo through nss-mdns / resolved asking A and
 * AAAA) stop waiting for an A record that will never come. Multicast queries get it by multicast (TTL 120, cache
 * flush, at most once a second, a later one deferred to the second's end); legacy unicast queries (source port not
 * 5353, section 6.7) by unicast, with the query's ID and question, TTL 10, no cache flush. */
#ifndef MG_NET_MDNS_HOLD
#define MG_NET_MDNS_HOLD 2u                 /* queries held at once */
#endif
#define MDNS_HOLD_BYTES 600u                /* a held frame's room (queries are short; a longer one is not held) */
#define DNS_QR 0x80u

struct dnsq {                               /* one parsed query: what the hooks need */
    uint16_t id, sport, nq, nns, nsec_type;
    uint8_t mcast, qu_any, nsec_q, nsec_qu, recent;
    uint8_t name[64];                       /* the NSEC question's name, as labels (length bytes + text + 0) */
    uint32_t name_len;
};

#define MDNS_SEEN 24u                       /* records remembered from our own multicast packets */
static struct { uint32_t name, t; uint16_t type; uint8_t used; } seen[MDNS_SEEN];
static uint8_t hold_f[MG_NET_MDNS_HOLD][MDNS_HOLD_BYTES];
static uint16_t hold_len[MG_NET_MDNS_HOLD];
static uint32_t nsec_last;
static uint8_t nsec_sent, nsec_pending;

/* a DNS name at m[o] (length n), decoded into labels (out may be NULL); returns the offset after it in the message,
 * 0 if malformed. Pointers are followed (at most 16) */
static uint32_t dns_name(const uint8_t *m, uint32_t n, uint32_t o, uint8_t *out, uint32_t cap, uint32_t *olen)
{
    uint32_t end = 0, w = 0, jumps = 0;
    for (;;) {
        if (o >= n) {
            return 0;
        }
        uint8_t l = m[o];
        if ((l & 0xC0u) == 0xC0u) {
            if (o + 1 >= n || ++jumps > 16) {
                return 0;
            }
            if (!end) {
                end = o + 2;
            }
            o = ((uint32_t)(l & 0x3Fu) << 8) | m[o + 1];
            continue;
        }
        if (l & 0xC0u || o + 1 + l > n) {
            return 0;
        }
        if (out) {
            if (w + 1 + l > cap) {
                return 0;
            }
            memcpy(out + w, m + o, 1u + l);
        }
        w += 1u + l;
        o += 1u + l;
        if (!l) {
            break;
        }
    }
    if (olen) {
        *olen = w;
    }
    return end ? end : o;
}

static int lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }

/* labels == "<host>" "local" (DNS names compare case-insensitively) */
static int is_host_name(const uint8_t *lab, uint32_t n, const char *host)
{
    uint32_t hl = (uint32_t)strlen(host);
    if (n != hl + 8u || lab[0] != hl || lab[hl + 1] != 5 || lab[hl + 7] != 0) {
        return 0;
    }
    for (uint32_t i = 0; i < hl; i++) {
        if (lower(lab[1 + i]) != lower((uint8_t)host[i])) {
            return 0;
        }
    }
    for (uint32_t i = 0; i < 5; i++) {
        if (lower(lab[hl + 2 + i]) != "local"[i]) {
            return 0;
        }
    }
    return 1;
}

/* FNV-1a over a name's labels, case folded */
static uint32_t name_hash(const uint8_t *lab, uint32_t n)
{
    uint32_t h = 2166136261u;
    for (uint32_t i = 0; i < n; i++) {
        h = (h ^ (uint32_t)lower(lab[i])) * 16777619u;
    }
    return h;
}

/* our own outgoing frame: if it is a multicast mDNS response, note every record's owner and type with the time */
static void seen_output(const uint8_t *f, uint32_t len)
{
    if (len < 62 + 12 || f[12] != 0x86 || f[13] != 0xdd || f[20] != 17 || f[38] != 0xff || f[54] != 0x14 ||
        f[55] != 0xe9) {
        return;
    }
    const uint8_t *m = f + 62;
    uint32_t n = len - 62, o = 12;
    if (!(m[2] & DNS_QR)) {
        return;
    }
    uint32_t nq = (m[4] << 8) | m[5], nr = ((m[6] << 8) | m[7]) + ((m[8] << 8) | m[9]) + ((m[10] << 8) | m[11]);
    for (uint32_t i = 0; i < nq; i++) {
        o = dns_name(m, n, o, NULL, 0, NULL);
        if (!o || (o += 4) > n) {
            return;
        }
    }
    for (uint32_t i = 0; i < nr; i++) {
        uint8_t lab[256];
        uint32_t ll = 0, e = dns_name(m, n, o, lab, sizeof(lab), &ll);
        if (!e || e + 10 > n) {
            return;
        }
        uint32_t h = name_hash(lab, ll), k, old = 0;
        uint16_t type = (uint16_t)((m[e] << 8) | m[e + 1]);
        for (k = 0; k < MDNS_SEEN && !(seen[k].used && seen[k].name == h && seen[k].type == type); k++) {
            if (!seen[k].used || (seen[old].used && (int32_t)(seen[k].t - seen[old].t) < 0)) {
                old = k;        /* a free entry, else the oldest */
            }
        }
        if (k == MDNS_SEEN) {
            k = old;
        }
        seen[k].name = h; seen[k].type = type; seen[k].t = clk_us; seen[k].used = 1;
        o = e + 10 + (((uint32_t)m[e + 8] << 8) | m[e + 9]);
    }
}

/* a question (labels, type) whose answer we multicast less than a second ago (RFC 6762 6) */
static int seen_recent(const uint8_t *lab, uint32_t n, uint16_t type)
{
    uint32_t h = name_hash(lab, n);
    for (uint32_t k = 0; k < MDNS_SEEN; k++) {
        if (seen[k].used && seen[k].name == h && (type == 255 || seen[k].type == type) &&
            (int32_t)(clk_us - seen[k].t) < 1000000) {
            return 1;
        }
    }
    return 0;
}

/* an mDNS query to us (UDP 5353, no extension headers): 1 and q filled, else 0 */
static int dns_query(const uint8_t *f, uint32_t len, struct dnsq *q, const char *host)
{
    uint32_t plen = ((uint32_t)f[18] << 8) | f[19];
    if (f[20] != 17 || plen < 8 + 12 || 54 + plen > len || f[56] != 0x14 || f[57] != 0xe9) {
        return 0;
    }
    const uint8_t *m = f + 62;
    uint32_t n = plen - 8;
    if (m[2] & DNS_QR) {
        return 0;
    }
    memset(q, 0, sizeof(*q));
    q->id = (uint16_t)((m[0] << 8) | m[1]);
    q->sport = (uint16_t)((f[54] << 8) | f[55]);
    q->nq = (uint16_t)((m[4] << 8) | m[5]);
    q->nns = (uint16_t)((m[8] << 8) | m[9]);
    q->mcast = f[38] == 0xff;
    uint32_t o = 12;
    for (uint32_t i = 0; i < q->nq; i++) {
        uint8_t lab[256];               /* any name: a reverse ip6.arpa name alone is 34 labels, 72 bytes */
        uint32_t ll = 0, e = dns_name(m, n, o, lab, sizeof(lab), &ll);
        if (!e || e + 4 > n) {
            return 0;
        }
        uint16_t type = (uint16_t)((m[e] << 8) | m[e + 1]), cls = (uint16_t)((m[e + 2] << 8) | m[e + 3]);
        int qu = (cls & 0x8000u) != 0;
        q->qu_any |= (uint8_t)qu;
        q->recent |= (uint8_t)seen_recent(lab, ll, type);
        if (host && (cls & 0x7FFFu) == 1 && type != 28 && type != 255 && ll <= sizeof(q->name) &&
            is_host_name(lab, ll, host)) {
            q->nsec_q = 1;              /* a type <host>.local does not have (it has AAAA only) */
            q->nsec_qu |= (uint8_t)qu;
            q->nsec_type = type;
            memcpy(q->name, lab, ll);
            q->name_len = ll;
        }
        o = e + 4;
    }
    return 1;
}

/* lwIP's per-interface one-second timer, cancelled (it restarts it with its next multicast answer) */
static void lwip_timer_off(void)
{
    struct mdns_host *h = netif_mdns_data(&nif);
    if (h && h->ipv6.multicast_timeout) {
        sys_untimeout(mdns_multicast_timeout_reset_ipv6, &nif);
        h->ipv6.multicast_timeout = 0;
    }
}

static int mdns_hold(const uint8_t *f, uint32_t len)
{
    struct mdns_host *h = netif_mdns_data(&nif);
    struct dnsq q;
    if (!h || !h->ipv6.multicast_timeout || !dns_query(f, len, &q, NULL) || !q.mcast || q.sport != 5353 ||
        q.qu_any || q.nns) {
        return 0;
    }
    if (!q.recent) {
        lwip_timer_off();               /* nothing it asks about went out in the last second: lwIP may answer now */
        netl_stats.mdns_early++;
        return 0;
    }
    for (uint32_t k = 0; k < MG_NET_MDNS_HOLD; k++) {
        if (!hold_len[k] && len <= MDNS_HOLD_BYTES) {
            memcpy(hold_f[k], f, len);
            hold_len[k] = (uint16_t)len;
            netl_stats.mdns_held++;
            return 1;
        }
    }
    netl_stats.mdns_hold_full++;        /* lwIP drops it, as before */
    return 0;
}

/* the held queries, once their records' second has passed (oldest first) */
static void hold_poll(void)
{
    for (uint32_t k = 0; k < MG_NET_MDNS_HOLD; k++) {
        struct dnsq q;
        if (hold_len[k] && dns_query(hold_f[k], hold_len[k], &q, NULL) && !q.recent) {
            lwip_timer_off();
            lwip_feed(hold_f[k], hold_len[k]);
            hold_len[k] = 0;
            netl_stats.mdns_replayed++;
        }
    }
}

/* the NSEC answer: to ff02::fb (legacy = 0) or to the querier's address and port with its ID and question */
static void nsec_send(const struct dnsq *q, const uint8_t *qf, int legacy)
{
    struct mdns_host *h = netif_mdns_data(&nif);
    uint8_t *f = OF, *u = OF + 54, *m = OF + 62;
    uint32_t hl = (uint32_t)strlen(h->name), o = 12, own;
    static const uint8_t mc_mdns[6] = {0x33, 0x33, 0, 0, 0, 0xfb};
    static const uint8_t mdns_grp[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb};
    memset(m, 0, 12);
    if (legacy) {
        put16(m, q->id);
        m[5] = 1;                       /* the question, as asked */
        memcpy(m + o, q->name, q->name_len);
        o += q->name_len;
        put16(m + o, q->nsec_type); put16(m + o + 2, 1);    /* the type asked (the one denied), IN */
        o += 4;
        own = 12;
        m[o++] = 0xC0; m[o++] = 12;
    } else {
        own = o;                        /* <host>.local, as this responder spells it */
        m[o++] = (uint8_t)hl;
        memcpy(m + o, h->name, hl);
        o += hl;
        memcpy(m + o, "\5local", 7);
        o += 7;
    }
    m[2] = 0x84;                        /* response, authoritative */
    m[7] = 1;
    put16(m + o, 47);                   /* NSEC */
    put16(m + o + 2, legacy ? 1u : 0x8001u);    /* IN, cache flush on multicast (a unique name's record) */
    put32(m + o + 4, legacy ? MDNS_TTL_10 : MDNS_TTL_120);
    put16(m + o + 8, 8);
    o += 10;
    m[o++] = (uint8_t)(0xC0u | (own >> 8)); m[o++] = (uint8_t)own;  /* next domain name: the record's own name */
    m[o++] = 0; m[o++] = 4;             /* window 0, 4 bytes: AAAA (28) only; never the NSEC bit (6.1) */
    m[o++] = 0; m[o++] = 0; m[o++] = 0; m[o++] = 0x08;
    uint32_t ulen = 8 + o;
    const uint8_t *dip = legacy ? qf + 22 : mdns_grp;
    memcpy(f, legacy ? qf + 6 : mc_mdns, 6);
    memcpy(f + 6, own_mac, 6);
    f[12] = 0x86; f[13] = 0xdd;
    put32(f + 14, 0x60000000u);
    put16(f + 18, ulen);
    f[20] = 17; f[21] = 255;
    memcpy(f + 22, ll_addr, 16);
    memcpy(f + 38, dip, 16);
    put16(u, 5353);
    put16(u + 2, legacy ? q->sport : 5353u);
    put16(u + 4, ulen);
    put16(u + 6, 0);
    uint32_t s = sum16(ll_addr, 16, 0);
    s = sum16(dip, 16, s);
    s += ulen + 17u;
    uint16_t c = (uint16_t)~fold(sum16(u, ulen, s));
    put16(u + 6, c ? c : 0xFFFFu);
    if (out(54 + ulen)) {
        netl_stats.mdns_nsec++;
    }
}

static void mdns_nsec(const uint8_t *f, uint32_t len, uint32_t now)
{
    struct mdns_host *h = netif_mdns_data(&nif);
    struct dnsq q;
    if (!h || (h->state != MDNS_STATE_ANNOUNCING && h->state != MDNS_STATE_COMPLETE) ||
        !dns_query(f, len, &q, h->name) || !q.nsec_q) {
        return;
    }
    if (q.sport != 5353) {
        nsec_send(&q, f, 1);            /* legacy unicast (6.7): straight back, no rate limit */
    } else if (!nsec_sent || after(now, nsec_last + 1000000u)) {
        nsec_send(&q, f, 0);
        nsec_last = now;
        nsec_sent = 1;
    } else {
        nsec_pending = 1;               /* multicast again only once the record's second has passed (6) */
    }
}

static void nsec_poll(uint32_t now)
{
    if (nsec_pending && after(now, nsec_last + 1000000u)) {
        struct dnsq q;
        memset(&q, 0, sizeof(q));
        nsec_send(&q, NULL, 0);
        nsec_last = now;
        nsec_pending = 0;
    }
}
#endif

void netl_init(const uint8_t mac[6], const uint8_t ula[8], const char *mdns_host, const char *mdns_services,
               uint32_t now)
{
    memcpy(own_mac, mac, 6);
    memset(ll_addr, 0, 16);
    ll_addr[0] = 0xfe; ll_addr[1] = 0x80;
    memcpy(ll_addr + 8, mac, 3);
    ll_addr[8] ^= 0x02;
    ll_addr[11] = 0xff;
    ll_addr[12] = 0xfe;
    memcpy(ll_addr + 13, mac + 3, 3);
    memset(ula_addr, 0, 16);
    memcpy(ula_addr, ula, 8);
    ula_addr[15] = 1;
#ifdef MG_RFCAT
    mg_udp_init(own_mac, ll_addr, ula_addr);
#endif
    rnd ^= ((uint32_t)mac[3] << 16) | ((uint32_t)mac[4] << 8) | mac[5];
    clk_us = now; clk_ms = 0; clk_frac = 0;
    mg_ra_init(&ra, now, rnd ^ now);
    slice_busy = 0;
#ifdef MG_NET_MDNS
    chunk_head = chunk_n = 0;
    memset(hold_len, 0, sizeof(hold_len));
    memset(seen, 0, sizeof(seen));
    nsec_sent = nsec_pending = 0;
#endif

    lwip_init();
    netif_add_noaddr(&nif, NULL, if_init, ethernet_input);
    /* both addresses straight to preferred (this build does no DAD: the fabric's MAC and the ULA are fixed by the
     * build): set while invalid, then preferred, so no tentative phase whose MLD reports would leave from ::
     * (RFC 3590) and the reports for the solicited-node groups leave from the link-local address */
    ip6_addr_t a;
    memcpy(&a.addr, ll_addr, 16);
    ip6_addr_assign_zone(&a, IP6_UNICAST, &nif);
    netif_ip6_addr_set(&nif, 0, &a);
    memcpy(&a.addr, ula_addr, 16);
    ip6_addr_clear_zone(&a);
    netif_ip6_addr_set(&nif, 1, &a);
    netif_ip6_addr_set_state(&nif, 0, IP6_ADDR_PREFERRED);
    netif_ip6_addr_set_state(&nif, 1, IP6_ADDR_PREFERRED);
    netif_set_default(&nif);
    netif_set_up(&nif);
    netif_set_link_up(&nif);
#ifdef MG_NET_MDNS
    if (mdns_host && *mdns_host) {
        size_t n = strlen(mdns_host);
        if (n >= sizeof(mdns_name)) {
            n = sizeof(mdns_name) - 1;
        }
        memcpy(mdns_name, mdns_host, n);
        mdns_name[n] = 0;
        mdns_resp_init();
        mdns_resp_add_netif(&nif, mdns_name);
        add_services(mdns_services);
        mdns_resp_announce(&nif);
    }
#else
    (void)mdns_host; (void)mdns_services;
#endif
}

uint32_t netl_poll(uint32_t now)
{
    clock_at(now);
    int due = mg_ra_due(&ra, now);
    if (due == MG_RA_MULTICAST) {
        mg_ra_sent(&ra, now, due, send_ra(mc_all_nodes, all_nodes));
    } else if (due == MG_RA_UNICAST) {
        mg_ra_sent(&ra, now, due, send_ra(ra.uc_mac, ra.uc_ip));
    }
    sys_check_timeouts();
#ifdef MG_NET_MDNS
    chunk_poll();
    hold_poll();
    nsec_poll(now);
#endif
    int32_t d = (int32_t)(mg_ra_deadline(&ra) - now);
    uint32_t wait = d > 0 ? (uint32_t)d : 1u;
#ifdef MG_NET_MDNS
    if (chunk_n && wait > MG_NET_MDNS_GAP_US) {
        wait = MG_NET_MDNS_GAP_US;
    }
    uint32_t held = 0;
    for (uint32_t k = 0; k < MG_NET_MDNS_HOLD; k++) {
        held |= hold_len[k];
    }
    if ((nsec_pending || held) && wait > 10000u) {
        wait = 10000u;                  /* a held query / deferred NSEC waits on lwIP's second: look every 10 ms */
    }
#endif
    slice_busy = 0;
    u32_t lw = sys_timeouts_sleeptime();
    if (lw != SYS_TIMEOUTS_SLEEPTIME_INFINITE && lw < 1000u && lw * 1000u < wait) {
        wait = lw ? lw * 1000u : 1000u;
    }
    return wait > 1000000u ? 1000000u : wait;
}
