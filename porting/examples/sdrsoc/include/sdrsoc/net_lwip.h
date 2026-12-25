/* SPDX-License-Identifier: MIT */
/* The soft core's IPv6 presence on lwIP (src/net_lwip.c), independent of the SoC: frames in, frames out, a clock.
 * src/mg_lwip.c ties it to the SocFrames page; test/lwip_host.c to stdin/stdout for the host tests. */
#ifndef SDRSOC_NET_LWIP_H
#define SDRSOC_NET_LWIP_H
#include <stdint.h>

#define NETL_MAX_FRAME 1514u
#define NETL_MAX_WORDS ((NETL_MAX_FRAME + 2u + 3u) / 4u)

struct netl_stats {
    uint32_t rx_frames, rx_lwip, rx_fabric, rx_ignored, rx_bad, rs_seen, ra_sent, tx_frames, tx_busy, tx_drop;
    /* MG_NET_MDNS: probes and announcements split into one packet per record set (mdns_split), the packets sent one
     * per netl_poll call (mdns_chunks), and messages sent whole because the chunk queue had no room (mdns_whole);
     * mdns_tx_err: a probe / announcement packet lwIP could not build or send (ERR_MEM: heap too small), retried;
     * queries lwIP would have dropped inside its one-second multicast limit: passed at once because none of their
     * records went out in the last second (mdns_early), else held (mdns_held) and handed to lwIP once the records'
     * second passed (mdns_replayed), or dropped because every hold slot was taken (mdns_hold_full); NSEC answers sent
     * for a type <host>.local lacks (mdns_nsec). net_lwip.c, "Two gaps in lwIP 2.2.1's responder" */
    uint32_t mdns_split, mdns_chunks, mdns_whole, mdns_tx_err, mdns_early, mdns_held, mdns_replayed, mdns_hold_full, mdns_nsec;
};
extern struct netl_stats netl_stats;

/* mac: the Ethernet address the fabric answers on; ula: the /64 prefix to advertise (the board takes ::1).
 * mdns_host / mdns_services are used only in an MG_NET_MDNS build: the host name (".local" is added) and a list of
 * services "<service>.<_udp|_tcp>:<port>" separated by spaces, e.g. "_etherbone._udp:60368" (NULL or "": none). */
void netl_init(const uint8_t mac[6], const uint8_t ula[8], const char *mdns_host, const char *mdns_services,
               uint32_t now_us);
/* one received frame (Ethernet header first); now_us: a free-running 32-bit microsecond clock */
void netl_input(const uint8_t *frame, uint32_t len, uint32_t now_us);
/* timers; returns the microseconds until the next call is needed (at most 1 s). In an MG_NET_MDNS build each call
 * also sends at most one queued mDNS probe / announcement packet, and only when nothing else left in this call or
 * since the previous one (netl_input's answers count): a probe or an announcement never holds the caller for longer
 * than one record set takes (net_lwip.c, "Probes and announcements in slices") */
uint32_t netl_poll(uint32_t now_us);

/* provided by the caller: send one frame. words: 2 zero bytes, then the frame (len bytes), zero padded to a word.
 * Returns 1 if taken, 0 if the transmitter has no room now. */
int netl_output(const uint32_t *words, uint32_t len);
#endif
