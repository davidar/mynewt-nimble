/* SPDX-License-Identifier: MIT */
/* lwIP options for the soft core's network stack (src/net_lwip.c): IPv6 only, no OS, no TCP.
 *
 * What lwIP owns here: neighbour discovery for the ULA address (NS -> NA), ICMPv6 echo to the ULA address, MLDv1
 * reports for the groups it joins (the ULA's solicited-node group; ff02::fb with mDNS), UDP, and the mDNS / DNS-SD
 * responder (apps/mdns, with MG_NET_MDNS). What it does not: Router Advertisements (lwIP has no router-side ND; the
 * RA sender in net_lwip.c builds them byte for byte as src/mg_net.c does), RS / RA input (net_lwip.c filters them),
 * and the link-local address's NS and echo (the fabric answers those; net_lwip.c filters them so there is never a
 * second answer). */
#ifndef SDRSOC_LWIPOPTS_H
#define SDRSOC_LWIPOPTS_H

#define NO_SYS                          1
#define SYS_LIGHTWEIGHT_PROT            0       /* one context: the LL task's event queue */
#define LWIP_SOCKET                     0
#define LWIP_NETCONN                    0
#define LWIP_SINGLE_NETIF               1
#define LWIP_HAVE_LOOPIF                0
#define LWIP_NETIF_LOOPBACK             0
#ifndef MG_NATIVE
#define LWIP_NOASSERT                   1
#endif

#define LWIP_IPV4                       0
#define LWIP_ARP                        0
#define LWIP_ETHERNET                   1       /* Ethernet framing without ARP (ethip6 + ND) */
#define LWIP_ICMP                       0
#define LWIP_IGMP                       0
#define LWIP_DHCP                       0
#define LWIP_AUTOIP                     0
#define LWIP_DNS                        0
#define LWIP_RAW                        0
#define LWIP_TCP                        0
#define LWIP_UDP                        1
#define MEMP_NUM_UDP_PCB                2

#define LWIP_IPV6                       1
#define LWIP_IPV6_MLD                   1
#define LWIP_ICMP6                      1
#define LWIP_ICMP6_HL                   64      /* echo replies as src/mg_net.c sends them */
#define LWIP_IPV6_AUTOCONFIG            0       /* static addresses: link-local + the ULA ::1 */
#define LWIP_IPV6_DHCP6                 0
#define LWIP_IPV6_SEND_ROUTER_SOLICIT   0       /* we are the one advertising */
#define LWIP_IPV6_DUP_DETECT_ATTEMPTS   0       /* as today: the addresses are fixed by the build */
#define LWIP_IPV6_FRAG                  0
#define LWIP_IPV6_REASS                 0
#define LWIP_IPV6_NUM_ADDRESSES         2
#define LWIP_ND6_ALLOW_RA_UPDATES       0
#define LWIP_ND6_NUM_NEIGHBORS          4
#define LWIP_ND6_NUM_DESTINATIONS       4
#define LWIP_ND6_NUM_PREFIXES           1
#define LWIP_ND6_NUM_ROUTERS            1
#define LWIP_ND6_QUEUEING               0       /* still one packet per unresolved neighbour (nd6.c): a unicast mDNS
                                                   * answer to an unresolved querier waits for its NA (lwip_test.py) */
#define MEMP_NUM_MLD6_GROUP             4

#define MEM_ALIGNMENT                   4
/* PBUF_RAM: replies (an echo reply is as long as its request) and, with mDNS, every outgoing mDNS packet (allocated
 * at MDNS_OUTPUT_PACKET_SIZE) AND the responder's own state, which lwIP takes from this same heap: struct mdns_host
 * (~280 B) plus one struct mdns_service per service (~420 B each, a 256-byte domain name inside). With 3072 bytes
 * and the four services MDNS_MAX_SERVICES allows, the state left no room for a packet: every probe failed with
 * ERR_MEM and the responder never spoke (found when Avahi heard nothing from a four-service build) */
#ifdef MG_NET_MDNS
#define MEM_SIZE                        (3072 + 320 + MDNS_MAX_SERVICES * 448)
#else
#define MEM_SIZE                        3072
#endif
#define PBUF_POOL_SIZE                  2       /* received frames: one at a time from the frame FIFO */
#define PBUF_POOL_BUFSIZE               1520
#define LWIP_STATS                      0
#define LWIP_CHECKSUM_ON_COPY           0

#ifdef MG_NET_MDNS
#define LWIP_MDNS_RESPONDER             1
#define LWIP_MDNS_SEARCH                0
#define LWIP_NUM_NETIF_CLIENT_DATA      1
#define MDNS_MAX_SERVICES               4
#define MDNS_OUTPUT_PACKET_SIZE         1024
#define MDNS_RESP_USENETIF_EXTCALLBACK  0
#define MEMP_NUM_SYS_TIMEOUT            (LWIP_NUM_SYS_TIMEOUT_INTERNAL + 6)
#endif
#endif
