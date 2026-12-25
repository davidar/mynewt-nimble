/* SPDX-License-Identifier: MIT */
/* UDP for the RfCat endpoint on the frame path (include/sdrsoc/rfcat.h): datagrams to our link-local or ULA address
 * on RFC_PORT_MSG / RFC_PORT_PDU go to src/rfcat_ep.c; replies leave from the address and port the peer used.
 * Used by src/mg_net.c and src/net_lwip.c alike (both see every frame the fabric passes to the core); the fabric's
 * SocFrames passes these two ports only on an image built with its rfcat option. RFC 8200 8.1 checksum, RFC 768. */
#include <stdint.h>
#include <string.h>
#include "sdrsoc/rfcat.h"

#define MAX_UDP 600u            /* an RfCat message is at most 4 + 516 bytes */

static uint8_t own_mac[6], ll_addr[16], ula_addr[16];
static uint32_t txw[(54 + 8 + MAX_UDP + 2 + 3) / 4];
#define TXF (((uint8_t *)txw) + 2)
uint32_t mg_udp_rx, mg_udp_rx_bad, mg_udp_tx, mg_udp_tx_busy;

void mg_udp_init(const uint8_t mac[6], const uint8_t ll[16], const uint8_t ula[16])
{
    memcpy(own_mac, mac, 6);
    memcpy(ll_addr, ll, 16);
    memcpy(ula_addr, ula, 16);
    rfcat_init();
}

static uint32_t sum16(const uint8_t *p, uint32_t n, uint32_t s)
{
    for (uint32_t i = 0; i + 1 < n; i += 2) s += ((uint32_t)p[i] << 8) | p[i + 1];
    if (n & 1) s += (uint32_t)p[n - 1] << 8;
    return s;
}
static uint16_t fold(uint32_t s)
{
    while (s >> 16) s = (s & 0xFFFFu) + (s >> 16);
    return (uint16_t)s;
}
static uint16_t udp_sum(const uint8_t *src, const uint8_t *dst, const uint8_t *u, uint32_t len)
{
    uint32_t s = sum16(src, 16, 0);
    s = sum16(dst, 16, s);
    s += len + 17u;
    return fold(sum16(u, len, s));
}

int mg_udp_input(const uint8_t *f, uint32_t len)
{
    if (len < 54 + 8 || f[12] != 0x86 || f[13] != 0xdd || (f[14] >> 4) != 6 || f[20] != 17) return 0;
    const uint8_t *u = f + 54;
    uint16_t dport = (uint16_t)(u[2] << 8 | u[3]);
    if (dport != RFC_PORT_MSG && dport != RFC_PORT_PDU) return 0;
    const uint8_t *dst = f + 38;
    if (memcmp(dst, ll_addr, 16) && memcmp(dst, ula_addr, 16)) return 0;
    uint32_t plen = (uint32_t)f[18] << 8 | f[19], ulen = (uint32_t)u[4] << 8 | u[5];
    if (54 + plen > len || ulen < 8 || ulen > plen || (u[6] == 0 && u[7] == 0) ||
        udp_sum(f + 22, dst, u, ulen) != 0xFFFFu) {
        mg_udp_rx_bad++;
        return 1;               /* ours, but damaged: dropped */
    }
    mg_udp_rx++;
    struct mg_udp_peer peer;
    memcpy(peer.mac, f + 6, 6);
    memcpy(peer.ip, f + 22, 16);
    peer.port = (uint16_t)(u[0] << 8 | u[1]);
    memcpy(peer.local_ip, dst, 16);
    peer.local_port = dport;
    rfcat_udp_input(&peer, u + 8, ulen - 8);
    return 1;
}

int mg_udp_send(const struct mg_udp_peer *peer, const uint8_t *p, uint32_t n)
{
    if (n > MAX_UDP) n = MAX_UDP;
    uint8_t *f = TXF, *u = f + 54;
    uint32_t ulen = 8 + n;
    memcpy(f, peer->mac, 6);
    memcpy(f + 6, own_mac, 6);
    f[12] = 0x86; f[13] = 0xdd;
    f[14] = 0x60; f[15] = 0; f[16] = 0; f[17] = 0;
    f[18] = (uint8_t)(ulen >> 8); f[19] = (uint8_t)ulen;
    f[20] = 17; f[21] = 64;
    memcpy(f + 22, peer->local_ip, 16);
    memcpy(f + 38, peer->ip, 16);
    u[0] = (uint8_t)(peer->local_port >> 8); u[1] = (uint8_t)peer->local_port;
    u[2] = (uint8_t)(peer->port >> 8); u[3] = (uint8_t)peer->port;
    u[4] = (uint8_t)(ulen >> 8); u[5] = (uint8_t)ulen;
    u[6] = u[7] = 0;
    memcpy(u + 8, p, n);
    uint16_t c = (uint16_t)~udp_sum(peer->local_ip, peer->ip, u, ulen);
    if (c == 0) c = 0xFFFF;
    u[6] = (uint8_t)(c >> 8); u[7] = (uint8_t)c;
    ((uint8_t *)txw)[0] = ((uint8_t *)txw)[1] = 0;
    uint32_t len = 54 + ulen;
    for (uint32_t k = len + 2; k < ((len + 2 + 3) & ~3u); k++) ((uint8_t *)txw)[k] = 0;
    if (!mg_net_frame_out(txw, len)) {
        mg_udp_tx_busy++;
        return 0;
    }
    mg_udp_tx++;
    return 1;
}
