/* SPDX-License-Identifier: MIT */
/* Native model of the SoC's SocFrames page (MG_X_NET_*) for the RfCat endpoint's host tests: UDP datagrams to
 * localhost ports become IPv6/UDP frames to the board, the board's UDP frames go back to their senders as datagrams.
 *   MG_NET_UDP=<base>  bind 127.0.0.1 and ::1 ports base (-> the board's RFC_PORT_MSG) and base + 1 (-> RFC_PORT_PDU)
 * A datagram from host address A port p becomes a frame from fe80::1 port p to the board's ULA (fd..::1); the board's
 * reply to port p goes back to A:p from the socket it came in on. Everything else the board sends (RAs) is dropped. */
#ifdef MG_RFCAT
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "sdrsoc/regs.h"
#include "sdrsoc/rfcat.h"
#include "net_model.h"

#ifndef MG_NET_MAC
#define MG_NET_MAC 0x02, 0x00, 0x00, 0x00, 0x00, 0x01
#endif
#ifndef MG_NET_ULA_PREFIX
#define MG_NET_ULA_PREFIX 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
#endif
static const uint8_t board_mac[6] = {MG_NET_MAC};
static const uint8_t board_ula[16] = {MG_NET_ULA_PREFIX, 0, 0, 0, 0, 0, 0, 0, 1};
static const uint8_t host_mac[6] = {0x02, 0x48, 0x4f, 0x53, 0x54, 0x01};
static const uint8_t host_ll[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};

static int on;
static int fds[4];                   /* v4 msg, v4 pdu, v6 msg, v6 pdu */
static struct { uint16_t port; int fd; struct sockaddr_storage sa; socklen_t len; } peers[64];
static unsigned npeers;

#define RXQ 32
static uint8_t rxf[RXQ][700];
static uint16_t rxl[RXQ];
static unsigned rxh, rxt;
static uint32_t rxw_pos;             /* word index into the ready frame */
static uint32_t txw[400];
static unsigned txn;
static uint32_t n_rel, n_com, n_rej;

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

int n_init(void)
{
    const char *e = getenv("MG_NET_UDP");
    if (!e) return 0;
    int base = atoi(e);
    for (int k = 0; k < 4; k++) {
        int v6 = k >= 2;
        int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        int r;
        if (v6) {
            struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons((uint16_t)(base + (k & 1))),
                                     .sin6_addr = IN6ADDR_LOOPBACK_INIT};
            setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
            r = bind(fd, (struct sockaddr *)&a, sizeof a);
        } else {
            struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)(base + (k & 1))),
                                    .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
            r = bind(fd, (struct sockaddr *)&a, sizeof a);
        }
        if (r < 0) {
            fprintf(stderr, "net model: bind %d: %s\n", base + (k & 1), strerror(errno));
            exit(2);
        }
        fds[k] = fd;
    }
    on = 1;
    fprintf(stderr, "net model: UDP %d -> board %u, %d -> board %u\n", base, RFC_PORT_MSG, base + 1, RFC_PORT_PDU);
    return 1;
}

int n_owns(uint32_t off) { return on && off >= 0x8000 && off < 0x8100; }

static void frame_in(int k, const uint8_t *p, uint32_t n, uint16_t sport)
{
    if (rxt - rxh >= RXQ || n > 600) return;
    uint8_t *f = rxf[rxt % RXQ];
    uint32_t ulen = 8 + n;
    uint16_t dport = (k & 1) ? RFC_PORT_PDU : RFC_PORT_MSG;
    memcpy(f, board_mac, 6);
    memcpy(f + 6, host_mac, 6);
    f[12] = 0x86; f[13] = 0xdd;
    f[14] = 0x60; f[15] = f[16] = f[17] = 0;
    f[18] = (uint8_t)(ulen >> 8); f[19] = (uint8_t)ulen;
    f[20] = 17; f[21] = 64;
    memcpy(f + 22, host_ll, 16);
    memcpy(f + 38, board_ula, 16);
    uint8_t *u = f + 54;
    u[0] = (uint8_t)(sport >> 8); u[1] = (uint8_t)sport;
    u[2] = (uint8_t)(dport >> 8); u[3] = (uint8_t)dport;
    u[4] = (uint8_t)(ulen >> 8); u[5] = (uint8_t)ulen;
    u[6] = u[7] = 0;
    memcpy(u + 8, p, n);
    uint32_t s = sum16(host_ll, 16, 0);
    s = sum16(board_ula, 16, s);
    s += ulen + 17u;
    uint16_t c = (uint16_t)~fold(sum16(u, ulen, s));
    if (!c) c = 0xFFFF;
    u[6] = (uint8_t)(c >> 8); u[7] = (uint8_t)c;
    rxl[rxt % RXQ] = (uint16_t)(54 + ulen);
    rxt++;
}

static void remember(uint16_t port, int fd, struct sockaddr_storage *sa, socklen_t len)
{
    for (unsigned k = 0; k < npeers; k++) {
        if (peers[k].port == port) {
            peers[k].fd = fd; peers[k].sa = *sa; peers[k].len = len;
            return;
        }
    }
    unsigned k = npeers < 64 ? npeers++ : port % 64;
    peers[k].port = port; peers[k].fd = fd; peers[k].sa = *sa; peers[k].len = len;
}

int n_pollfds(struct pollfd *p, int max)
{
    int n = 0;
    for (int k = 0; on && k < 4 && n < max; k++) p[n++] = (struct pollfd){fds[k], POLLIN, 0};
    return n;
}

void n_pollin(void)
{
    for (int k = 0; on && k < 4; k++) {
        for (;;) {
            uint8_t b[700];
            struct sockaddr_storage sa;
            socklen_t len = sizeof sa;
            ssize_t r = recvfrom(fds[k], b, sizeof b, 0, (struct sockaddr *)&sa, &len);
            if (r < 0) break;
            uint16_t port = sa.ss_family == AF_INET6 ? ntohs(((struct sockaddr_in6 *)&sa)->sin6_port)
                                                     : ntohs(((struct sockaddr_in *)&sa)->sin_port);
            remember(port, fds[k], &sa, len);
            frame_in(k, b, (uint32_t)r, port);
        }
    }
}

uint32_t n_pending(void)
{
    if (!on) return 0;
    n_pollin();
    return rxh != rxt ? MG_X_IRQ_NET_RX : 0;
}

static void frame_out(const uint8_t *f, uint32_t len)
{
    if (len < 62 || f[12] != 0x86 || f[13] != 0xdd || f[20] != 17) return;
    const uint8_t *u = f + 54;
    uint16_t dport = (uint16_t)(u[2] << 8 | u[3]);
    uint32_t ulen = (uint32_t)u[4] << 8 | u[5];
    if (ulen < 8 || 54 + ulen > len) return;
    uint32_t s = sum16(f + 22, 16, 0);
    s = sum16(f + 38, 16, s);
    s += ulen + 17u;
    if (fold(sum16(u, ulen, s)) != 0xFFFF) {
        fprintf(stderr, "net model: board sent a bad UDP checksum\n");
        return;
    }
    for (unsigned k = 0; k < npeers; k++) {
        if (peers[k].port == dport) {
            sendto(peers[k].fd, u + 8, ulen - 8, 0, (struct sockaddr *)&peers[k].sa, peers[k].len);
            return;
        }
    }
}

uint32_t n_rd(uint32_t off)
{
    switch (off) {
    case MG_X_NET_ID: return MG_X_NET_ID_VALUE;
    case MG_X_NET_RX_STAT: n_pollin(); return rxh != rxt ? (1u << 31) | rxl[rxh % RXQ] : 0;
    case MG_X_NET_RX_DATA: {
        if (rxh == rxt) return 0;
        /* word k carries frame bytes 4k-2 .. 4k+1 (2 zero bytes first), little-endian in the word */
        uint32_t v = 0;
        for (int j = 0; j < 4; j++) {
            int32_t i = (int32_t)(rxw_pos * 4 + (uint32_t)j) - 2;
            uint8_t b = (i >= 0 && i < rxl[rxh % RXQ]) ? rxf[rxh % RXQ][i] : 0;
            v |= (uint32_t)b << (8 * j);
        }
        rxw_pos++;
        return v;
    }
    case MG_X_NET_TX_SPACE: return (1u << 31) | (uint32_t)(sizeof txw / 4 - txn);
    case MG_X_NET_COUNT: return (n_rel & 0xFFFF) | (n_com & 0xFFFF) << 16;
    case MG_X_NET_TX_REJ: return n_rej;
    default: return 0;
    }
}

void n_wr(uint32_t off, uint32_t v)
{
    switch (off) {
    case MG_X_NET_RX_DONE:
        if (rxh != rxt) { rxh++; n_rel++; }
        rxw_pos = 0;
        break;
    case MG_X_NET_TX_DATA:
        if (txn < sizeof txw / 4) txw[txn++] = v;
        break;
    case MG_X_NET_TX_COMMIT: {
        uint32_t len = v & 0xFFFF;
        if ((len + 2 + 3) / 4 != txn) {
            n_rej++;
        } else {
            n_com++;
            frame_out((const uint8_t *)txw + 2, len);
        }
        txn = 0;
        break;
    }
    default: break;
    }
}
#endif
