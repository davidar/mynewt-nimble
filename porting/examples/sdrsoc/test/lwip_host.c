/* SPDX-License-Identifier: MIT */
/* src/net_lwip.c on the host, for test/lwip_test.py: records on stdin, frames on stdout (all little endian).
 *   in:  u32 time_us, u32 len, len bytes (a frame; len 0 = just run the timers at time_us)
 *   out: u32 time_us, u32 len, len bytes (every frame the stack sent, stamped with the time it was sent)
 * After each input record the timers run at that time. argv: mac (12 hex), ula prefix (16 hex), [mdns host],
 * [mdns services]. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sdrsoc/net_lwip.h"

static uint32_t now;

int netl_output(const uint32_t *words, uint32_t len)
{
    uint32_t h[2] = {now, len};
    fwrite(h, 4, 2, stdout);
    fwrite((const uint8_t *)words + 2, 1, len, stdout);
    fflush(stdout);
    return 1;
}

static void hex(const char *s, uint8_t *b, int n)
{
    for (int i = 0; i < n; i++) {
        unsigned v;
        sscanf(s + 2 * i, "%2x", &v);
        b[i] = (uint8_t)v;
    }
}

int main(int argc, char **argv)
{
    uint8_t mac[6], ula[8], f[2048];
    if (argc < 3) {
        fprintf(stderr, "usage: lwip_host MAC12 ULA16 [host] [services]\n");
        return 2;
    }
    hex(argv[1], mac, 6);
    hex(argv[2], ula, 8);
    uint32_t h[2];
    if (fread(h, 4, 2, stdin) != 2) {
        return 0;
    }
    now = h[0];
    netl_init(mac, ula, argc > 3 ? argv[3] : NULL, argc > 4 ? argv[4] : NULL, now);
    for (;;) {
        if (h[1] > sizeof(f) || fread(f, 1, h[1], stdin) != h[1]) {
            return 1;
        }
        if (h[1]) {
            netl_input(f, h[1], now);
        }
        netl_poll(now);
        if (fread(h, 4, 2, stdin) != 2) {
            break;
        }
        now = h[0];
    }
    fprintf(stderr, "stats rx %u lwip %u fabric %u ignored %u bad %u rs %u ra %u tx %u mdns split %u chunks %u whole %u "
            "tx_err %u early %u held %u replayed %u hold_full %u nsec %u\n", netl_stats.rx_frames, netl_stats.rx_lwip, netl_stats.rx_fabric, netl_stats.rx_ignored,
            netl_stats.rx_bad, netl_stats.rs_seen, netl_stats.ra_sent, netl_stats.tx_frames, netl_stats.mdns_split,
            netl_stats.mdns_chunks, netl_stats.mdns_whole, netl_stats.mdns_tx_err, netl_stats.mdns_early, netl_stats.mdns_held,
            netl_stats.mdns_replayed, netl_stats.mdns_hold_full, netl_stats.mdns_nsec);
    return 0;
}
