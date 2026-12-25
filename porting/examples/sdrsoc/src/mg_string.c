/* SPDX-License-Identifier: MIT */
/* memset and memcpy by words for the LWIP=1 rv32 builds (Makefile: linked before libc, so these win).
 * The toolchain's picolibc is built for size: both are byte loops (memset 4 instructions per byte). lwIP's mDNS
 * responder clears a 260-byte struct mdns_domain for every name it builds or reads back, ~30 per announcement
 * packet, which made memset half of the packet's cost in the ISS (test/lwip_bench.py). Same results as the byte
 * loops; the unaligned head and tail stay byte by byte. Not built for the host (glibc's are fast). */
#include <stddef.h>
#include <stdint.h>

#define NO_LOOP_IDIOM __attribute__((optimize("no-tree-loop-distribute-patterns")))

NO_LOOP_IDIOM void *memset(void *d, int c, size_t n)
{
    uint8_t *p = d;
    uint8_t b = (uint8_t)c;
    while (n && ((uintptr_t)p & 3u)) {
        *p++ = b;
        n--;
    }
    uint32_t w = b * 0x01010101u;
    uint32_t *q = (uint32_t *)p;
    for (; n >= 16u; n -= 16u, q += 4) {
        q[0] = w; q[1] = w; q[2] = w; q[3] = w;
    }
    for (; n >= 4u; n -= 4u) {
        *q++ = w;
    }
    p = (uint8_t *)q;
    while (n--) {
        *p++ = b;
    }
    return d;
}

NO_LOOP_IDIOM void *memcpy(void *restrict d, const void *restrict s, size_t n)
{
    uint8_t *p = d;
    const uint8_t *r = s;
    if ((((uintptr_t)p ^ (uintptr_t)r) & 3u) == 0) {
        while (n && ((uintptr_t)p & 3u)) {
            *p++ = *r++;
            n--;
        }
        uint32_t *q = (uint32_t *)p;
        const uint32_t *t = (const uint32_t *)r;
        for (; n >= 16u; n -= 16u, q += 4, t += 4) {
            q[0] = t[0]; q[1] = t[1]; q[2] = t[2]; q[3] = t[3];
        }
        for (; n >= 4u; n -= 4u) {
            *q++ = *t++;
        }
        p = (uint8_t *)q;
        r = (const uint8_t *)t;
    }
    while (n--) {
        *p++ = *r++;
    }
    return d;
}
