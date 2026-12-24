/* SPDX-License-Identifier: MIT */
/* src/net_lwip.c on RV32IM in the ISS (tools/rv32sim.py; test/lwip_bench.py calls these functions): cycles and stack
 * per frame. Frames go in through bench_in[], the stack's frames are counted (bench_out_n) and the last kept. */
#include <stdint.h>
#include <string.h>
#include "sdrsoc/net_lwip.h"

uint8_t bench_in[2048];
uint32_t bench_out_n, bench_out_len;
uint32_t bench_out[NETL_MAX_WORDS];
static const uint8_t mac[6] = {0x02, 0, 0, 0, 0, 0x01};
static const uint8_t ula[8] = {0xfd, 0, 0, 0, 0, 0, 0, 0};

int netl_output(const uint32_t *words, uint32_t len)
{
    memcpy(bench_out, words, (len + 2u + 3u) & ~3u);
    bench_out_len = len;
    bench_out_n++;
    return 1;
}

__attribute__((used, retain)) void bench_init(uint32_t now) { netl_init(mac, ula, "board", "_etherbone._udp:60368 _bt-hci._udp:5002", now); }
__attribute__((used, retain)) void bench_input(uint32_t len, uint32_t now) { netl_input(bench_in, len, now); }
__attribute__((used, retain)) uint32_t bench_poll(uint32_t now) { return netl_poll(now); }

/* start.S's references: the ISS calls the functions above directly */
void mg_trap(void) {}
int main(void) { bench_init(0); return 0; }
