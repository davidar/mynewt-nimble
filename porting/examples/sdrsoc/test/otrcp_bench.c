/* SPDX-License-Identifier: MIT */
/* ISS bench (tools/rv32sim.py, RV32IM) for OpenThread's RCP on the soft core: the real platform layer (otrcp/src)
 * and OpenThread libraries, with NimBLE's NPL and hal_timer, the LL's event queue stubbed. test/otrcp_bench.py
 * models IO page 9 and calls these entry points: the interrupt handler (what a BLE interrupt would wait behind)
 * and the joint loop's OpenThread event (thread context, interrupts enabled: what it masks is measured). */
#include <stdint.h>
#include "os/os.h"
#include "nimble/nimble_npl.h"
#include "sdrsoc/arch.h"
#include "otrcp.h"
#include "sdrsoc/rxcal.h"

static struct ble_npl_eventq q;
void ble_ll_event_add(struct ble_npl_event *ev) { ble_npl_eventq_put(&q, ev); }

uint8_t gBuf[1024];
int bench_init(void)
{
    ble_npl_eventq_init(&q);
    return otrcp_init();
}
int bench_isr(uint32_t pend) { otrcp_isr(pend & OTRCP_IRQ_MASK); return 0; }
int bench_timer_isr(void) { mg_timer_isr(); return 0; }
/* one queued OpenThread event (the joint loop runs one event, then the LL's next) */
int bench_run_one(void)
{
    struct ble_npl_event *ev = ble_npl_eventq_get(&q, 0);
    if (!ev) return 0;
    ble_npl_event_run(ev);
    return 1;
}
/* vendor command 0xFFF4 as the HCI transport hands it over: parameters at gBuf[0..n), reply at gBuf[512..);
 * returns status | reply length << 8 */
int bench_rxcal(int n)
{
    uint8_t len = 0, st = mg_rxcal_vs_cmd(gBuf, (uint8_t)n, &gBuf[512], &len);
    return st | len << 8;
}
void mg_ext_isr(void) {}
/* referenced from main so --gc-sections keeps the entry points the ISS calls by name */
void *volatile bench_keep[] = {bench_init, bench_isr, bench_timer_isr, bench_run_one, bench_rxcal, gBuf};
int main(void) { return bench_keep[0] != 0; }
