/* SPDX-License-Identifier: MIT */
/* Native model of the SoC's 802.15.4 read paths (IO page 9, otrcp_regs.h) and of the gateware MAC behind the command
 * words, for the native build with OpenThread's RCP (make native-otrcp). See ieee802154_model.c. */
#ifndef IEEE802154_MODEL_H
#define IEEE802154_MODEL_H
#include <poll.h>
#include <stdint.h>

#define Z_MAX_FDS 4
#define Z_SPINEL_PTY 1
#define Z_SPINEL_STDIO 2
#define Z_IRQ_ALWAYS (1u << 19)          /* the Spinel TX FIFO is always below half full in the model */

int z_init(int trace, uint64_t smp);    /* smp: 60 MS/s samples since the start (the sim's time base) */
void z_cmd(uint32_t w, uint64_t smp);   /* every MG_CMD word */
uint32_t z_pending(uint64_t smp);       /* IRQ bits 16-21; advances the model to smp */
void z_irq_ack(uint32_t v);
int z_owns(uint32_t off);
uint32_t z_rd(uint32_t off, uint64_t smp);
void z_wr(uint32_t off, uint32_t v, uint64_t smp);
int z_pollfds(struct pollfd *p, int max);
void z_pollin(struct pollfd *p, int n, uint64_t smp);
int64_t z_wait_us(uint64_t smp);        /* until the model's next own event */
#endif
