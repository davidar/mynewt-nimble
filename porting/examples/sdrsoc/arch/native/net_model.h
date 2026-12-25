/* SPDX-License-Identifier: MIT */
/* arch/native/net_model.c: the SocFrames page over host UDP (RFCAT=1 native builds) */
#ifndef NET_MODEL_H
#define NET_MODEL_H
#include <poll.h>
#include <stdint.h>
int n_init(void);
int n_owns(uint32_t off);
uint32_t n_rd(uint32_t off);
void n_wr(uint32_t off, uint32_t v);
uint32_t n_pending(void);
int n_pollfds(struct pollfd *p, int max);
void n_pollin(void);
#define N_MAX_FDS 4
#endif
