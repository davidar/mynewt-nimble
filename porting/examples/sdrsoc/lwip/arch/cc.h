/* SPDX-License-Identifier: MIT */
/* lwIP architecture header for the soft core (bare metal, RV32, little endian) and for the host build of the same
 * stack (test/lwip_host.c). No OS: lwipopts.h sets NO_SYS. */
#ifndef SDRSOC_LWIP_ARCH_CC_H
#define SDRSOC_LWIP_ARCH_CC_H
#include <stdint.h>
#include <stdlib.h>
#ifndef BYTE_ORDER
#define BYTE_ORDER LITTLE_ENDIAN
#endif
#ifndef LWIP_PLATFORM_DIAG
#define LWIP_PLATFORM_DIAG(x)
#endif
#ifdef MG_NATIVE
#include <stdio.h>
#define LWIP_PLATFORM_ASSERT(x) do { fprintf(stderr, "lwip assert: %s (%s:%d)\n", x, __FILE__, __LINE__); abort(); } while (0)
#else
#define LWIP_PLATFORM_ASSERT(x) for (;;)
#endif
/* a cheap generator for mDNS's probe delays and lwIP's random ports: seeded from the MAC (net_lwip.c) */
uint32_t netl_rand(void);
#define LWIP_RAND() netl_rand()
#endif
