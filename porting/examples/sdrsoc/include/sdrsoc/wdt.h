/* SPDX-License-Identifier: MIT */
/* The core's watchdog kick (src/mg_wdt.c; make WDT_FEED=1). */
#ifndef SDRSOC_WDT_H
#define SDRSOC_WDT_H
#include <stdint.h>

#ifndef MG_WDT_CORE_INDEX
#define MG_WDT_CORE_INDEX 0u              /* this core's index in X_SYS_WDT_FEED (single core: 0 = owns every class) */
#endif
#ifndef MG_WDT_OWNER_US
#define MG_WDT_OWNER_US 100000u           /* a queued RCP event older than this withholds the kick */
#endif

struct mg_wdt_stats {
    uint32_t present, kicks, withheld;
};
extern struct mg_wdt_stats mg_wdt_stats;
int mg_wdt_init(void);                    /* 1 = the register is there and kicks run */
#ifdef MG_OTRCP
int otrcp_wdt_ok(uint32_t now_us);        /* the RCP's event has not waited longer than MG_WDT_OWNER_US */
#endif
#endif
