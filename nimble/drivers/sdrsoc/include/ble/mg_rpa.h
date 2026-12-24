/* SPDX-License-Identifier: MIT */
/* LL privacy on the SDR's soft core: the resolving list in software (ble_hw.c). NimBLE asks
 * ble_hw_resolv_list_match() from its RX-end handlers for the received PDU's first address (AdvA in an advertising
 * PDU, ScanA / InitA in SCAN_REQ / CONNECT_IND), as the nRF driver's AAR peripheral would answer it. Here ble_phy.c
 * hands every received PDU to mg_rpa_rx(); the address is resolved on the first match() call for that PDU (one
 * AES-128 block per IRK on the SoC's AES block) and the answer, a hit or a miss, is cached per address, so an RPA
 * heard again (the next advertising channel, the next advertising event) costs a table lookup. */
#ifndef H_MG_RPA_
#define H_MG_RPA_
#include <stdint.h>

struct mg_rpa_stats {
    uint32_t pdus;              /* PDUs offered for resolution: RPA in the first address, list not empty */
    uint32_t resolved;          /* of those, resolved to a list entry (cache hits included) */
    uint32_t cache_hits;        /* answered from the cache */
    uint32_t aes_blocks;        /* AES blocks spent on resolution (one per IRK tried) */
};
extern struct mg_rpa_stats g_mg_rpa_stats;

/* ble_phy_resolv_list_enable / _disable: the LL turns resolution on while scanning, initiating or advertising
 * with address resolution enabled */
void mg_rpa_enable(int on);
/* a received PDU (header byte, length byte, payload); offer = CRC good on the advertising access address */
void mg_rpa_rx(const uint8_t *pdu, int offer);
/* resolve an address against the list now (no cache): the entry index or -1. For tests and the cycle count. */
int mg_rpa_resolve(const uint8_t addr[6]);

#endif
