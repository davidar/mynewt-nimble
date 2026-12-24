/* SPDX-License-Identifier: MIT */
/* The radio-away notice: vendor command 0xFFF5 (README "Radio-away notice").
 *
 * On an SDR the receive window can leave the BLE band for a while: the host retunes the local oscillator to visit
 * another band, and while it is away the gateware mutes the core's BLE frames. The host knows each excursion before
 * it starts and tells the controller "the radio leaves in lead_us from now for dur_us". The controller then:
 * - skips every scheduled event whose air time [start, end) overlaps the window: connection events (central and
 *   peripheral) are not started; their event counter and supervision timer advance as for an event that was not
 *   held, but nothing goes to the PHY, so the transmit power policy sees no miss (an absence is not a fade), and
 *   the skip is counted (0xFFF5 `skipped`, 0xFFF2 `lon_skip`); an event that would straddle the window start is
 *   skipped too; advertising events that overlap are dropped as if preempted;
 * - stops scanning and initiating at the window start and resumes them at its end;
 * - places no new connection's first event inside it (a CONNECT_IND whose first event would land in the window is
 *   not sent; initiating carries on);
 * - lets a connection event already under way when the notice arrives run to its planned end.
 * A newer notice replaces the one held; CANCEL ends it at once; HCI Reset clears it.
 *
 * Mechanism: NimBLE's external-state API (BLE_LL_EXT, controller/ble_ll_ext.h) with BLE_LL_EXT_SCHED_BLOCK: the
 * scheduler asks ble_ll_ext_sched_blocked() before each item starts and before a central places a new connection,
 * and the link layer sits in BLE_LL_STATE_EXTERNAL for the window, which keeps the scanner from resuming.
 *
 * Parameters, 12 bytes little-endian: [0] version 1, [1] flags (bit 0 CANCEL: over now, lead / dur ignored; bit 1
 * OPEN: no planned end, dur ignored; bits 2-7 zero), [2] seq (echoed), [3] reserved 0, [4..7] lead_us
 * (0..1,000,000), [8..11] dur_us (1..10,000,000 unless OPEN or CANCEL). Anything else: status 0x12, nothing changes,
 * no return parameters.
 * Return parameters after the status, 15 bytes: [0] version, [1] seq, [2] connections held, [3..6] clear_in_us
 * (from receipt until the controller's activity that is under way, or due and ending before the window opens, is
 * over; 0 for CANCEL), [7..10] max_safe_us (the longest window that keeps every connection inside its supervision
 * timeout with one connection interval of margin, counted from when each last received a packet; 0xFFFFFFFF with no
 * connection), [11..14] skipped (connection events skipped for notices since boot). */
#ifndef SDRSOC_LONOTICE_H
#define SDRSOC_LONOTICE_H
#include <stdint.h>

#define MG_LON_OCF 0x3F5                    /* opcode 0xFFF5: OGF 0x3F */
#define MG_LON_VERSION 1
#define MG_LON_PARAMS_LEN 12
#define MG_LON_REPLY_LEN 15                 /* return parameters after the status byte */
#define MG_LON_F_CANCEL 0x01u
#define MG_LON_F_OPEN 0x02u
#define MG_LON_LEAD_MAX_US 1000000u
#define MG_LON_DUR_MAX_US 10000000u
#define MG_LON_NO_CONN 0xFFFFFFFFu

/* ---- the rules, free of the link layer (src/lonotice_rules.c; test/lonotice_test.c) ---------------------------- */
struct mg_lon_req {
    uint8_t flags, seq;
    uint32_t lead_us, dur_us;
};

/* a connection as the rules see it; times in us on the controller's clock (wrapping u32) */
struct mg_lon_conn {
    uint32_t interval_us;                   /* connection interval */
    uint32_t supervision_us;                /* supervision timeout */
    uint32_t anchor_us;                     /* the current event's anchor if one is under way, else the next one's */
    uint32_t event_len_us;                  /* planned event length (anchor to the event's end) */
    uint32_t last_rx_us;                    /* when the last packet was received (the supervision timer's start) */
};

/* a window: [start, end), or [start, forever) when open */
struct mg_lon_win {
    uint8_t open;
    uint32_t start, end;
};

/* validation: 0 and *req filled, or 0x12 (invalid parameters) */
uint8_t mg_lon_parse(const uint8_t *p, uint8_t len, struct mg_lon_req *req);
/* does [start, end) overlap the window? */
int mg_lon_overlaps(const struct mg_lon_win *w, uint32_t start, uint32_t end);
/* clear_in_us for a notice received at now with this lead */
uint32_t mg_lon_clear_in(const struct mg_lon_conn *c, int n, uint32_t now, uint32_t lead_us);
/* max_safe_us at now (MG_LON_NO_CONN for n = 0) */
uint32_t mg_lon_max_safe(const struct mg_lon_conn *c, int n, uint32_t now);
/* the 15 return parameter bytes */
void mg_lon_reply(uint8_t *out, uint8_t seq, uint8_t n_conn, uint32_t clear_in, uint32_t max_safe, uint32_t skipped);

/* ---- the controller side (src/lonotice.c) ------------------------------------------------------------------- */
extern uint32_t g_mg_lon_skipped;           /* connection events skipped since boot */
#endif
