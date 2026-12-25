/* SPDX-License-Identifier: MIT */
/* HCI transport towards the host (BLE_TRANSPORT_HS = custom) over the SoC's byte mailbox (MG_MBX_*), in H4
 * framing (one packet-type byte, then the HCI packet). Receive: the MBOX_RX interrupt feeds NimBLE's H4 state
 * machine, which allocates command / ACL buffers and hands complete packets to the LL. Transmit: events and ACL
 * data are queued and copied into the mailbox from the MBOX_TX interrupt (room available) and from each enqueue. */
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include "syscfg/syscfg.h"
#include "os/os.h"
#include "os/os_mbuf.h"
#include "os/os_mempool.h"
#include "os/os_cputime.h"
#include "controller/ble_ll.h"
#include "nimble/transport.h"
#include "nimble/transport/hci_h4.h"
#include "nimble/hci_common.h"
#include "sdrsoc/arch.h"
#include "ble/mg_txpwr.h"
#include "ble/mg_phystat.h"
#include "sdrsoc/rxcal.h"

/* The port's vendor commands, answered here before NimBLE sees it (OGF 0x3F, OCF 0x3F0; NimBLE's own vendor commands
 * use OCF 0x001..0x0FF). MG_VS_SET_PUBLIC_ADDR: 6 parameter bytes, the public BD_ADDR little-endian as in Read
 * BD_ADDR; Command Complete status 0, or 0x12 (invalid parameters) for another length or an all-zero address.
 * The address survives HCI Reset (ble_ll_reset does not touch g_dev_addr); the boot default is the syscfg
 * BLE_LL_PUBLIC_DEV_ADDR (e.g. porting/examples/sdrsoc/cfg/syscfg.yml). A host may send it after every Reset. */
#define MG_VS_SET_PUBLIC_ADDR 0xFFF0
extern int ble_ll_set_public_addr(const uint8_t *addr);
/* MG_VS_TXPWR (OCF 0x3F1): the BLE transmit power policy, read or set (nimble/drivers/sdrsoc/include/ble/mg_txpwr.h,
 * porting/examples/sdrsoc/README.md "Transmit power"). Command Complete carries MG_TXPWR_REPLY_LEN (87) return parameter bytes. */
#define MG_VS_TXPWR 0xFFF1
/* MG_VS_PHYSTAT (OCF 0x3F2): PHY counters and the T_IFS / AES-CCM timing measured on the core
 * (nimble/drivers/sdrsoc/include/ble/mg_phystat.h); no parameters = read, 0x01 = read and clear. 95 bytes back (the first 51 as in the original reply). */
#define MG_VS_PHYSTAT 0xFFF2
/* MG_VS_BUILD (OCF 0x3F3): which firmware this is, and the host-silence timer's state. No parameters. Returns
 * silence_us (u32 LE, the timer's period, 0 = off), silence_resets (u32 LE, link-layer resets it made since boot),
 * host_pkts (u32 LE, host-to-controller packets since boot), then the build id string (ASCII, no NUL). Firmware
 * without it answers Unknown HCI Command, which is itself the answer "older than the host-silence timer". */
#define MG_VS_BUILD 0xFFF3
/* MG_VS_RXCAL (OCF 0x3F4): the receive calibration block shared by the BLE RSSI and the 802.15.4 radio port
 * (porting/examples/sdrsoc/include/sdrsoc/rxcal.h, README "Receive calibration"): read, set, or back to defaults.
 * MG_RXCAL_REPLY_LEN (55) return parameter bytes: the receive part (34) and the transmit power rule's part. */
#define MG_VS_RXCAL 0xFFF4
/* 0xFFF5, the radio-away notice, needs the link layer's state and runs in the LL task: it is registered in NimBLE's
 * own vendor command table (porting/examples/sdrsoc/src/lonotice.c), not answered here. */

/* The firmware's identity: a tag (Makefile FW_TAG) plus the tree's git describe when the Makefile passes it. */
#ifndef MG_FW_TAG
#define MG_FW_TAG "sdrsoc-ll"
#endif
#ifndef MG_FW_GIT
#define MG_FW_GIT "nogit"
#endif
#define MG_FW_BUILD_ID MG_FW_TAG " " MG_FW_GIT
const char mg_fw_build_id[] = MG_FW_BUILD_ID;

/* Host-silence timer. When the host stack reaches the controller over a network link (UDP) rather than a local
 * device, a host process that dies sends no HCI Reset, and the controller would carry on advertising,
 * scanning or holding connections for nobody. So: when no host-to-controller HCI packet has arrived for
 * MG_HCI_HOST_SILENCE_US after one did (any byte counts), the link layer is reset exactly as by HCI Reset (ble_ll_reset: PHY off,
 * scheduler stopped, scanning / advertising / initiating ended, every connection dropped without an LL_TERMINATE,
 * packet queues flushed, event masks / filter accept list / resolving list / random address back to their defaults;
 * the public address and the vendor-command state are kept), the H4 receiver is re-synchronised (a half-received
 * packet is freed), and no event goes to the host (there is none). That is the idle state a new host's HCI Reset
 * starts from. Once per silence: the next reset needs a host packet first. A host that is alive keeps it fed with a periodic
 * harmless command (Read BD_ADDR every few seconds, for example). */
#ifndef MG_HCI_HOST_SILENCE_US
#define MG_HCI_HOST_SILENCE_US 30000000u
#endif
#ifndef MG_HCI_SILENCE_POLL_US
#define MG_HCI_SILENCE_POLL_US 1000000u
#endif
static volatile uint32_t host_last;      /* os_cputime of the last host byte (written in the ISR) */
static volatile uint8_t host_dirty;      /* a host packet came since the last silence reset */
static uint32_t silence_resets, host_pkts;
static struct ble_npl_callout silence_co;

#define TXQ_SIZE (MYNEWT_VAL(BLE_TRANSPORT_ACL_FROM_LL_COUNT) + MYNEWT_VAL(BLE_TRANSPORT_EVT_COUNT) + \
                  MYNEWT_VAL(BLE_TRANSPORT_EVT_DISCARDABLE_COUNT))

struct txe {
    uint8_t type, sent_type;
    uint16_t len, idx;
    struct os_mbuf *om;
    uint8_t *buf;
    STAILQ_ENTRY(txe) next;
};

static STAILQ_HEAD(, txe) txq = STAILQ_HEAD_INITIALIZER(txq);
static struct os_mempool txe_pool;
static os_membuf_t txe_mem[OS_MEMPOOL_SIZE(TXQ_SIZE, sizeof(struct txe))];
static struct hci_h4_sm h4;

int ble_transport_to_hs_evt_impl(void *buf);

/* the event buffer must hold 0xFFF1's Command Complete: event header 2, num_packets + opcode + status 4, the reply */
_Static_assert(2 + 4 + MG_TXPWR_REPLY_LEN <= MYNEWT_VAL(BLE_TRANSPORT_EVT_SIZE), "BLE_TRANSPORT_EVT_SIZE too small for 0xFFF1");

/* A vendor command of this port: consume it and answer with Command Complete; 1 if it was one. */
static int vendor_cmd(struct ble_hci_cmd *cmd)
{
    uint16_t op = cmd->opcode;      /* little-endian on both targets */
    uint8_t ret[MG_TXPWR_REPLY_LEN > MG_PHYSTAT_LEN ? MG_TXPWR_REPLY_LEN : MG_PHYSTAT_LEN + 1], nret = 0;   /* 0xFFF1 87, 0xFFF2 107 */
    _Static_assert(MG_RXCAL_REPLY_LEN <= sizeof(ret), "0xFFF4 reply longer than the reply buffer");
    if (op != MG_VS_SET_PUBLIC_ADDR && op != MG_VS_TXPWR && op != MG_VS_PHYSTAT && op != MG_VS_BUILD && op != MG_VS_RXCAL) {
        return 0;
    }
    uint8_t status = 0x12;
    if (op == MG_VS_BUILD) {
        uint32_t v[3] = {MG_HCI_HOST_SILENCE_US, silence_resets, host_pkts};
        for (int k = 0; k < 12; k++) {
            ret[nret++] = (uint8_t)(v[k / 4] >> (8 * (k % 4)));
        }
        for (const char *c = mg_fw_build_id; *c && nret < sizeof(ret); c++) {
            ret[nret++] = (uint8_t)*c;
        }
        status = cmd->length == 0 ? 0 : 0x12;
    } else if (op == MG_VS_TXPWR) {
        status = mg_txpwr_vs_cmd(cmd->data, cmd->length, ret, &nret);
    } else if (op == MG_VS_PHYSTAT) {
        status = mg_phystat_vs_cmd(cmd->data, cmd->length, ret, &nret);
    } else if (op == MG_VS_RXCAL) {
        status = mg_rxcal_vs_cmd(cmd->data, cmd->length, ret, &nret);
    } else if (cmd->length == 6) {
        int i, any = 0;
        for (i = 0; i < 6; i++) {
            any |= cmd->data[i];
        }
        if (any) {
            ble_ll_set_public_addr(cmd->data);
            status = 0;
        }
    }
    ble_transport_free(cmd);
    /* the event buffers must hold the longest reply (Command Complete: 2 header + 4 + return bytes) */
    _Static_assert(2 + 4 + MG_PHYSTAT_LEN <= MYNEWT_VAL(BLE_TRANSPORT_EVT_SIZE), "BLE_TRANSPORT_EVT_SIZE < 0xFFF2 reply");
    struct ble_hci_ev *ev = ble_transport_alloc_evt(0);
    if (ev) {
        struct ble_hci_ev_command_complete *cc = (void *)ev->data;
        ev->opcode = BLE_HCI_EVCODE_COMMAND_COMPLETE;
        ev->length = sizeof(*cc) + nret;
        cc->num_packets = 1;
        cc->opcode = op;
        cc->status = status;
        for (uint8_t k = 0; k < nret; k++) {
            cc->return_params[k] = ret[k];
        }
        ble_transport_to_hs_evt_impl(ev);
    }
    return 1;
}

static int frame_cb(uint8_t type, void *data)
{
    host_pkts++;
    switch (type) {
    case HCI_H4_CMD:
        if (vendor_cmd(data)) {
            return 0;
        }
        return ble_transport_to_ll_cmd(data);
    case HCI_H4_ACL: return ble_transport_to_ll_acl(data);
    default: return -1;
    }
}

/* Copy as much of the queue as fits; called with interrupts off. */
static void pump(void)
{
    struct txe *t;
    while ((t = STAILQ_FIRST(&txq)) && mg_rd(MG_MBX_TX_SPACE)) {
        uint8_t ch;
        if (!t->sent_type) {
            t->sent_type = 1;
            mg_wr(MG_MBX_TX, t->type);
            continue;
        }
        if (t->type == HCI_H4_EVT) {
            ch = t->buf[t->idx++];
        } else {
            os_mbuf_copydata(t->om, t->idx++, 1, &ch);
        }
        mg_wr(MG_MBX_TX, ch);
        if (t->idx == t->len) {
            mg_wr(MG_X_MBX_TX_EOP, 0);     /* close the packet: the host's decoder frames on the kind-2 word */
            STAILQ_REMOVE_HEAD(&txq, next);
            if (t->type == HCI_H4_EVT) {
                ble_transport_free(t->buf);
            } else {
                os_mbuf_free_chain(t->om);
            }
            os_memblock_put(&txe_pool, t);
        }
    }
    uint32_t en = mg_rd(MG_IRQ_EN);
    mg_wr(MG_IRQ_EN, STAILQ_EMPTY(&txq) ? en & ~MG_IRQ_MBOX_TX : en | MG_IRQ_MBOX_TX);
}

static int enqueue(uint8_t type, uint8_t *buf, struct os_mbuf *om, uint16_t len)
{
    struct txe *t = os_memblock_get(&txe_pool);
    if (!t) {
        return -ENOMEM;
    }
    t->type = type;
    t->sent_type = 0;
    t->idx = 0;
    t->len = len;
    t->buf = buf;
    t->om = om;
    uint32_t s = mg_irq_save();
    STAILQ_INSERT_TAIL(&txq, t, next);
    pump();
    mg_irq_restore(s);
    return 0;
}

int ble_transport_to_hs_evt_impl(void *buf)
{
    int rc = enqueue(HCI_H4_EVT, buf, NULL, 2 + ((uint8_t *)buf)[1]);
    if (rc) {
        ble_transport_free(buf);
    }
    return rc;
}

int ble_transport_to_hs_acl_impl(struct os_mbuf *om)
{
    int rc = enqueue(HCI_H4_ACL, NULL, om, OS_MBUF_PKTLEN(om));
    if (rc) {
        os_mbuf_free_chain(om);
    }
    return rc;
}

int ble_transport_to_hs_iso_impl(struct os_mbuf *om)
{
    os_mbuf_free_chain(om);
    return -ENOTSUP;
}

void hci_mbox_isr(void)
{
    uint32_t r;
    uint8_t b;
    while ((r = mg_rd(MG_MBX_RX)) & (1u << 8)) {
        b = (uint8_t)r;
        host_last = os_cputime_get32();  /* any host byte re-arms the silence timer (a half packet too) */
        host_dirty = 1;
        hci_h4_sm_rx(&h4, &b, 1);
    }
    pump();
}

/* The H4 receiver back to "waiting for a packet type", freeing a buffer a half-received packet holds (a dead host
 * may stop mid-packet on the byte-stream transport; NimBLE has ONE command buffer, so a leaked one would refuse every
 * later command). Interrupts off: the mailbox ISR is the receiver's only other user. */
static void h4_resync(void)
{
    uint32_t s = mg_irq_save();
    if (h4.state != 0) {                 /* hci_h4.c: 0 = HCI_H4_SM_W4_PKT_TYPE; a buffer exists only in W4_PAYLOAD */
        if (h4.pkt_type == HCI_H4_CMD && h4.buf) {
            ble_transport_free(h4.buf);
        } else if (h4.pkt_type == HCI_H4_ACL && h4.om) {
            os_mbuf_free_chain(h4.om);
        }
        hci_h4_sm_init(&h4, &hci_h4_allocs_from_hs, frame_cb);
    }
    mg_irq_restore(s);
}

/* LL task context (a callout on the LL event queue): ble_ll_reset may only run there. */
static void silence_poll(struct ble_npl_event *ev)
{
    (void)ev;
    if (host_dirty && (uint32_t)(os_cputime_get32() - host_last) >= MG_HCI_HOST_SILENCE_US) {
        host_dirty = 0;
        silence_resets++;
        h4_resync();
        ble_ll_reset();
    }
    ble_npl_callout_reset(&silence_co, MG_HCI_SILENCE_POLL_US);
}

void ble_transport_hs_init(void)
{
    int rc = os_mempool_init(&txe_pool, TXQ_SIZE, sizeof(struct txe), txe_mem, "hci_mbox_txq");
    assert(rc == 0);
    (void)rc;
    hci_h4_sm_init(&h4, &hci_h4_allocs_from_hs, frame_cb);
    mg_wr(MG_IRQ_EN, mg_rd(MG_IRQ_EN) | MG_IRQ_MBOX_RX);
    if (MG_HCI_HOST_SILENCE_US) {
        ble_npl_callout_init(&silence_co, &g_ble_ll_data.ll_evq, silence_poll, NULL);
        ble_npl_callout_reset(&silence_co, MG_HCI_SILENCE_POLL_US);
    }
}
