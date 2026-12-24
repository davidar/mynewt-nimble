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
#include "nimble/transport.h"
#include "nimble/transport/hci_h4.h"
#include "nimble/hci_common.h"
#include "sdrsoc/arch.h"
#include "ble/mg_txpwr.h"
#include "ble/mg_phystat.h"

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
    uint8_t ret[MG_TXPWR_REPLY_LEN > MG_PHYSTAT_LEN ? MG_TXPWR_REPLY_LEN : MG_PHYSTAT_LEN + 1], nret = 0;   /* 0xFFF1 87, 0xFFF2 95 */
    if (op != MG_VS_SET_PUBLIC_ADDR && op != MG_VS_TXPWR && op != MG_VS_PHYSTAT) {
        return 0;
    }
    uint8_t status = 0x12;
    if (op == MG_VS_TXPWR) {
        status = mg_txpwr_vs_cmd(cmd->data, cmd->length, ret, &nret);
    } else if (op == MG_VS_PHYSTAT) {
        status = mg_phystat_vs_cmd(cmd->data, cmd->length, ret, &nret);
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
        hci_h4_sm_rx(&h4, &b, 1);
    }
    pump();
}

void ble_transport_hs_init(void)
{
    int rc = os_mempool_init(&txe_pool, TXQ_SIZE, sizeof(struct txe), txe_mem, "hci_mbox_txq");
    assert(rc == 0);
    (void)rc;
    hci_h4_sm_init(&h4, &hci_h4_allocs_from_hs, frame_cb);
    mg_wr(MG_IRQ_EN, mg_rd(MG_IRQ_EN) | MG_IRQ_MBOX_RX);
}
