/* SPDX-License-Identifier: MIT */
/* Unit test of the link-layer encryption in nimble/drivers/sdrsoc/src/ble_phy.c (README.md "Encryption"): the driver
 * is compiled into this file with the LL, the timer and the MMIO stubbed (the AES block is arch/native/aes_model.c, as
 * in the native build), then driven through its real entry points: ble_phy_encrypt_* as the LL calls them, ble_phy_tx
 * (encrypt + MIC before the push) and ble_phy_isr_rx_hdr / _rx_end (decrypt + MIC check before ble_ll_rx_end).
 * Checked: the pushed frame against an independent RFC 3610 CCM written here on the software AES; loopback decrypt;
 * a flipped bit, a wrong packet counter, a wrong direction or a wrong key -> BLE_MBUF_HDR_F_MIC_FAILURE (NimBLE then
 * ends the link with 0x3D unless it is a retransmission); the header mask (SN / NESN / MD not authenticated); empty
 * PDUs neither encrypted nor checked; 27- and 251-byte payloads; encryption off; the T_IFS reply on an encrypted link
 * and a late one (BLE_PHY_ERR_TX_LATE, counted) with the 0xFFF2 timing; vendor command 0xFFF2.
 * Everything runs twice: on the Aes128 page (CCM in C, ccm_hw.c) and on the AesCcm page (aes_model.c with the CCM
 * engine on: the driver must take the whole-PDU path, mg_ccm_pdu), plus on both: the Core spec v5.4 Vol 6 Part C
 * section 1 sample packets LL_DATA1 (sent) / LL_DATA2 (received) byte for byte, the HCI_LE_Encrypt sample
 * SK = e(LTK, SKD) through ble_hw_encrypt_block, and a PDU after that ECB operation (one key cache for both paths).
 * Build and run: make enc-test OUT=<dir>. */
#include <stdio.h>
#include <stdlib.h>
#include "../../../../nimble/drivers/sdrsoc/src/ble_phy.c"
#include "aes_model.h"
#include "controller/ble_hw.h"

/* ---- stubs ---- */
static uint8_t ll_state = BLE_LL_STATE_STANDBY;
struct ble_ll_conn_sm *g_ble_ll_conn_cur_sm;
static uint8_t pushed[260];                     /* the frame as pushed: header, length, payload (+ MIC) */
static unsigned npushed;
static uint8_t air[260];                        /* the frame the capture block holds */
static unsigned nair;
static uint32_t now_stamp = 1000;               /* MG_TMR_NOW */
static uint32_t eof_stamp;
static int n_at;                                /* BLE_AT words written */

uint8_t ble_ll_state_get(void) { return ll_state; }
uint32_t os_cputime_get32(void) { return 1000000; }
uint32_t mg_rd(uint32_t off)
{
    if (mg_aes_owns(off)) return mg_aes_rd(off);
    switch (off) {
    case MG_CMD_SPACE: return 1;
    case MG_X_SYS_STATUS: return MG_X_SYS_ST_BLE_TXSCALE;
    case MG_TMR_NOW: return now_stamp++ & STAMP_MASK;      /* time moves one stamp per read, so CCM takes time */
    case MG_RXC_STATUS: return (nair & 0xFFu) << 8 | (nair >> 8 & 1u) << 3 | 1u << 4 | 3;   /* the SoC's layout */
    case MG_RXC_EOF: return eof_stamp;
    case MG_RXC_SOF: return (eof_stamp - (nair + 3) * 8 * 60) & STAMP_MASK;
    case MG_RXC_RSSI: return 100;
    default:
        if (off >= MG_RXC_BUF && off < MG_RXC_BUF + MG_RXC_BUF_LEN) {
            uint32_t v = 0;
            for (unsigned j = 0; j < 4; j++) {
                unsigned i = off - MG_RXC_BUF + j;
                v |= (uint32_t)(i < sizeof(air) ? air[i] : 0) << (8 * j);
            }
            return v;
        }
        return 0;
    }
}
void mg_wr(uint32_t off, uint32_t v)
{
    if (mg_aes_owns(off)) { mg_aes_wr(off, v); return; }
    if (off != MG_CMD) return;
    switch (v >> 24) {
    case MG_OP_BLE_PUSH3: for (int k = 0; k < 3; k++) pushed[npushed++] = (uint8_t)(v >> (8 * k)); break;
    case MG_OP_BLE_PUSH1: pushed[npushed++] = (uint8_t)v; break;
    case MG_OP_BLE_AT: n_at++; break;
    }
}
static int rx_end_calls;
static uint8_t got[260];
static struct ble_mbuf_hdr got_hdr;
int ble_ll_rx_start(uint8_t *rxbuf, uint8_t chan, struct ble_mbuf_hdr *hdr) { return 0; }
int ble_ll_rx_end(uint8_t *b, struct ble_mbuf_hdr *rxhdr)
{
    rx_end_calls++;
    memcpy(got, b, (size_t)b[1] + 2);
    got_hdr = *rxhdr;
    return 0;
}
void ble_ll_rx_early_end(uint8_t *rxbuf, struct ble_mbuf_hdr *rxhdr) {}
void ble_ll_wfr_timer_exp(void *arg) {}
int hal_timer_set_cb(int t, struct hal_timer *tmr, hal_timer_cb cb, void *arg) { return 0; }
int hal_timer_start_at(struct hal_timer *tmr, uint32_t tick) { return 0; }
int hal_timer_stop(struct hal_timer *tmr) { return 0; }
uint32_t mg_irq_save(void) { return 0; }
void mg_irq_restore(uint32_t st) { (void)st; }
void mg_panic(const char *what, uint32_t a, uint32_t b) { printf("panic %s\n", what); exit(2); }

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* ---- an independent BLE CCM (Core Vol 6 Part E; RFC 3610 M = 4, L = 2) on the software AES ---- */
static void ref_ccm(const uint8_t key[16], uint64_t ctr, int dir, const uint8_t iv[8], uint8_t hdr, const uint8_t *pt,
                    unsigned len, uint8_t *ct, uint8_t mic[4])
{
    struct aes128 a;
    uint8_t n[13], b[16], x[16], s[16];
    aes128_sw_init(&a, key);
    for (int i = 0; i < 5; i++) n[i] = (uint8_t)(ctr >> (8 * i));
    n[4] = (uint8_t)((n[4] & 0x7F) | (dir << 7));
    memcpy(n + 5, iv, 8);
    b[0] = 0x49; memcpy(b + 1, n, 13); b[14] = 0; b[15] = (uint8_t)len;
    aes128_sw_encrypt(&a, b, x);
    memset(b, 0, 16); b[0] = 0; b[1] = 1; b[2] = (uint8_t)(hdr & 0xE3);
    for (int i = 0; i < 16; i++) b[i] ^= x[i];
    aes128_sw_encrypt(&a, b, x);
    for (unsigned off = 0; off < len; off += 16) {
        for (unsigned i = 0; i < 16 && off + i < len; i++) x[i] ^= pt[off + i];
        aes128_sw_encrypt(&a, x, x);
    }
    for (unsigned i = 0, blk = 1; i < len; blk++) {
        b[0] = 1; memcpy(b + 1, n, 13); b[14] = 0; b[15] = (uint8_t)blk;
        aes128_sw_encrypt(&a, b, s);
        for (unsigned j = 0; j < 16 && i < len; j++, i++) ct[i] = pt[i] ^ s[j];
    }
    b[0] = 1; memcpy(b + 1, n, 13); b[14] = 0; b[15] = 0;
    aes128_sw_encrypt(&a, b, s);
    for (int i = 0; i < 4; i++) mic[i] = x[i] ^ s[i];
}

static const uint8_t SK[16] = {0x99, 0xAD, 0x1B, 0x52, 0x26, 0xA3, 0x7E, 0x3E, 0x05, 0x8E, 0x3B, 0x8E, 0x27, 0xC2, 0xC6, 0x66};
static const uint8_t IV[8] = {0x24, 0xAB, 0xDC, 0xBA, 0xBE, 0xBA, 0xAF, 0xDE};
static uint8_t tx_hdr, tx_pt[251];
static unsigned tx_len;
static uint8_t pducb(uint8_t *dptr, void *arg, uint8_t *hdr) { *hdr = tx_hdr; memcpy(dptr, tx_pt, tx_len); return (uint8_t)tx_len; }

static void enc_on(const uint8_t *key, uint64_t ctr, int dir)
{
    ble_phy_encrypt_enable(key);
    ble_phy_encrypt_iv_set(IV);
    ble_phy_encrypt_header_mask_set(0xE3);     /* BLE_LL_PDU_HEADERMASK_DATA: SN, NESN, MD not authenticated */
    ble_phy_encrypt_counter_set(ctr, (uint8_t)dir);
}

/* transmit tx_pt[0..len) as a scheduled frame; the pushed bytes land in pushed[] */
static int tx(uint8_t hdr, unsigned len)
{
    tx_hdr = hdr; tx_len = len; npushed = 0;
    p.slot = 12; p.rf = 12;
    p.tx_at_valid = 1; p.tx_at = (now_stamp + 400 * 60) & STAMP_MASK;
    ble_phy_transition_set(BLE_PHY_TRANSITION_TO_RX, 150);
    return ble_phy_tx(pducb, NULL);
}

/* receive air[0..n) (header, length, payload, MIC) with a good CRC */
static void rx(const uint8_t *frame, unsigned n)
{
    memcpy(air, frame, n); nair = n;
    eof_stamp = now_stamp;
    p.state = BLE_PHY_STATE_RX;
    rx_end_calls = 0;
    ble_phy_isr_rx_hdr();
    ble_phy_isr_rx_end();
}

static int mic_failed(void) { return (got_hdr.rxinfo.flags & BLE_MBUF_HDR_F_MIC_FAILURE) != 0; }

static void roundtrip(unsigned len)
{
    uint8_t ct[251], mic[4], frame[260];
    for (unsigned i = 0; i < len; i++) tx_pt[i] = (uint8_t)(i * 7 + len);
    enc_on(SK, 0x1234567ull, 1);
    CHECK(tx(0x02 | 0x04 | 0x08 | 0x10, len) == 0, "tx %u", len);             /* LLID 2 with NESN, SN, MD set */
    ref_ccm(SK, 0x1234567ull, 1, IV, 0x1E, tx_pt, len, ct, mic);
    CHECK(npushed == len + 6 && pushed[1] == len + 4, "pushed %u bytes, length byte %u (payload %u)", npushed, pushed[1], len);
    CHECK(!memcmp(pushed + 2, ct, len) && !memcmp(pushed + 2 + len, mic, 4), "ciphertext + MIC match the reference (%u)", len);
    memcpy(frame, pushed, npushed);
    /* loopback: the peer's view (same counter and direction) */
    rx(frame, npushed);
    CHECK(rx_end_calls == 1 && !mic_failed() && got[1] == len && !memcmp(got + 2, tx_pt, len), "decrypt %u", len);
    /* SN / NESN / MD differ on air: not authenticated, still good */
    frame[0] ^= 0x1C;
    rx(frame, npushed);
    CHECK(!mic_failed() && !memcmp(got + 2, tx_pt, len), "header mask (%u)", len);
    frame[0] ^= 0x1C;
    /* LLID is authenticated */
    frame[0] ^= 0x03;
    rx(frame, npushed);
    CHECK(mic_failed(), "LLID change -> MIC failure (%u)", len);
    frame[0] ^= 0x03;
    /* a flipped payload bit and a flipped MIC bit */
    frame[2 + len / 2] ^= 0x10;
    uint32_t e0 = g_mg_phy_stats.rx_mic_err;
    rx(frame, npushed);
    CHECK(mic_failed() && g_mg_phy_stats.rx_mic_err == e0 + 1 && got[1] == len, "payload bit -> MIC failure (%u)", len);
    frame[2 + len / 2] ^= 0x10;
    frame[2 + len + 3] ^= 0x80;
    rx(frame, npushed);
    CHECK(mic_failed(), "MIC bit -> MIC failure (%u)", len);
    frame[2 + len + 3] ^= 0x80;
    /* wrong counter (a retransmission after the LL moved on), wrong direction, wrong key */
    ble_phy_encrypt_counter_set(0x1234568ull, 1);
    rx(frame, npushed);
    CHECK(mic_failed(), "counter + 1 -> MIC failure (%u)", len);
    ble_phy_encrypt_counter_set(0x1234567ull, 0);
    rx(frame, npushed);
    CHECK(mic_failed(), "other direction -> MIC failure (%u)", len);
    uint8_t k2[16];
    memcpy(k2, SK, 16); k2[0] ^= 1;
    enc_on(k2, 0x1234567ull, 1);
    rx(frame, npushed);
    CHECK(mic_failed(), "other key -> MIC failure (%u)", len);
    enc_on(SK, 0x1234567ull, 1);
    rx(frame, npushed);
    CHECK(!mic_failed() && !memcmp(got + 2, tx_pt, len), "right key again (%u)", len);
}

static int tx_reply(void)
{
    tx_hdr = 0x02; tx_len = 27; npushed = 0;
    return ble_phy_tx(pducb, NULL) == 0;
}

/* Core spec v5.4 Vol 6 Part C section 1: SK (the CCM section's byte string), IV, LL_DATA1 / LL_DATA2 */
static const uint8_t LTK_AES[16] = {0x4C, 0x68, 0x38, 0x41, 0x39, 0xF5, 0x74, 0xD8, 0x36, 0xBC, 0xF3, 0x4E, 0x9D, 0xFB, 0x01, 0xBF};
static const uint8_t SKD_AES[16] = {0x02, 0x13, 0x24, 0x35, 0x46, 0x57, 0x68, 0x79, 0xAC, 0xBD, 0xCE, 0xDF, 0xE0, 0xF1, 0x02, 0x13};
static const uint8_t DATA1_PT[29] = {0x0e, 0x1b, 0x17, 0x00, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
    0x6e, 0x6f, 0x70, 0x71, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30};
static const uint8_t DATA1_CT[33] = {0x0e, 0x1f, 0x7a, 0x70, 0xd6, 0x64, 0x15, 0x22, 0x6d, 0xf2, 0x6b, 0x17, 0x83, 0x9a, 0x06,
    0x04, 0x05, 0x59, 0x6b, 0xd6, 0x56, 0x4f, 0x79, 0x6b, 0x5b, 0x9c, 0xe6, 0xff, 0x32, 0xf7, 0x5a, 0x6d, 0x33};
static const uint8_t DATA2_PT[29] = {0x06, 0x1b, 0x17, 0x00, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31, 0x30, 0x41, 0x42, 0x43,
    0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51};
static const uint8_t DATA2_CT[33] = {0x06, 0x1f, 0xf3, 0x88, 0x81, 0xe7, 0xbd, 0x94, 0xc9, 0xc3, 0x69, 0xb9, 0xa6, 0x68, 0x46,
    0xdd, 0x47, 0x86, 0xaa, 0x8c, 0x39, 0xce, 0x54, 0x0d, 0x0d, 0xae, 0x3a, 0xdc, 0xdf, 0x89, 0xb9, 0x60, 0x88};

static void spec_vectors(void)
{
    struct ble_encryption_block ecb;
    memcpy(ecb.key, LTK_AES, 16);
    memcpy(ecb.plain_text, SKD_AES, 16);
    CHECK(ble_hw_encrypt_block(&ecb) == 0 && !memcmp(ecb.cipher_text, SK, 16), "HCI_LE_Encrypt sample: SK = e(LTK, SKD)");
    /* LL_DATA1: master -> slave, packetCounter 1, directionBit 1 */
    enc_on(SK, 1, 1);
    memcpy(tx_pt, DATA1_PT + 2, 27);
    CHECK(tx(DATA1_PT[0], 27) == 0 && npushed == 33 && !memcmp(pushed, DATA1_CT, 33), "LL_DATA1 encrypted as the spec");
    /* LL_DATA2: slave -> master, packetCounter 1, directionBit 0, received */
    enc_on(SK, 1, 0);
    rx(DATA2_CT, 33);
    CHECK(rx_end_calls == 1 && !mic_failed() && !memcmp(got, DATA2_PT, 29), "LL_DATA2 decrypted as the spec");
    /* an ECB operation under another key between two PDUs, then the PDU path again */
    memcpy(ecb.key, SKD_AES, 16);
    CHECK(ble_hw_encrypt_block(&ecb) == 0, "ECB under another key");
    enc_on(SK, 1, 1);
    CHECK(tx(DATA1_PT[0], 27) == 0 && !memcmp(pushed, DATA1_CT, 33), "LL_DATA1 again after the ECB (key reloaded)");
}

static uint32_t stat32(unsigned off)
{
    uint8_t out[MG_PHYSTAT_LEN], nout = 0;
    uint32_t v;
    mg_phystat_vs_cmd(NULL, 0, out, &nout);
    memcpy(&v, out + off, 4);
    return v;
}
#define ENC_DEFER 99                            /* reply offsets of the encryption counters (mg_phystat.h) */
#define ENC_REUSE 103

/* data length, resent PDUs and late encryption without the engine (ble_phy.c "CCM without AesCcm's engine") */
static void ccm_limits(void)
{
    uint8_t first[260], again[260];
    unsigned n;
    CHECK(ble_phy_max_data_pdu_pyld() == (p.ccm_eng ? 251 : 128), "supported data length %u", ble_phy_max_data_pdu_pyld());

    /* a resent PDU (same LLID, payload and counter; SN / NESN / MD may differ) reuses the ciphertext on the C path */
    for (unsigned i = 0; i < 200; i++) tx_pt[i] = (uint8_t)(i * 13 + 5);
    enc_on(SK, 77, 1);
    uint32_t r0 = stat32(ENC_REUSE);
    CHECK(tx(0x02, 200) == 0, "first send");
    memcpy(first, pushed, n = npushed);
    CHECK(tx(0x02 | 0x1C, 200) == 0 && npushed == n && !memcmp(pushed + 2, first + 2, n - 2), "resend: same ciphertext");
    CHECK(stat32(ENC_REUSE) == r0 + (p.ccm_eng ? 0 : 1), "resend: ciphertext reused on the C path only (%u)",
          stat32(ENC_REUSE) - r0);
    ble_phy_encrypt_counter_set(78, 1);
    CHECK(tx(0x02, 200) == 0 && memcmp(pushed + 2, first + 2, n - 2), "next counter: a new ciphertext");
    memcpy(again, pushed, npushed);
    ble_phy_encrypt_counter_set(78, 1);
    tx_pt[199] ^= 1;
    CHECK(tx(0x02, 200) == 0 && memcmp(pushed + 2, again + 2, 200), "other payload, same counter: computed again");
    tx_pt[199] ^= 1;
    CHECK(tx(0x03, 200) == 0 && memcmp(pushed + 2, again + 2, n - 2), "other LLID: computed again");
    enc_on(SK, 78, 1);
    uint32_t r1 = stat32(ENC_REUSE);
    CHECK(tx(0x02, 200) == 0 && !memcmp(pushed + 2, again + 2, n - 2) && stat32(ENC_REUSE) == r1,
          "new key (same value): computed again, same result");
    uint8_t frame[260];
    memcpy(frame, pushed, npushed);
    rx(frame, npushed);
    CHECK(!mic_failed() && !memcmp(got + 2, tx_pt, 200), "reused / recomputed ciphertext decrypts");

    /* the LL's question before a new PDU (BLE_PHY_ENC_TX_FIT): fits before the T_IFS reply's arm time? */
    uint32_t d0 = stat32(ENC_DEFER);
    rx(frame, npushed);
    p.tx_at_valid = 0;
    now_stamp = eof_stamp + 30 * 60;            /* 114 us left: 251 bytes take 84.4 us on the C path (+ 10 %) */
    CHECK(ble_phy_enc_tx_fits(27) && ble_phy_enc_tx_fits(251), "30 us after the EOF: 251 bytes fit");
    now_stamp = eof_stamp + 60 * 60;            /* 84 us left: not on the C path, the engine's 29.2 us do */
    CHECK(ble_phy_enc_tx_fits(27), "60 us after the EOF: 27 bytes fit");
    CHECK(ble_phy_enc_tx_fits(251) == p.ccm_eng, "60 us after the EOF: 251 bytes %s", p.ccm_eng ? "fit" : "do not fit");
    CHECK(ble_phy_enc_tx_fits(128), "60 us after the EOF: 128 bytes fit (46 us)");
    now_stamp = eof_stamp + 130 * 60;            /* 14.5 us left */
    CHECK(!ble_phy_enc_tx_fits(128), "130 us after the EOF: 128 bytes do not fit");
    CHECK(stat32(ENC_DEFER) == d0 + (p.ccm_eng ? 1 : 2), "held-back PDUs counted (%u)", stat32(ENC_DEFER) - d0);
    p.tx_at_valid = 1; p.tx_at = (now_stamp + 400 * 60) & STAMP_MASK;
    CHECK(ble_phy_enc_tx_fits(251), "a scheduled start 400 us away: 251 bytes fit");
    ble_phy_disable();
    CHECK(ble_phy_enc_tx_fits(251), "no transmit time known: fits (nothing to hold back for)");
}

static void suite(void)
{
    ble_phy_init();
    spec_vectors();
    roundtrip(1);
    roundtrip(27);
    roundtrip(183);                             /* a 176-byte application payload + ATT 3 + L2CAP 4 */
    roundtrip(251);

    /* empty PDUs: never encrypted (no MIC), never checked */
    enc_on(SK, 9, 1);
    CHECK(tx(0x01, 0) == 0 && npushed == 2 && pushed[1] == 0, "empty PDU sent as is (%u bytes)", npushed);
    uint8_t empty[2] = {0x05, 0};
    rx(empty, 2);
    CHECK(rx_end_calls == 1 && !mic_failed() && got[1] == 0, "empty PDU received, no MIC check");
    /* a frame too short to hold a MIC on an encrypted link is not decrypted (NimBLE drops it by length) */
    uint8_t shortf[6] = {0x02, 4, 1, 2, 3, 4};
    rx(shortf, 6);
    CHECK(!mic_failed() && got[1] == 4, "4-byte frame: not decrypted, length kept");

    /* encryption off: plaintext both ways */
    ble_phy_encrypt_disable();
    for (unsigned i = 0; i < 10; i++) tx_pt[i] = (uint8_t)i;
    CHECK(tx(0x02, 10) == 0 && pushed[1] == 10 && !memcmp(pushed + 2, tx_pt, 10), "plaintext when off");
    rx(pushed, 12);
    CHECK(!mic_failed() && got[1] == 10 && !memcmp(got + 2, tx_pt, 10), "plaintext received when off");

    /* T_IFS reply on an encrypted link: armed from the received EOF, counted in 0xFFF2 */
    uint8_t out[MG_PHYSTAT_LEN], nout = 0;
    CHECK(mg_phystat_vs_cmd((const uint8_t *)"\x01", 1, out, &nout) == 0 && nout == MG_PHYSTAT_LEN, "phystat clear");
    enc_on(SK, 3, 0);
    for (unsigned i = 0; i < 27; i++) tx_pt[i] = (uint8_t)(0xA0 + i);
    CHECK(tx(0x02, 27) == 0, "a frame for the peer");
    uint8_t frame[64];
    memcpy(frame, pushed, npushed);
    unsigned nf = npushed;
    enc_on(SK, 3, 0);                           /* the peer's frame back (same counter / direction: the test is the PHY) */
    now_stamp = 2000000;
    rx(frame, nf);
    CHECK(!mic_failed(), "reply source decrypts");
    now_stamp = eof_stamp + 30 * 60;           /* 30 us of LL work after the EOF */
    int at0 = n_at;
    ble_phy_transition_set(BLE_PHY_TRANSITION_TO_TX, 150);
    p.tx_at_valid = 0;
    CHECK(tx_reply(), "T_IFS reply accepted");
    CHECK(n_at == at0 + 1, "T_IFS reply armed");
    CHECK(mg_phystat_vs_cmd(NULL, 0, out, &nout) == 0 && nout == MG_PHYSTAT_LEN && out[0] == MG_PHYSTAT_FORMAT, "phystat read");
    uint32_t ifs_n, ifs_enc_n, late;
    uint16_t min_lead_enc, used_enc, dec_len, enc_len;
    memcpy(&ifs_n, out + 25, 4); memcpy(&ifs_enc_n, out + 29, 4); memcpy(&late, out + 33, 4);
    memcpy(&min_lead_enc, out + 39, 2); memcpy(&used_enc, out + 41, 2); memcpy(&dec_len, out + 45, 2);
    memcpy(&enc_len, out + 49, 2);
    CHECK(ifs_n == 1 && ifs_enc_n == 1 && late == 0, "ifs counts %u %u %u", ifs_n, ifs_enc_n, late);
    CHECK(used_enc >= 30 * 60 && used_enc < 30 * 60 + 60 &&
          min_lead_enc <= 150 * 60 - MG_IFS_PORT_LAT - MG_RADIO_EXTRA - 30 * 60 &&
          min_lead_enc > 150 * 60 - MG_IFS_PORT_LAT - MG_RADIO_EXTRA - 30 * 60 - 60,
          "EOF -> BLE_AT %u stamps, lead %u stamps", used_enc, min_lead_enc);
    CHECK(dec_len == 27 && enc_len == 27, "CCM lengths %u %u", dec_len, enc_len);
    /* the same reply, too late: refused and counted */
    rx(frame, nf);
    now_stamp = eof_stamp + 149 * 60;
    ble_phy_transition_set(BLE_PHY_TRANSITION_TO_TX, 150);
    p.tx_at_valid = 0;
    tx_hdr = 0x02; tx_len = 27; npushed = 0;
    CHECK(ble_phy_tx(pducb, NULL) == BLE_PHY_ERR_TX_LATE, "late T_IFS reply refused");
    mg_phystat_vs_cmd(NULL, 0, out, &nout);
    memcpy(&late, out + 33, 4);
    CHECK(late == 1, "late encrypted reply counted (%u)", late);
    CHECK(mg_phystat_vs_cmd((const uint8_t *)"\x02", 1, out, &nout) == 0x12, "phystat bad parameter");
    ccm_limits();
}

int main(void)
{
    mg_aes_model_ccm(0);                        /* Aes128 page: CCM in C (ccm_hw.c) */
    suite();
    CHECK(!p.ccm_eng && mg_aes_model_ccm_runs == 0, "Aes128 page: C path (engine %u, runs %u)", p.ccm_eng, mg_aes_model_ccm_runs);
    int c0 = checks, f0 = fails;
    printf("enc_test (Aes128, CCM in C): %d checks, %d failed\n", c0, f0);
    mg_aes_model_ccm(1);                        /* AesCcm page: the whole-PDU engine (mg_ccm_pdu) */
    suite();
    CHECK(p.ccm_eng && mg_aes_model_ccm_runs > 20, "AesCcm page: engine path (engine %u, runs %u)", p.ccm_eng, mg_aes_model_ccm_runs);
    printf("enc_test (AesCcm, CCM engine): %d checks, %d failed\n", checks - c0, fails - f0);
    printf("enc_test: %d checks, %d failed\n", checks, fails);
    return fails != 0;
}
