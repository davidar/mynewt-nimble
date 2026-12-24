/* SPDX-License-Identifier: MIT */
#ifndef MG_BLE_CCM_H
#define MG_BLE_CCM_H
#include <stdint.h>
#include "aes128.h"
/* BLE link-layer AES-CCM (Core Vol 6 Part E): RFC 3610 CCM, M = 4 (MIC), L = 2, 13-byte nonce =
 * packetCounter (39 bits, LSO first) | directionBit << 39, then IV (8 bytes, LSO first); AAD = the PDU's first
 * header byte ANDed with the header mask (0xE3 for data PDUs). */
struct ble_ccm {
    struct aes128 aes;
    uint8_t iv[8];
};
void ble_ccm_nonce(uint8_t nonce[13], uint64_t counter, int dir, const uint8_t iv[8]);
/* encrypt len bytes in place at p, write the 4-byte MIC to mic */
void ble_ccm_encrypt(const struct aes128 *aes, const uint8_t nonce[13], uint8_t aad, uint8_t *p, unsigned len,
                     uint8_t mic[4]);
/* decrypt len bytes in place (len excludes the MIC); return 0 if mic matches */
int ble_ccm_decrypt(const struct aes128 *aes, const uint8_t nonce[13], uint8_t aad, uint8_t *p, unsigned len,
                    const uint8_t mic[4]);
#ifdef MG_AES_HW
/* The whole-PDU CCM engine of the AesCcm block (MG_CCM_* in sdrsoc/regs.h; ccm_hw.c). mg_ccm_engine():
 * 1 when IO page 7 has it (CAPS "CCM1"; ble_phy_init asks once), else 0 and ble_phy uses ble_ccm_encrypt / _decrypt above.
 * mg_ccm_pdu: one in-place operation on a 4-byte-aligned {header, length, payload, [MIC]} buffer (decrypt: length
 * includes the MIC); the length octet is moved by +-4 (encrypt appends the MIC). The buffer must have room for whole
 * words up to the end of the output (2 + length + 4 rounded up to 4 on encrypt). Same key cache as the ECB path
 * (aes128_encrypt), so LE Encrypt and resolving-list lookups between PDUs cost one key reload. Returns the
 * engine's CCM_STATUS word (MG_CCM_ST_*): decrypt MIC_OK / MIC_FAIL, LEN_ERR, clocks in [31:16]. */
int mg_ccm_engine(void);
uint32_t mg_ccm_pdu(const struct aes128 *aes, const uint8_t iv[8], uint64_t counter, int dir, uint8_t hdr_mask,
                    uint8_t *pdu, int decrypt);
#endif
#endif
