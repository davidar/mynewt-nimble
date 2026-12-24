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
#endif
