/* SPDX-License-Identifier: MIT */
/* stdin: lines "key(32 hex) counter(dec) dir iv(16 hex) aad(2 hex) plaintext(hex or -)";
 * stdout: "ciphertext+mic(hex) ok|bad" where ok means ble_ccm_decrypt accepted its own output. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ble_ccm.h"

static int hex(const char *s, uint8_t *o) { int n = 0; while (s[0] && s[1] && s[0] != '-') { sscanf(s, "%2hhx", &o[n++]); s += 2; } return n; }

int main(void)
{
    char k[64], iv[32], aad[8], pt[1024]; unsigned long long ctr; int dir;
    while (scanf("%63s %llu %d %31s %7s %1023s", k, &ctr, &dir, iv, aad, pt) == 6) {
        uint8_t key[16], ivb[8], a, p[300], mic[4], n[13]; struct aes128 c;
        hex(k, key); hex(iv, ivb); hex(aad, &a); int len = hex(pt, p);
        aes128_init(&c, key); ble_ccm_nonce(n, ctr, dir, ivb);
        ble_ccm_encrypt(&c, n, a, p, len, mic);
        for (int i = 0; i < len; i++) printf("%02x", p[i]);
        for (int i = 0; i < 4; i++) printf("%02x", mic[i]);
        uint8_t q[300]; memcpy(q, p, len);
        int ok = ble_ccm_decrypt(&c, n, a, q, len, mic) == 0;
        q[0] ^= len ? 1 : 0; uint8_t r[300]; memcpy(r, p, len); if (len) r[0] ^= 1;
        int bad_rejected = len ? ble_ccm_decrypt(&c, n, a, r, len, mic) != 0 : 1;
        printf(" %s\n", ok && bad_rejected ? "ok" : "bad");
    }
    return 0;
}
