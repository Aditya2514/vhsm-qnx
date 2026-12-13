/* cmac-fuzz.c - vHSM for QNX: incremental CMAC (cmac.c) vs OpenSSL under ASan/UBSan.
 *
 * Random keys (16/24/32), lengths up to 40 KiB, random update() splits
 * including empty ones; one-shot vc_cmac() must agree too.
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include "vcrypto.h"
#include "cmac.h"
extern int mock_live;
static uint64_t r = 88172645463325252ULL;
static uint64_t rnd(void) { r ^= r << 13; r ^= r >> 7; r ^= r << 17; return r; }
static void ref(const uint8_t *k, int kl, const uint8_t *m, size_t n, uint8_t *out) {
    const char *cn = kl == 16 ? "AES-128-CBC" : kl == 24 ? "AES-192-CBC" : "AES-256-CBC";
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "CMAC", NULL); EVP_MAC_CTX *c = EVP_MAC_CTX_new(mac);
    OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, (char *)cn, 0), OSSL_PARAM_construct_end() };
    size_t ol; EVP_MAC_init(c, k, kl, p); EVP_MAC_update(c, m, n); EVP_MAC_final(c, out, &ol, 16);
    EVP_MAC_CTX_free(c); EVP_MAC_free(mac);
}
int main(void) {
    int bad = 0, n = 0;
    for (int round = 0; round < 60; round++) {
        int kl = (int[]){16, 24, 32}[round % 3];
        uint8_t key[32]; for (int i = 0; i < kl; i++) key[i] = (uint8_t)rnd();
        struct vc_cmac c;
        if (vc_cmac_init(&c, key, kl) != VC_OK) { puts("init failed"); return 1; }
        for (int it = 0; it < 200; it++, n++) {
            size_t len = (it < 70) ? (size_t)it : (rnd() % 4 == 0 ? rnd() % 40000 : rnd() % 300);
            uint8_t *m = malloc(len + 1); for (size_t i = 0; i < len; i++) m[i] = (uint8_t)rnd();
            uint8_t a[16], b[16];
            /* random split into update() calls, including empty updates */
            size_t off = 0; int st = VC_OK;
            while (off < len && st == VC_OK) {
                size_t chunk = rnd() % 5 == 0 ? 0 : 1 + rnd() % (rnd() % 2 ? 17 : 5000);
                if (chunk > len - off) chunk = len - off;
                uint8_t *piece = malloc(chunk + 1); memcpy(piece, m + off, chunk);   /* exact-size: ASan */
                st = vc_cmac_update(&c, piece, chunk); free(piece); off += chunk;
            }
            if (st == VC_OK) st = vc_cmac_final(&c, a);
            ref(key, kl, m, len, b);
            if (st != VC_OK || memcmp(a, b, 16)) { if (bad++ < 5) printf("kl %d len %zu mismatch st %d\n", kl, len, st); }
            /* one-shot must agree too */
            uint8_t o[16]; if (vc_cmac(&c, m, len, o) != VC_OK || memcmp(o, b, 16)) { if (bad++ < 5) printf("one-shot kl %d len %zu\n", kl, len); }
            free(m);
        }
        vc_cmac_free(&c);
    }
    uint8_t mac[16]; int e = vc_cmac_init(NULL, (uint8_t *)"k", 16), e2 = vc_cmac_init((struct vc_cmac *)mac, (uint8_t *)"0123456789abcdef", 20);
    printf("%d MACs, %d mismatches; bad-arg %d %d; sessions left %d\n", n, bad, e, e2, mock_live);
    return bad || e != VC_E_ARG || e2 != VC_E_ARG || mock_live;
}
