/* mock-vcrypto.c - vHSM for QNX: minimal OpenSSL-backed libvcrypto for cmac-fuzz.
 *
 * Sessions are heap objects so ASan catches leaks and double frees.
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include "vcrypto.h"
struct sess { uint32_t algo, op, kl; uint8_t key[32]; };
static struct sess *tab[256]; int mock_live;
const char *vc_status_name(int s) { return s == 0 ? "OK" : "x"; }
int vc_session_create(uint32_t algo, uint32_t op, const uint8_t *key, uint32_t kl, uint64_t *sid) {
    if (kl != 16 && kl != 24 && kl != 32) return VC_ERR;
    for (int i = 0; i < 256; i++) if (!tab[i]) {
        tab[i] = calloc(1, sizeof *tab[i]); tab[i]->algo = algo; tab[i]->op = op; tab[i]->kl = kl;
        memcpy(tab[i]->key, key, kl); *sid = (uint64_t)i; mock_live++; return VC_OK; }
    return VC_ERR;
}
int vc_session_destroy(uint64_t sid) {
    if (sid >= 256 || !tab[sid]) return VC_ERR;
    free(tab[sid]); tab[sid] = NULL; mock_live--; return VC_OK;
}
int vc_cipher(uint64_t sid, uint32_t algo, uint32_t op, const uint8_t *iv, uint32_t ivl,
              const uint8_t *src, uint8_t *dst, uint32_t len) {
    if (!src || !dst || len == 0 || len > VC_MAX_DATA) return VC_E_ARG;
    if (algo == VC_CIPHER_AES_CBC && (ivl != 16 || !iv)) return VC_E_ARG;
    if (algo == VC_CIPHER_AES_ECB && ivl != 0) return VC_E_ARG;
    if (sid >= 256 || !tab[sid]) return VC_INVSESS;
    struct sess *s = tab[sid];
    if (len % 16) return VC_ERR;
    const EVP_CIPHER *c = algo == VC_CIPHER_AES_ECB ? (s->kl==16?EVP_aes_128_ecb():s->kl==24?EVP_aes_192_ecb():EVP_aes_256_ecb()) : (s->kl==16?EVP_aes_128_cbc():s->kl==24?EVP_aes_192_cbc():EVP_aes_256_cbc());
    uint8_t *tmp = malloc(len);                       /* src/dst may alias */
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); int ol;
    EVP_CipherInit_ex(x, c, NULL, s->key, iv, s->op == VC_OP_ENCRYPT);
    EVP_CIPHER_CTX_set_padding(x, 0); EVP_CipherUpdate(x, tmp, &ol, src, (int)len);
    EVP_CIPHER_CTX_free(x); memcpy(dst, tmp, len); free(tmp); (void)op;
    return VC_OK;
}
