/* qcrypto-vhsm-test.c - vHSM for QNX: test the qcrypto bridge through the qcrypto API.
 *
 * Every algorithm is requested from the "vhsm" plugin explicitly (the request
 * fails instead of silently using another plugin), and the plugin name of each
 * context is checked. Vectors:
 *   NIST SP 800-38A F.1.1-F.1.6 (AES-ECB) and F.2.1-F.2.6 (AES-CBC), 128/192/256,
 *     encrypt and decrypt, in one call and in odd-sized pieces
 *   RFC 4493 examples 1-4 (AES-128-CMAC), NIST SP 800-38B D.2/D.3 (AES-192/256-CMAC),
 *     in one update and byte by byte
 * plus padding round trips (PKCS7, ISO 7816), argument checks, and 8 threads at
 * once each checking F.2.1 repeatedly (the plugin serialises /dev/crypto).
 * Keys come in through qcrypto's standard key import (a "symmetric" key context,
 * served by the system's OpenSSL plugin); every cipher and MAC operation runs on
 * the virtio-crypto device, through the vhsm plugin.
 *
 *   LD_LIBRARY_PATH=/tmp ./qcrypto-vhsm-test        (devcrypto with devcrypto-virtio.so running)
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <qcrypto/qcrypto.h>
#include <qcrypto/qcrypto_error.h>
#include <qcrypto/qcrypto_keys.h>

static int passed, failed;
static qcrypto_ctx_t *keyctx;          /* "symmetric" key import context */
static void check(int ok, const char *what) { printf("[%s] %s\n", ok ? "PASS" : "FAIL", what); ok ? passed++ : failed++; }

static void unhex(const char *h, uint8_t *out) { for (size_t i = 0; h[2 * i]; i++) sscanf(h + 2 * i, "%2hhx", &out[i]); }

static const char *PT = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                        "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
static const struct { int bits; const char *key, *ecb, *cbc, *cmac[4]; } V[] = {
    { 128, "2b7e151628aed2a6abf7158809cf4f3c",
      "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4",
      "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7",
      { "bb1d6929e95937287fa37d129b756746", "070a16b46b4d4144f79bdd9dd04a287c",
        "dfa66747de9ae63030ca32611497c827", "51f0bebf7e3b9d92fc49741779363cfe" } },
    { 192, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
      "bd334f1d6e45f25ff712a214571fa5cc974104846d0ad3ad7734ecb3ecee4eefef7afd2270e2e60adce0ba2face6444e9a4b41ba738d6c72fb16691603c18e0e",
      "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd",
      { "d17ddf46adaacde531cac483de7a9367", "9e99a7bf31e710900662f65e617c5184",
        "8a1de5be2eb31aad089a82e6ee908b0e", "a1d5df0eed790f794d77589659f39a11" } },
    { 256, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
      "f3eed1bdb5d2a03c064b5a7e3db181f8591ccb10d410ed26dc5ba74a31362870b6ed21b99ca6f4f9f153e7b1beafed1d23304b7a39f9f3ff067d8d8f9e24ecc7",
      "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b",
      { "028962f61b7bf89efc6b551f4667d983", "28a7023f452e8f82bd4bf28d8c37c35c",
        "aaf3d8f1de5640c232f5b169b9c911e6", "e1992190549f6ed5696a2c056c315410" } },
};
static const uint8_t IV[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };

/* Request an algorithm from our plugin only and make sure that is what we got. */
static qcrypto_ctx_t *request(int mac, const char *name) {
    qcrypto_ctx_t *ctx = NULL;
    int r = mac ? qcrypto_mac_request(name, "vhsm", QCRYPTO_REQUEST_TAG_IS_PLUGIN, &ctx)
                : qcrypto_cipher_request(name, "vhsm", QCRYPTO_REQUEST_TAG_IS_PLUGIN, &ctx);
    if (r != QCRYPTO_R_EOK) { printf("       request %s: %s\n", name, qcrypto_strerror(r)); return NULL; }
    const char *p = qcrypto_plugin_name(ctx);
    if (!p || !strstr(p, "vhsm")) { printf("       %s came from plugin %s\n", name, p ? p : "?"); qcrypto_release_ctx(ctx); return NULL; }
    return ctx;
}

/* One cipher pass: in -> out, fed in pieces of `piece` bytes (0 = all at once). Returns bytes out or -1. */
static long run(qcrypto_ctx_t *ctx, qcrypto_key_t *key, int decrypt, const uint8_t *iv, uint32_t padding,
                const uint8_t *in, size_t len, uint8_t *out, size_t cap, size_t piece) {
    qcrypto_cipher_args_t a;
    memset(&a, 0, sizeof a);
    a.action = decrypt ? QCRYPTO_CIPHER_DECRYPT : QCRYPTO_CIPHER_ENCRYPT;
    a.iv = iv;
    a.ivsize = iv ? 16 : 0;
    a.padding = padding;
    if (qcrypto_cipher_init(ctx, key, &a) != QCRYPTO_R_EOK) return -1;
    size_t got = 0;
    for (size_t off = 0; off < len; ) {
        size_t n = piece && piece < len - off ? piece : len - off;
        size_t o = cap - got;
        int r = decrypt ? qcrypto_cipher_decrypt(ctx, in + off, n, out + got, &o)
                        : qcrypto_cipher_encrypt(ctx, in + off, n, out + got, &o);
        if (r != QCRYPTO_R_EOK) return -1;
        got += o;
        off += n;
    }
    size_t o = cap - got;
    if (qcrypto_cipher_final(ctx, out + got, &o) != QCRYPTO_R_EOK) return -1;
    return (long)(got + o);
}

static void cipher_vectors(void) {
    uint8_t pt[64], ct[64], key[32], out[96];
    unhex(PT, pt);
    for (size_t v = 0; v < sizeof V / sizeof V[0]; v++) {
        unhex(V[v].key, key);
        for (int cbc = 0; cbc < 2; cbc++) {
            char name[32], what[128];
            snprintf(name, sizeof name, "aes-%d-%s", V[v].bits, cbc ? "cbc" : "ecb");
            unhex(cbc ? V[v].cbc : V[v].ecb, ct);
            qcrypto_ctx_t *ctx = request(0, name);
            qcrypto_key_t *k = NULL;
            if (!ctx || qcrypto_key_from_mem(keyctx, &k, key, (size_t)V[v].bits / 8) != QCRYPTO_R_EOK) {
                snprintf(what, sizeof what, "%s: request + key", name); check(0, what);
                if (ctx) qcrypto_release_ctx(ctx);
                continue;
            }
            const char *ref = cbc ? "F.2" : "F.1";
            static const size_t pieces[] = { 0, 1, 7, 16, 33 };
            for (size_t p = 0; p < sizeof pieces / sizeof pieces[0]; p++) {
                long n = run(ctx, k, 0, cbc ? IV : NULL, QCRYPTO_CIPHER_PADDING_NONE, pt, 64, out, sizeof out, pieces[p]);
                int ok = n == 64 && !memcmp(out, ct, 64);
                n = run(ctx, k, 1, cbc ? IV : NULL, QCRYPTO_CIPHER_PADDING_NONE, ct, 64, out, sizeof out, pieces[p]);
                ok &= n == 64 && !memcmp(out, pt, 64);
                if (p == 0) snprintf(what, sizeof what, "NIST SP 800-38A %s %s encrypt + decrypt", ref, name);
                else snprintf(what, sizeof what, "NIST SP 800-38A %s %s in %zu-byte pieces", ref, name, pieces[p]);
                check(ok, what);
            }
            /* padding round trips on a 37-byte message (not a block multiple) */
            static const uint32_t pads[] = { QCRYPTO_CIPHER_PADDING_PKCS7, QCRYPTO_CIPHER_PADDING_ISO7816 };
            for (int p = 0; p < 2; p++) {
                uint8_t enc[96], dec[96];
                long n = run(ctx, k, 0, cbc ? IV : NULL, pads[p], pt, 37, enc, sizeof enc, 5);
                long m = n == 48 ? run(ctx, k, 1, cbc ? IV : NULL, pads[p], enc, 48, dec, sizeof dec, 11) : -1;
                snprintf(what, sizeof what, "%s %s padding round trip (37 bytes -> 48 -> 37)", name,
                         p ? "ISO 7816" : "PKCS7");
                check(n == 48 && m == 37 && !memcmp(dec, pt, 37), what);
            }
            /* no padding and a partial block: final() must refuse */
            long n = run(ctx, k, 0, cbc ? IV : NULL, QCRYPTO_CIPHER_PADDING_NONE, pt, 20, out, sizeof out, 0);
            snprintf(what, sizeof what, "%s rejects 20 bytes without padding", name);
            check(n == -1, what);
            qcrypto_release_key(k);
            qcrypto_release_ctx(ctx);
        }
    }
}

static void cmac_vectors(void) {
    uint8_t msg[64], key[32], tag[16], exp[16];
    unhex(PT, msg);
    static const size_t lens[] = { 0, 16, 40, 64 };
    for (size_t v = 0; v < sizeof V / sizeof V[0]; v++) {
        char name[32], what[128];
        snprintf(name, sizeof name, "cmac-aes-%d-cbc", V[v].bits);
        unhex(V[v].key, key);
        qcrypto_ctx_t *ctx = request(1, name);
        qcrypto_key_t *k = NULL;
        if (!ctx || qcrypto_key_from_mem(keyctx, &k, key, (size_t)V[v].bits / 8) != QCRYPTO_R_EOK) {
            snprintf(what, sizeof what, "%s: request + key", name); check(0, what);
            if (ctx) qcrypto_release_ctx(ctx);
            continue;
        }
        for (int e = 0; e < 4; e++) {
            unhex(V[v].cmac[e], exp);
            int ok = 1;
            for (int bytewise = 0; bytewise < 2; bytewise++) {
                size_t ts = sizeof tag;
                memset(tag, 0, sizeof tag);
                if (qcrypto_mac_init(ctx, k) != QCRYPTO_R_EOK) { ok = 0; break; }
                if (bytewise) { for (size_t i = 0; i < lens[e]; i++) ok &= qcrypto_mac_update(ctx, msg + i, 1) == QCRYPTO_R_EOK; }
                else if (lens[e]) ok &= qcrypto_mac_update(ctx, msg, lens[e]) == QCRYPTO_R_EOK;
                ok &= qcrypto_mac_final(ctx, tag, &ts) == QCRYPTO_R_EOK && ts == 16 && !memcmp(tag, exp, 16);
            }
            if (V[v].bits == 128) snprintf(what, sizeof what, "RFC 4493 example %d (%s, len %zu)", e + 1, name, lens[e]);
            else snprintf(what, sizeof what, "NIST SP 800-38B D.%d example %d (%s, len %zu)", V[v].bits == 192 ? 2 : 3, e + 1, name, lens[e]);
            check(ok, what);
        }
        qcrypto_release_key(k);
        qcrypto_release_ctx(ctx);
    }
}

/* Threads: each has its own contexts and checks NIST F.2.1 (aes-128-cbc) many times. */
#define THREADS 8
#define ROUNDS  200
static void *thread_main(void *arg) {
    long *wrong = arg;
    uint8_t pt[64], ct[64], key[16], out[96];
    unhex(PT, pt); unhex(V[0].cbc, ct); unhex(V[0].key, key);
    qcrypto_ctx_t *ctx = request(0, "aes-128-cbc");
    qcrypto_key_t *k = NULL;
    if (!ctx || qcrypto_key_from_mem(keyctx, &k, key, 16) != QCRYPTO_R_EOK) { *wrong = ROUNDS; return NULL; }
    for (int i = 0; i < ROUNDS; i++) {
        long n = run(ctx, k, i & 1, IV, QCRYPTO_CIPHER_PADDING_NONE, i & 1 ? ct : pt, 64, out, sizeof out, (size_t)(i % 40));
        if (n != 64 || memcmp(out, i & 1 ? pt : ct, 64)) (*wrong)++;
    }
    qcrypto_release_key(k);
    qcrypto_release_ctx(ctx);
    return NULL;
}

static void threads(void) {
    pthread_t t[THREADS];
    long wrong[THREADS] = { 0 }, total = 0;
    for (int i = 0; i < THREADS; i++) pthread_create(&t[i], NULL, thread_main, &wrong[i]);
    for (int i = 0; i < THREADS; i++) { pthread_join(t[i], NULL); total += wrong[i]; }
    char what[128];
    snprintf(what, sizeof what, "%d threads x %d NIST F.2.1 operations at once: %ld wrong", THREADS, ROUNDS, total);
    check(total == 0, what);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int r = qcrypto_init(QCRYPTO_INIT_LAZY, "vhsm");
    if (r != QCRYPTO_R_EOK) { printf("qcrypto_init(\"vhsm\"): %s\n", qcrypto_strerror(r)); return 2; }
    r = qcrypto_keygen_request("symmetric", NULL, 0, &keyctx);
    if (r != QCRYPTO_R_EOK) { printf("symmetric key context: %s\n", qcrypto_strerror(r)); return 2; }
    cipher_vectors();
    cmac_vectors();
    threads();
    /* a wrong key size must be refused */
    qcrypto_ctx_t *ctx = request(0, "aes-128-cbc");
    qcrypto_key_t *k = NULL;
    uint8_t key[32] = { 0 }, out[32];
    int ok = ctx && qcrypto_key_from_mem(keyctx, &k, key, 32) == QCRYPTO_R_EOK &&
             run(ctx, k, 0, IV, QCRYPTO_CIPHER_PADDING_NONE, key, 16, out, sizeof out, 0) == -1;
    check(ok, "aes-128-cbc refuses a 32-byte key");
    if (k) qcrypto_release_key(k);
    if (ctx) qcrypto_release_ctx(ctx);
    qcrypto_release_ctx(keyctx);
    qcrypto_uninit();
    printf("== %d/%d passed, %d failed ==\n", passed, passed + failed, failed);
    return failed != 0;
}
