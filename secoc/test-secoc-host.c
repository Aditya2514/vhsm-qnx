/* test-secoc-host.c - host unit test of libsecoc's logic (FV rebuild, window,
 * MAC check) with OpenSSL's CMAC standing in for /dev/crypto.
 *   gcc -fsanitize=address,undefined -I secoc secoc/test-secoc-host.c secoc/secoc.c -lcrypto
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include "secoc.h"

static int passed, failed;
#define CHECK(cond, ...) do { if (cond) passed++; else { failed++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

static int ossl_cmac(void *ctx, const uint8_t *msg, size_t len, uint8_t tag[16]) {
    EVP_MAC *m = EVP_MAC_fetch(NULL, "CMAC", NULL); EVP_MAC_CTX *c = EVP_MAC_CTX_new(m); size_t ol;
    OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, "AES-128-CBC", 0), OSSL_PARAM_construct_end() };
    int ok = EVP_MAC_init(c, ctx, 16, p) && EVP_MAC_update(c, msg, len) && EVP_MAC_final(c, tag, &ol, 16);
    EVP_MAC_CTX_free(c); EVP_MAC_free(m);
    return ok ? 0 : 5;
}

int main(void) {
    static uint8_t key[16] = { 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
    static uint8_t other[16] = { 1 };

    /* 1. FV reconstruction table (AUTOSAR rule) */
    struct { uint64_t latest; uint8_t t; uint64_t want; } r[] = {
        { 0, 1, 1 }, { 0, 0, 0x100 }, { 0x1FE, 0xFF, 0x1FF }, { 0x1FF, 0x00, 0x200 }, { 0x1FF, 0xFF, 0x2FF },
        { 0x12345678FF, 0x05, 0x1234567905 }, { 0x1000, 0x10, 0x1010 }, { 0x10FF, 0x10, 0x1110 },
    };
    for (size_t i = 0; i < sizeof r / sizeof r[0]; i++)
        CHECK(secoc_reconstruct_fv(r[i].latest, r[i].t) == r[i].want, "reconstruct(%#llx,%#x)",
              (unsigned long long)r[i].latest, r[i].t);

    /* 2. 100000 genuine frames in order: all accepted, FV wraps the 8-bit field 390 times */
    struct secoc tx, rx;
    secoc_init_custom(&tx, 0x0123, 16, ossl_cmac, key);
    secoc_init_custom(&rx, 0x0123, 16, ossl_cmac, key);
    static uint8_t hist[100000][8];
    int bad = 0;
    for (int i = 0; i < 100000; i++) {
        uint8_t pl[4] = { (uint8_t)(i >> 24), (uint8_t)(i >> 16), (uint8_t)(i >> 8), (uint8_t)i }, out[4];
        secoc_protect(&tx, pl, hist[i]);
        if (secoc_verify(&rx, hist[i], out) != SECOC_ACCEPT || memcmp(out, pl, 4)) bad++;
    }
    CHECK(bad == 0 && rx.fv == 100000, "100000 genuine frames: %d rejected, rx fv %llu", bad, (unsigned long long)rx.fv);

    /* 3. replay of each of the last 1000 frames: all rejected, state unchanged */
    int acc = 0, fresh = 0, mac = 0;
    for (int a = 0; a < 1000; a++) {
        uint8_t out[4]; int v = secoc_verify(&rx, hist[99999 - a], out);
        acc += v == SECOC_ACCEPT; fresh += v == SECOC_REJECT_FRESHNESS; mac += v == SECOC_REJECT_MAC;
    }
    CHECK(acc == 0 && rx.fv == 100000, "replays: %d accepted (freshness %d, mac %d)", acc, fresh, mac);
    printf("replays of the last 1000 frames: freshness %d, mac %d, accepted %d\n", fresh, mac, acc);

    /* 4. every single-bit flip of the next genuine frame: all rejected, then the genuine one still accepted */
    uint8_t nf[8], pl[4] = { 9, 9, 9, 9 }, out[4];
    struct secoc tx2 = tx;
    secoc_protect(&tx2, pl, nf);
    acc = 0;
    for (int bit = 0; bit < 64; bit++) {
        uint8_t f[8]; memcpy(f, nf, 8); f[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        acc += secoc_verify(&rx, f, out) == SECOC_ACCEPT;
    }
    CHECK(acc == 0, "single-bit flips accepted: %d of 64", acc);
    CHECK(secoc_verify(&rx, nf, out) == SECOC_ACCEPT && rx.fv == 100001, "genuine frame after 64 forgeries rejected");

    /* 5. window: gap of exactly `window` accepted, window+1 rejected */
    struct secoc t3; secoc_init_custom(&t3, 0x0123, 16, ossl_cmac, key); t3.fv = rx.fv + 15;  /* next FV = latest+16 */
    uint8_t f16[8]; secoc_protect(&t3, pl, f16);
    struct secoc rcopy = rx;
    CHECK(secoc_verify(&rcopy, f16, out) == SECOC_ACCEPT, "gap == window accepted");
    t3.fv = rx.fv + 16; uint8_t f17[8]; secoc_protect(&t3, pl, f17);
    rcopy = rx;
    CHECK(secoc_verify(&rcopy, f17, out) == SECOC_REJECT_FRESHNESS, "gap == window+1 rejected");

    /* 6. wrong key / wrong Data ID -> MAC reject */
    struct secoc tk; secoc_init_custom(&tk, 0x0123, 16, ossl_cmac, other); tk.fv = rx.fv;
    uint8_t fk[8]; secoc_protect(&tk, pl, fk); rcopy = rx;
    CHECK(secoc_verify(&rcopy, fk, out) == SECOC_REJECT_MAC, "wrong key rejected by MAC");
    struct secoc td; secoc_init_custom(&td, 0x0124, 16, ossl_cmac, key); td.fv = rx.fv;
    uint8_t fd[8]; secoc_protect(&td, pl, fd); rcopy = rx;
    CHECK(secoc_verify(&rcopy, fd, out) == SECOC_REJECT_MAC, "wrong Data ID rejected by MAC");

    /* 7. frame layout: byte 4 = FV LSB, bytes 5..7 = top 3 CMAC bytes over DataID|payload|FV(BE64) */
    uint8_t ad[14] = { 0x01, 0x23, 9, 9, 9, 9, 0, 0, 0, 0, 0, 0x01, 0x86, 0xA2 }, tag[16];   /* FV 100002 */
    ossl_cmac(key, ad, 14, tag);
    CHECK(nf[4] == (uint8_t)100001 && f16[4] == (uint8_t)(100001 + 16), "FV byte");
    uint8_t n2[8]; struct secoc tx3 = tx2; secoc_protect(&tx3, pl, n2);   /* FV 100002 */
    CHECK(n2[4] == 0xA2 && memcmp(n2 + 5, tag, 3) == 0 && memcmp(n2, pl, 4) == 0, "layout of FV 100002 frame");

    printf("== %d/%d passed ==\n", passed, passed + failed);
    return failed != 0;
}
