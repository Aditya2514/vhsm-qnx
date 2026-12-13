/* sha256-test.c - vHSM for QNX: software SHA-256 / HMAC-SHA256 (sha256.c) on the
 * host under ASan/UBSan.
 *   - NIST SHA-256 examples ("abc", 448-bit message), from
 *     https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA256.pdf
 *   - RFC 4231 test cases 1-7 (HMAC-SHA-256), https://www.rfc-editor.org/rfc/rfc4231.txt
 *   - empty message and 1,000,000 x 'a', random messages / keys / update splits vs OpenSSL
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include "sha256.h"

static int passed, failed;
static void check(int ok, const char *what) { printf("[%s] %s\n", ok ? "PASS" : "FAIL", what); ok ? passed++ : failed++; }

static void unhex(const char *h, uint8_t *out) { for (size_t i = 0; h[2 * i]; i++) sscanf(h + 2 * i, "%2hhx", &out[i]); }

static uint64_t r = 88172645463325252ULL;
static uint64_t rnd(void) { r ^= r << 13; r ^= r >> 7; r ^= r << 17; return r; }

int main(void) {
    uint8_t d[32], w[32];

    /* NIST examples */
    struct { const char *msg, *hex; } nist[] = {
        { "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
        { "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
    };
    for (int i = 0; i < 2; i++) {
        sha256(nist[i].msg, strlen(nist[i].msg), d); unhex(nist[i].hex, w);
        check(!memcmp(d, w, 32), i ? "NIST SHA-256 448-bit message" : "NIST SHA-256 \"abc\"");
    }

    /* empty message and one million 'a' (incremental), vs OpenSSL */
    unsigned int ol;
    sha256("", 0, d); EVP_Digest("", 0, w, &ol, EVP_sha256(), NULL);
    check(!memcmp(d, w, 32), "SHA-256 of the empty message == OpenSSL");
    char *million = malloc(1000000); memset(million, 'a', 1000000);
    struct sha256 c; sha256_init(&c);
    for (int i = 0; i < 1000; i++) sha256_update(&c, million + i * 1000, 1000);
    sha256_final(&c, d); EVP_Digest(million, 1000000, w, &ol, EVP_sha256(), NULL);
    check(!memcmp(d, w, 32), "SHA-256 of 1,000,000 x 'a' (1000 updates) == OpenSSL");
    free(million);

    /* RFC 4231 */
    static uint8_t key6[131], data3[50], data4[50], key4[25];
    memset(key6, 0xaa, sizeof key6); memset(data3, 0xdd, 50); memset(data4, 0xcd, 50);
    for (int i = 0; i < 25; i++) key4[i] = (uint8_t)(i + 1);
    uint8_t k1[20], k3[20], k5[20]; memset(k1, 0x0b, 20); memset(k3, 0xaa, 20); memset(k5, 0x0c, 20);
    struct { const uint8_t *key; size_t kl; const void *data; size_t dl; const char *hex; size_t tl; } rfc[] = {
        { k1, 20, "Hi There", 8, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", 32 },
        { (const uint8_t *)"Jefe", 4, "what do ya want for nothing?", 28,
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32 },
        { k3, 20, data3, 50, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe", 32 },
        { key4, 25, data4, 50, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b", 32 },
        { k5, 20, "Test With Truncation", 20, "a3b6167473100ee06e0c796c2955552b", 16 },
        { key6, 131, "Test Using Larger Than Block-Size Key - Hash Key First", 54,
          "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", 32 },
        { key6, 131, "This is a test using a larger than block-size key and a larger than block-size data. "
                     "The key needs to be hashed before being used by the HMAC algorithm.", 152,
          "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2", 32 },
    };
    for (int i = 0; i < 7; i++) {
        struct hmac_sha256 h; hmac_sha256_init(&h, rfc[i].key, rfc[i].kl);
        hmac_sha256_update(&h, rfc[i].data, rfc[i].dl); hmac_sha256_final(&h, d);
        unhex(rfc[i].hex, w);
        char name[64]; snprintf(name, sizeof name, "RFC 4231 test case %d (HMAC-SHA-256)", i + 1);
        check(!memcmp(d, w, rfc[i].tl), name);
    }

    /* random: lengths 0..5000, keys 0..200 bytes, random update splits, vs OpenSSL */
    int bad = 0;
    for (int it = 0; it < 20000; it++) {
        size_t len = rnd() % (it % 10 ? 300 : 5000), kl = rnd() % 201;
        uint8_t *m = malloc(len + 1), key[200];
        for (size_t i = 0; i < len; i++) m[i] = (uint8_t)rnd();
        for (size_t i = 0; i < kl; i++) key[i] = (uint8_t)rnd();
        struct sha256 s; struct hmac_sha256 h;
        sha256_init(&s); hmac_sha256_init(&h, key, kl);
        for (size_t off = 0; off < len; ) {
            size_t n = 1 + rnd() % (rnd() % 2 ? 7 : 700); if (n > len - off) n = len - off;
            uint8_t *piece = malloc(n); memcpy(piece, m + off, n);        /* exact-size buffer: ASan */
            sha256_update(&s, piece, n); hmac_sha256_update(&h, piece, n);
            free(piece); off += n;
        }
        uint8_t ds[32], dh[32], ws[32], wh[32]; unsigned int hl;
        sha256_final(&s, ds); hmac_sha256_final(&h, dh);
        EVP_Digest(m, len, ws, &ol, EVP_sha256(), NULL);
        HMAC(EVP_sha256(), key, (int)kl, m, len, wh, &hl);
        if (memcmp(ds, ws, 32) || memcmp(dh, wh, 32)) bad++;
        free(m);
    }
    check(bad == 0, "20000 random messages (0..5000 B, keys 0..200 B, random splits) == OpenSSL SHA-256 and HMAC");

    printf("== %d/%d passed ==\n", passed, passed + failed);
    return failed != 0;
}
