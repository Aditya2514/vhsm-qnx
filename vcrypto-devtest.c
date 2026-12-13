/* vcrypto-devtest.c - vHSM for QNX, step 4: end-to-end test through /dev/crypto.
 *
 * Talks ONLY to QNX's devcrypto service (cryptodev ioctl API, libdevcr-ioctl),
 * which must be running with our plugin:
 *     devcrypto /path/to/devcrypto-virtio.so
 * Reruns the NIST SP 800-38A and RFC 4493 vectors via CRYPTO_AES_ECB,
 * CRYPTO_AES_CBC and CRYPTO_AES_CMAC, plus CBC chaining across calls,
 * negative controls, and checks that unsupported algorithms are refused.
 *
 * Build: qcc ... vcrypto-devtest.c -ldevcr-ioctl -lcrypto   (no libvcrypto!
 * OpenSSL is only the reference for the large-buffer checks.)
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <crypto/cryptodev.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/hmac.h>

static int fd, passed, failed;

static void result(int ok, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void result(int ok, const char *fmt, ...) {
    va_list ap;
    printf("[%s] ", ok ? "PASS" : "FAIL");
    va_start(ap, fmt); vprintf(fmt, ap); va_end(ap);
    printf("\n");
    if (ok) passed++; else failed++;
}

static void hex(const char *label, const uint8_t *p, size_t n) {
    printf("       %s ", label);
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

/* ---- NIST SP 800-38A (2001), Appendix F.1.1/F.1.2 and F.2.1/F.2.2 (AES-128) ----
 * Source: https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf
 * Every byte below was compared mechanically with that PDF (and the outputs
 * cross-checked with OpenSSL) before the tests were run. */
static const uint8_t nist_key[16] = {
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
static const uint8_t nist_iv[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
static const uint8_t nist_pt[64] = {
    0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
    0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
    0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
    0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10 };
static const uint8_t nist_ecb_ct[64] = {   /* F.1.1 */
    0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60, 0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97,
    0xf5, 0xd3, 0xd5, 0x85, 0x03, 0xb9, 0x69, 0x9d, 0xe7, 0x85, 0x89, 0x5a, 0x96, 0xfd, 0xba, 0xaf,
    0x43, 0xb1, 0xcd, 0x7f, 0x59, 0x8e, 0xce, 0x23, 0x88, 0x1b, 0x00, 0xe3, 0xed, 0x03, 0x06, 0x88,
    0x7b, 0x0c, 0x78, 0x5e, 0x27, 0xe8, 0xad, 0x3f, 0x82, 0x23, 0x20, 0x71, 0x04, 0x72, 0x5d, 0xd4 };
static const uint8_t nist_cbc_ct[64] = {   /* F.2.1 */
    0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d,
    0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee, 0x95, 0xdb, 0x11, 0x3a, 0x91, 0x76, 0x78, 0xb2,
    0x73, 0xbe, 0xd6, 0xb8, 0xe3, 0xc1, 0x74, 0x3b, 0x71, 0x16, 0xe6, 0x9e, 0x22, 0x22, 0x95, 0x16,
    0x3f, 0xf1, 0xca, 0xa1, 0x68, 0x1f, 0xac, 0x09, 0x12, 0x0e, 0xca, 0x30, 0x75, 0x86, 0xe1, 0xa7 };

/* ---- RFC 4493 (2006) section 4 test vectors ----
 * Source: https://www.rfc-editor.org/rfc/rfc4493.txt
 * Same key as NIST above; the four messages are the first 0/16/40/64 bytes of
 * nist_pt. Subkeys and MACs were compared mechanically with the RFC text. */
static const uint8_t rfc_k1[16] = {
    0xfb, 0xee, 0xd6, 0x18, 0x35, 0x71, 0x33, 0x66, 0x7c, 0x85, 0xe0, 0x8f, 0x72, 0x36, 0xa8, 0xde };
static const uint8_t rfc_k2[16] = {
    0xf7, 0xdd, 0xac, 0x30, 0x6a, 0xe2, 0x66, 0xcc, 0xf9, 0x0b, 0xc1, 0x1e, 0xe4, 0x6d, 0x51, 0x3b };
static const struct { const char *name; size_t len; uint8_t mac[16]; } rfc_macs[] = {
    { "RFC 4493 Example 1 (len  0)",  0, { 0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
                                          0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46 } },
    { "RFC 4493 Example 2 (len 16)", 16, { 0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
                                          0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c } },
    { "RFC 4493 Example 3 (len 40)", 40, { 0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30,
                                          0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27 } },
    { "RFC 4493 Example 4 (len 64)", 64, { 0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92,
                                          0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe } },
};

/* ---- thin wrappers around the cryptodev ioctls ---- */
static int open_session(uint32_t cipher, const uint8_t *key, uint32_t keylen,
                        uint32_t mac, const uint8_t *mackey, uint32_t mackeylen, uint32_t *ses) {
    struct session_op s;
    memset(&s, 0, sizeof s);
    s.cipher = cipher; s.key = (uint8_t *)key; s.keylen = keylen;
    s.mac = mac; s.mackey = (uint8_t *)mackey; s.mackeylen = mackeylen;
    if (ioctl(fd, CIOCGSESSION, &s) == -1) return errno ? errno : EIO;   /* never "0 = ok" on failure */
    *ses = (uint32_t)s.ses;
    return 0;
}
static void close_session(uint32_t ses) { ioctl(fd, CIOCFSESSION, &ses); }

static int do_crypt(uint32_t ses, int op, const uint8_t *src, uint8_t *dst, uint32_t len,
                 const uint8_t *iv, uint8_t *mac) {
    struct crypt_op c;
    memset(&c, 0, sizeof c);
    c.ses = ses; c.op = (uint16_t)op; c.len = len;
    c.src = (uint8_t *)src; c.dst = dst; c.iv = (uint8_t *)iv; c.mac = mac;
    return ioctl(fd, CIOCCRYPT, &c) == -1 ? (errno ? errno : EIO) : 0;
}

/* One cipher vector in its own session. Returns 1 match, 0 mismatch, -errno. */
static int cipher_vector(uint32_t alg, const uint8_t *key, int op, const uint8_t *iv,
                         const uint8_t *in, const uint8_t *expect, int show) {
    uint32_t ses; uint8_t out[64];
    int e = open_session(alg, key, 16, 0, NULL, 0, &ses);
    if (e) { printf("       CIOCGSESSION: %s\n", strerror(e)); return -e; }
    e = do_crypt(ses, op, in, out, 64, iv, NULL);
    close_session(ses);
    if (e) { printf("       CIOCCRYPT: %s\n", strerror(e)); return -e; }
    int match = memcmp(out, expect, 64) == 0;
    if (show && !match) { hex("got     ", out, 32); hex("expected", expect, 32); }
    return match;
}

static int cmac_of(const uint8_t *key, const uint8_t *msg, uint32_t len, uint8_t tag[16]) {
    uint32_t ses;
    int e = open_session(0, NULL, 0, CRYPTO_AES_CMAC, key, 16, &ses);
    if (e) return e;
    uint8_t dummy[1];
    e = do_crypt(ses, COP_ENCRYPT, len ? msg : dummy, NULL, len, NULL, tag);
    close_session(ses);
    return e;
}

/* Software algorithms in the plugin: SHA-256 digest / HMAC-SHA256 (MAC session). */
static int sw_digest(uint32_t alg, const uint8_t *key, uint32_t kl, const void *msg, uint32_t len, uint8_t out[32]) {
    uint32_t ses;
    int e = open_session(0, NULL, 0, alg, key, kl, &ses);
    if (e) return e;
    uint8_t dummy[1];
    e = do_crypt(ses, COP_ENCRYPT, len ? msg : dummy, NULL, len, NULL, out);
    close_session(ses);
    return e;
}
static void unhex(const char *h, uint8_t *out) { for (size_t i = 0; h[2 * i]; i++) sscanf(h + 2 * i, "%2hhx", &out[i]); }

/* ---- OpenSSL reference for the large-buffer tests (test-only dependency) ---- */
#define BIG 40000
static void ref_cbc(const uint8_t *key, int kl, const uint8_t *iv, const uint8_t *in, uint8_t *out, int len) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int ol;
    EVP_EncryptInit_ex(c, kl == 16 ? EVP_aes_128_cbc() : kl == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc(), NULL, key, iv);
    EVP_CIPHER_CTX_set_padding(c, 0); EVP_EncryptUpdate(c, out, &ol, in, len); EVP_CIPHER_CTX_free(c);
}
static void ref_cmac(const uint8_t *key, const uint8_t *msg, size_t len, uint8_t tag[16]) {
    EVP_MAC *m = EVP_MAC_fetch(NULL, "CMAC", NULL); EVP_MAC_CTX *c = EVP_MAC_CTX_new(m); size_t ol;
    OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, "AES-128-CBC", 0), OSSL_PARAM_construct_end() };
    EVP_MAC_init(c, key, 16, p); EVP_MAC_update(c, msg, len); EVP_MAC_final(c, tag, &ol, 16);
    EVP_MAC_CTX_free(c); EVP_MAC_free(m);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    (void)rfc_k1; (void)rfc_k2;   /* subkeys aren't visible via /dev/crypto; kept for tools/check-vectors.py */
    fd = open("/dev/crypto", O_RDWR);
    if (fd == -1) { perror("open /dev/crypto (is devcrypto running with devcrypto-virtio.so?)"); return 2; }

    printf("-- NIST SP 800-38A through /dev/crypto --\n");
    struct { const char *name; uint32_t alg; int op; const uint8_t *iv, *in, *out; } v[] = {
        { "F.1.1 AES-128-ECB encrypt", CRYPTO_AES_ECB, COP_ENCRYPT, NULL,    nist_pt,     nist_ecb_ct },
        { "F.1.2 AES-128-ECB decrypt", CRYPTO_AES_ECB, COP_DECRYPT, NULL,    nist_ecb_ct, nist_pt     },
        { "F.2.1 AES-128-CBC encrypt", CRYPTO_AES_CBC, COP_ENCRYPT, nist_iv, nist_pt,     nist_cbc_ct },
        { "F.2.2 AES-128-CBC decrypt", CRYPTO_AES_CBC, COP_DECRYPT, nist_iv, nist_cbc_ct, nist_pt     },
    };
    for (int i = 0; i < 4; i++)
        result(cipher_vector(v[i].alg, nist_key, v[i].op, v[i].iv, v[i].in, v[i].out, 1) == 1, "%s", v[i].name);

    printf("-- negative control: key[0] ^= 0x01 must mismatch --\n");
    uint8_t bad_key[16]; memcpy(bad_key, nist_key, 16); bad_key[0] ^= 1;
    for (int i = 0; i < 4; i++)
        result(cipher_vector(v[i].alg, bad_key, v[i].op, v[i].iv, v[i].in, v[i].out, 0) == 0,
               "%s with wrong key -> mismatch (expected)", v[i].name);

    printf("-- CBC across calls (one session, 2 x 32 bytes) --\n");
    {
        uint32_t ses; uint8_t out[64];
        int e = open_session(CRYPTO_AES_CBC, nist_key, 16, 0, NULL, 0, &ses);
        int e1 = e ? e : do_crypt(ses, COP_ENCRYPT, nist_pt, out, 32, nist_iv, NULL);
        /* caller-side chaining: IV of part 2 = last ciphertext block of part 1 */
        int e2 = e1 ? e1 : do_crypt(ses, COP_ENCRYPT, nist_pt + 32, out + 32, 32, out + 16, NULL);
        result(!e2 && memcmp(out, nist_cbc_ct, 64) == 0, "F.2.1 split in two CIOCCRYPT calls, IV chained by caller (%s)",
               e2 ? strerror(e2) : "ok");
        /* Every CBC call passes an IV; chaining inside the plugin is exercised
         * by the large-buffer tests below. */
        if (!e) close_session(ses);
    }

    printf("-- large buffers (plugin splits into 16 KiB device requests) vs OpenSSL --\n");
    {
        static uint8_t pt[BIG], ct[BIG], back[BIG], ref[BIG], parts[BIG];
        for (size_t i = 0; i < BIG; i++) pt[i] = (uint8_t)(i * 31 + 7);
        uint8_t key[32]; for (int i = 0; i < 32; i++) key[i] = (uint8_t)(0xA5 ^ i);
        for (int kl = 16; kl <= 32; kl += 8) {
            uint32_t es, ds;
            int e = open_session(CRYPTO_AES_CBC, key, kl, 0, NULL, 0, &es);
            int d = e ? e : open_session(CRYPTO_AES_CBC, key, kl, 0, NULL, 0, &ds);
            int e1 = d ? d : do_crypt(es, COP_ENCRYPT, pt, ct, BIG, nist_iv, NULL);
            int e2 = e1 ? e1 : do_crypt(ds, COP_DECRYPT, ct, back, BIG, nist_iv, NULL);
            /* same data as 3 calls, IV chained by the caller */
            const uint8_t *iv = nist_iv; int e3 = e2; size_t cut[] = { 0, 16384 + 48, 2 * 16384 + 80, BIG };
            for (int k = 0; k < 3 && !e3; k++) {
                e3 = do_crypt(es, COP_ENCRYPT, pt + cut[k], parts + cut[k], (uint32_t)(cut[k + 1] - cut[k]), iv, NULL);
                iv = parts + cut[k + 1] - 16;
            }
            ref_cbc(key, kl, nist_iv, pt, ref, BIG);
            result(!e3 && memcmp(ct, ref, BIG) == 0 && memcmp(back, pt, BIG) == 0 && memcmp(parts, ref, BIG) == 0,
                   "AES-%d-CBC %d bytes: == OpenSSL, decrypt round-trips, 3-call split matches (%s)",
                   kl * 8, BIG, e3 ? strerror(e3) : "ok");
            if (!e) close_session(es);
            if (!d) close_session(ds);
        }
        uint8_t tag[16], rtag[16];
        int e = cmac_of(key, pt, BIG, tag);
        ref_cmac(key, pt, BIG, rtag);
        result(!e && memcmp(tag, rtag, 16) == 0, "AES-128-CMAC of %d bytes == OpenSSL (%s)", BIG, e ? strerror(e) : "ok");
    }

    printf("-- AES-128-CMAC (RFC 4493) through /dev/crypto --\n");
    for (size_t i = 0; i < sizeof rfc_macs / sizeof rfc_macs[0]; i++) {
        uint8_t tag[16] = { 0 };
        int e = cmac_of(nist_key, nist_pt, (uint32_t)rfc_macs[i].len, tag);
        int ok = !e && memcmp(tag, rfc_macs[i].mac, 16) == 0;
        if (e) printf("       %s\n", strerror(e));
        else if (!ok) { hex("got     ", tag, 16); hex("expected", rfc_macs[i].mac, 16); }
        result(ok, "%s", rfc_macs[i].name);
    }
    {
        uint8_t msg[16], tag[16];
        memcpy(msg, nist_pt, 16); msg[15] ^= 1;
        int e = cmac_of(nist_key, msg, 16, tag);
        result(!e && memcmp(tag, rfc_macs[1].mac, 16) != 0, "Example 2 with msg[15] ^= 0x01 -> MAC differs (expected)");
        e = cmac_of(bad_key, nist_pt, 16, tag);
        result(!e && memcmp(tag, rfc_macs[1].mac, 16) != 0, "Example 2 with wrong key -> MAC differs (expected)");
    }

    printf("-- SOFTWARE SHA-256 / HMAC-SHA256 in the plugin (NIST examples, RFC 4231) --\n");
    {
        uint8_t d[32], w[32];
        struct { const char *msg, *hex; } nist[] = {
            { "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
            { "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" } };
        for (int i = 0; i < 2; i++) {
            int e = sw_digest(CRYPTO_SHA2_256, NULL, 0, nist[i].msg, (uint32_t)strlen(nist[i].msg), d); unhex(nist[i].hex, w);
            result(!e && !memcmp(d, w, 32), "NIST SHA-256 %s (%s)", i ? "448-bit message" : "\"abc\"", e ? strerror(e) : "ok");
        }
        static uint8_t key6[131], data3[50], data4[50], key4[25], k1[20], k3[20], k5[20];
        memset(key6, 0xaa, 131); memset(data3, 0xdd, 50); memset(data4, 0xcd, 50);
        for (int i = 0; i < 25; i++) key4[i] = (uint8_t)(i + 1);
        memset(k1, 0x0b, 20); memset(k3, 0xaa, 20); memset(k5, 0x0c, 20);
        struct { const uint8_t *key; uint32_t kl; const void *data; uint32_t dl; const char *hex; size_t tl; } rfc[] = {
            { k1, 20, "Hi There", 8, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", 32 },
            { (const uint8_t *)"Jefe", 4, "what do ya want for nothing?", 28, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32 },
            { k3, 20, data3, 50, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe", 32 },
            { key4, 25, data4, 50, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b", 32 },
            { k5, 20, "Test With Truncation", 20, "a3b6167473100ee06e0c796c2955552b", 16 },
            { key6, 131, "Test Using Larger Than Block-Size Key - Hash Key First", 54,
              "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", 32 },
            { key6, 131, "This is a test using a larger than block-size key and a larger than block-size data. "
                         "The key needs to be hashed before being used by the HMAC algorithm.", 152,
              "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2", 32 } };
        for (int i = 0; i < 7; i++) {
            int e = sw_digest(CRYPTO_SHA2_256_HMAC, rfc[i].key, rfc[i].kl, rfc[i].data, rfc[i].dl, d); unhex(rfc[i].hex, w);
            result(!e && !memcmp(d, w, rfc[i].tl), "RFC 4231 test case %d (HMAC-SHA-256) (%s)", i + 1, e ? strerror(e) : "ok");
        }
        static uint8_t big[BIG]; for (int i = 0; i < BIG; i++) big[i] = (uint8_t)(i * 13 + 5);
        unsigned int wl; int e = sw_digest(CRYPTO_SHA2_256, NULL, 0, big, BIG, d);
        EVP_Digest(big, BIG, w, &wl, EVP_sha256(), NULL);
        result(!e && !memcmp(d, w, 32), "SHA-256 of %d bytes == OpenSSL (%s)", BIG, e ? strerror(e) : "ok");
        e = sw_digest(CRYPTO_SHA2_256_HMAC, key6, 131, big, BIG, d);
        HMAC(EVP_sha256(), key6, 131, big, BIG, w, &wl);
        result(!e && !memcmp(d, w, 32), "HMAC-SHA256 (131-byte key) of %d bytes == OpenSSL (%s)", BIG, e ? strerror(e) : "ok");
        uint8_t msg[8]; memcpy(msg, "Hi There", 8); msg[7] ^= 1;
        e = sw_digest(CRYPTO_SHA2_256_HMAC, k1, 20, msg, 8, d); unhex(rfc[0].hex, w);
        result(!e && memcmp(d, w, 32) != 0, "RFC 4231 case 1 with one flipped message bit -> tag differs (expected)");
    }

    printf("-- only our algorithms are offered --\n");
    {
        uint32_t ses; uint8_t k[32] = { 0 };
        int a = open_session(CRYPTO_AES_CTR, k, 16, 0, NULL, 0, &ses);
        int b = open_session(0, NULL, 0, CRYPTO_SHA2_384, NULL, 0, &ses);
        result(a == ENOTSUP && b == ENOTSUP, "AES-CTR / SHA-384 refused: %s / %s", strerror(a), strerror(b));
        /* devcrypto only range-checks the key (16..32) at CIOCGSESSION and calls the
         * plugin's cipher init on the first CIOCCRYPT, so a 20-byte key must be
         * refused at one of the two. */
        int c = open_session(CRYPTO_AES_CBC, k, 20, 0, NULL, 0, &ses);
        uint8_t buf[16] = { 0 };
        int d = c ? c : do_crypt(ses, COP_ENCRYPT, buf, buf, 16, nist_iv, NULL);
        result(d != 0, "AES-CBC with a 20-byte key refused %s: %s",
               c ? "at CIOCGSESSION" : "at first CIOCCRYPT", d ? strerror(d) : "accepted!");
        if (!c) close_session(ses);
    }

    close(fd);
    printf("== %d/%d passed, %d failed ==\n", passed, passed + failed, failed);
    return failed ? 1 : 0;
}
