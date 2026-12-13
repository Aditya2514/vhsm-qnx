/* vcrypto-test.c - vHSM for QNX, step 3: known-answer tests on the device.
 *
 * Runs NIST SP 800-38A AES-128 vectors through QEMU's virtio-crypto device:
 *   F.1.1/F.1.2 ECB encrypt/decrypt, F.2.1/F.2.2 CBC encrypt/decrypt.
 * Encrypt and decrypt use separate sessions, because the session decides the
 * direction. A negative control repeats every vector with one key bit flipped
 * and must NOT match, proving the comparisons can actually fail.
 * Then AES-128-CMAC (RFC 4493) built only from device ECB + CBC: subkeys K1/K2,
 * all four RFC examples, and a flipped-message-bit negative control.
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "vcrypto.h"
#include "cmac.h"

static int passed, failed;

/* printf-style, so the compiler checks every call's format and arguments */
static void result(int ok, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void result(int ok, const char *fmt, ...) {
    va_list ap;
    printf("[%s] ", ok ? "PASS" : "FAIL");
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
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

struct vector {
    const char *name;
    uint32_t algo, op;
    const uint8_t *iv;            /* NULL for ECB */
    const uint8_t *in, *expect;
};

static const struct vector vectors[] = {
    { "F.1.1 AES-128-ECB encrypt", VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, NULL,    nist_pt,     nist_ecb_ct },
    { "F.1.2 AES-128-ECB decrypt", VC_CIPHER_AES_ECB, VC_OP_DECRYPT, NULL,    nist_ecb_ct, nist_pt     },
    { "F.2.1 AES-128-CBC encrypt", VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, nist_iv, nist_pt,     nist_cbc_ct },
    { "F.2.2 AES-128-CBC decrypt", VC_CIPHER_AES_CBC, VC_OP_DECRYPT, nist_iv, nist_cbc_ct, nist_pt     },
};
#define NVEC (sizeof vectors / sizeof vectors[0])

/* Run one vector with `key`: fresh session, one 64-byte request, destroy.
 * Returns 1 if the output matches the expected value, 0 if not, -1 on error. */
static int run_vector(const struct vector *v, const uint8_t key[16], int show) {
    uint64_t sid;
    int st = vc_session_create(v->algo, v->op, key, 16, &sid);
    if (st != VC_OK) { printf("       create session: %s\n", vc_status_name(st)); return -1; }

    uint8_t out[64];
    st = vc_cipher(sid, v->algo, v->op, v->iv, v->iv ? 16 : 0, v->in, out, sizeof out);
    int ds = vc_session_destroy(sid);
    if (st != VC_OK) { printf("       cipher: %s\n", vc_status_name(st)); return -1; }
    if (ds != VC_OK) { printf("       destroy session: %s\n", vc_status_name(ds)); return -1; }

    int match = memcmp(out, v->expect, sizeof out) == 0;
    if (show || !match) { hex("got     ", out, 32); hex("expected", v->expect, 32); }
    return match;
}

static void test_ciphers(void) {
    printf("-- NIST SP 800-38A known-answer tests --\n");
    for (size_t i = 0; i < NVEC; i++)
        result(run_vector(&vectors[i], nist_key, 0) == 1, "%s", vectors[i].name);

    /* Negative control: same vectors, key bit 0 flipped. A correct test harness
     * MUST see a mismatch here; a "match" would mean the check is broken
     * (e.g. comparing a buffer with itself, or the device ignoring the key). */
    printf("-- negative control: key[0] ^= 0x01, every vector must mismatch --\n");
    uint8_t bad_key[16];
    memcpy(bad_key, nist_key, 16);
    bad_key[0] ^= 0x01;
    for (size_t i = 0; i < NVEC; i++) {
        int r = run_vector(&vectors[i], bad_key, 0) ;
        result(r == 0, "%s with wrong key -> mismatch (expected)", vectors[i].name);
    }
}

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

static void test_cmac(void) {
    printf("-- AES-128-CMAC (RFC 4493) from device ECB + CBC --\n");
    struct vc_cmac c;
    int st = vc_cmac_init(&c, nist_key, 16);
    if (st != VC_OK) { printf("       cmac init: %s\n", vc_status_name(st)); result(0, "%s", "CMAC init"); return; }

    int ok = memcmp(c.k1, rfc_k1, 16) == 0;
    if (!ok) { hex("got     ", c.k1, 16); hex("expected", rfc_k1, 16); }
    result(ok, "%s", "RFC 4493 subkey K1");
    ok = memcmp(c.k2, rfc_k2, 16) == 0;
    if (!ok) { hex("got     ", c.k2, 16); hex("expected", rfc_k2, 16); }
    result(ok, "%s", "RFC 4493 subkey K2");

    for (size_t i = 0; i < sizeof rfc_macs / sizeof rfc_macs[0]; i++) {
        uint8_t mac[16];
        st = vc_cmac(&c, nist_pt, rfc_macs[i].len, mac);
        ok = st == VC_OK && memcmp(mac, rfc_macs[i].mac, 16) == 0;
        if (st != VC_OK) printf("       cmac: %s\n", vc_status_name(st));
        else if (!ok) { hex("got     ", mac, 16); hex("expected", rfc_macs[i].mac, 16); }
        result(ok, "%s", rfc_macs[i].name);
    }

    /* Negative control: one flipped message bit must change the MAC. This is
     * exactly what the SecOC receiver will rely on to reject tampered frames. */
    uint8_t msg[16], mac[16];
    memcpy(msg, nist_pt, 16);
    msg[15] ^= 0x01;
    st = vc_cmac(&c, msg, 16, mac);
    ok = st == VC_OK && memcmp(mac, rfc_macs[1].mac, 16) != 0;
    if (st == VC_OK) hex("got     ", mac, 16);
    result(ok, "%s", "Example 2 with msg[15] ^= 0x01 -> MAC differs (expected)");

    vc_cmac_free(&c);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (vc_open(1) < 0) return 2;

    test_ciphers();
    test_cmac();

    vc_close();
    printf("== %d/%d passed, %d failed ==\n", passed, passed + failed, failed);
    return failed ? 1 : 0;
}
