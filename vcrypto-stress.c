/* vcrypto-stress.c - vHSM for QNX: deep / adversarial tests for the driver.
 *
 * Differential fuzzing against OpenSSL's software AES (test-only dependency),
 * device edge cases, error recovery, resource leaks and thread safety.
 * Build with -DVC_TESTING (enables the malformed-request hook) and -lcrypto.
 *
 * Usage: vcrypto-stress [seed] [fuzz-iterations]
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <sys/wait.h>
#include <spawn.h>

extern char **environ;
static const char *self_path;
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include "vcrypto.h"
#include "cmac.h"

int vc_test_malformed(uint64_t session_id);
int vc_test_tracked(void);

static int passed, failed;
static void result(int ok, const char *name, const char *detail) {
    printf("[%s] %s%s%s\n", ok ? "PASS" : "FAIL", name, detail && *detail ? " -- " : "", detail ? detail : "");
    if (ok) passed++; else failed++;
}

/* ---- deterministic PRNG (xorshift64*), so every failure is reproducible ---- */
static uint64_t rng;
static uint64_t rnd(void) { rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27; return rng * 0x2545F4914F6CDD1DULL; }
static void rnd_bytes(uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)rnd(); }

static const uint8_t K16[16] = { 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
static const uint8_t PT16[16] = { 0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a };
static const uint8_t CT16[16] = { 0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60, 0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97 };

/* Known-good ECB op: proves the device still works after an error test. */
static int sanity(void) {
    uint64_t sid; uint8_t out[16];
    if (vc_session_create(VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, K16, 16, &sid) != VC_OK) return 0;
    int st = vc_cipher(sid, VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, NULL, 0, PT16, out, 16);
    int ds = vc_session_destroy(sid);
    return st == VC_OK && ds == VC_OK && memcmp(out, CT16, 16) == 0;
}

/* ---- OpenSSL reference ---- */
static const EVP_CIPHER *evp_for(uint32_t algo, uint32_t keylen) {
    if (algo == VC_CIPHER_AES_ECB)
        return keylen == 16 ? EVP_aes_128_ecb() : keylen == 24 ? EVP_aes_192_ecb() : EVP_aes_256_ecb();
    return keylen == 16 ? EVP_aes_128_cbc() : keylen == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc();
}
static int ref_cipher(uint32_t algo, int enc, const uint8_t *key, uint32_t keylen, const uint8_t *iv,
                      const uint8_t *in, uint8_t *out, int len) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int ol = 0, ok = EVP_CipherInit_ex(c, evp_for(algo, keylen), NULL, key, iv, enc) &&
                     EVP_CIPHER_CTX_set_padding(c, 0) && EVP_CipherUpdate(c, out, &ol, in, len) && ol == len;
    EVP_CIPHER_CTX_free(c);
    return ok;
}
static int ref_cmac(const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t mac[16]) {
    EVP_MAC *m = EVP_MAC_fetch(NULL, "CMAC", NULL);
    EVP_MAC_CTX *c = EVP_MAC_CTX_new(m);
    OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, "AES-128-CBC", 0), OSSL_PARAM_construct_end() };
    size_t ol = 0;
    int ok = EVP_MAC_init(c, key, 16, p) && EVP_MAC_update(c, msg, len) && EVP_MAC_final(c, mac, &ol, 16) && ol == 16;
    EVP_MAC_CTX_free(c); EVP_MAC_free(m);
    return ok;
}

static size_t free_mem(void) { struct stat st; return stat("/proc", &st) == 0 ? (size_t)st.st_size : 0; }

static uint8_t big_a[VC_MAX_DATA + 64], big_b[VC_MAX_DATA + 64], big_c[VC_MAX_DATA + 64], big_d[VC_MAX_DATA + 64];

/* ===== T1: differential fuzz, ECB/CBC x AES-128/192/256, random lengths ===== */
static void t_cipher_fuzz(int iters) {
    int bad = 0, transport = 0; char d[200] = "";
    static const uint32_t kls[] = { 16, 24, 32 };
    for (int i = 0; i < iters && bad < 5; i++) {
        uint32_t algo = (rnd() & 1) ? VC_CIPHER_AES_CBC : VC_CIPHER_AES_ECB;
        uint32_t kl = kls[rnd() % 3];
        /* mostly small, sometimes up to the max */
        uint32_t blocks = (rnd() % 4 == 0) ? 1 + rnd() % (VC_MAX_DATA / 16) : 1 + rnd() % 8;
        uint32_t len = blocks * 16;
        uint8_t key[32], iv[16];
        rnd_bytes(key, kl); rnd_bytes(iv, 16); rnd_bytes(big_a, len);
        const uint8_t *ivp = algo == VC_CIPHER_AES_CBC ? iv : NULL;
        uint32_t ivl = ivp ? 16 : 0;

        uint64_t se, sd;
        int s1 = vc_session_create(algo, VC_OP_ENCRYPT, key, kl, &se);
        int s2 = vc_session_create(algo, VC_OP_DECRYPT, key, kl, &sd);
        int s3 = s1 == VC_OK ? vc_cipher(se, algo, VC_OP_ENCRYPT, ivp, ivl, big_a, big_b, len) : -2;
        int s4 = s2 == VC_OK ? vc_cipher(sd, algo, VC_OP_DECRYPT, ivp, ivl, big_b, big_c, len) : -2;
        if (s1 == VC_OK) vc_session_destroy(se);
        if (s2 == VC_OK) vc_session_destroy(sd);
        ref_cipher(algo, 1, key, kl, ivp, big_a, big_d, len);
        if (s1 || s2 || s3 || s4) {
            bad++; transport += (s1 < 0 || s2 < 0 || s3 < 0 || s4 < 0);
            snprintf(d, sizeof d, "iter %d algo %u kl %u len %u statuses %d/%d/%d/%d", i, algo, kl, len, s1, s2, s3, s4);
        } else if (memcmp(big_b, big_d, len) != 0) {
            bad++; snprintf(d, sizeof d, "iter %d algo %u kl %u len %u: device ciphertext != OpenSSL", i, algo, kl, len);
        } else if (memcmp(big_c, big_a, len) != 0) {
            bad++; snprintf(d, sizeof d, "iter %d algo %u kl %u len %u: decrypt(encrypt(x)) != x", i, algo, kl, len);
        }
    }
    char name[80]; snprintf(name, sizeof name, "T1 cipher fuzz vs OpenSSL (%d iters, ECB/CBC, 128/192/256)", iters);
    result(bad == 0, name, d);
    (void)transport;
}

/* ===== T2: CMAC fuzz vs OpenSSL, all lengths 0..300 plus random and edge ===== */
static void t_cmac_fuzz(int iters) {
    int bad = 0, n = 0; char d[160] = "";
    uint8_t key[16], m1[16], m2[16];
    for (int round = 0; round < 3 && bad < 5; round++) {
        rnd_bytes(key, 16);
        struct vc_cmac c;
        if (vc_cmac_init(&c, key, 16) != VC_OK) { result(0, "T2 CMAC fuzz", "init failed"); return; }
        size_t edge[] = { 0, 1, 15, 16, 17, 31, 32, 33, 255, 256, 257, VC_MAX_DATA - 17, VC_MAX_DATA - 16,
                          VC_MAX_DATA - 15, VC_MAX_DATA - 1, VC_MAX_DATA };
        int total = (round == 0 ? 301 : 0) + (int)(sizeof edge / sizeof edge[0]) + iters / 3;
        for (int i = 0; i < total && bad < 5; i++, n++) {
            size_t len;
            if (round == 0 && i <= 300) len = (size_t)i;
            else if (i < (round == 0 ? 301 : 0) + (int)(sizeof edge / sizeof edge[0])) len = edge[i - (round == 0 ? 301 : 0)];
            else len = rnd() % (VC_MAX_DATA + 1);
            rnd_bytes(big_a, len);
            int st = vc_cmac(&c, big_a, len, m1);
            ref_cmac(key, big_a, len, m2);
            if (st != VC_OK || memcmp(m1, m2, 16) != 0) {
                bad++; snprintf(d, sizeof d, "round %d len %zu: status %d, %s", round, len, st,
                                st == VC_OK ? "MAC != OpenSSL" : vc_status_name(st));
            }
        }
        vc_cmac_free(&c);
    }
    char name[80]; snprintf(name, sizeof name, "T2 CMAC fuzz vs OpenSSL (%d MACs, len 0..%d)", n, VC_MAX_DATA);
    result(bad == 0, name, d);
}

/* ===== T3: lengths that are not a block multiple must fail cleanly ===== */
static void t_bad_lengths(void) {
    uint32_t lens[] = { 1, 8, 15, 17, 31, 4095 };
    char d[200] = ""; int ok = 1, off = 0;
    for (int a = 0; a < 2; a++) {
        uint32_t algo = a ? VC_CIPHER_AES_CBC : VC_CIPHER_AES_ECB;
        uint64_t sid;
        vc_session_create(algo, VC_OP_ENCRYPT, K16, 16, &sid);
        for (size_t i = 0; i < sizeof lens / sizeof lens[0]; i++) {
            uint8_t iv[16] = { 0 };
            int st = vc_cipher(sid, algo, VC_OP_ENCRYPT, a ? iv : NULL, a ? 16 : 0, big_a, big_b, lens[i]);
            if (st == VC_OK || st < 0) ok = 0;
            off += snprintf(d + off, sizeof d - off, "%s%s/%u=%s", off ? " " : "", a ? "CBC" : "ECB", lens[i], vc_status_name(st));
        }
        vc_session_destroy(sid);
    }
    result(ok && sanity(), "T3 non-block-multiple lengths rejected, device still OK", d);
}

/* ===== T4: CBC with a wrong IV length ===== */
static void t_bad_iv(void) {
    uint32_t ivls[] = { 0, 8, 15, 17, 32 };
    char d[200] = ""; int off = 0, accepted_bad = 0;
    uint64_t sid; uint8_t iv[64] = { 0 };
    vc_session_create(VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, K16, 16, &sid);
    for (size_t i = 0; i < sizeof ivls / sizeof ivls[0]; i++) {
        int st = vc_cipher(sid, VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, ivls[i] ? iv : NULL, ivls[i], PT16, big_b, 16);
        if (st == VC_OK) accepted_bad++;
        off += snprintf(d + off, sizeof d - off, "%siv_len %u=%s", off ? " " : "", ivls[i], vc_status_name(st));
    }
    vc_session_destroy(sid);
    result(accepted_bad == 0 && sanity(), "T4 CBC with IV length != 16 rejected", d);
}

/* ===== T4b: is the IV really per request (no chaining state leaks between calls)? ===== */
static void t_iv_independent(void) {
    uint64_t sid; uint8_t iv[16] = { 0 }, a[32], b[32];
    vc_session_create(VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, K16, 16, &sid);
    vc_cipher(sid, VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, iv, 16, big_a, a, 32);
    vc_cipher(sid, VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, iv, 16, big_a, b, 32);
    vc_session_destroy(sid);
    result(memcmp(a, b, 32) == 0, "T4b same IV twice on one session gives same output", "");
}

/* ===== T5/T6: invalid sessions ===== */
static void t_bad_sessions(void) {
    uint64_t sid; char d[200];
    vc_session_create(VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, K16, 16, &sid);
    vc_session_destroy(sid);
    int s1 = vc_cipher(sid, VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, NULL, 0, PT16, big_b, 16);
    int s2 = vc_session_destroy(sid);
    int s3 = vc_session_destroy(0xdeadbeefULL);
    int s4 = vc_cipher(0xdeadbeefULL, VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, NULL, 0, PT16, big_b, 16);
    snprintf(d, sizeof d, "use-after-destroy=%s double-destroy=%s destroy-unknown=%s use-unknown=%s",
             vc_status_name(s1), vc_status_name(s2), vc_status_name(s3), vc_status_name(s4));
    result(s1 > 0 && s2 > 0 && s3 > 0 && s4 > 0 && sanity(), "T5 invalid/destroyed sessions rejected", d);
}

/* ===== T7: session table exhaustion and recovery ===== */
static void t_exhaustion(void) {
    static uint64_t ids[4096];
    int n = 0, st = VC_OK;
    while (n < 4096 && (st = vc_session_create(VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, K16, 16, &ids[n])) == VC_OK) n++;
    int dup = 0;
    for (int i = 0; i < n; i++) for (int j = i + 1; j < n; j++) if (ids[i] == ids[j]) dup++;
    int dfail = 0;
    for (int i = 0; i < n; i++) dfail += vc_session_destroy(ids[i]) != VC_OK;
    char d[160];
    snprintf(d, sizeof d, "created %d before %s, %d duplicate ids, %d destroy failures", n, vc_status_name(st), dup, dfail);
    result(n == 256 && st > 0 && dup == 0 && dfail == 0 && sanity(), "T7 all 256 device sessions available, exhaustion -> clean error, all freed", d);
}

/* ===== T8: create/destroy churn (leaks in the device's session table) ===== */
static void t_churn(int n) {
    int bad = 0;
    for (int i = 0; i < n; i++) {
        uint64_t sid;
        if (vc_session_create(VC_CIPHER_AES_CBC, VC_OP_DECRYPT, K16, 16, &sid) != VC_OK || vc_session_destroy(sid) != VC_OK) bad++;
    }
    char name[64], d[64]; snprintf(name, sizeof name, "T8 %d create/destroy cycles", n); snprintf(d, sizeof d, "%d failures", bad);
    result(bad == 0 && sanity(), name, d);
}

/* ===== T9: key lengths ===== */
static void t_key_lengths(void) {
    uint32_t kls[] = { 0, 1, 8, 15, 16, 17, 24, 31, 32, 33, 48, 64, 65 };
    uint8_t key[128]; rnd_bytes(key, sizeof key);
    char d[300] = ""; int off = 0, ok = 1;
    for (size_t i = 0; i < sizeof kls / sizeof kls[0]; i++) {
        uint64_t sid;
        int st = vc_session_create(VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, key, kls[i], &sid);
        int valid = kls[i] == 16 || kls[i] == 24 || kls[i] == 32;
        if (st == VC_OK) vc_session_destroy(sid);
        if (valid != (st == VC_OK)) ok = 0;
        off += snprintf(d + off, sizeof d - off, "%s%u=%s", off ? " " : "", kls[i], vc_status_name(st));
    }
    result(ok && sanity(), "T9 only AES key lengths 16/24/32 accepted", d);
}

/* ===== T10: size limits and argument checks ===== */
static void t_limits(void) {
    uint64_t sid; uint8_t iv[16] = { 0 };
    vc_session_create(VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, K16, 16, &sid);
    int a = vc_cipher(sid, VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, iv, 16, big_a, big_b, VC_MAX_DATA);
    int b = vc_cipher(sid, VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, iv, 16, big_a, big_b, VC_MAX_DATA + 16);
    int c = vc_cipher(sid, VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, iv, 16, big_a, big_b, 0);
    int e = vc_cipher(sid, VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, NULL, 16, big_a, big_b, 16);
    vc_session_destroy(sid);
    struct vc_cmac cm; uint8_t mac[16];
    vc_cmac_init(&cm, K16, 16);
    int f = vc_cmac(&cm, big_a, VC_MAX_DATA + 1, mac);
    vc_cmac_free(&cm);
    int g = vc_cmac(&cm, big_a, 16, mac);                  /* after free */
    char d[300];
    snprintf(d, sizeof d, "max=%d max+16=%d zero=%d null-iv=%d cmac-max+1(now legal)=%d cmac-after-free=%d", a, b, c, e, f, g);
    int h = vc_cipher(0, VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, iv, 16, big_a, big_b, 16);   /* IV given for ECB */
    int i2 = vc_cipher(0, 99, VC_OP_ENCRYPT, NULL, 0, big_a, big_b, 16);                 /* unknown algo */
    snprintf(d + strlen(d), sizeof d - strlen(d), " ecb-with-iv=%d bad-algo=%d", h, i2);
    result(a == VC_OK && b == VC_E_ARG && c == VC_E_ARG && e == VC_E_ARG && f == VC_OK && g == VC_E_ARG &&
           h == VC_E_ARG && i2 == VC_E_ARG && sanity(), "T10 size limits / bad args -> VC_E_ARG", d);
}

/* ===== T11: in-place operation (src == dst) ===== */
static void t_inplace(void) {
    uint64_t sid; uint8_t buf[64];
    memcpy(buf, PT16, 16);
    vc_session_create(VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, K16, 16, &sid);
    int st = vc_cipher(sid, VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, NULL, 0, buf, buf, 16);
    vc_session_destroy(sid);
    result(st == VC_OK && memcmp(buf, CT16, 16) == 0, "T11 in-place (src == dst)", "");
}

/* ===== T12: malformed request -> NEEDS_RESET -> no stale results -> recovery ===== */
static void t_needs_reset(void) {
    uint64_t sid; uint8_t out[16];
    vc_session_create(VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, K16, 16, &sid);
    int m = vc_test_malformed(sid);
    /* Device is now broken. Any further call must FAIL, never return OK. */
    int after = vc_cipher(sid, VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, NULL, 0, PT16, out, 16);
    uint64_t sid2; int after2 = vc_session_create(VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, K16, 16, &sid2);
    char d[160];
    snprintf(d, sizeof d, "malformed=%d, then cipher=%s create=%s", m, vc_status_name(after), vc_status_name(after2));
    result(m == VC_E_IO && after == VC_E_IO && after2 == VC_E_IO, "T12a after NEEDS_RESET every call fails", d);
    vc_close();
    int re = vc_open(0);
    result(re == 0 && sanity(), "T12b vc_close + vc_open recovers the device", "");
}

/* ===== T13: open/close cycles must not leak memory ===== */
static void t_reopen(int n) {
    vc_close();
    size_t before = free_mem();
    int bad = 0;
    for (int i = 0; i < n; i++) { if (vc_open(0) != 0) bad++; vc_close(); }
    size_t after = free_mem();
    vc_open(0);
    long leak = (long)before - (long)after;
    char name[64], d[128];
    snprintf(name, sizeof name, "T13 %d open/close cycles, no memory leak", n);
    snprintf(d, sizeof d, "%d open failures, free mem %zu -> %zu (%ld KiB lost)", bad, before, after, leak / 1024);
    result(bad == 0 && leak < 64 * 1024 && sanity(), name, d);
}

/* ===== T14: concurrent threads ===== */
#define NTHREADS 4
static volatile int thread_bad[NTHREADS];
static void *worker(void *arg) {
    int id = (int)(intptr_t)arg;
    uint8_t key[16], pt[256], ct[256], ref[256];
    uint64_t seed = 0x9e3779b97f4a7c15ULL * (id + 1);
    for (int i = 0; i < 300; i++) {
        for (int j = 0; j < 16; j++) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; key[j] = (uint8_t)seed; }
        for (int j = 0; j < 256; j++) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; pt[j] = (uint8_t)seed; }
        uint64_t sid;
        if (vc_session_create(VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, key, 16, &sid) != VC_OK) { thread_bad[id]++; continue; }
        int st = vc_cipher(sid, VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, NULL, 0, pt, ct, 256);
        vc_session_destroy(sid);
        ref_cipher(VC_CIPHER_AES_ECB, 1, key, 16, NULL, pt, ref, 256);
        if (st != VC_OK || memcmp(ct, ref, 256) != 0) thread_bad[id]++;
    }
    return NULL;
}
static void t_threads(void) {
    pthread_t th[NTHREADS];
    for (int i = 0; i < NTHREADS; i++) pthread_create(&th[i], NULL, worker, (void *)(intptr_t)i);
    for (int i = 0; i < NTHREADS; i++) pthread_join(th[i], NULL);
    int bad = 0; for (int i = 0; i < NTHREADS; i++) bad += thread_bad[i];
    char d[96]; snprintf(d, sizeof d, "%d of %d ops wrong or failed", bad, NTHREADS * 300);
    result(bad == 0, "T14 4 threads x 300 ops concurrently", d);
}

/* ===== T19: request op/algo must match the session (the device ignores them) ===== */
static void t_session_mismatch(void) {
    uint64_t sid; uint8_t out[16], iv[16] = { 0 };
    vc_session_create(VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, K16, 16, &sid);
    int wrong_op   = vc_cipher(sid, VC_CIPHER_AES_ECB, VC_OP_DECRYPT, NULL, 0, CT16, out, 16);
    int got_pt     = wrong_op == VC_OK && memcmp(out, PT16, 16) == 0;   /* did it really decrypt? */
    int wrong_algo = vc_cipher(sid, VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, iv, 16, PT16, out, 16);
    int right      = vc_cipher(sid, VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, NULL, 0, PT16, out, 16);
    vc_session_destroy(sid);
    char d[160];
    snprintf(d, sizeof d, "DECRYPT on encrypt session=%s%s, CBC on ECB session=%s, matching=%s",
             vc_status_name(wrong_op), wrong_op == VC_OK ? (got_pt ? " (decrypted)" : " (silently ENCRYPTED)") : "",
             vc_status_name(wrong_algo), vc_status_name(right));
    result(wrong_op == VC_E_ARG && wrong_algo == VC_E_ARG && right == VC_OK && memcmp(out, CT16, 16) == 0,
           "T19 op/algo that contradict the session are rejected", d);
}

/* ===== T15: a process that dies without vc_close() must not leak sessions ===== */
static void t_crash_reclaim(void) {
    /* A separate program (not fork: a forked child shares our pci-server
     * connection, so its exclusive attach would outlive it). */
    vc_close();
    char *args[] = { (char *)self_path, "--leak-child", NULL };
    pid_t pid; int wst = 0;
    if (posix_spawn(&pid, self_path, NULL, NULL, args, environ) != 0) { result(0, "T15 spawn", "posix_spawn failed"); vc_open(0); return; }
    waitpid(pid, &wst, 0);
    if (vc_open(0) != 0) { result(0, "T15 reopen after child", "vc_open failed"); return; }  /* must reclaim the 50 */
    static uint64_t ids[300]; int n = 0;
    while (n < 300 && vc_session_create(VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, K16, 16, &ids[n]) == VC_OK) n++;
    for (int i = 0; i < n; i++) vc_session_destroy(ids[i]);
    char d[96]; snprintf(d, sizeof d, "child exit %d, afterwards %d of 256 sessions available", WEXITSTATUS(wst), n);
    result(WIFEXITED(wst) && WEXITSTATUS(wst) == 0 && n == 256, "T15 sessions leaked by a dead process are reclaimed", d);
}

/* ===== T16: vc_close() destroys the caller's forgotten sessions ===== */
static void t_close_cleans(void) {
    for (int i = 0; i < 20; i++) { uint64_t sid; vc_session_create(VC_CIPHER_AES_CBC, VC_OP_DECRYPT, K16, 16, &sid); }
    int tracked = vc_test_tracked();
    vc_close();
    vc_open(0);
    int after = vc_test_tracked();
    static uint64_t ids[300]; int n = 0;
    while (n < 300 && vc_session_create(VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, K16, 16, &ids[n]) == VC_OK) n++;
    for (int i = 0; i < n; i++) vc_session_destroy(ids[i]);
    char d[96]; snprintf(d, sizeof d, "tracked %d before close, %d after reopen, %d/256 available", tracked, after, n);
    result(tracked == 20 && after == 0 && n == 256 && vc_test_tracked() == 0, "T16 vc_close destroys forgotten sessions", d);
}

/* ===== T17: concurrent CMAC contexts (one per thread) ===== */
static volatile int cmac_bad[NTHREADS];
static void *cmac_worker(void *arg) {
    int id = (int)(intptr_t)arg;
    uint8_t key[16], msg[700], m1[16], m2[16];
    uint64_t seed = 0xdeadbeefcafef00dULL * (id + 3);
    for (int j = 0; j < 16; j++) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; key[j] = (uint8_t)seed; }
    struct vc_cmac c;
    if (vc_cmac_init(&c, key, 16) != VC_OK) { cmac_bad[id] = 200; return NULL; }
    for (int i = 0; i < 200; i++) {
        size_t len = (size_t)(seed % sizeof msg);
        for (size_t j = 0; j < len; j++) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; msg[j] = (uint8_t)seed; }
        seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
        if (vc_cmac(&c, msg, len, m1) != VC_OK || !ref_cmac(key, msg, len, m2) || memcmp(m1, m2, 16)) cmac_bad[id]++;
    }
    vc_cmac_free(&c);
    return NULL;
}
static void t_cmac_threads(void) {
    pthread_t th[NTHREADS];
    for (int i = 0; i < NTHREADS; i++) pthread_create(&th[i], NULL, cmac_worker, (void *)(intptr_t)i);
    for (int i = 0; i < NTHREADS; i++) pthread_join(th[i], NULL);
    int bad = 0; for (int i = 0; i < NTHREADS; i++) bad += cmac_bad[i];
    char d[96]; snprintf(d, sizeof d, "%d of %d MACs wrong or failed", bad, NTHREADS * 200);
    result(bad == 0 && vc_test_tracked() == 0, "T17 4 threads x 200 CMACs, own context each", d);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    self_path = argv[0];
    if (argc > 1 && strcmp(argv[1], "--leak-child") == 0) {   /* helper for T15 */
        if (vc_open(0) != 0) return 2;
        for (int i = 0; i < 50; i++) { uint64_t sid; vc_session_create(VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, K16, 16, &sid); }
        _exit(0);                                     /* no vc_close: like a crash */
    }
    uint64_t seed = argc > 1 ? strtoull(argv[1], NULL, 0) : (uint64_t)time(NULL);
    int iters = argc > 2 ? atoi(argv[2]) : 1000;
    rng = seed ? seed : 1;
    printf("vcrypto-stress seed=%llu iters=%d\n", (unsigned long long)seed, iters);
    if (vc_open(0) < 0) return 2;

    t_cipher_fuzz(iters);
    t_cmac_fuzz(iters);
    t_bad_lengths();
    t_bad_iv();
    t_iv_independent();
    t_bad_sessions();
    t_exhaustion();
    t_churn(3000);
    t_key_lengths();
    t_limits();
    t_inplace();
    t_session_mismatch();
    t_needs_reset();
    t_reopen(200);
    t_crash_reclaim();
    t_close_cleans();
    t_threads();
    t_cmac_threads();
    result(vc_test_tracked() == 0, "T18 no sessions left open at the end", "");

    vc_close();
    printf("== %d/%d passed, %d failed (seed %llu) ==\n", passed, passed + failed, failed, (unsigned long long)seed);
    return failed ? 1 : 0;
}
