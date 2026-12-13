/* vcrypto-model.c - vHSM for QNX: model-based test of libvcrypto on the REAL device.
 *
 * Random sequences of every API call (valid and invalid), including real device
 * breaks (malformed request -> NEEDS_RESET), recovery by vc_open(), close/open
 * cycles and session-table exhaustion. Every return code is checked against a
 * model of the library's contract, every output against OpenSSL, and after every
 * step the library's session count must equal the model's.
 *
 * This is also the fidelity check for tests/host/plugin-harness.c: that mock
 * implements exactly this contract.
 *
 *   vcrypto-model [ops] [seed]        (root; build with -DVC_TESTING -lcrypto)
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include "vcrypto.h"

int vc_test_malformed(uint64_t session_id);
int vc_test_tracked(void);

static uint64_t r;
static uint64_t rnd(void) { r ^= r << 13; r ^= r >> 7; r ^= r << 17; return r; }
static void rbytes(uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)rnd(); }

#define MAXM 300
static struct m { uint64_t h; uint32_t algo, op, kl; uint8_t key[32]; } live[MAXM];
static int nlive;
static uint64_t stale[64]; static int nstale;          /* handles from before a reset/close */
static int broken;                                      /* model: device broken, not yet reopened */
static unsigned long ops, fails, n_ok, n_break, n_reopen, n_exhaust;

#define CHECK(cond, ...) do { if (!(cond)) { fails++; if (fails <= 15) { printf("FAIL op %lu: ", ops); printf(__VA_ARGS__); printf("\n"); } } } while (0)

static void make_stale(void) {
    for (int i = 0; i < nlive && nstale < 64; i++) stale[nstale++] = live[i].h;
    nlive = 0;
}

static const EVP_CIPHER *evp(uint32_t algo, uint32_t kl) {
    if (algo == VC_CIPHER_AES_ECB) return kl == 16 ? EVP_aes_128_ecb() : kl == 24 ? EVP_aes_192_ecb() : EVP_aes_256_ecb();
    return kl == 16 ? EVP_aes_128_cbc() : kl == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc();
}

static void op_create(void) {
    uint32_t algo = (uint32_t[]){ VC_CIPHER_AES_ECB, VC_CIPHER_AES_CBC, VC_CIPHER_AES_CBC, 1, 4, 99 }[rnd() % 6];
    uint32_t op = (uint32_t[]){ 1, 2, 1, 2, 0, 3 }[rnd() % 6];
    uint32_t kl = (uint32_t[]){ 16, 24, 32, 16, 0, 1, 15, 17, 33, 64, 65 }[rnd() % 11];
    uint8_t key[80]; rbytes(key, sizeof key);
    uint64_t h = 0;
    int st = vc_session_create(algo, op, key, kl, &h);
    int arg_bad = kl == 0 || kl > VC_MAX_KEY || (op != 1 && op != 2);
    if (arg_bad)       CHECK(st == VC_E_ARG, "create bad args (algo %u op %u kl %u) -> %d", algo, op, kl, st);
    else if (broken)   CHECK(st == VC_E_IO, "create on broken device -> %d", st);
    else if ((algo == VC_CIPHER_AES_ECB || algo == VC_CIPHER_AES_CBC) && (kl == 16 || kl == 24 || kl == 32))
        CHECK(st == VC_OK || (st == VC_ERR && nlive >= 256), "create valid (algo %u kl %u, %d live) -> %d", algo, kl, nlive, st);
    else               CHECK(st > 0, "create invalid algo/key (algo %u kl %u) -> %d (want a device error)", algo, kl, st);
    if (st == VC_OK) {
        if (nlive < MAXM) { live[nlive] = (struct m){ h, algo, op, kl, { 0 } }; memcpy(live[nlive].key, key, kl); nlive++; }
        else vc_session_destroy(h);
    }
}

static void op_cipher(void) {
    int pick = (int)(rnd() % 10);
    struct m *s = nlive ? &live[rnd() % nlive] : NULL;
    uint64_t h; uint32_t algo, op;
    if (pick < 7 && s) { h = s->h; algo = s->algo; op = s->op; }
    else if (pick == 7 && s) { h = s->h; algo = s->algo; op = s->op == 1 ? 2 : 1; }          /* wrong direction */
    else if (pick == 8 && nstale) { h = stale[rnd() % nstale]; algo = VC_CIPHER_AES_CBC; op = 1; }
    else { h = rnd(); algo = VC_CIPHER_AES_CBC; op = 1; }                                   /* random handle */
    uint32_t len = rnd() % 6 == 0 ? (uint32_t)(rnd() % 100) : 16 * (uint32_t)(1 + rnd() % (rnd() % 4 ? 8 : 1024));
    if (rnd() % 50 == 0) len = VC_MAX_DATA + 16;
    uint32_t ivl = algo == VC_CIPHER_AES_CBC ? 16 : 0;
    if (rnd() % 20 == 0) ivl = (uint32_t[]){ 0, 8, 16, 32 }[rnd() % 4];
    static uint8_t in[VC_MAX_DATA + 64], out[VC_MAX_DATA + 64], want[VC_MAX_DATA + 64];
    uint8_t iv[32]; rbytes(iv, 32); rbytes(in, len < sizeof in ? len : sizeof in);
    int st = vc_cipher(h, algo, op, ivl ? iv : NULL, ivl, in, out, len);

    int arg_bad = len == 0 || len > VC_MAX_DATA || (algo == VC_CIPHER_AES_CBC && ivl != 16) || (algo == VC_CIPHER_AES_ECB && ivl != 0);
    int is_live = s && h == s->h;
    if (arg_bad)                       CHECK(st == VC_E_ARG, "cipher bad args (len %u ivl %u) -> %d", len, ivl, st);
    else if (broken && is_live && op == s->op) CHECK(st == VC_E_IO, "cipher on broken device -> %d", st);
    else if (!is_live)                 CHECK(st == VC_INVSESS || (broken && st == VC_E_IO), "cipher unknown/stale handle -> %d", st);
    else if (op != s->op)              CHECK(st == VC_E_ARG, "cipher wrong direction -> %d", st);
    else if (len % 16)                 CHECK(st == VC_ERR, "cipher len %u -> %d (want device ERR)", len, st);
    else {
        CHECK(st == VC_OK, "cipher valid (algo %u kl %u len %u) -> %d", algo, s->kl, len, st);
        if (st == VC_OK) {
            int ol; EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
            EVP_CipherInit_ex(c, evp(algo, s->kl), NULL, s->key, ivl ? iv : NULL, op == 1);
            EVP_CIPHER_CTX_set_padding(c, 0); EVP_CipherUpdate(c, want, &ol, in, (int)len); EVP_CIPHER_CTX_free(c);
            CHECK(memcmp(out, want, len) == 0, "cipher output != OpenSSL (algo %u kl %u len %u)", algo, s->kl, len);
            n_ok++;
        }
    }
}

static void op_destroy(void) {
    if (nlive && rnd() % 4) {
        int i = (int)(rnd() % nlive);
        int st = vc_session_destroy(live[i].h);
        if (broken) CHECK(st == VC_E_IO, "destroy on broken device -> %d", st);
        else {
            CHECK(st == VC_OK, "destroy live -> %d", st);
            if (st == VC_OK) live[i] = live[--nlive];
        }
    } else if (nstale && rnd() % 2) {
        int st = vc_session_destroy(stale[rnd() % nstale]);
        CHECK(st == VC_INVSESS, "destroy stale handle -> %d (must never touch the device)", st);
    }
}

static void op_break(void) {                        /* real NEEDS_RESET on the device */
    if (!nlive || broken) return;
    int st = vc_test_malformed(live[0].h);
    CHECK(st == VC_E_IO, "malformed request -> %d", st);
    broken = 1; n_break++;
}

static void op_reopen(int close_first) {
    /* Contract: vc_open() on an open, healthy driver is a no-op; on a broken
     * driver it resets and reopens; after vc_close() it opens afresh. Only the
     * last two start a new generation (old handles become stale). */
    int resets = close_first || broken;
    if (close_first) vc_close();
    CHECK(vc_open(0) == 0, "vc_open (close_first %d, broken %d)", close_first, broken);
    if (resets) { make_stale(); broken = 0; n_reopen++; }
}

static void op_exhaust(void) {                      /* fill the table, check ERR, free it */
    if (broken) return;
    static uint64_t hs[300]; int n = 0, st = VC_OK;
    uint8_t key[16] = { 1 };
    while (n < 300 && (st = vc_session_create(VC_CIPHER_AES_ECB, 1, key, 16, &hs[n])) == VC_OK) n++;
    CHECK(st == VC_ERR && nlive + n == 256, "exhaustion: %d live + %d new, then %d (want 256 total, then ERR)", nlive, n, st);
    for (int i = 0; i < n; i++) CHECK(vc_session_destroy(hs[i]) == VC_OK, "destroy during exhaustion");
    n_exhaust++;
}

/* ABA: a destroyed session's handle must stay dead even when the device hands
 * the same id to a NEW session (with a different key). */
static void aba_check(void) {
    uint8_t k1[16] = { 1 }, k2[16] = { 2 }, iv[16] = { 0 }, pt[16] = { 0 }, out[16];
    uint64_t a, b;
    if (vc_session_create(VC_CIPHER_AES_CBC, 1, k1, 16, &a) != VC_OK) { CHECK(0, "aba: create A"); return; }
    vc_session_destroy(a);
    if (vc_session_create(VC_CIPHER_AES_CBC, 1, k2, 16, &b) != VC_OK) { CHECK(0, "aba: create B"); return; }
    int st = vc_cipher(a, VC_CIPHER_AES_CBC, 1, iv, 16, pt, out, 16);
    int st2 = vc_session_destroy(a);
    printf("ABA check: handles A=%#llx B=%#llx; using A after destroy -> %s, destroying A again -> %s\n",
           (unsigned long long)a, (unsigned long long)b, vc_status_name(st), vc_status_name(st2));
    CHECK(st == VC_INVSESS, "aba: dead handle A ran on B's session (status %d)", st);
    CHECK(st2 == VC_INVSESS, "aba: destroying dead handle A destroyed something (status %d)", st2);
    if (st2 != VC_OK) vc_session_destroy(b);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    long n = argc > 1 ? atol(argv[1]) : 20000;
    r = (argc > 2 ? strtoull(argv[2], NULL, 0) : 1) * 2 + 1;     /* distinct, odd, non-zero */
    if (vc_open(0) != 0) return 2;
    aba_check();
    if (argc > 3 && !strcmp(argv[3], "aba")) { vc_close(); return fails != 0; }
    for (ops = 1; ops <= (unsigned long)n; ops++) {
        unsigned x = (unsigned)(rnd() % 1000);
        if (x < 300) op_create();
        else if (x < 800) op_cipher();
        else if (x < 970) op_destroy();
        else if (x < 985) op_break();
        else if (x < 992) op_reopen(0);             /* vc_open alone: must recover a broken driver */
        else if (x < 998) op_reopen(1);
        else op_exhaust();
        if (broken && rnd() % 4 == 0) op_reopen(0);
        if (!broken) CHECK(vc_test_tracked() == nlive, "library tracks %d sessions, model has %d", vc_test_tracked(), nlive);
    }
    if (broken) op_reopen(0);
    for (int i = 0; i < nlive; i++) CHECK(vc_session_destroy(live[i].h) == VC_OK, "final destroy");
    CHECK(vc_test_tracked() == 0, "sessions left in library: %d", vc_test_tracked());
    vc_close();
    printf("== %ld ops (%lu verified ciphers, %lu device breaks, %lu reopens, %lu exhaustions): %lu failures ==\n",
           n, n_ok, n_break, n_reopen, n_exhaust, fails);
    return fails != 0;
}
