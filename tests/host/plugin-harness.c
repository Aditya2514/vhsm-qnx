/* plugin-harness.c - vHSM for QNX: devcrypto-virtio.c + cmac.c on the host, under ASan/UBSan.
 *
 * Mock libvcrypto (OpenSSL) with the REAL library's semantics: argument checks,
 * local INVSESS for unknown/stale handles, generation-tagged handles, and fault
 * injection (a fault breaks the device until vc_open() resets it; a reset loses
 * every session). A mock devcrypto drives many state contexts with random
 * operation sequences and an independent OpenSSL model checks every output
 * (CBC chaining across calls, incremental CMAC, truncated tags).
 *
 *   plugin-harness [ops] [seed] [fault_rate] [trace_from_call] [contexts]
 *   contexts > 256 (device sessions) forces the plugin's LRU eviction
 *   fault_rate N: about one fault every N operations (0 = none)
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/hmac.h>
#include <crypto/devcrypto_plugin.h>
#include "vcrypto.h"

/* ======================= mock libvcrypto ======================= */
#define MAXS 256
static struct { int used; uint32_t algo, op, kl; uint8_t key[32]; unsigned long born; uint64_t gen, ser; } sess[MAXS];
static unsigned long trace_from = (unsigned long)-1;
static int is_open, broken, live;
static long fault_in = -1;            /* >0: count down calls, at 0 inject a fault */
static unsigned long calls, faults, reopens;
static uint64_t gen, ser;
/* same handle layout as the real library: gen 16 | serial 24 | device id 24 */
#define H(dev, s) (((gen & 0xFFFF) << 48) | (((s) & 0xFFFFFF) << 24) | (dev))
#define DEVID(h) ((h) & 0xFFFFFF)
#define STALE(h) (((h) >> 48) != (gen & 0xFFFF) || DEVID(h) >= MAXS || !sess[DEVID(h)].used || \
                  sess[DEVID(h)].ser != (((h) >> 24) & 0xFFFFFF))

static int faulty(void) {
    calls++;
    if (broken) return 1;
    if (fault_in > 0 && --fault_in == 0) { broken = 1; faults++; return 1; }
    return 0;
}
const char *vc_status_name(int s) { static char b[16]; snprintf(b, sizeof b, "%d", s); return b; }
int vc_open(int v) {
    (void)v;
    if (is_open && broken) { memset(sess, 0, sizeof sess); live = 0; broken = 0; is_open = 0; reopens++; }
    if (!is_open) gen++;
    is_open = 1;
    return 0;
}
void vc_close(void) { memset(sess, 0, sizeof sess); live = 0; is_open = 0; broken = 0; }
int vc_session_create(uint32_t algo, uint32_t op, const uint8_t *key, uint32_t kl, uint64_t *sid) {
    if (!key || !sid || kl == 0 || kl > VC_MAX_KEY || (op != VC_OP_ENCRYPT && op != VC_OP_DECRYPT)) return VC_E_ARG;
    if (!is_open) return VC_E_ARG;
    if (faulty()) return VC_E_IO;
    if (kl != 16 && kl != 24 && kl != 32) return VC_ERR;
    for (int i = 0; i < MAXS; i++) if (!sess[i].used) {
        sess[i].used = 1; sess[i].algo = algo; sess[i].op = op; sess[i].kl = kl; memcpy(sess[i].key, key, kl); sess[i].born = calls; sess[i].gen = gen;
        if (calls >= trace_from) printf("  [call %lu] create slot %d algo %u op %u gen %llu\n", calls, i, algo, op, (unsigned long long)gen);
        sess[i].ser = ++ser & 0xFFFFFF;
        *sid = H((uint64_t)i, sess[i].ser); live++; return VC_OK; }
    return VC_ERR;                                   /* table full, like QEMU */
}
int vc_session_valid(uint64_t sid) { return is_open && !STALE(sid); }
int vc_irq_mode(void) { return 0; }
int vc_session_destroy(uint64_t sid) {
    if (!is_open) return VC_E_ARG;
    if (calls >= trace_from) printf("  [call %lu] destroy handle gen %llu slot %llu%s\n", calls + 1, (unsigned long long)(sid >> 48), (unsigned long long)DEVID(sid), STALE(sid) ? " (STALE)" : "");
    if (STALE(sid)) return VC_INVSESS;
    if (faulty()) return VC_E_IO;
    sid = DEVID(sid);
    sess[sid].used = 0; live--; return VC_OK;
}
static const EVP_CIPHER *evp(uint32_t algo, uint32_t kl) {
    if (algo == VC_CIPHER_AES_ECB) return kl == 16 ? EVP_aes_128_ecb() : kl == 24 ? EVP_aes_192_ecb() : EVP_aes_256_ecb();
    return kl == 16 ? EVP_aes_128_cbc() : kl == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc();
}
static int vc_cipher_real(uint64_t sid, uint32_t algo, uint32_t op, const uint8_t *iv, uint32_t ivl,
              const uint8_t *src, uint8_t *dst, uint32_t len);
int vc_cipher(uint64_t sid, uint32_t algo, uint32_t op, const uint8_t *iv, uint32_t ivl,
              const uint8_t *src, uint8_t *dst, uint32_t len) {
    int st = vc_cipher_real(sid, algo, op, iv, ivl, src, dst, len);
    if (calls >= trace_from) printf("  [call ~%lu] cipher gen %llu slot %llu algo %u op %u len %u -> %d\n", calls,
        (unsigned long long)(sid >> 48), (unsigned long long)DEVID(sid), algo, op, len, st);
    return st;
}
static int vc_cipher_real(uint64_t sid, uint32_t algo, uint32_t op, const uint8_t *iv, uint32_t ivl,
              const uint8_t *src, uint8_t *dst, uint32_t len) {
    if (!src || !dst || len == 0 || len > VC_MAX_DATA) return VC_E_ARG;
    if (op != VC_OP_ENCRYPT && op != VC_OP_DECRYPT) return VC_E_ARG;
    if (algo == VC_CIPHER_AES_CBC && (ivl != 16 || !iv)) return VC_E_ARG;
    if (algo == VC_CIPHER_AES_ECB && ivl != 0) return VC_E_ARG;
    if (algo != VC_CIPHER_AES_CBC && algo != VC_CIPHER_AES_ECB) return VC_E_ARG;
    if (!is_open) return VC_E_ARG;
    if (STALE(sid)) return VC_INVSESS;
    sid = DEVID(sid);
    if (sess[sid].algo != algo || sess[sid].op != op) return VC_E_ARG;
    if (faulty()) return VC_E_IO;
    if (len % 16) return VC_ERR;
    uint8_t *tmp = malloc(len); int ol;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_CipherInit_ex(c, evp(algo, sess[sid].kl), NULL, sess[sid].key, iv, op == VC_OP_ENCRYPT);
    EVP_CIPHER_CTX_set_padding(c, 0); EVP_CipherUpdate(c, tmp, &ol, src, (int)len); EVP_CIPHER_CTX_free(c);
    memcpy(dst, tmp, len); free(tmp);                /* output only on success, like the real library */
    return VC_OK;
}

/* ======================= mock devcrypto ======================= */
static const devcrypto_algorithm_t *reg[8]; static int nreg;
int devcrypto_plugin_register_algorithm(const devcrypto_algorithm_t *a) { reg[nreg++] = a; return 0; }
static unsigned long warnings;
void devcrypto_log(devcrypto_logtype_t t, const char *fmt, ...) {
    if (t == DEVCRYPTO_LOGTYPE_WARNING) warnings++;
    if (t == DEVCRYPTO_LOGTYPE_INFO && strstr(fmt, "evicted")) {        /* plugin statistics on unload */
        va_list ap; va_start(ap, fmt); printf("plugin: "); vprintf(fmt, ap); printf("\n"); va_end(ap);
    }
}
extern devcrypto_plugin_ops_t devcrypto_plugin_ops;

static const devcrypto_algorithm_t *find(uint32_t type) {
    for (int i = 0; i < nreg; i++) if (reg[i]->type == type) return reg[i];
    return NULL;
}

/* ======================= model + random driver ======================= */
static uint64_t r = 0x9E3779B97F4A7C15ULL;
static uint64_t rnd(void) { r ^= r << 13; r ^= r >> 7; r ^= r << 17; return r; }
static void rbytes(uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)rnd(); }

static uint8_t keypool[4][32];
#define MAXCTX 400
static int NCTX = 12;            /* argv[5]: > 256 forces device-session eviction; argv[6]: plugin -o options */
struct ctx {
    devcrypto_state_ctx_t s; uint32_t type;
    int inited; uint8_t key[32]; uint32_t kl; uint8_t iv[16];         /* cipher model */
    uint8_t *macbuf; size_t maclen; int mac_open;                      /* mac model    */
};
static struct ctx C[MAXCTX];
static unsigned long ops, fails;
static unsigned long fault_rate = 50;

static void model_cipher(struct ctx *c, int enc, const uint8_t *in, uint8_t *out, uint32_t n) {
    int ol; EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    uint32_t algo = c->type == CRYPTO_AES_ECB ? VC_CIPHER_AES_ECB : VC_CIPHER_AES_CBC;
    EVP_CipherInit_ex(x, evp(algo, c->kl), NULL, c->key, algo == VC_CIPHER_AES_CBC ? c->iv : NULL, enc);
    EVP_CIPHER_CTX_set_padding(x, 0); EVP_CipherUpdate(x, out, &ol, in, (int)n); EVP_CIPHER_CTX_free(x);
    if (algo == VC_CIPHER_AES_CBC && n) memcpy(c->iv, enc ? out + n - 16 : in + n - 16, 16);
}
static void model_cmac(const uint8_t *key, uint32_t kl, const uint8_t *m, size_t n, uint8_t tag[16]) {
    const char *cn = kl == 16 ? "AES-128-CBC" : kl == 24 ? "AES-192-CBC" : "AES-256-CBC";
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "CMAC", NULL); EVP_MAC_CTX *x = EVP_MAC_CTX_new(mac); size_t ol;
    OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, (char *)cn, 0), OSSL_PARAM_construct_end() };
    EVP_MAC_init(x, key, kl, p); EVP_MAC_update(x, m, n); EVP_MAC_final(x, tag, &ol, 16);
    EVP_MAC_CTX_free(x); EVP_MAC_free(mac);
}
#define FAIL(...) do { fails++; if (fails <= 10) { printf("FAIL op %lu: ", ops); printf(__VA_ARGS__); printf("\n"); } } while (0)

static void step(void) {
    int ci = (int)(rnd() % NCTX);
    struct ctx *c = &C[ci];
    const devcrypto_algorithm_t *a = c->s.alg;
    ops++;
    if (calls >= trace_from) printf("op %lu: ctx %d (type %u)\n", ops, ci, c->type);
    if (fault_rate && rnd() % fault_rate == 0) fault_in = 1 + (long)(rnd() % 4);   /* a device fault soon */

    if (rnd() % 97 == 0) {                                        /* close and reopen the client session */
        a->uninit(&c->s);
        free(c->macbuf); c->macbuf = NULL; c->maclen = 0; c->mac_open = 0; c->inited = 0;
        if (a->init(&c->s) != EOK) FAIL("alg init");
        return;
    }
    if (c->type == CRYPTO_SHA2_256 || c->type == CRYPTO_SHA2_256_HMAC) {   /* software algorithms */
        int hm = c->type == CRYPTO_SHA2_256_HMAC;
        if (!c->mac_open || rnd() % 10 == 0) {
            int e;
            if (hm) { c->kl = (uint32_t)(rnd() % 150); rbytes(c->key, c->kl > 32 ? 32 : c->kl);
                      for (uint32_t i = 32; i < c->kl; i++) c->key[i % 32] ^= (uint8_t)i;   /* key bytes beyond 32 repeat */
                      static uint8_t bigkey[150]; for (uint32_t i = 0; i < c->kl; i++) bigkey[i] = c->key[i % 32];
                      e = a->mac.ops.init(&c->s, bigkey, c->kl); }
            else e = a->digest.ops.init(&c->s);
            if (e != EOK) { FAIL("%s init %d", hm ? "hmac" : "sha", e); return; }
            free(c->macbuf); c->macbuf = NULL; c->maclen = 0; c->mac_open = 1;
        }
        int r3 = (int)(rnd() % 6);
        if (r3 < 3) {                                   /* update */
            size_t n = rnd() % 4 ? rnd() % 100 : rnd() % 20000;
            uint8_t *d = malloc(n + 1); rbytes(d, n);
            int e = hm ? a->mac.ops.update(&c->s, d, (uint32_t)n) : a->digest.ops.update(&c->s, d, (uint32_t)n);
            if (e != EOK) FAIL("%s update %d", hm ? "hmac" : "sha", e);
            else { c->macbuf = realloc(c->macbuf, c->maclen + n + 1); memcpy(c->macbuf + c->maclen, d, n); c->maclen += n; }
            free(d);
        } else if (r3 == 3 && !hm) {                    /* digest copy into another SHA context */
            struct ctx *o = &C[rnd() % NCTX];
            if (o != c && o->type == CRYPTO_SHA2_256) {
                if (a->digest.ops.copy(&c->s, &o->s) != EOK) FAIL("sha copy");
                free(o->macbuf); o->macbuf = malloc(c->maclen + 1); memcpy(o->macbuf, c->macbuf ? c->macbuf : (uint8_t *)"", c->maclen);
                o->maclen = c->maclen; o->mac_open = 1;
            }
        } else {                                        /* final, sometimes truncated */
            uint8_t out[32], want[32]; uint32_t sz = rnd() % 5 == 0 ? 12 : 32; unsigned int wl;
            int e = hm ? a->mac.ops.final(&c->s, out, &sz) : a->digest.ops.final(&c->s, out, &sz);
            if (e != EOK) { FAIL("%s final %d", hm ? "hmac" : "sha", e); c->mac_open = 0; return; }
            if (hm) { static uint8_t bigkey[150]; for (uint32_t i = 0; i < c->kl; i++) bigkey[i] = c->key[i % 32];
                      HMAC(EVP_sha256(), bigkey, (int)c->kl, c->macbuf ? c->macbuf : (uint8_t *)"", c->maclen, want, &wl); }
            else EVP_Digest(c->macbuf ? c->macbuf : (uint8_t *)"", c->maclen, want, &wl, EVP_sha256(), NULL);
            if (memcmp(out, want, sz)) FAIL("%s len %zu: wrong output", hm ? "hmac" : "sha", c->maclen);
            free(c->macbuf); c->macbuf = NULL; c->maclen = 0;
            /* a digest context must be ready for the next message right after final(),
             * without a new init(); HMAC always gets init(key) first */
            c->mac_open = !hm && rnd() % 2;
        }
        return;
    }
    if (c->type != CRYPTO_AES_CMAC) {
        if (!c->inited || rnd() % 8 == 0) {                       /* (re)init: same or new key, new IV */
            int kpick = (int)(rnd() % 4); uint32_t kl = (uint32_t[]){16, 24, 32, 20}[rnd() % 4];
            uint8_t iv[16]; rbytes(iv, 16);
            int e = a->cipher.ops.init(&c->s, keypool[kpick], kl, iv, 16, (int)(rnd() & 1));
            if (kl == 20) { if (e == EOK) FAIL("20-byte key accepted"); c->inited = 0; return; }
            if (e != EOK) { FAIL("cipher init %d", e); c->inited = 0; return; }
            memcpy(c->key, keypool[kpick], kl); c->kl = kl; memcpy(c->iv, iv, 16); c->inited = 1;
        }
        int enc = (int)(rnd() & 1);
        uint32_t n = (rnd() % 6 == 0) ? (uint32_t)(rnd() % 3000) : 16 * (uint32_t)(rnd() % (rnd() % 4 ? 8 : 2600));
        uint8_t *in = malloc(n + 1), *out = malloc(n + 1), *want = malloc(n + 1);
        rbytes(in, n);
        uint32_t outsz = (rnd() % 20 == 0 && n >= 16) ? n - 16 : n;           /* sometimes too small */
        int inplace = rnd() % 4 == 0;
        uint8_t ivsave[16]; memcpy(ivsave, c->iv, 16);
        if (inplace) memcpy(out, in, n);
        uint32_t osz = outsz;
        int e = (enc ? a->cipher.ops.encrypt : a->cipher.ops.decrypt)(&c->s, inplace ? out : in, n, out, &osz);
        int bad_args = (n % 16) || outsz < n;
        if (bad_args) { if (e != EINVAL) FAIL("bad args (n %u out %u) gave %d", n, outsz, e); }
        else if (e != EOK) FAIL("cipher %s n %u: errno %d (faults injected so far %lu)", enc ? "enc" : "dec", n, e, faults);
        else {
            model_cipher(c, enc, in, want, n);
            if (osz != n || memcmp(out, want, n)) FAIL("cipher %s n %u: wrong output", enc ? "enc" : "dec", n);
        }
        if (e != EOK) memcpy(c->iv, ivsave, 16);
        free(in); free(out); free(want);
    } else {
        if (!c->mac_open || rnd() % 10 == 0) {                    /* start a message */
            int kpick = (int)(rnd() % 4); uint32_t kl = (uint32_t[]){16, 24, 32, 20}[rnd() % 4];
            int e = a->mac.ops.init(&c->s, keypool[kpick], kl);
            if (kl == 20) { if (e == EOK) FAIL("20-byte MAC key accepted"); c->mac_open = 0; return; }
            if (e != EOK) { FAIL("mac init %d", e); c->mac_open = 0; return; }
            memcpy(c->key, keypool[kpick], kl); c->kl = kl;
            free(c->macbuf); c->macbuf = NULL; c->maclen = 0; c->mac_open = 1;
        }
        if (rnd() % 3) {                                          /* update */
            size_t n = rnd() % 4 ? rnd() % 40 : rnd() % 20000;
            uint8_t *d = malloc(n + 1); rbytes(d, n);
            int e = a->mac.ops.update(&c->s, d, (uint32_t)n);
            if (e == EOK) { c->macbuf = realloc(c->macbuf, c->maclen + n + 1); memcpy(c->macbuf + c->maclen, d, n); c->maclen += n; }
            else { FAIL("mac update %d", e); c->mac_open = 0; }
            free(d);
        } else {                                                  /* final */
            uint8_t tag[16], want[16]; uint32_t sz = rnd() % 5 == 0 ? 4 : 16;
            int e = a->mac.ops.final(&c->s, tag, &sz);
            if (e == EOK) {
                model_cmac(c->key, c->kl, c->macbuf, c->maclen, want);
                if (memcmp(tag, want, sz) || (sz != 4 && sz != 16)) FAIL("cmac len %zu kl %u wrong", c->maclen, c->kl);
                free(c->macbuf); c->macbuf = NULL; c->maclen = 0;  /* final resets: next message on same key */
            } else { FAIL("mac final %d", e); c->mac_open = 0; }
        }
    }
}

int main(int argc, char **argv) {
    long n = argc > 1 ? atol(argv[1]) : 200000;
    if (argc > 2) r = strtoull(argv[2], NULL, 0) | 1;
    if (argc > 3) fault_rate = strtoul(argv[3], NULL, 0);
    for (int i = 0; i < 4; i++) rbytes(keypool[i], 32);
    if (devcrypto_plugin_ops.version != DEVCRYPTO_PLUGIN_VERSION || devcrypto_plugin_ops.init(argc > 6 ? argv[6] : "") != EOK) { puts("plugin init failed"); return 1; }
    if (!find(CRYPTO_AES_ECB) || !find(CRYPTO_AES_CBC) || !find(CRYPTO_AES_CMAC) ||
        !find(CRYPTO_SHA2_256) || !find(CRYPTO_SHA2_256_HMAC) || nreg != 5) { puts("registration wrong"); return 1; }
    if (argc > 4) trace_from = strtoul(argv[4], NULL, 0);
    if (argc > 5) { NCTX = atoi(argv[5]); if (NCTX < 3 || NCTX > MAXCTX) return 2; }
    uint32_t types[5] = { CRYPTO_AES_ECB, CRYPTO_AES_CBC, CRYPTO_AES_CMAC, CRYPTO_SHA2_256, CRYPTO_SHA2_256_HMAC };
    for (int i = 0; i < NCTX; i++) {
        C[i].type = types[i % 5]; C[i].s.alg = find(C[i].type);
        if (C[i].s.alg->init(&C[i].s) != EOK) { puts("alg init failed"); return 1; }
    }
    for (long i = 0; i < n; i++) step();
    if (calls >= trace_from) printf("== final uninit of all contexts ==\n");

    for (int i = 0; i < NCTX; i++) { C[i].s.alg->uninit(&C[i].s); free(C[i].macbuf); }
    int leaked = live;                                            /* every session must be gone now */
    for (int i = 0; i < MAXS; i++) if (sess[i].used)
        printf("LEFTOVER slot %d: algo %u op %u kl %u born at call %lu (gen %llu, current gen %llu)\n", i, sess[i].algo, sess[i].op, sess[i].kl, sess[i].born, (unsigned long long)sess[i].gen, (unsigned long long)gen);
    if (broken) { printf("device left BROKEN by a fault during final cleanup; next vc_open resets it\n"); vc_open(0); leaked = live; }
    devcrypto_plugin_ops.uninit();
    printf("%lu ops, %lu device calls, %lu faults injected, %lu resets, %lu warnings; "
           "sessions left after all contexts closed: %d; failures: %lu\n",
           ops, calls, faults, reopens, warnings, leaked, fails);
    return fails || leaked;
}
