/* devcrypto-stress.c - vHSM for QNX: /dev/crypto under load (devcrypto + our plugin).
 *
 *   devcrypto-stress threads N SECS   N threads, own sessions, one shared fd, random ops vs OpenSSL
 *   devcrypto-stress threadsfd N SECS same, but every thread opens its own /dev/crypto fd
 *   (the acceptance test is N separate single-threaded processes: our clients use
 *    /dev/crypto from one thread per process)
 *   devcrypto-stress shared SECS      2 threads share ONE CBC session, different IVs
 *   devcrypto-stress sharedmac SECS   2 threads share ONE CMAC session, different messages
 *   devcrypto-stress sharedhmac SECS  2 threads share ONE HMAC-SHA256 session (software algorithm)
 * Random ops cover AES-ECB/CBC/CMAC (device) and SHA-256 / HMAC-SHA256 (software).
 *   devcrypto-stress capacity         open sessions (one op each) until the device is full
 *   devcrypto-stress hold N           open N sessions and sleep (to be killed with -9)
 *
 * Client only: -ldevcr-ioctl (+ -lcrypto as the reference).
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <crypto/cryptodev.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/hmac.h>

static int main_fd;
static __thread int fd;          /* per thread: "threadsfd" gives each thread its own */
static int own_fd;

static int gsession(uint32_t cipher, const uint8_t *key, uint32_t kl, uint32_t mac, uint32_t *ses) {
    struct session_op s; memset(&s, 0, sizeof s);
    s.cipher = cipher; s.key = (uint8_t *)key; s.keylen = cipher ? kl : 0;
    s.mac = mac; s.mackey = (uint8_t *)key; s.mackeylen = mac ? kl : 0;
    if (ioctl(fd, CIOCGSESSION, &s) == -1) return errno ? errno : EIO;
    *ses = (uint32_t)s.ses; return 0;
}
static void fsession(uint32_t ses) { ioctl(fd, CIOCFSESSION, &ses); }
static int crypt_op(uint32_t ses, int op, const uint8_t *src, uint8_t *dst, uint32_t len, const uint8_t *iv, uint8_t *mac) {
    struct crypt_op c; memset(&c, 0, sizeof c);
    static const uint8_t zero_iv[16];
    c.ses = ses; c.op = (uint16_t)op; c.len = len; c.src = (uint8_t *)src; c.dst = dst; c.mac = mac;
    c.iv = (uint8_t *)(iv ? iv : zero_iv);          /* always pass an IV */
    return ioctl(fd, CIOCCRYPT, &c) == -1 ? (errno ? errno : EIO) : 0;
}

static const EVP_CIPHER *evp(int ecb, uint32_t kl) {
    if (ecb) return kl == 16 ? EVP_aes_128_ecb() : kl == 24 ? EVP_aes_192_ecb() : EVP_aes_256_ecb();
    return kl == 16 ? EVP_aes_128_cbc() : kl == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc();
}
static void ref_cipher(int ecb, int enc, const uint8_t *key, uint32_t kl, const uint8_t *iv, const uint8_t *in, uint8_t *out, uint32_t n) {
    int ol; EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_CipherInit_ex(c, evp(ecb, kl), NULL, key, ecb ? NULL : iv, enc);
    EVP_CIPHER_CTX_set_padding(c, 0); EVP_CipherUpdate(c, out, &ol, in, (int)n); EVP_CIPHER_CTX_free(c);
}
static void ref_cmac(const uint8_t *key, uint32_t kl, const uint8_t *m, size_t n, uint8_t tag[16]) {
    const char *cn = kl == 16 ? "AES-128-CBC" : kl == 24 ? "AES-192-CBC" : "AES-256-CBC";
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "CMAC", NULL); EVP_MAC_CTX *x = EVP_MAC_CTX_new(mac); size_t ol;
    OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, (char *)cn, 0), OSSL_PARAM_construct_end() };
    EVP_MAC_init(x, key, kl, p); EVP_MAC_update(x, m, n); EVP_MAC_final(x, tag, &ol, 16);
    EVP_MAC_CTX_free(x); EVP_MAC_free(mac);
}

static volatile int stop;
struct tstat { unsigned long ops, wrong, errors; int first_err; unsigned long err_by[4], wrong_by[8]; };   /* wrong_by: ECB enc/dec, CBC enc/dec, CMAC, SHA, HMAC */   /* 0 session, 1 ECB/CBC op, 2 CMAC op */

static uint64_t rnd(uint64_t *r) { *r ^= *r << 13; *r ^= *r >> 7; *r ^= *r << 17; return *r; }
#define RND() rnd(&r)

/* "shared" mode: two of these threads use the SAME CBC session */
static uint8_t shared_key[16] = { 9 };
struct sh { uint32_t ses; uint8_t ivb; unsigned long ops, wrong; };
static void *shared_hmac_fn(void *p) {
    fd = main_fd;
    struct sh *s = p; uint8_t msg[1500], tag[32], want[32]; unsigned int wl;
    while (!stop) {
        size_t n = 1 + (s->ops * 37 + s->ivb) % sizeof msg;
        for (size_t i = 0; i < n; i++) msg[i] = (uint8_t)(i * s->ivb + s->ops);
        if (crypt_op(s->ses, COP_ENCRYPT, msg, NULL, (uint32_t)n, NULL, tag)) continue;
        HMAC(EVP_sha256(), shared_key, 16, msg, n, want, &wl);
        s->ops++; if (memcmp(tag, want, 32)) s->wrong++;
    }
    return NULL;
}

static void *shared_mac_fn(void *p) {
    fd = main_fd;
    struct sh *s = p; uint8_t msg[1500], tag[16], want[16];
    while (!stop) {
        size_t n = 1 + (s->ops * 37 + s->ivb) % sizeof msg;
        for (size_t i = 0; i < n; i++) msg[i] = (uint8_t)(i * s->ivb + s->ops);
        if (crypt_op(s->ses, COP_ENCRYPT, msg, NULL, (uint32_t)n, NULL, tag)) continue;
        ref_cmac(shared_key, 16, msg, n, want);
        s->ops++; if (memcmp(tag, want, 16)) s->wrong++;
    }
    return NULL;
}

static void *shared_fn(void *p) {
    fd = main_fd;
    struct sh *s = p; uint8_t iv[16], in[4096], out[4096], want[4096];
    memset(iv, s->ivb, 16);
    while (!stop) {
        for (int i = 0; i < 4096; i++) in[i] = (uint8_t)(i * s->ivb + s->ops);
        if (crypt_op(s->ses, COP_ENCRYPT, in, out, 4096, iv, NULL)) continue;
        ref_cipher(0, 1, shared_key, 16, iv, in, want, 4096);
        s->ops++; if (memcmp(out, want, 4096)) s->wrong++;
    }
    return NULL;
}

static void *worker(void *arg) {
    struct tstat *st = arg;
    fd = own_fd ? open("/dev/crypto", O_RDWR) : main_fd;
    uint64_t r = ((uint64_t)(uintptr_t)arg * 2654435761u + (uint64_t)time(NULL)) | 1;
    static __thread uint8_t in[40000], out[40000], want[40000];
    while (!stop) {
        uint8_t key[32], iv[16]; for (int i = 0; i < 32; i++) key[i] = (uint8_t)RND(); for (int i = 0; i < 16; i++) iv[i] = (uint8_t)RND();
        uint32_t kl = (uint32_t[]){ 16, 24, 32 }[RND() % 3];
        int kind = (int)(RND() % 5);                      /* 0 ECB, 1 CBC, 2 CMAC, 3 SHA-256, 4 HMAC-SHA256 */
        uint32_t ses;
        int e;
        if (kind == 3)      e = gsession(0, key, 0, CRYPTO_SHA2_256, &ses);
        else if (kind == 4) e = gsession(0, key, kl, CRYPTO_SHA2_256_HMAC, &ses);
        else e = gsession(kind == 2 ? 0 : kind == 0 ? CRYPTO_AES_ECB : CRYPTO_AES_CBC, key, kl,
                          kind == 2 ? CRYPTO_AES_CMAC : 0, &ses);
        if (e) { st->errors++; st->err_by[0]++; if (!st->first_err) st->first_err = e; continue; }
        for (int k = 0; k < 8 && !stop; k++) {          /* several ops per session */
            uint32_t big = (uint32_t)(RND() % 4 == 0);
            uint32_t n = kind >= 2 ? (uint32_t)(RND() % (big ? 40000 : 64)) : 16 * (uint32_t)(1 + RND() % (big ? 2500 : 8));
            for (uint32_t i = 0; i < n; i++) in[i] = (uint8_t)RND();
            st->ops++;
            if (kind >= 3) {                              /* software SHA-256 / HMAC-SHA256 */
                uint8_t tag[32], rt[32]; unsigned int wl;
                e = crypt_op(ses, COP_ENCRYPT, n ? in : iv, NULL, n, NULL, tag);
                if (e) { st->errors++; st->err_by[2]++; if (!st->first_err) st->first_err = e; continue; }
                if (kind == 3) EVP_Digest(in, n, rt, &wl, EVP_sha256(), NULL);
                else HMAC(EVP_sha256(), key, (int)kl, in, n, rt, &wl);
                if (memcmp(tag, rt, 32)) { st->wrong++; st->wrong_by[kind + 2]++; }
            } else if (kind == 2) {
                uint8_t tag[16], rt[16];
                e = crypt_op(ses, COP_ENCRYPT, n ? in : iv, NULL, n, NULL, tag);
                if (e) { st->errors++; st->err_by[2]++; if (!st->first_err) st->first_err = e; continue; }
                ref_cmac(key, kl, in, n, rt);
                if (memcmp(tag, rt, 16)) { st->wrong++; st->wrong_by[4]++; }
            } else {
                int enc = (int)(RND() & 1);
                e = crypt_op(ses, enc ? COP_ENCRYPT : COP_DECRYPT, in, out, n, iv, NULL);
                if (e) { st->errors++; st->err_by[1]++; if (!st->first_err) st->first_err = e; continue; }
                ref_cipher(kind == 0, enc, key, kl, iv, in, want, n);
                if (memcmp(out, want, n)) {
                    st->wrong++; st->wrong_by[kind * 2 + (enc ? 0 : 1)]++;
                    if (st->wrong <= 2) {                 /* where does it differ? */
                        uint32_t first = 0; while (first < n && out[first] == want[first]) first++;
                        printf("WRONG %s %s kl %u len %u: first diff at byte %u (block %u)\n", kind ? "CBC" : "ECB",
                               enc ? "enc" : "dec", kl, n, first, first / 16);
                    }
                }
            }
        }
        fsession(ses);
    }
    return NULL;
}

static int capacity(void) {
    static uint32_t ses[1024]; int n = 0, e = 0;
    uint8_t key[16] = { 7 }, buf[16] = { 0 }, iv[16] = { 0 };
    while (n < 1024) {
        if ((e = gsession(CRYPTO_AES_CBC, key, 16, 0, &ses[n])) != 0) break;
        if ((e = crypt_op(ses[n], COP_ENCRYPT, buf, buf, 16, iv, NULL)) != 0) { fsession(ses[n]); break; }   /* device session now exists */
        n++;
    }
    for (int i = 0; i < n; i++) fsession(ses[i]);
    printf("capacity: %d sessions, then %s\n", n, strerror(e));
    return n;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    fd = main_fd = open("/dev/crypto", O_RDWR);
    if (fd == -1) { perror("open /dev/crypto"); return 2; }
    const char *mode = argc > 1 ? argv[1] : "threads";

    if (!strcmp(mode, "capacity")) return capacity() > 0 ? 0 : 1;

    if (!strcmp(mode, "churn")) {                    /* open, one op, close; must never run out */
        int n = argc > 2 ? atoi(argv[2]) : 1000; uint8_t key[32] = { 5 }, buf[16] = { 0 }, iv[16] = { 0 };
        for (int i = 0; i < n; i++) {
            uint32_t s; int mac = i % 2;
            int e = gsession(mac ? 0 : CRYPTO_AES_CBC, key, 16, mac ? CRYPTO_AES_CMAC : 0, &s);
            if (!e) { e = crypt_op(s, COP_ENCRYPT, buf, mac ? NULL : buf, 16, iv, mac ? buf : NULL); fsession(s); }
            if (e) { printf("churn: failed at cycle %d of %d: %s\n", i, n, strerror(e)); return 1; }
        }
        printf("churn: %d open/op/close cycles OK\n", n);
        if (argc > 3) { printf("churn: sessions closed, holding /dev/crypto open for %s s\n", argv[3]); sleep((unsigned)atoi(argv[3])); }
        return 0;
    }

    if (!strcmp(mode, "hold")) {
        int n = argc > 2 ? atoi(argv[2]) : 10; uint8_t key[16] = { 3 }, buf[16] = { 0 }, iv[16] = { 0 };
        for (int i = 0; i < n; i++) { uint32_t s; if (!gsession(CRYPTO_AES_CBC, key, 16, 0, &s)) crypt_op(s, COP_ENCRYPT, buf, buf, 16, iv, NULL); }
        uint32_t m; if (!gsession(0, key, 16, CRYPTO_AES_CMAC, &m)) crypt_op(m, COP_ENCRYPT, buf, NULL, 16, NULL, buf);
        for (;;) pause();
    }

    if (!strcmp(mode, "shared") || !strcmp(mode, "sharedmac") || !strcmp(mode, "sharedhmac")) {   /* ONE session */
        int secs = argc > 2 ? atoi(argv[2]) : 5, mac = !strcmp(mode, "sharedmac"), hm = !strcmp(mode, "sharedhmac");
        uint32_t ses;
        if (gsession(mac || hm ? 0 : CRYPTO_AES_CBC, shared_key, 16, hm ? CRYPTO_SHA2_256_HMAC : mac ? CRYPTO_AES_CMAC : 0, &ses)) {
            puts("session failed"); return 1;
        }
        struct sh a = { ses, 0x11, 0, 0 }, b = { ses, 0x22, 0, 0 };
        void *(*fn)(void *) = hm ? shared_hmac_fn : mac ? shared_mac_fn : shared_fn;
        pthread_t t1, t2; pthread_create(&t1, NULL, fn, &a); pthread_create(&t2, NULL, fn, &b);
        sleep((unsigned)secs); stop = 1; pthread_join(t1, NULL); pthread_join(t2, NULL);
        printf("shared %s session: %lu ops, %lu wrong\n", hm ? "HMAC-SHA256" : mac ? "CMAC" : "CBC", a.ops + b.ops, a.wrong + b.wrong);
        return (a.wrong + b.wrong) ? 1 : 0;
    }

    own_fd = !strcmp(mode, "threadsfd");
    int nth = argc > 2 ? atoi(argv[2]) : 4, secs = argc > 3 ? atoi(argv[3]) : 10;
    pthread_t th[64]; static struct tstat st[64];
    for (int i = 0; i < nth; i++) pthread_create(&th[i], NULL, worker, &st[i]);
    sleep((unsigned)secs); stop = 1;
    unsigned long ops = 0, wrong = 0, errors = 0, eb[3] = { 0 }; int fe = 0;
    for (int i = 0; i < nth; i++) {
        pthread_join(th[i], NULL);
        ops += st[i].ops; wrong += st[i].wrong; errors += st[i].errors;
        for (int k = 0; k < 3; k++) eb[k] += st[i].err_by[k];
        if (!fe) fe = st[i].first_err;
    }
    if (errors) printf("errors: %lu at session open, %lu in ECB/CBC ops, %lu in CMAC ops\n", eb[0], eb[1], eb[2]);
    unsigned long wb[8] = { 0 };
    for (int i = 0; i < nth; i++)
        for (int k = 0; k < 8; k++) wb[k] += st[i].wrong_by[k];
    if (wrong) printf("wrong: ECB enc %lu dec %lu, CBC enc %lu dec %lu, CMAC %lu, SHA %lu, HMAC %lu\n",
                      wb[0], wb[1], wb[2], wb[3], wb[4], wb[5], wb[6]);
    printf("pid %d: %d threads (%s), %lu ops, %lu wrong, %lu errors%s%s\n", (int)getpid(), nth,
           own_fd ? "own fd each" : "one shared fd", ops, wrong, errors,
           fe ? " (first: " : "", fe ? strerror(fe) : "");
    if (fe) printf(")\n");
    return wrong || errors ? 1 : 0;
}
