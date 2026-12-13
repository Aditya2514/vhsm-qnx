/* qcrypto-vhsm.c - vHSM for QNX: a qcrypto plugin that forwards to /dev/crypto.
 *
 * QNX's qcrypto library is the recommended crypto API for applications. This
 * plugin lets qcrypto users reach the virtio-crypto device: every operation is
 * forwarded over the standard cryptodev ioctls to /dev/crypto, i.e. to devcrypto
 * running our devcrypto-virtio.so, which owns the device (one owner, many clients).
 *
 *   app --qcrypto API--> qcrypto-vhsm.so --/dev/crypto--> devcrypto + devcrypto-virtio.so --> device
 *
 * Algorithms (OpenSSL names, as the qcrypto plugin guide asks):
 *   aes-{128,192,256}-ecb, aes-{128,192,256}-cbc     ciphers (padding is applied by qcrypto itself)
 *   cmac-aes-{128,192,256}-cbc                       AES-CMAC
 * No key generation, no other algorithms. Keys come in through qcrypto's standard
 * key import (served by the system's OpenSSL plugin); every cipher and MAC
 * operation runs on the virtio-crypto device.
 *
 * Load it per application, without changing /etc/qcrypto.conf:
 *   qcrypto_init(QCRYPTO_INIT_LAZY, "vhsm");      (loads qcrypto-vhsm.so)
 *
 * One /dev/crypto connection per process, used behind one process-wide lock:
 * applications may call qcrypto from several threads, while our clients use
 * /dev/crypto from one thread at a time (a design rule of this project).
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <crypto/cryptodev.h>
#include <qcrypto/qcrypto.h>
#include <qcrypto/qcrypto_error.h>
#include <qcrypto/qcrypto_plugin.h>

#define AES_BLOCK 16
#define CHUNK     16384                /* bytes per CIOCCRYPT (the device's request size) */
#define MAC_MAX   (16u << 20)          /* CMAC messages are buffered up to this size */

/* ======================= the /dev/crypto connection ======================= */
/* Recovery: if devcrypto dies (e.g. killed and restarted by SLM), the connection
 * and every session on it are gone. A failed operation then reopens /dev/crypto
 * (waiting up to RECONNECT_MS for it to come back), re-creates its session from
 * the stored key and is retried once. Each session remembers the connection
 * generation it was made on, so other contexts re-create theirs before use.
 * The CBC chaining value only advances after success, so a retry continues
 * the chain correctly; a CMAC message is still buffered. */
#define RECONNECT_MS 3000

static pthread_mutex_t dc_lock = PTHREAD_MUTEX_INITIALIZER;   /* every ioctl runs under it */
static int dc_fd = -1;
static unsigned dc_gen;                                        /* +1 on every reconnect */

struct dsess {                        /* one device session, re-creatable from its key */
    uint32_t cipher, mac;             /* CRYPTO_* ids (one of them is 0) */
    int      have_key, have_ses;
    uint8_t  key[32];
    uint32_t keylen;
    uint64_t ses;
    unsigned gen;                     /* dc_gen the session was created on */
};

static int to_qerr(int e) {
    switch (e) {
    case 0:       return QCRYPTO_R_EOK;
    case EINVAL:  return QCRYPTO_R_EINVAL;
    case ENOMEM:  return QCRYPTO_R_ENOMEM;
    case ENOTSUP: return QCRYPTO_R_ALG_ENOTSUP;
    default:      return QCRYPTO_R_EIO;
    }
}

/* Errors that mean "the connection or session is gone", worth one reconnect + retry. */
static int retryable(int e) { return e && e != EINVAL && e != ENOTSUP && e != ENOMEM; }

static int open_locked(void) {
    if (dc_fd < 0) dc_fd = open("/dev/crypto", O_RDWR);
    return dc_fd < 0 ? (errno ? errno : EIO) : 0;
}

/* Reconnect unless another context already did since `seen`. */
static void reconnect_locked(unsigned seen) {
    if (dc_fd >= 0 && seen != dc_gen) return;
    if (dc_fd >= 0) close(dc_fd);
    dc_fd = -1;
    for (int ms = 0; ms < RECONNECT_MS && dc_fd < 0; ms += 10) {
        dc_fd = open("/dev/crypto", O_RDWR);
        if (dc_fd < 0) usleep(10000);
    }
    dc_gen++;
}

static int ses_create_locked(struct dsess *d) {
    int e = open_locked();
    if (e) return e;
    struct session_op so;
    memset(&so, 0, sizeof so);
    so.cipher = d->cipher;
    so.mac = d->mac;
    if (d->cipher) { so.key = d->key; so.keylen = d->keylen; }
    if (d->mac)    { so.mackey = d->key; so.mackeylen = d->keylen; }
    if (ioctl(dc_fd, CIOCGSESSION, &so) == -1) return errno ? errno : EIO;
    d->ses = so.ses;
    d->gen = dc_gen;
    d->have_ses = 1;
    return 0;
}

static int ses_ensure_locked(struct dsess *d) {
    if (d->have_ses && d->gen == dc_gen) return 0;
    d->have_ses = 0;                  /* made on an older connection: gone */
    return ses_create_locked(d);
}

static void ses_free_locked(struct dsess *d) {
    if (d->have_ses && d->gen == dc_gen && dc_fd >= 0) { uint32_t x = (uint32_t)d->ses; ioctl(dc_fd, CIOCFSESSION, &x); }
    d->have_ses = 0;
}

/* Set the key (new session only if it changed). One reconnect + retry. */
static int dsess_set(struct dsess *d, uint32_t cipher, uint32_t mac, const uint8_t *key, uint32_t keylen) {
    pthread_mutex_lock(&dc_lock);
    if (!d->have_key || d->keylen != keylen || memcmp(d->key, key, keylen) != 0 || d->cipher != cipher || d->mac != mac) {
        ses_free_locked(d);
        d->cipher = cipher;
        d->mac = mac;
        memcpy(d->key, key, keylen);
        d->keylen = keylen;
        d->have_key = 1;
    }
    unsigned seen = d->have_ses ? d->gen : dc_gen;
    int e = ses_ensure_locked(d);
    if (retryable(e)) { reconnect_locked(seen); e = ses_ensure_locked(d); }
    pthread_mutex_unlock(&dc_lock);
    return e;
}

static void dsess_free(struct dsess *d) {
    pthread_mutex_lock(&dc_lock);
    ses_free_locked(d);
    memset(d, 0, sizeof *d);                         /* wipes the key */
    pthread_mutex_unlock(&dc_lock);
}

static int crypt_locked(struct dsess *d, int op, const uint8_t *src, uint8_t *dst, uint32_t len,
                        const uint8_t *iv, uint8_t *mac) {
    static const uint8_t zero_iv[AES_BLOCK];
    struct crypt_op c;
    memset(&c, 0, sizeof c);
    c.ses = d->ses;
    c.op = (uint16_t)op;
    c.len = len;
    c.src = (uint8_t *)src;
    c.dst = dst;
    c.mac = mac;
    c.iv = (uint8_t *)(iv ? iv : zero_iv);           /* always pass an IV (zero for ECB / MAC) */
    return ioctl(dc_fd, CIOCCRYPT, &c) == -1 ? (errno ? errno : EIO) : 0;
}

/* One operation on the device, with one reconnect + session re-creation + retry. */
static unsigned long n_recoveries;                   /* for tests / diagnostics */

static int dsess_crypt(struct dsess *d, int op, const uint8_t *src, uint8_t *dst, uint32_t len,
                       const uint8_t *iv, uint8_t *mac) {
    pthread_mutex_lock(&dc_lock);
    unsigned seen = d->have_ses ? d->gen : dc_gen;
    int e = ses_ensure_locked(d);
    if (!e) e = crypt_locked(d, op, src, dst, len, iv, mac);
    if (retryable(e)) {
        reconnect_locked(seen);
        d->have_ses = 0;
        e = ses_ensure_locked(d);
        if (!e) e = crypt_locked(d, op, src, dst, len, iv, mac);
        if (!e) n_recoveries++;
    }
    pthread_mutex_unlock(&dc_lock);
    return e;
}

/* ======================= ciphers ======================= */
struct cipher {
    uint32_t alg;                     /* CRYPTO_AES_ECB or CRYPTO_AES_CBC */
    struct dsess ds;
    int      decrypt;                 /* action of the current operation */
    uint8_t  iv[AES_BLOCK];           /* CBC chaining value for the next block */
    uint8_t  buf[AES_BLOCK];          /* partial block, completed by the next call */
    size_t   nbuf;
};

static uint32_t cipher_id(const qcrypto_algorithm_t *a) {
    return strstr(a->name, "-cbc") ? CRYPTO_AES_CBC : CRYPTO_AES_ECB;
}

static int cipher_alg_init(qcrypto_state_ctx_t *s) {
    struct cipher *c = calloc(1, sizeof *c);
    if (!c) return QCRYPTO_R_ENOMEM;
    c->alg = cipher_id(s->alg);
    s->data = c;
    return QCRYPTO_R_EOK;
}

static int cipher_alg_uninit(qcrypto_state_ctx_t *s) {
    struct cipher *c = s->data;
    if (!c) return QCRYPTO_R_EOK;
    dsess_free(&c->ds);
    memset(c, 0, sizeof *c);                         /* wipe key, IV and buffered data */
    free(c);
    s->data = NULL;
    return QCRYPTO_R_EOK;
}

/* (Re)initialise: a context can be used again for a new operation. */
static int cipher_init(qcrypto_state_ctx_t *s, const qcrypto_key_ctx_t *k, const qcrypto_cipher_args_t *a) {
    struct cipher *c = s->data;
    size_t want = s->alg->cipher.params.keysize;
    if (!c || !k || !a || !k->key) return QCRYPTO_R_EINVAL;
    if (k->type != QCRYPTO_SYMMETRIC_KEY || k->keysize != want) return QCRYPTO_R_KEY_SIZE_INVALID;
    if (a->action != QCRYPTO_CIPHER_ENCRYPT && a->action != QCRYPTO_CIPHER_DECRYPT) return QCRYPTO_R_EINVAL;
    if (a->padding >= QCRYPTO_CIPHER_PADDING_MAX) return QCRYPTO_R_EINVAL;
    if (c->alg == CRYPTO_AES_CBC && (!a->iv || a->ivsize != AES_BLOCK)) return QCRYPTO_R_EINVAL;

    int e = dsess_set(&c->ds, c->alg, 0, k->key, (uint32_t)k->keysize);
    if (e) return to_qerr(e);
    /* The padding mode (a->padding) is handled by qcrypto itself: it passes the
     * padding bytes through encrypt() and removes them after decrypt(), so the
     * plugin only ever processes whole blocks. */
    c->decrypt = a->action == QCRYPTO_CIPHER_DECRYPT;
    c->nbuf = 0;
    if (c->alg == CRYPTO_AES_CBC) memcpy(c->iv, a->iv, AES_BLOCK); else memset(c->iv, 0, AES_BLOCK);
    return QCRYPTO_R_EOK;
}

/* Run n (a multiple of 16) bytes through the device, chaining the CBC value. */
static int run_blocks(struct cipher *c, const uint8_t *in, uint8_t *out, size_t n) {
    for (size_t done = 0; done < n; ) {
        uint32_t len = (uint32_t)(n - done > CHUNK ? CHUNK : n - done);
        uint8_t next_iv[AES_BLOCK];
        if (c->alg == CRYPTO_AES_CBC && c->decrypt) memcpy(next_iv, in + done + len - AES_BLOCK, AES_BLOCK);
        int e = dsess_crypt(&c->ds, c->decrypt ? COP_DECRYPT : COP_ENCRYPT, in + done, out + done, len,
                            c->alg == CRYPTO_AES_CBC ? c->iv : NULL, NULL);
        if (e) return to_qerr(e);
        if (c->alg == CRYPTO_AES_CBC)
            memcpy(c->iv, c->decrypt ? next_iv : out + done + len - AES_BLOCK, AES_BLOCK);
        done += len;
    }
    return QCRYPTO_R_EOK;
}

/* encrypt / decrypt: any input size. Whole blocks are processed now; a partial
 * block is kept until the next call completes it. */
static int cipher_update(qcrypto_state_ctx_t *s, int decrypt, const uint8_t *in, size_t insize,
                         uint8_t *out, size_t *outsize) {
    struct cipher *c = s->data;
    if (!c || !c->ds.have_key || !outsize || (insize && !in) || decrypt != c->decrypt) return QCRYPTO_R_EINVAL;
    size_t total = c->nbuf + insize;
    size_t n = total - total % AES_BLOCK;            /* whole blocks to process now */
    if (*outsize < n || (n && !out)) return QCRYPTO_R_EINVAL;

    size_t produced = 0;
    if (n) {
        if (c->nbuf) {                               /* complete the buffered block first */
            size_t take = AES_BLOCK - c->nbuf;
            uint8_t blk[AES_BLOCK];
            memcpy(blk, c->buf, c->nbuf);
            memcpy(blk + c->nbuf, in, take);
            int e = run_blocks(c, blk, out, AES_BLOCK);
            memset(blk, 0, sizeof blk);
            if (e) return e;
            produced = AES_BLOCK;
            in += take;
            insize -= take;
            c->nbuf = 0;
        }
        size_t direct = n - produced;                /* whole blocks straight from the input */
        if (direct) {
            int e = run_blocks(c, in, out + produced, direct);
            if (e) return e;
            in += direct;
            insize -= direct;
            produced += direct;
        }
    }
    memcpy(c->buf + c->nbuf, in, insize);            /* the rest: less than one block */
    c->nbuf += insize;
    *outsize = produced;
    return QCRYPTO_R_EOK;
}

static int cipher_encrypt(qcrypto_state_ctx_t *s, const uint8_t *in, size_t insize, uint8_t *out, size_t *outsize) {
    return cipher_update(s, 0, in, insize, out, outsize);
}
static int cipher_decrypt(qcrypto_state_ctx_t *s, const uint8_t *in, size_t insize, uint8_t *out, size_t *outsize) {
    return cipher_update(s, 1, in, insize, out, outsize);
}

static int cipher_final(qcrypto_state_ctx_t *s, uint8_t *out, size_t *outsize) {
    struct cipher *c = s->data;
    (void)out;
    if (!c || !c->ds.have_key || !outsize) return QCRYPTO_R_EINVAL;
    int e = c->nbuf ? QCRYPTO_R_EINVAL : QCRYPTO_R_EOK;   /* input was not a whole number of blocks */
    *outsize = 0;
    c->nbuf = 0;
    memset(c->buf, 0, sizeof c->buf);
    return e;
}

/* ======================= AES-CMAC ======================= */
/* The message is buffered and MACed in one CIOCCRYPT at final(): the same
 * one-shot request the SecOC demo uses. */
struct mac {
    struct dsess ds;
    uint8_t *msg;
    size_t   len, cap;
};

static int mac_alg_init(qcrypto_state_ctx_t *s) {
    struct mac *m = calloc(1, sizeof *m);
    if (!m) return QCRYPTO_R_ENOMEM;
    s->data = m;
    return QCRYPTO_R_EOK;
}

static void mac_clear_msg(struct mac *m) {
    if (m->msg) { memset(m->msg, 0, m->cap); free(m->msg); }
    m->msg = NULL;
    m->len = m->cap = 0;
}

static int mac_alg_uninit(qcrypto_state_ctx_t *s) {
    struct mac *m = s->data;
    if (!m) return QCRYPTO_R_EOK;
    dsess_free(&m->ds);
    mac_clear_msg(m);
    memset(m, 0, sizeof *m);
    free(m);
    s->data = NULL;
    return QCRYPTO_R_EOK;
}

static int mac_init(qcrypto_state_ctx_t *s, const qcrypto_key_ctx_t *k) {
    struct mac *m = s->data;
    size_t want = s->alg->mac.params.keysize;
    if (!m || !k || !k->key) return QCRYPTO_R_EINVAL;
    if (k->type != QCRYPTO_SYMMETRIC_KEY || k->keysize != want) return QCRYPTO_R_KEY_SIZE_INVALID;
    int e = dsess_set(&m->ds, 0, CRYPTO_AES_CMAC, k->key, (uint32_t)k->keysize);
    if (e) return to_qerr(e);
    m->len = 0;                                      /* a fresh message */
    return QCRYPTO_R_EOK;
}

static int mac_update(qcrypto_state_ctx_t *s, const uint8_t *data, size_t size) {
    struct mac *m = s->data;
    if (!m || !m->ds.have_key || (size && !data)) return QCRYPTO_R_EINVAL;
    if (size > MAC_MAX - m->len) return QCRYPTO_R_EOVERFLOW;
    if (m->len + size > m->cap) {
        size_t cap = m->cap ? m->cap : 256;
        while (cap < m->len + size) cap *= 2;
        uint8_t *p = malloc(cap);
        if (!p) return QCRYPTO_R_ENOMEM;
        size_t len = m->len;
        if (len) memcpy(p, m->msg, len);
        mac_clear_msg(m);                            /* wipes and frees the old buffer */
        m->msg = p;
        m->cap = cap;
        m->len = len;
    }
    memcpy(m->msg + m->len, data, size);
    m->len += size;
    return QCRYPTO_R_EOK;
}

static int mac_final(qcrypto_state_ctx_t *s, uint8_t *tag, size_t *size) {
    struct mac *m = s->data;
    if (!m || !m->ds.have_key || !tag || !size || *size < AES_BLOCK) return QCRYPTO_R_EINVAL;
    static const uint8_t empty[1];
    uint8_t t[AES_BLOCK];
    int e = dsess_crypt(&m->ds, COP_ENCRYPT, m->len ? m->msg : empty, NULL, (uint32_t)m->len, NULL, t);
    if (!e) { memcpy(tag, t, AES_BLOCK); *size = AES_BLOCK; }
    memset(t, 0, sizeof t);
    if (m->msg) memset(m->msg, 0, m->len);
    m->len = 0;                                      /* ready for the next message (same key) */
    return to_qerr(e);
}

/* ======================= registration ======================= */
#define CIPHER(nm, ks, ivs) {                                                            \
    .name = nm, .type = QCRYPTO_CIPHER_TYPE,                                             \
    .cipher = { .params = { .keysize = ks, .ivsize = ivs, .tagsize = 0, .blocksize = AES_BLOCK }, \
                .ops = { .init = cipher_init, .encrypt = cipher_encrypt, .decrypt = cipher_decrypt, \
                         .aad = NULL, .get_tag = NULL, .final = cipher_final } },        \
    .init = cipher_alg_init, .uninit = cipher_alg_uninit }
#define CMAC(nm, ks) {                                                                   \
    .name = nm, .type = QCRYPTO_MAC_TYPE,                                                \
    .mac = { .params = { .tagsize = AES_BLOCK, .keysize = ks },                           \
             .ops = { .init = mac_init, .update = mac_update, .final = mac_final } },    \
    .init = mac_alg_init, .uninit = mac_alg_uninit }

static const qcrypto_algorithm_t algs[] = {
    CIPHER("aes-128-ecb", 16, 0), CIPHER("aes-192-ecb", 24, 0), CIPHER("aes-256-ecb", 32, 0),
    CIPHER("aes-128-cbc", 16, AES_BLOCK), CIPHER("aes-192-cbc", 24, AES_BLOCK), CIPHER("aes-256-cbc", 32, AES_BLOCK),
    CMAC("cmac-aes-128-cbc", 16), CMAC("cmac-aes-192-cbc", 24), CMAC("cmac-aes-256-cbc", 32),
};

static int plugin_init(void) {
    for (size_t i = 0; i < sizeof algs / sizeof algs[0]; i++) {
        int r = register_algorithm(&algs[i]);
        if (r != QCRYPTO_R_EOK) return r;
    }
    return QCRYPTO_R_EOK;
}

/* Test hook: how many operations succeeded only after a reconnect. */
unsigned long qcrypto_vhsm_recoveries(void);
unsigned long qcrypto_vhsm_recoveries(void) {
    pthread_mutex_lock(&dc_lock);
    unsigned long n = n_recoveries;
    pthread_mutex_unlock(&dc_lock);
    return n;
}

static void plugin_uninit(void) {
    pthread_mutex_lock(&dc_lock);
    if (dc_fd >= 0) { close(dc_fd); dc_fd = -1; }
    pthread_mutex_unlock(&dc_lock);
}

static const char *plugin_desc(void) {
    return "vHSM for QNX: AES-ECB/CBC and AES-CMAC forwarded to /dev/crypto (virtio-crypto device)";
}

qcrypto_plugin_ops_t qcrypto_plugin_ops = {
    .version  = QCRYPTO_PLUGIN_VERSION,
    .init     = plugin_init,
    .uninit   = plugin_uninit,
    .get_desc = plugin_desc,
};
