/* devcrypto-virtio.c - vHSM for QNX: devcrypto plugin backed by virtio-crypto.
 *
 *   devcrypto [-D] [-o verbose,poll,claim-at-init] /path/to/devcrypto-virtio.so
 *     verbose        log the device bring-up
 *     poll           poll for completions instead of using MSI-X + the interrupt thread
 *     claim-at-init  claim the device in plugin_init instead of on first use.
 *                    ONLY together with devcrypto -D (no daemonizing), e.g. under SLM:
 *                    see ensure_open() for why it must not be used otherwise.
 *
 * Adds three algorithms to QNX's /dev/crypto, all computed by the
 * (virtual) hardware through libvcrypto:
 *   CRYPTO_AES_ECB   cipher, 128/192/256-bit keys
 *   CRYPTO_AES_CBC   cipher, 128/192/256-bit keys, CBC state kept across calls
 *   CRYPTO_AES_CMAC  MAC (RFC 4493), incremental update/final
 * and two SOFTWARE algorithms, computed on the CPU (the device has no hash/MAC
 * service), registered under names that say so:
 *   CRYPTO_SHA2_256       "sw-sha256 (software)"       digest
 *   CRYPTO_SHA2_256_HMAC  "sw-hmac-sha256 (software)"  MAC
 *
 * Algorithms are registered with devcrypto_algorithm_t.type set to the
 * cryptodev.h algorithm ID (e.g. CRYPTO_AES_CBC = 11); the name is a label
 * for logs.
 *
 * Concurrency: devcrypto is multithreaded and several requests may use one
 * client session at the same time. One request is handled by one devcrypto
 * thread, so per-REQUEST state (the CBC IV, the CMAC message so far) is kept
 * per thread, keyed by context, and a per-context mutex guards the shared
 * parts (key, device sessions). Locks are held only within one plugin call,
 * never across calls.
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <crypto/devcrypto_plugin.h>
#include "vcrypto.h"
#include "cmac.h"
#include "sha256.h"

#define AES_BLOCK 16

/* Usage counters, logged when the plugin is unloaded (slay devcrypto). */
static atomic_ulong n_mac_states, n_mac_keysetups, n_mac_keyreuse, n_mac_final;

/* libvcrypto status -> errno for devcrypto */
static int to_errno(int st) {
    switch (st) {
    case VC_OK:      return EOK;
    case VC_E_ARG:   return EINVAL;
    case VC_ERR:     return EINVAL;     /* e.g. key length the device rejects */
    case VC_INVSESS: return EINVAL;
    case VC_NOSPC:   return ENOSPC;
    case VC_NOTSUPP: return ENOTSUP;
    default:         return EIO;        /* VC_E_IO, BADMSG, ... */
    }
}

/* Self-healing. VC_E_IO means the device misbehaved (timeout, NEEDS_RESET):
 * vc_open() resets and reopens a broken driver. A reset (by this or another
 * context) loses every device session, which shows up as VC_INVSESS. In both
 * cases the caller can recreate its session from the key it kept and retry,
 * up to MAX_RETRIES times. Returns 1 if a retry makes sense. */
#define MAX_RETRIES 8        /* concurrent resets by other contexts and new faults can hit one call repeatedly */

#ifdef VC_TESTING
/* Test build only (devcrypto-virtio-faulty.so, -o faultevery=N): every Nth
 * cipher call first sends a malformed request, which puts the REAL device in
 * NEEDS_RESET, to exercise the recovery path on the device. */
int vc_test_malformed(uint64_t session_id);
static unsigned long fault_every;
static atomic_ulong fault_count;
#endif

static int open_flags;               /* VC_OPEN_* chosen at plugin init */

/* The device is opened on first use, not in plugin_init(). devcrypto finishes
 * starting up (and turns into a background daemon) AFTER plugin_init().
 * Daemonizing closes every file descriptor except stdio, including libpci's
 * connection to pci-server, which then releases our attach and MSI-X like
 * for any client that leaves. So claim the hardware only after that:
 * plugin_init() only checks that the device works (open + close).
 *
 * Exception, -o claim-at-init: with devcrypto -D there is no daemonizing, so
 * the device can be claimed in plugin_init(). Then a restarted devcrypto (e.g.
 * by SLM) is ready before /dev/crypto appears, and its first clients don't wait
 * for the device bring-up. Used without -D, the claim would be dropped when
 * devcrypto daemonizes; in MSI-X mode the interrupt thread notices (MSI-X
 * switched off) and the next request reopens the device, but don't rely on it. */
static atomic_int dev_ready;

static int ensure_open(void) {
    if (atomic_load(&dev_ready)) return 1;
    if (vc_open(open_flags) != 0) return 0;          /* thread-safe, no-op if open */
    if (!atomic_exchange(&dev_ready, 1))
        devcrypto_info("virtio: device opened, completions by %s",
                       vc_irq_mode() ? "MSI-X interrupt thread" : "polling");
    return 1;
}

static int recover(int st) {
    if (st == VC_E_IO) {
        devcrypto_warn("virtio: device error, resetting it");
        return vc_open(open_flags) == 0;
    }
    return st == VC_INVSESS;
}

/* ======================= device sessions are a cache =======================
 * A client may have any number of sessions open, and plugin state can live
 * as long as the client keeps /dev/crypto open, but the device has only 256
 * sessions. So every device session we hold is registered
 * here with a last-use stamp; when the device is full, the least recently
 * used one is destroyed and the creation retried. Its owner gets VC_INVSESS on
 * its next request and recreates it (handles carry a serial number, so a dead
 * handle can never reach the session that reused its id).
 * reg_lock is never held while taking a context lock, and vice versa. */
#define MAX_REG 512
static pthread_mutex_t reg_lock = PTHREAD_MUTEX_INITIALIZER;
static struct { uint64_t h, used; } reg[MAX_REG];
static int nreg;
static uint64_t reg_tick;
static atomic_ulong n_evictions;

static void reg_add(uint64_t h) {
    pthread_mutex_lock(&reg_lock);
    if (nreg == MAX_REG) {          /* full of handles a device reset made stale: drop those */
        for (int i = 0; i < nreg; ) {
            if (!vc_session_valid(reg[i].h)) reg[i] = reg[--nreg];
            else i++;
        }
    }
    if (nreg < MAX_REG) { reg[nreg].h = h; reg[nreg].used = ++reg_tick; nreg++; }
    pthread_mutex_unlock(&reg_lock);
}
static void reg_del(uint64_t h) {
    pthread_mutex_lock(&reg_lock);
    for (int i = 0; i < nreg; i++) if (reg[i].h == h) { reg[i] = reg[--nreg]; break; }
    pthread_mutex_unlock(&reg_lock);
}
static void reg_touch(uint64_t h) {
    pthread_mutex_lock(&reg_lock);
    for (int i = 0; i < nreg; i++) if (reg[i].h == h) { reg[i].used = ++reg_tick; break; }
    pthread_mutex_unlock(&reg_lock);
}
/* Destroy the least recently used registered session. Returns 1 if a device
 * session was really freed (stale entries are just dropped). */
static int reg_evict(void) {
    for (;;) {
        pthread_mutex_lock(&reg_lock);
        if (nreg == 0) { pthread_mutex_unlock(&reg_lock); return 0; }
        int v = 0;
        for (int i = 1; i < nreg; i++) if (reg[i].used < reg[v].used) v = i;
        uint64_t h = reg[v].h;
        reg[v] = reg[--nreg];
        pthread_mutex_unlock(&reg_lock);
        if (vc_session_destroy(h) == VC_OK) { atomic_fetch_add(&n_evictions, 1); return 1; }
    }
}

/* When the device is full, free a few sessions at once: under load other
 * threads take a single freed slot before we can retry (a CMAC setup needs
 * two sessions in a row), so one-at-a-time eviction could lose every race. */
#define EVICT_BATCH 4
#define MAX_EVICT   32
static int reg_evict_batch(void) {
    int n = 0;
    for (int i = 0; i < EVICT_BATCH; i++) n += reg_evict();
    return n > 0;
}
static int valid_aes_key(uint32_t kl) { return kl == 16 || kl == 24 || kl == 32; }

/* Every device session is created through create_evicting(), cmac_setup() or
 * cmac_reattach(); each calls ensure_open() first. */
/* vc_session_create, plus: device full (VC_ERR with a valid key) -> evict, retry. */
static int create_evicting(uint32_t algo, uint32_t op, const uint8_t *key, uint32_t kl, uint64_t *h) {
    if (!ensure_open()) return VC_E_IO;            /* recover() will try to open again */
    int st = vc_session_create(algo, op, key, kl, h);
    for (int a = 0; st == VC_ERR && valid_aes_key(kl) && a < MAX_EVICT && reg_evict_batch(); a++)
        st = vc_session_create(algo, op, key, kl, h);
    if (st == VC_OK) reg_add(*h);
    return st;
}

/* Every context gets a unique id. Thread-local request state is keyed by it,
 * not by the context's address: a freed context's address can be reused by a
 * new one, and only the freeing thread could clear its own thread-local copy. */
static atomic_ullong next_ctx_id = 1;

/* ======================= ciphers (ECB, CBC) ======================= */

struct cipher_ctx {
    pthread_mutex_t lock;           /* key + sessions + iv below               */
    uint64_t id;                    /* unique, never reused                    */
    uint32_t algo;                  /* VC_CIPHER_AES_ECB or VC_CIPHER_AES_CBC  */
    uint8_t  key[32];
    uint32_t keylen;                /* 0 = no key yet                          */
    int      have[2];               /* device session exists for [enc, dec]?   */
    uint64_t sid[2];
    uint8_t  iv[AES_BLOCK];         /* CBC: chaining value for the next call   */
};

/* This thread's current request: the IV set by its own init(). */
static __thread struct { uint64_t ctx; uint8_t iv[AES_BLOCK]; } my_req;

static int cipher_alg_init(devcrypto_state_ctx_t *s) {
    struct cipher_ctx *c = calloc(1, sizeof *c);
    if (!c) return ENOMEM;
#ifdef VC_TESTING
    devcrypto_info("virtio: cipher alg_init ctx %p", (void *)c);
#endif
    pthread_mutex_init(&c->lock, NULL);
    c->id = atomic_fetch_add(&next_ctx_id, 1);
    c->algo = (uintptr_t)s->alg->extra;
    s->data = c;
    return EOK;
}

static void drop_sessions(struct cipher_ctx *c) {
    for (int d = 0; d < 2; d++)
        if (c->have[d]) { reg_del(c->sid[d]); vc_session_destroy(c->sid[d]); c->have[d] = 0; }
}

static void cipher_alg_uninit(devcrypto_state_ctx_t *s) {
    struct cipher_ctx *c = s->data;
#ifdef VC_TESTING
    devcrypto_info("virtio: cipher alg_uninit ctx %p", (void *)c);
#endif
    if (!c) return;
    drop_sessions(c);
    pthread_mutex_destroy(&c->lock);
    memset(c, 0, sizeof *c);        /* wipe key + IV */
    free(c);
    s->data = NULL;
}

/* The device fixes the direction per SESSION, so keep one session per
 * direction, created on first use and reused while the key stays the same. */
static int session_for(struct cipher_ctx *c, int encrypt, uint64_t *sid) {
    int d = encrypt ? 0 : 1;
    if (!c->have[d]) {
        uint32_t op = encrypt ? VC_OP_ENCRYPT : VC_OP_DECRYPT;
        int st = create_evicting(c->algo, op, c->key, c->keylen, &c->sid[d]);
        for (int a = 0; st != VC_OK && a < MAX_RETRIES && recover(st); a++)
            st = create_evicting(c->algo, op, c->key, c->keylen, &c->sid[d]);
        if (st != VC_OK) return to_errno(st);
        c->have[d] = 1;
    }
    *sid = c->sid[d];
    return EOK;
}

static int cipher_init(devcrypto_state_ctx_t *s, const uint8_t *key, uint32_t keysize,
                       const uint8_t *iv, uint32_t ivsize, int encrypt) {
    struct cipher_ctx *c = s->data;
    if (!c || !key || !valid_aes_key(keysize)) return EINVAL;      /* devcrypto only checks 16..32 */
    if (c->algo == VC_CIPHER_AES_CBC && iv && ivsize != AES_BLOCK) return EINVAL;

    pthread_mutex_lock(&c->lock);
    if (keysize != c->keylen || memcmp(key, c->key, keysize) != 0) {   /* new key */
        drop_sessions(c);
        memcpy(c->key, key, keysize);
        c->keylen = keysize;
    }
    if (c->algo == VC_CIPHER_AES_CBC) {
        if (iv) memcpy(c->iv, iv, AES_BLOCK); else memset(c->iv, 0, AES_BLOCK);
        my_req.ctx = c->id;             /* this thread's request uses THIS iv */
        memcpy(my_req.iv, c->iv, AES_BLOCK);
    }
    uint64_t sid;                       /* create now so a bad key fails here */
    int e = session_for(c, encrypt, &sid);
    pthread_mutex_unlock(&c->lock);
    return e;
}

static int cipher_run_locked(struct cipher_ctx *c, int encrypt, const uint8_t *in, uint32_t insize,
                             uint8_t *out);

static int cipher_run(devcrypto_state_ctx_t *s, int encrypt, const uint8_t *in, uint32_t insize,
                      uint8_t *out, uint32_t *outsize) {
    struct cipher_ctx *c = s->data;
    if (!c || !outsize) return EINVAL;
    if (insize % AES_BLOCK || *outsize < insize || (insize && (!in || !out))) return EINVAL;
    pthread_mutex_lock(&c->lock);
    int e = cipher_run_locked(c, encrypt, in, insize, out);
    pthread_mutex_unlock(&c->lock);
    if (e == EOK) *outsize = insize;
    return e;
}

static int cipher_run_locked(struct cipher_ctx *c, int encrypt, const uint8_t *in, uint32_t insize,
                             uint8_t *out) {
    if (c->keylen == 0) return EINVAL;
    /* IV: the one this thread's own init() set, else the context's chain. */
    uint8_t *iv = my_req.ctx == c->id ? my_req.iv : c->iv;
    uint64_t sid;
    int e = session_for(c, encrypt, &sid);
    if (e != EOK) return e;
    reg_touch(sid);

    uint32_t done = 0;
    while (done < insize) {
        uint32_t n = insize - done;
        if (n > VC_MAX_DATA) n = VC_MAX_DATA;
        uint32_t op = encrypt ? VC_OP_ENCRYPT : VC_OP_DECRYPT;
        int cbc = c->algo == VC_CIPHER_AES_CBC;
        /* CBC: the next IV is the last ciphertext block. Decrypting, that is the
         * end of the INPUT: save it first (in may == out). vc_cipher writes the
         * output only on success, so a failed attempt can simply be retried. */
        uint8_t last_ct[AES_BLOCK];
        if (cbc && !encrypt) memcpy(last_ct, in + done + n - AES_BLOCK, AES_BLOCK);
#ifdef VC_TESTING
        if (fault_every && atomic_fetch_add(&fault_count, 1) % fault_every == fault_every - 1)
            vc_test_malformed(sid);
#endif
        int st = vc_cipher(sid, c->algo, op, cbc ? iv : NULL, cbc ? AES_BLOCK : 0,
                           in + done, out + done, n);
        for (int a = 0; st != VC_OK && a < MAX_RETRIES && recover(st); a++) {   /* session lost: recreate */
            /* Forget ONLY the session that failed. The other direction's
             * session may be newer than the reset and still valid; if it is
             * stale it will report VC_INVSESS itself when used. (Clearing both
             * here leaked a live session: found by the plugin harness.) */
            reg_del(c->sid[encrypt ? 0 : 1]);
            c->have[encrypt ? 0 : 1] = 0;
            if ((e = session_for(c, encrypt, &sid)) != EOK) return e;
            st = vc_cipher(sid, c->algo, op, cbc ? iv : NULL, cbc ? AES_BLOCK : 0,
                           in + done, out + done, n);
        }
        if (st != VC_OK) return to_errno(st);
        if (cbc) memcpy(iv, encrypt ? out + done + n - AES_BLOCK : last_ct, AES_BLOCK);
        done += n;
    }
    if (iv != c->iv) memcpy(c->iv, iv, AES_BLOCK);    /* the context's chain follows too */
    return EOK;
}

static int cipher_encrypt(devcrypto_state_ctx_t *s, const uint8_t *in, uint32_t insize,
                          uint8_t *out, uint32_t *outsize) {
    return cipher_run(s, 1, in, insize, out, outsize);
}
static int cipher_decrypt(devcrypto_state_ctx_t *s, const uint8_t *in, uint32_t insize,
                          uint8_t *out, uint32_t *outsize) {
    return cipher_run(s, 0, in, insize, out, outsize);
}

/* ======================= CMAC ======================= */

struct mac_ctx;
static void cmac_release(struct mac_ctx *m);
static int  cmac_setup(struct mac_ctx *m, const uint8_t *key, uint32_t kl);

struct mac_ctx {
    pthread_mutex_t lock;
    uint64_t id;                    /* unique, never reused */
    struct vc_cmac cmac;            /* cmac.ready says whether it is set up */
    uint8_t  key[32];
    uint32_t keylen;
};

/* This thread's current message on one MAC context (set by its own init()). */
static __thread struct { uint64_t ctx; uint8_t x[16], last[16]; uint32_t lastlen; } my_msg;

/* Swap this thread's message state in and out of the shared CMAC context
 * (caller holds m->lock). A thread that did not init() this context uses the
 * context's own state, as in single-threaded use. */
static void msg_load(struct mac_ctx *m) {
    if (my_msg.ctx != m->id) return;
    memcpy(m->cmac.x, my_msg.x, 16);
    memcpy(m->cmac.last, my_msg.last, 16);
    m->cmac.lastlen = my_msg.lastlen;
}
static void msg_save(struct mac_ctx *m) {
    if (my_msg.ctx != m->id) return;
    memcpy(my_msg.x, m->cmac.x, 16);
    memcpy(my_msg.last, m->cmac.last, 16);
    my_msg.lastlen = m->cmac.lastlen;
}

static int mac_alg_init(devcrypto_state_ctx_t *s) {
    atomic_fetch_add(&n_mac_states, 1);
    struct mac_ctx *m = calloc(1, sizeof *m);
    if (!m) return ENOMEM;
#ifdef VC_TESTING
    devcrypto_info("virtio: mac alg_init ctx %p", (void *)m);
#endif
    pthread_mutex_init(&m->lock, NULL);
    m->id = atomic_fetch_add(&next_ctx_id, 1);
    s->data = m;
    return EOK;
}

static void mac_alg_uninit(devcrypto_state_ctx_t *s) {
    struct mac_ctx *m = s->data;
#ifdef VC_TESTING
    devcrypto_info("virtio: mac alg_uninit ctx %p", (void *)m);
#endif
    if (!m) return;
    cmac_release(m);
    pthread_mutex_destroy(&m->lock);
    memset(m, 0, sizeof *m);
    free(m);
    s->data = NULL;
}

static int mac_init(devcrypto_state_ctx_t *s, const uint8_t *key, uint32_t keysize) {
    struct mac_ctx *m = s->data;
    if (!m || !key || (keysize != 16 && keysize != 24 && keysize != 32)) return EINVAL;
    pthread_mutex_lock(&m->lock);
    int st = VC_OK;
    if (m->cmac.ready && keysize == m->keylen && memcmp(key, m->key, keysize) == 0) {
        vc_cmac_reset(&m->cmac);    /* same key: reuse subkeys + device session */
        atomic_fetch_add(&n_mac_keyreuse, 1);
    } else {
        cmac_release(m);
        atomic_fetch_add(&n_mac_keysetups, 1);
        st = cmac_setup(m, key, keysize);
        for (int a = 0; st != VC_OK && a < MAX_RETRIES && recover(st); a++) st = cmac_setup(m, key, keysize);
        if (st == VC_OK) { memcpy(m->key, key, keysize); m->keylen = keysize; }
        else m->keylen = 0;
    }
    if (st == VC_OK) {              /* this thread starts a fresh message on m */
        my_msg.ctx = m->id;
        msg_save(m);
    }
    pthread_mutex_unlock(&m->lock);
    return to_errno(st);
}

/* CMAC update/final are all-or-nothing and the running CBC-MAC value depends
 * only on the key, so after a device reset a new CBC session for the same key
 * lets the interrupted call be retried without losing the message. */
static void cmac_release(struct mac_ctx *m) {
    if (m->cmac.ready) reg_del(m->cmac.cbc_sid);
    vc_cmac_free(&m->cmac);
}
static int cmac_setup(struct mac_ctx *m, const uint8_t *key, uint32_t kl) {
    if (!ensure_open()) return VC_E_IO;
    int st = vc_cmac_init(&m->cmac, key, kl);
    for (int a = 0; st == VC_ERR && a < MAX_EVICT && reg_evict_batch(); a++) st = vc_cmac_init(&m->cmac, key, kl);
    if (st == VC_OK) reg_add(m->cmac.cbc_sid);
    return st;
}
static int cmac_reattach(struct mac_ctx *m) {
    if (!ensure_open()) return VC_E_IO;
    reg_del(m->cmac.cbc_sid);
    int st = vc_cmac_reattach(&m->cmac, m->key, m->keylen);
    for (int a = 0; st == VC_ERR && a < MAX_EVICT && reg_evict_batch(); a++)
        st = vc_cmac_reattach(&m->cmac, m->key, m->keylen);
    if (st == VC_OK) reg_add(m->cmac.cbc_sid);
    return st;
}

static int mac_retry(struct mac_ctx *m, int st) {
    if (!recover(st)) return st;
    int r = cmac_reattach(m);
    for (int a = 0; r != VC_OK && a < MAX_RETRIES && recover(r); a++)
        r = cmac_reattach(m);
    return r == VC_OK ? -1 : r;                     /* -1: retry the call */
}

static int mac_update(devcrypto_state_ctx_t *s, const uint8_t *data, uint32_t size) {
    struct mac_ctx *m = s->data;
    if (!m) return EINVAL;
    pthread_mutex_lock(&m->lock);
    int st = VC_E_ARG;
    if (m->cmac.ready) {
        msg_load(m);
        reg_touch(m->cmac.cbc_sid);
        st = vc_cmac_update(&m->cmac, data, size);
        for (int a = 0; st != VC_OK && a < MAX_RETRIES && (st = mac_retry(m, st)) == -1; a++)
            st = vc_cmac_update(&m->cmac, data, size);
        msg_save(m);
    }
    pthread_mutex_unlock(&m->lock);
    return to_errno(st);
}

static int mac_final(devcrypto_state_ctx_t *s, uint8_t *mac, uint32_t *size) {
    struct mac_ctx *m = s->data;
    if (!m || !mac || !size || *size == 0) return EINVAL;
    uint8_t tag[AES_BLOCK];
    pthread_mutex_lock(&m->lock);
    int st = VC_E_ARG;
    if (m->cmac.ready) {
        msg_load(m);
        reg_touch(m->cmac.cbc_sid);
        st = vc_cmac_final(&m->cmac, tag);
        for (int a = 0; st != VC_OK && a < MAX_RETRIES && (st = mac_retry(m, st)) == -1; a++)
            st = vc_cmac_final(&m->cmac, tag);
        msg_save(m);                /* final() reset the message on success */
    }
    pthread_mutex_unlock(&m->lock);
    if (st != VC_OK) return to_errno(st);
    atomic_fetch_add(&n_mac_final, 1);
    uint32_t n = *size < AES_BLOCK ? *size : AES_BLOCK;   /* allow truncated tags */
    memcpy(mac, tag, n);
    memset(tag, 0, sizeof tag);
    *size = n;
    return EOK;
}

/* ================= SOFTWARE: SHA-256 digest and HMAC-SHA256 =================
 * Computed on the CPU by sha256.c, NOT offloaded: the virtio-crypto device in
 * this setup has no hash/MAC service. Same concurrency rule as CMAC: the
 * context's own state is the working copy; a thread that called init() also
 * keeps ITS message in thread-local storage, swapped in before and out after
 * each call (under the context lock). One thread may work on many contexts. */
union sw_state { struct sha256 sha; struct hmac_sha256 hmac; };

struct sw_ctx {
    pthread_mutex_t lock;
    uint64_t id;
    union sw_state st;              /* state for callers without their own init() */
};

static __thread struct { uint64_t ctx; union sw_state st; } my_sw;

static void sw_load(struct sw_ctx *c) { if (my_sw.ctx == c->id) c->st = my_sw.st; }   /* caller holds c->lock */
static void sw_save(struct sw_ctx *c) { if (my_sw.ctx == c->id) my_sw.st = c->st; }

static int sw_alg_init(devcrypto_state_ctx_t *s) {
    struct sw_ctx *c = calloc(1, sizeof *c);
    if (!c) return ENOMEM;
    pthread_mutex_init(&c->lock, NULL);
    c->id = atomic_fetch_add(&next_ctx_id, 1);
    s->data = c;
    return EOK;
}

static void sw_alg_uninit(devcrypto_state_ctx_t *s) {
    struct sw_ctx *c = s->data;
    if (!c) return;
    pthread_mutex_destroy(&c->lock);
    if (my_sw.ctx == c->id) memset(&my_sw, 0, sizeof my_sw);
    memset(c, 0, sizeof *c);        /* wipe hash / keyed HMAC state */
    free(c);
    s->data = NULL;
}

static int sw_digest_init(devcrypto_state_ctx_t *s) {
    struct sw_ctx *c = s->data;
    if (!c) return EINVAL;
    pthread_mutex_lock(&c->lock);
    sha256_init(&c->st.sha);
    my_sw.ctx = c->id;
    my_sw.st = c->st;
    pthread_mutex_unlock(&c->lock);
    return EOK;
}

static int sw_digest_update(devcrypto_state_ctx_t *s, const uint8_t *data, uint32_t size) {
    struct sw_ctx *c = s->data;
    if (!c || (size && !data)) return EINVAL;
    pthread_mutex_lock(&c->lock);
    sw_load(c);
    sha256_update(&c->st.sha, data, size);
    sw_save(c);
    pthread_mutex_unlock(&c->lock);
    return EOK;
}

static int sw_digest_final(devcrypto_state_ctx_t *s, uint8_t *digest, uint32_t *size) {
    struct sw_ctx *c = s->data;
    if (!c || !digest || !size || *size == 0) return EINVAL;
    uint8_t d[SHA256_DIGEST];
    pthread_mutex_lock(&c->lock);
    sw_load(c);
    sha256_final(&c->st.sha, d);                     /* wipes the state ...          */
    sha256_init(&c->st.sha);                         /* ... ready for the next message:
                                                        a session may hash several
                                                        messages without a new init() */
    sw_save(c);
    pthread_mutex_unlock(&c->lock);
    uint32_t n = *size < SHA256_DIGEST ? *size : SHA256_DIGEST;
    memcpy(digest, d, n);
    memset(d, 0, sizeof d);
    *size = n;
    return EOK;
}

/* Copy the source's current hash state into the destination context. */
static int sw_digest_copy(devcrypto_state_ctx_t *ss, devcrypto_state_ctx_t *ds) {
    struct sw_ctx *a = ss->data, *b = ds->data;
    if (!a || !b) return EINVAL;
    if (a == b) return EOK;
    struct sw_ctx *first = a->id < b->id ? a : b, *second = a->id < b->id ? b : a;   /* lock order */
    pthread_mutex_lock(&first->lock);
    pthread_mutex_lock(&second->lock);
    sw_load(a);
    b->st.sha = a->st.sha;
    sw_save(b);
    pthread_mutex_unlock(&second->lock);
    pthread_mutex_unlock(&first->lock);
    return EOK;
}

static int sw_hmac_init(devcrypto_state_ctx_t *s, const uint8_t *key, uint32_t keysize) {
    struct sw_ctx *c = s->data;
    if (!c || (keysize && !key) || keysize > CRYPTO_HMAC_MAX_KEY_LEN) return EINVAL;
    pthread_mutex_lock(&c->lock);
    hmac_sha256_init(&c->st.hmac, key, keysize);
    my_sw.ctx = c->id;
    my_sw.st = c->st;
    pthread_mutex_unlock(&c->lock);
    return EOK;
}

static int sw_hmac_update(devcrypto_state_ctx_t *s, const uint8_t *data, uint32_t size) {
    struct sw_ctx *c = s->data;
    if (!c || (size && !data)) return EINVAL;
    pthread_mutex_lock(&c->lock);
    sw_load(c);
    hmac_sha256_update(&c->st.hmac, data, size);
    sw_save(c);
    pthread_mutex_unlock(&c->lock);
    return EOK;
}

static int sw_hmac_final(devcrypto_state_ctx_t *s, uint8_t *mac, uint32_t *size) {
    struct sw_ctx *c = s->data;
    if (!c || !mac || !size || *size == 0) return EINVAL;
    uint8_t tag[SHA256_DIGEST];
    pthread_mutex_lock(&c->lock);
    sw_load(c);
    hmac_sha256_final(&c->st.hmac, tag);             /* wipes the state */
    sw_save(c);
    pthread_mutex_unlock(&c->lock);
    uint32_t n = *size < SHA256_DIGEST ? *size : SHA256_DIGEST;   /* allow truncated tags */
    memcpy(mac, tag, n);
    memset(tag, 0, sizeof tag);
    *size = n;
    return EOK;
}

/* ======================= registration ======================= */

static const devcrypto_algorithm_t algs[] = {
    {
        .name = "virtio-aes-ecb", .type = CRYPTO_AES_ECB,
        .cipher = { .params = { .minkeysize = 16, .maxkeysize = 32, .ivsize = 0, .blocksize = AES_BLOCK },
                    .ops = { cipher_init, cipher_encrypt, cipher_decrypt } },
        .init = cipher_alg_init, .uninit = cipher_alg_uninit, .extra = (void *)(uintptr_t)VC_CIPHER_AES_ECB,
    },
    {
        .name = "virtio-aes-cbc", .type = CRYPTO_AES_CBC,
        .cipher = { .params = { .minkeysize = 16, .maxkeysize = 32, .ivsize = AES_BLOCK, .blocksize = AES_BLOCK },
                    .ops = { cipher_init, cipher_encrypt, cipher_decrypt } },
        .init = cipher_alg_init, .uninit = cipher_alg_uninit, .extra = (void *)(uintptr_t)VC_CIPHER_AES_CBC,
    },
    {
        .name = "virtio-aes-cmac", .type = CRYPTO_AES_CMAC,
        .mac = { .params = { .tagsize = AES_BLOCK }, .ops = { mac_init, mac_update, mac_final } },
        .init = mac_alg_init, .uninit = mac_alg_uninit,
    },
    {   /* SOFTWARE (CPU), not offloaded */
        .name = "sw-sha256 (software)", .type = CRYPTO_SHA2_256,
        .digest = { .params = { .digestsize = SHA256_DIGEST, .blocksize = SHA256_BLOCK },
                    .ops = { sw_digest_init, sw_digest_update, sw_digest_final, sw_digest_copy } },
        .init = sw_alg_init, .uninit = sw_alg_uninit,
    },
    {   /* SOFTWARE (CPU), not offloaded */
        .name = "sw-hmac-sha256 (software)", .type = CRYPTO_SHA2_256_HMAC,
        .mac = { .params = { .tagsize = SHA256_DIGEST }, .ops = { sw_hmac_init, sw_hmac_update, sw_hmac_final } },
        .init = sw_alg_init, .uninit = sw_alg_uninit,
    },
};

static int plugin_init(const char *opts) {
    open_flags = (opts && strstr(opts, "verbose") ? VC_OPEN_VERBOSE : 0) |
                 (opts && strstr(opts, "poll") ? VC_OPEN_POLL : 0);
#ifdef VC_TESTING
    const char *f = opts ? strstr(opts, "faultevery=") : NULL;
    if (f) fault_every = strtoul(f + 11, NULL, 10);
#endif
    int claim_at_init = opts && strstr(opts, "claim-at-init") != NULL;
    if (vc_open(open_flags) != 0) {                  /* default: check only, see ensure_open() */
        devcrypto_error("virtio-crypto device not available");
        return EIO;
    }
    if (!claim_at_init) vc_close();
    for (size_t i = 0; i < sizeof algs / sizeof algs[0]; i++) {
        int r = devcrypto_plugin_register_algorithm(&algs[i]);
        if (r != EOK) {
            devcrypto_error("failed to register %s (%d)", algs[i].name, r);
            vc_close();
            return r;
        }
        devcrypto_info("registered %s (cryptodev id %u)", algs[i].name, algs[i].type);
    }
    if (claim_at_init) {
        atomic_store(&dev_ready, 1);
        devcrypto_info("virtio: device claimed at init (claim-at-init; run devcrypto with -D), completions by %s",
                       vc_irq_mode() ? "MSI-X interrupt thread" : "polling");
    } else {
        devcrypto_info("virtio: device checked; it is opened on first use");
    }
    devcrypto_info("virtio: AES-ECB/CBC/CMAC run on the virtio-crypto device; "
                   "SHA-256 and HMAC-SHA256 are SOFTWARE (CPU), not offloaded");
    return EOK;
}

static void plugin_uninit(void) {
    devcrypto_info("virtio: CMAC states %lu, key setups %lu, key reuses %lu, tags %lu; device sessions evicted %lu",
                   (unsigned long)n_mac_states, (unsigned long)n_mac_keysetups,
                   (unsigned long)n_mac_keyreuse, (unsigned long)n_mac_final, (unsigned long)n_evictions);
    vc_close();
}

devcrypto_plugin_ops_t devcrypto_plugin_ops = {
    .version = DEVCRYPTO_PLUGIN_VERSION,
    .init    = plugin_init,
    .uninit  = plugin_uninit,
};
