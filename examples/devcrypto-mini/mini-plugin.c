/* mini-plugin.c - vHSM for QNX codelab: the smallest useful devcrypto plugin.
 *
 * Registers ONE algorithm, AES-CBC (cryptodev id CRYPTO_AES_CBC), and runs it on
 * QEMU's virtio-crypto device through libvcrypto (../../vcrypto.c).
 *
 *   on the target:  sudo devcrypto /tmp/mini-plugin.so
 *
 * Deliberately left out (see ../../devcrypto-virtio.c for the full versions):
 * device-session cache/eviction, recovery after device errors, several threads
 * sharing one client session, CMAC.
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <crypto/devcrypto_plugin.h>     /* QNX SDP 8.0: the plugin API */
#include "vcrypto.h"

#define AES_BLOCK 16

/* ---- the device: opened on first use ----------------------------------------
 * devcrypto calls plugin_init() and THEN daemonizes; daemonizing closes every
 * file descriptor except stdin/stdout/stderr, including libpci's connection to
 * the PCI server, which then releases our device. So init only checks that the
 * device works; the first request opens it for real. */
static atomic_int dev_ready;

static int ensure_open(void) {
    if (atomic_load(&dev_ready)) return 1;
    if (vc_open(0) != 0) return 0;               /* no-op if already open */
    atomic_store(&dev_ready, 1);
    devcrypto_info("mini: device opened (%s)", vc_irq_mode() ? "MSI-X" : "polling");
    return 1;
}

/* ---- per client session state ------------------------------------------------ */
struct ctx {
    uint8_t  key[32];
    uint32_t keylen;                 /* 0 = no key yet */
    uint8_t  iv[AES_BLOCK];          /* CBC chaining value for the next call */
    int      have[2];                /* device session exists for [encrypt, decrypt]? */
    uint64_t sid[2];
};

static int to_errno(int st) {
    switch (st) {
    case VC_OK:      return EOK;
    case VC_E_ARG:   return EINVAL;
    case VC_ERR:     return EINVAL;
    case VC_INVSESS: return EINVAL;
    default:         return EIO;
    }
}

/* devcrypto calls .init when a client creates a session (CIOCGSESSION) ... */
static int alg_init(devcrypto_state_ctx_t *s) {
    struct ctx *c = calloc(1, sizeof *c);
    if (!c) return ENOMEM;
    s->data = c;
    return EOK;
}

static void drop_sessions(struct ctx *c) {
    for (int d = 0; d < 2; d++)
        if (c->have[d]) { vc_session_destroy(c->sid[d]); c->have[d] = 0; }
}

/* ... and .uninit when the client frees it (or closes /dev/crypto). */
static void alg_uninit(devcrypto_state_ctx_t *s) {
    struct ctx *c = s->data;
    if (!c) return;
    drop_sessions(c);
    memset(c, 0, sizeof *c);         /* wipe key and IV */
    free(c);
    s->data = NULL;
}

/* The device fixes encrypt/decrypt per SESSION: keep one session per direction. */
static int session_for(struct ctx *c, int encrypt, uint64_t *sid) {
    int d = encrypt ? 0 : 1;
    if (!c->have[d]) {
        if (!ensure_open()) return EIO;
        int st = vc_session_create(VC_CIPHER_AES_CBC, encrypt ? VC_OP_ENCRYPT : VC_OP_DECRYPT,
                                   c->key, c->keylen, &c->sid[d]);
        if (st != VC_OK) return to_errno(st);
        c->have[d] = 1;
    }
    *sid = c->sid[d];
    return EOK;
}

/* Cipher init: runs for each CIOCCRYPT request, with its key and IV. */
static int cbc_init(devcrypto_state_ctx_t *s, const uint8_t *key, uint32_t keysize,
                    const uint8_t *iv, uint32_t ivsize, int encrypt) {
    struct ctx *c = s->data;
    if (!c || !key || (keysize != 16 && keysize != 24 && keysize != 32)) return EINVAL;
    if (iv && ivsize != AES_BLOCK) return EINVAL;
    if (keysize != c->keylen || memcmp(key, c->key, keysize) != 0) {   /* new key */
        drop_sessions(c);
        memcpy(c->key, key, keysize);
        c->keylen = keysize;
    }
    if (iv) memcpy(c->iv, iv, AES_BLOCK); else memset(c->iv, 0, AES_BLOCK);
    uint64_t sid;
    return session_for(c, encrypt, &sid);    /* a bad key fails here, not later */
}

static int cbc_run(devcrypto_state_ctx_t *s, int encrypt, const uint8_t *in, uint32_t insize,
                   uint8_t *out, uint32_t *outsize) {
    struct ctx *c = s->data;
    if (!c || !outsize || c->keylen == 0) return EINVAL;
    if (insize % AES_BLOCK || *outsize < insize || (insize && (!in || !out))) return EINVAL;
    uint64_t sid;
    int e = session_for(c, encrypt, &sid);
    if (e != EOK) return e;
    for (uint32_t done = 0; done < insize; ) {
        uint32_t n = insize - done;
        if (n > VC_MAX_DATA) n = VC_MAX_DATA;
        uint8_t last_ct[AES_BLOCK];          /* decrypting in place: save the next IV first */
        if (!encrypt) memcpy(last_ct, in + done + n - AES_BLOCK, AES_BLOCK);
        int st = vc_cipher(sid, VC_CIPHER_AES_CBC, encrypt ? VC_OP_ENCRYPT : VC_OP_DECRYPT,
                           c->iv, AES_BLOCK, in + done, out + done, n);
        if (st != VC_OK) return to_errno(st);
        memcpy(c->iv, encrypt ? out + done + n - AES_BLOCK : last_ct, AES_BLOCK);
        done += n;
    }
    *outsize = insize;
    return EOK;
}

static int cbc_encrypt(devcrypto_state_ctx_t *s, const uint8_t *in, uint32_t insize,
                       uint8_t *out, uint32_t *outsize) {
    return cbc_run(s, 1, in, insize, out, outsize);
}
static int cbc_decrypt(devcrypto_state_ctx_t *s, const uint8_t *in, uint32_t insize,
                       uint8_t *out, uint32_t *outsize) {
    return cbc_run(s, 0, in, insize, out, outsize);
}

/* ---- registration ------------------------------------------------------------
 * .type is the cryptodev algorithm id clients ask for; .name is only a label. */
static const devcrypto_algorithm_t alg = {
    .name = "mini-virtio-aes-cbc", .type = CRYPTO_AES_CBC,
    .cipher = { .params = { .minkeysize = 16, .maxkeysize = 32, .ivsize = AES_BLOCK, .blocksize = AES_BLOCK },
                .ops = { cbc_init, cbc_encrypt, cbc_decrypt } },
    .init = alg_init, .uninit = alg_uninit,
};

static int plugin_init(const char *opts) {
    (void)opts;
    if (vc_open(0) != 0) {                   /* check only: see ensure_open() */
        devcrypto_error("mini: virtio-crypto device not available");
        return EIO;
    }
    vc_close();
    int r = devcrypto_plugin_register_algorithm(&alg);
    if (r != EOK) return r;
    devcrypto_info("mini: registered %s", alg.name);
    return EOK;
}

static void plugin_uninit(void) {
    vc_close();                              /* destroys our device sessions */
}

devcrypto_plugin_ops_t devcrypto_plugin_ops = {
    .version = DEVCRYPTO_PLUGIN_VERSION,
    .init    = plugin_init,
    .uninit  = plugin_uninit,
};
