/* secoc.c - vHSM for QNX: SecOC Profile 1 (see secoc.h).
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include "secoc.h"

#include <errno.h>
#include <string.h>

#ifdef __QNXNTO__
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <crypto/cryptodev.h>
#endif

uint64_t secoc_reconstruct_fv(uint64_t latest, uint8_t truncated) {
    uint64_t upper = latest & ~(uint64_t)0xFF;
    if (truncated > (uint8_t)latest) return upper | truncated;
    return (upper + 0x100) | truncated;
}

/* DataID (BE16) | payload (4) | FV (BE64) */
static void auth_data(const struct secoc *s, const uint8_t *payload, uint64_t fv,
                      uint8_t out[SECOC_AUTH_LEN]) {
    out[0] = (uint8_t)(s->data_id >> 8);
    out[1] = (uint8_t)s->data_id;
    memcpy(out + 2, payload, SECOC_PAYLOAD_LEN);
    for (int i = 0; i < 8; i++) out[6 + i] = (uint8_t)(fv >> (56 - 8 * i));
}

/* Constant time: the loop always touches all bytes and never branches on the
 * data, so timing does not reveal how many leading MAC bytes were right. */
static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

void secoc_init_custom(struct secoc *s, uint16_t data_id, uint32_t window,
                       secoc_cmac_fn fn, void *ctx) {
    memset(s, 0, sizeof *s);
    s->data_id = data_id;
    s->window = window;
    s->cmac = fn;
    s->cmac_ctx = ctx;
    s->fd = -1;
}

int secoc_protect(struct secoc *s, const uint8_t payload[SECOC_PAYLOAD_LEN],
                  uint8_t frame[SECOC_FRAME_LEN]) {
    uint64_t fv = s->fv + 1;
    uint8_t ad[SECOC_AUTH_LEN], tag[16];
    auth_data(s, payload, fv, ad);
    int e = s->cmac(s->cmac_ctx, ad, sizeof ad, tag);
    if (e) return e;
    memcpy(frame, payload, SECOC_PAYLOAD_LEN);
    frame[4] = (uint8_t)fv;                            /* 8 LSBs of the FV       */
    memcpy(frame + 5, tag, SECOC_MAC_LEN);             /* 24 MSBs of the CMAC    */
    s->fv = fv;
    return 0;
}

int secoc_verify(struct secoc *s, const uint8_t frame[SECOC_FRAME_LEN],
                 uint8_t payload[SECOC_PAYLOAD_LEN]) {
    uint64_t fv = secoc_reconstruct_fv(s->fv, frame[4]);
    if (fv <= s->fv || fv - s->fv > s->window) return SECOC_REJECT_FRESHNESS;

    uint8_t ad[SECOC_AUTH_LEN], tag[16];
    auth_data(s, frame, fv, ad);
    int e = s->cmac(s->cmac_ctx, ad, sizeof ad, tag);
    if (e) return -e;
    int ok = ct_equal(tag, frame + 5, SECOC_MAC_LEN);
    memset(tag, 0, sizeof tag);
    if (!ok) return SECOC_REJECT_MAC;

    s->fv = fv;                                        /* only an authentic frame moves it */
    memcpy(payload, frame, SECOC_PAYLOAD_LEN);
    return SECOC_ACCEPT;
}

#ifdef __QNXNTO__
/* ---- /dev/crypto backend: CRYPTO_AES_CMAC (our devcrypto-virtio plugin) ---- */
/* (Re)connect: open /dev/crypto and create the CMAC session. 0 or an errno. */
static int dc_connect(struct secoc *s) {
    if (s->fd >= 0) close(s->fd);
    s->fd = open("/dev/crypto", O_RDWR);
    if (s->fd == -1) return errno ? errno : EIO;
    struct session_op so;
    memset(&so, 0, sizeof so);
    so.mac = CRYPTO_AES_CMAC;
    so.mackey = s->key;
    so.mackeylen = 16;
    if (ioctl(s->fd, CIOCGSESSION, &so) == -1) {
        int e = errno ? errno : EIO;
        close(s->fd);
        s->fd = -1;
        return e;
    }
    s->ses = (uint32_t)so.ses;
    return 0;
}

static int dc_cmac_once(struct secoc *s, const uint8_t *msg, size_t len, uint8_t tag[16]) {
    static const uint8_t zero_iv[16];                  /* always pass an IV (zero for MAC) */
    struct crypt_op op;
    memset(&op, 0, sizeof op);
    op.ses = s->ses;
    op.op  = COP_ENCRYPT;
    op.len = (uint32_t)len;
    op.src = (uint8_t *)msg;
    op.mac = tag;
    op.iv  = (uint8_t *)zero_iv;
    if (ioctl(s->fd, CIOCCRYPT, &op) == -1) return errno ? errno : EIO;
    return 0;
}

static int devcrypto_cmac(void *ctx, const uint8_t *msg, size_t len, uint8_t tag[16]) {
    struct secoc *s = ctx;
    int e = s->fd >= 0 ? dc_cmac_once(s, msg, len, tag) : EBADF;
    if (e == 0) return 0;
    /* The connection is gone (devcrypto exited / was restarted) or the session
     * is unknown to a new devcrypto: reconnect once and retry. If /dev/crypto
     * is not back yet, report EAGAIN quickly instead of blocking the caller. */
    if (dc_connect(s) != 0) return EAGAIN;
    s->reconnects++;
    e = dc_cmac_once(s, msg, len, tag);
    return e == 0 ? 0 : EAGAIN;
}

int secoc_open(struct secoc *s, const uint8_t key[16], uint16_t data_id, uint32_t window) {
    secoc_init_custom(s, data_id, window, devcrypto_cmac, s);
    memcpy(s->key, key, 16);
    int e = dc_connect(s);
    if (e) memset(s->key, 0, 16);
    return e;
}

void secoc_close(struct secoc *s) {
    if (s->fd >= 0) {
        ioctl(s->fd, CIOCFSESSION, &s->ses);
        close(s->fd);
    }
    s->fd = -1;
    memset(s->key, 0, sizeof s->key);
}
#endif
