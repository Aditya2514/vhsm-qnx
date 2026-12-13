/* cmac.c - vHSM for QNX: AES-CMAC (RFC 4493) built from device ECB + CBC.
 *
 * CMAC in one paragraph: split the message into 16-byte blocks. If the last
 * block is complete, XOR it with K1; otherwise pad it with 0x80 0x00.. and XOR
 * it with K2. Then CBC-encrypt everything with a zero IV and keep only the last
 * ciphertext block: that is the MAC. K1/K2 come from L = AES-K(0^128).
 *
 * Incremental version: CBC-MAC is a chain, so blocks can be sent to the device
 * in pieces as long as each piece uses the previous piece's last ciphertext
 * block (x) as its IV. The only block we must hold back is the LAST one,
 * because we only learn which subkey it needs once the message ends.
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include "cmac.h"
#include "vcrypto.h"

#include <stdlib.h>
#include <string.h>

/* RFC 4493 2.3: out = (in << 1) XOR (msb(in) ? Rb : 0), Rb = 0x00..0087.
 * This is multiplication by x in GF(2^128). */
static void dbl(const uint8_t in[16], uint8_t out[16]) {
    uint8_t carry = in[0] >> 7;                     /* the bit shifted out */
    for (int i = 0; i < 15; i++)
        out[i] = (uint8_t)((in[i] << 1) | (in[i + 1] >> 7));
    out[15] = (uint8_t)(in[15] << 1);
    if (carry) out[15] ^= 0x87;
}

int vc_cmac_init(struct vc_cmac *c, const uint8_t *key, uint32_t keylen) {
    if (!c || !key || (keylen != 16 && keylen != 24 && keylen != 32)) return VC_E_ARG;
    memset(c, 0, sizeof *c);

    /* L = AES-K(0^128) using a short-lived device ECB encrypt session. */
    uint64_t ecb;
    int st = vc_session_create(VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, key, keylen, &ecb);
    if (st != VC_OK) return st;
    uint8_t zero[16] = { 0 }, L[16];
    st = vc_cipher(ecb, VC_CIPHER_AES_ECB, VC_OP_ENCRYPT, NULL, 0, zero, L, 16);
    vc_session_destroy(ecb);
    if (st != VC_OK) return st;

    dbl(L, c->k1);                                  /* K1 = L  * x */
    dbl(c->k1, c->k2);                              /* K2 = K1 * x */
    memset(L, 0, sizeof L);

    /* The CBC session that does the actual MAC work. */
    c->buf = malloc(VC_MAX_DATA);
    if (!c->buf) { memset(c, 0, sizeof *c); return VC_E_IO; }
    st = vc_session_create(VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, key, keylen, &c->cbc_sid);
    if (st != VC_OK) { free(c->buf); memset(c, 0, sizeof *c); return st; }
    c->ready = 1;
    return VC_OK;
}

void vc_cmac_reset(struct vc_cmac *c) {
    if (!c) return;
    memset(c->x, 0, 16);                            /* CBC-MAC starts from a zero IV */
    memset(c->last, 0, 16);
    c->lastlen = 0;
}

int vc_cmac_update(struct vc_cmac *c, const uint8_t *data, size_t len) {
    if (!c || !c->ready || (len && !data)) return VC_E_ARG;
    /* All or nothing: one update may send several chunks to the device, so on
     * failure roll back to the starting state; the caller can then retry the
     * whole update without processing any data twice. */
    uint8_t x0[16], last0[16];
    uint32_t lastlen0 = c->lastlen;
    memcpy(x0, c->x, 16);
    memcpy(last0, c->last, 16);
    while (len > 0) {
        if (c->lastlen == 16) {
            /* More data follows, so the held-back block is NOT the last one:
             * chain it, plus every full block of `data` that is certainly not
             * last either (keep at least 1 byte back), in one device request. */
            size_t blocks = (len - 1) / 16;
            if (blocks > VC_MAX_DATA / 16 - 1) blocks = VC_MAX_DATA / 16 - 1;
            size_t n = 16 * (1 + blocks);
            memcpy(c->buf, c->last, 16);
            memcpy(c->buf + 16, data, n - 16);
            int st = vc_cipher(c->cbc_sid, VC_CIPHER_AES_CBC, VC_OP_ENCRYPT,
                               c->x, 16, c->buf, c->buf, (uint32_t)n);
            if (st == VC_OK) memcpy(c->x, c->buf + n - 16, 16);   /* new chaining value */
            memset(c->buf, 0, n);
            if (st != VC_OK) {
                memcpy(c->x, x0, 16);
                memcpy(c->last, last0, 16);
                c->lastlen = lastlen0;
                return st;
            }
            data += n - 16;
            len  -= n - 16;
            c->lastlen = 0;
        }
        size_t take = 16 - c->lastlen;
        if (take > len) take = len;
        memcpy(c->last + c->lastlen, data, take);
        c->lastlen += (uint32_t)take;
        data += take;
        len  -= take;
    }
    return VC_OK;
}

int vc_cmac_final(struct vc_cmac *c, uint8_t mac[16]) {
    if (!c || !c->ready || !mac) return VC_E_ARG;
    /* Work on a copy: if the device call fails, the message state is intact
     * and final() can be retried. */
    uint8_t blk[16];
    memcpy(blk, c->last, 16);
    const uint8_t *k;
    if (c->lastlen == 16) {
        k = c->k1;                                  /* complete last block */
    } else {
        blk[c->lastlen] = 0x80;                     /* padding: 1 bit then zeros */
        memset(blk + c->lastlen + 1, 0, 15 - c->lastlen);
        k = c->k2;
    }
    for (int i = 0; i < 16; i++) blk[i] ^= k[i];
    uint8_t out[16];
    int st = vc_cipher(c->cbc_sid, VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, c->x, 16, blk, out, 16);
    if (st == VC_OK) {
        memcpy(mac, out, 16);
        vc_cmac_reset(c);                           /* ready for the next message */
    }
    memset(out, 0, sizeof out);
    memset(blk, 0, sizeof blk);
    return st;
}

int vc_cmac_reattach(struct vc_cmac *c, const uint8_t *key, uint32_t keylen) {
    if (!c || !c->ready || !key) return VC_E_ARG;
    vc_session_destroy(c->cbc_sid);                 /* usually already gone (VC_INVSESS) */
    uint64_t sid;
    int st = vc_session_create(VC_CIPHER_AES_CBC, VC_OP_ENCRYPT, key, keylen, &sid);
    if (st == VC_OK) c->cbc_sid = sid;
    return st;
}

int vc_cmac(struct vc_cmac *c, const uint8_t *msg, size_t len, uint8_t mac[16]) {
    if (!c || !c->ready || !mac || (len && !msg)) return VC_E_ARG;
    vc_cmac_reset(c);
    int st = vc_cmac_update(c, msg, len);
    if (st != VC_OK) { vc_cmac_reset(c); return st; }
    return vc_cmac_final(c, mac);
}

void vc_cmac_free(struct vc_cmac *c) {
    if (!c) return;
    if (c->ready) vc_session_destroy(c->cbc_sid);
    free(c->buf);                                   /* wiped after each use */
    memset(c, 0, sizeof *c);
}
