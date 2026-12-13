/* sha256.h - vHSM for QNX: SHA-256 (FIPS 180-4) and HMAC-SHA256 (RFC 2104).
 *
 * SOFTWARE implementation, computed on the CPU. The virtio-crypto device in
 * this setup offers no hash/MAC service, so devcrypto-virtio.so registers
 * these as clearly labelled software algorithms ("sw-sha256 (software)").
 * Written from the FIPS 180-4 / RFC 2104 specifications.
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_DIGEST 32
#define SHA256_BLOCK  64

struct sha256 {
    uint32_t h[8];              /* chaining state                       */
    uint64_t len;               /* message length so far, in bytes      */
    uint8_t  buf[SHA256_BLOCK]; /* partial block                        */
    uint32_t n;                 /* bytes in buf                         */
};

void sha256_init(struct sha256 *c);
void sha256_update(struct sha256 *c, const void *data, size_t len);
void sha256_final(struct sha256 *c, uint8_t out[SHA256_DIGEST]);   /* wipes c */
void sha256(const void *data, size_t len, uint8_t out[SHA256_DIGEST]);

/* HMAC-SHA256: inner = H((K ^ ipad) || msg), tag = H((K ^ opad) || inner).
 * Keys longer than the block size are hashed first (RFC 2104). */
struct hmac_sha256 {
    struct sha256 inner, outer; /* both already keyed */
};

void hmac_sha256_init(struct hmac_sha256 *c, const uint8_t *key, size_t keylen);
void hmac_sha256_update(struct hmac_sha256 *c, const void *data, size_t len);
void hmac_sha256_final(struct hmac_sha256 *c, uint8_t tag[SHA256_DIGEST]);   /* wipes c */

#endif
