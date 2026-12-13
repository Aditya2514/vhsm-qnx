/* cmac.h - vHSM for QNX: AES-CMAC (RFC 4493) on top of virtio-crypto.
 *
 * Every AES block operation runs on the device; the host only does the
 * RFC 4493 bookkeeping (subkey shift/XOR, padding, chaining the CBC-MAC).
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#ifndef CMAC_H
#define CMAC_H

#include <stddef.h>
#include <stdint.h>

/* One context per key. A context is not shared between threads without
 * locking (like an OpenSSL ctx); different contexts may be used concurrently. */
struct vc_cmac {
    int      ready;        /* 1 once the CBC session exists (session id 0 is valid!) */
    uint64_t cbc_sid;      /* device AES-CBC encrypt session holding K       */
    uint8_t  k1[16];       /* subkey for a complete last block               */
    uint8_t  k2[16];       /* subkey for a padded last block                 */
    uint8_t  x[16];        /* CBC-MAC chaining value of the blocks so far    */
    uint8_t  last[16];     /* held-back final block (0..16 bytes, may be full) */
    uint32_t lastlen;
    uint8_t *buf;          /* VC_MAX_DATA bytes of scratch for this context  */
};

/* Derive K1/K2 (via a temporary device ECB session) and open the CBC session.
 * keylen 16, 24 or 32. Returns VC_OK, another device status, or
 * VC_E_IO / VC_E_ARG. Call vc_cmac_free() exactly once per successful init. */
int  vc_cmac_init(struct vc_cmac *c, const uint8_t *key, uint32_t keylen);

/* Incremental interface: reset, then any number of updates, then final.
 * final() writes the 16-byte tag and resets the context for the next message. */
void vc_cmac_reset(struct vc_cmac *c);
int  vc_cmac_update(struct vc_cmac *c, const uint8_t *data, size_t len);
int  vc_cmac_final(struct vc_cmac *c, uint8_t mac[16]);

/* update() and final() are all-or-nothing: on failure the message state is
 * unchanged, so the call can be retried. */

/* After a device reset the CBC session is gone (VC_INVSESS). Give the context
 * a new session for the SAME key; subkeys and the message so far are kept, so
 * the interrupted update()/final() can simply be retried. */
int  vc_cmac_reattach(struct vc_cmac *c, const uint8_t *key, uint32_t keylen);

/* One shot: mac = AES-CMAC(K, msg[0..len)). Any length. */
int  vc_cmac(struct vc_cmac *c, const uint8_t *msg, size_t len, uint8_t mac[16]);

/* Destroy the device session and wipe the subkeys. */
void vc_cmac_free(struct vc_cmac *c);

#endif
