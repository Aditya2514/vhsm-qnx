/* secoc.h - vHSM for QNX: AUTOSAR SecOC-style message authentication, Profile 1.
 *
 * Secured frame (classic CAN, 8 bytes):
 *   [0..3] Authentic PDU (payload, 4 bytes)
 *   [4]    Freshness Value, truncated to its 8 least significant bits
 *   [5..7] Authenticator: the 3 MOST significant bytes of the AES-128-CMAC
 *
 * The CMAC covers the Data ID, the payload and the FULL 64-bit freshness value:
 *   DataToAuthenticator = DataID (16-bit, big-endian) | payload (4) | FV (64-bit, big-endian)
 *
 * The receiver rebuilds the full FV from the 8 bits it sees and its latest
 * accepted FV, accepts only FV in (latest, latest + window], and compares the
 * 24-bit MAC in constant time.
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#ifndef SECOC_H
#define SECOC_H

#include <stddef.h>
#include <stdint.h>

#define SECOC_PAYLOAD_LEN 4
#define SECOC_FRAME_LEN   8
#define SECOC_MAC_LEN     3       /* 24-bit truncated MAC        */
#define SECOC_AUTH_LEN    14      /* DataID(2) + payload(4) + FV(8) */

enum secoc_verdict {
    SECOC_ACCEPT           = 0,
    SECOC_REJECT_FRESHNESS = 1,   /* FV not newer than latest, or too far ahead (replay) */
    SECOC_REJECT_MAC       = 2,   /* MAC mismatch (tampered / forged)                    */
};

/* AES-128-CMAC provider: tag = CMAC(K, msg). Returns 0 or an errno. */
typedef int (*secoc_cmac_fn)(void *ctx, const uint8_t *msg, size_t len, uint8_t tag[16]);

struct secoc {
    uint16_t      data_id;
    uint32_t      window;         /* receiver acceptance window, 1..255 (8-bit FV)  */
    uint64_t      fv;             /* sender: last FV sent; receiver: latest accepted */
    secoc_cmac_fn cmac;
    void         *cmac_ctx;
    int           fd;             /* /dev/crypto backend (-1 while disconnected)   */
    uint32_t      ses;
    uint8_t       key[16];        /* kept to re-create the session after a restart */
    unsigned long reconnects;     /* times the /dev/crypto connection was re-made  */
};

/* Open with the /dev/crypto backend (CRYPTO_AES_CMAC session holding key).
 * Returns 0 or an errno.
 * If devcrypto goes away (crash, restart by SLM), the next CMAC reconnects:
 * reopen /dev/crypto, new session, retry once. While it is not back yet,
 * protect/verify fail fast with EAGAIN (-EAGAIN) and change no state, so the
 * caller can drop that frame and carry on; the freshness counter lives here,
 * not in devcrypto, so it continues across the restart. */
int  secoc_open(struct secoc *s, const uint8_t key[16], uint16_t data_id, uint32_t window);
void secoc_close(struct secoc *s);

/* Use any CMAC provider instead (host unit tests). */
void secoc_init_custom(struct secoc *s, uint16_t data_id, uint32_t window,
                       secoc_cmac_fn fn, void *ctx);

/* Sender: next FV, build the 8-byte secured frame. Returns 0 or an errno. */
int  secoc_protect(struct secoc *s, const uint8_t payload[SECOC_PAYLOAD_LEN],
                   uint8_t frame[SECOC_FRAME_LEN]);

/* Receiver: returns a secoc_verdict (>= 0) or -errno. On SECOC_ACCEPT the
 * payload is copied out and the latest FV advances; otherwise nothing changes. */
int  secoc_verify(struct secoc *s, const uint8_t frame[SECOC_FRAME_LEN],
                  uint8_t payload[SECOC_PAYLOAD_LEN]);

/* Full FV from the latest accepted FV and the received 8 LSBs (AUTOSAR rule:
 * received LSBs > latest LSBs -> same upper part, otherwise upper part + 1). */
uint64_t secoc_reconstruct_fv(uint64_t latest, uint8_t truncated);

#endif
