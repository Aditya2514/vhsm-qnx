/* vcrypto.h - vHSM for QNX: small driver API for QEMU's virtio-crypto.
 *
 * One process owns the device (QNX exclusive PCI attach). Calls are
 * synchronous for the caller, but thread-safe and concurrent: several threads
 * can have requests in flight at once (8 on the data queue, 4 on the control
 * queue). Completion comes from an MSI-X interrupt service thread, or by
 * polling with VC_OPEN_POLL (also used automatically if MSI-X is unavailable,
 * or when the environment variable VCRYPTO_POLL is set).
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#ifndef VCRYPTO_H
#define VCRYPTO_H

#include <stdint.h>

/* Status codes the device returns (virtio spec 5.9.7.1) */
#define VC_OK            0
#define VC_ERR           1
#define VC_BADMSG        2
#define VC_NOTSUPP       3
#define VC_INVSESS       4
#define VC_NOSPC         5
#define VC_KEY_REJECTED  6

/* Local errors (negative, never sent by the device) */
#define VC_E_IO   (-1)  /* device/transport failure: timeout, NEEDS_RESET, short
                           write. The driver is then unusable until vc_close() +
                           vc_open(). */
#define VC_E_ARG  (-2)  /* bad argument, or device not open */

/* Cipher algorithms (subset) */
#define VC_CIPHER_AES_ECB  2
#define VC_CIPHER_AES_CBC  3

/* Session direction. The SESSION decides encrypt vs decrypt, not the request. */
#define VC_OP_ENCRYPT  1
#define VC_OP_DECRYPT  2

#define VC_AES_BLOCK 16
#define VC_MAX_DATA  16384   /* largest src/dst in one request (bytes) */
#define VC_MAX_KEY   64

#define VC_OPEN_VERBOSE 1   /* print each init step                         */
#define VC_OPEN_POLL    2   /* poll for completions instead of MSI-X + IST  */

/* Bring the device from reset to DRIVER_OK and reclaim any sessions a previous
 * owner leaked (e.g. a process killed with SIGKILL). flags: VC_OPEN_*.
 * Returns 0 on success, VC_E_IO on failure. Calling it while open is a no-op;
 * on a broken driver it resets and reopens (keeping the completion mode). */
int  vc_open(int flags);

/* 1 if completions come from the MSI-X interrupt thread, 0 if polling. */
int  vc_irq_mode(void);

/* Destroy every session this process still has open, reset the device (so it
 * forgets our DMA addresses), free DMA memory and detach. */
void vc_close(void);

/* All functions below return VC_OK, another device status (> 0), or a
 * negative local error (VC_E_IO / VC_E_ARG). */

/* Create a cipher session (control queue). The id is an opaque handle; after
 * the device is reset (vc_open() on a broken driver) old handles are refused
 * with VC_INVSESS and must be recreated. */
int vc_session_create(uint32_t algo, uint32_t op, const uint8_t *key, uint32_t keylen,
                      uint64_t *session_id);

/* 1 if session_id is a live session of the current generation, else 0.
 * Never talks to the device. */
int vc_session_valid(uint64_t session_id);

/* Destroy a cipher session (control queue). */
int vc_session_destroy(uint64_t session_id);

/* One cipher operation (data queue). Direction comes from the session.
 *   AES-ECB: iv must be NULL / iv_len 0.
 *   AES-CBC: iv_len must be 16. (Without an IV the device would silently
 *            continue from the previous request's chaining state.)
 * len must be > 0, <= VC_MAX_DATA. src and dst may be the same buffer. */
int vc_cipher(uint64_t session_id, uint32_t algo, uint32_t op,
              const uint8_t *iv, uint32_t iv_len,
              const uint8_t *src, uint8_t *dst, uint32_t len);

const char *vc_status_name(int status);

#endif
