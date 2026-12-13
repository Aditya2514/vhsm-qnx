/* vbus.h - vHSM for QNX: a simulated CAN bus over QNX message passing.
 *
 * The server registers the name "vbus" (name_attach). Clients name_open() it
 * and talk with MsgSend():
 *   HELLO  declare role (ECU / ATTACKER) and whether to receive frames
 *   SEND   put an 8-byte frame on the bus (reply: immediately)
 *   RECV   wait for the next frame (reply: when one is available)
 *   INFO   number of listeners and frames so far
 *   EOF    end of test: every listener gets a CONTROL frame (ECU role only)
 *   BYE    this connection is done
 * Frames are delivered to every listener except the sender, in one global order.
 * Each CONNECTION is a separate client (one process may open several), and
 * SEND/RECV/EOF are refused until the connection has said HELLO.
 *
 * GROUND TRUTH: the bus stamps each frame with the sender's role (`src`), a
 * sequence number and, for an attacker frame that is a byte-identical copy of a
 * recent ECU frame, that ECU frame's sequence number (`copy_of`). A real CAN bus
 * has no such fields. Receivers may use them ONLY to score results (was this
 * frame really an attack?), never to decide whether to accept a frame. ecu-rx
 * decides from the 8 data bytes alone.
 *
 * OVERFLOW: each listener has a finite queue. When it is full the bus drops the
 * OLDEST queued frame and counts it for that listener (INFO `mine`). A receiver
 * that lost frames cannot give valid verdicts (see ecu-rx).
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#ifndef VBUS_H
#define VBUS_H

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/iomsg.h>
#include <sys/neutrino.h>
#include <sys/dispatch.h>

#define VBUS_NAME "vbus"

enum {                                   /* message types: above _IO_MAX (0x1FF) */
    VBUS_HELLO = 0x7100, VBUS_SEND, VBUS_RECV, VBUS_INFO, VBUS_EOF, VBUS_BYE,
};
enum { VBUS_SRC_ECU = 1, VBUS_SRC_ATTACKER = 2, VBUS_SRC_CONTROL = 3 };

struct vbus_frame {
    uint16_t can_id;
    uint8_t  src;                        /* ground truth, scoring only (see above) */
    uint8_t  dlc;
    uint32_t seq;                        /* bus-wide sequence number               */
    uint8_t  data[8];
    /* Test oracle for scoring only: never used in the accept/reject decision,
     * which sees only the 8 frame bytes. */
    uint32_t copy_of;                    /* ground truth: attacker frame = copy of this ECU seq (0: none) */
};

struct vbus_msg {
    uint16_t type;
    uint8_t  role;                       /* HELLO */
    uint8_t  listen;                     /* HELLO */
    uint32_t pad;
    struct vbus_frame f;                 /* SEND  */
};

struct vbus_info {
    uint32_t listeners, frames;
    uint32_t dropped;                    /* frames dropped from full queues, all listeners */
    uint32_t mine;                       /* ... from the asking connection's own queue      */
};

/* ---- client helpers: each returns 0 or an errno ---- */
static inline int vbus_call(int coid, uint16_t type, const struct vbus_msg *in,
                            void *reply, size_t rlen) {
    struct vbus_msg m;
    if (in) m = *in; else memset(&m, 0, sizeof m);
    m.type = type;
    return MsgSend(coid, &m, sizeof m, reply, rlen) == -1 ? (errno ? errno : EIO) : 0;
}

/* Connect and declare role. Returns coid, or -1 with errno set. */
static inline int vbus_connect(uint8_t role, int listen) {
    int coid = name_open(VBUS_NAME, 0);
    if (coid == -1) return -1;
    struct vbus_msg m;
    memset(&m, 0, sizeof m);
    m.role = role;
    m.listen = (uint8_t)listen;
    int e = vbus_call(coid, VBUS_HELLO, &m, NULL, 0);
    if (e) { name_close(coid); errno = e; return -1; }
    return coid;
}

static inline int vbus_send(int coid, uint16_t can_id, const uint8_t data[8]) {
    struct vbus_msg m;
    memset(&m, 0, sizeof m);
    m.f.can_id = can_id;
    m.f.dlc = 8;
    memcpy(m.f.data, data, 8);
    return vbus_call(coid, VBUS_SEND, &m, NULL, 0);
}

static inline int vbus_recv(int coid, struct vbus_frame *f) {
    return vbus_call(coid, VBUS_RECV, NULL, f, sizeof *f);
}

/* RECV with a time limit: 0 = frame, ETIMEDOUT = nothing arrived in time.
 * The kernel unblocks us after `ns`; vbus answers the unblock pulse with EINTR. */
static inline int vbus_recv_timeout(int coid, struct vbus_frame *f, uint64_t ns) {
    struct vbus_msg m;
    memset(&m, 0, sizeof m);
    m.type = VBUS_RECV;
    uint64_t t = ns;
    if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &t, NULL) == -1)
        return errno ? errno : EIO;
    if (MsgSend(coid, &m, sizeof m, f, sizeof *f) != -1) return 0;
    return (errno == ETIMEDOUT || errno == EINTR) ? ETIMEDOUT : (errno ? errno : EIO);
}

static inline int vbus_info(int coid, struct vbus_info *i) {
    return vbus_call(coid, VBUS_INFO, NULL, i, sizeof *i);
}

static inline int vbus_eof(int coid) {
    return vbus_call(coid, VBUS_EOF, NULL, NULL, 0);
}

/* Leave the bus and close the connection. */
static inline void vbus_close(int coid) {
    vbus_call(coid, VBUS_BYE, NULL, NULL, 0);
    name_close(coid);
}

#endif
