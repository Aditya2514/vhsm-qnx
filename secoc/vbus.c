/* vbus.c - vHSM for QNX: simulated CAN bus server (see vbus.h).
 *
 * Single-threaded MsgReceive loop on a name_attach() channel. A listener that
 * is waiting (RECV with an empty queue) stays REPLY-blocked; we keep its rcvid
 * and MsgReply() the next frame to it. Otherwise frames wait in a per-listener
 * queue. Because one thread handles everything, every listener sees frames in
 * the same global order.
 *
 * A client is one CONNECTION, identified by (scoid, client coid). The scoid
 * alone is not enough: QNX shares one scoid between all connections a process
 * opens to the same channel, so keying by scoid merged two ECUs living in one
 * process into a single client.
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "vbus.h"

#define MAX_CLIENTS 32
#define QLEN        1024                   /* frames queued per listener */

struct client {
    int      used, scoid, coid, role, listen;
    int      waiting_rcvid;                /* -1: not blocked in RECV */
    unsigned head, tail;                   /* queue [tail, head)      */
    uint32_t lost;                         /* frames dropped from THIS queue (full) */
    struct vbus_frame q[QLEN];
};

static struct client clients[MAX_CLIENTS];
#define ECU_HIST    1024                   /* recent ECU frames, for the copy_of ground truth */
static struct { uint32_t seq; uint16_t can_id; uint8_t data[8]; } ecu_hist[ECU_HIST];
static unsigned ecu_n;
static uint32_t frames, dropped;
static int verbose;

static struct client *find(int scoid, int coid) {
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (clients[i].used && clients[i].scoid == scoid && clients[i].coid == coid) return &clients[i];
    return NULL;
}

static struct client *add(int scoid, int coid) {
    struct client *c = find(scoid, coid);
    if (c) return c;
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (!clients[i].used) {
            memset(&clients[i], 0, sizeof clients[i]);
            clients[i].used = 1;
            clients[i].scoid = scoid;
            clients[i].coid = coid;
            clients[i].waiting_rcvid = -1;
            return &clients[i];
        }
    return NULL;
}

static uint32_t listeners(void) {
    uint32_t n = 0;
    for (int i = 0; i < MAX_CLIENTS; i++) n += clients[i].used && clients[i].listen;
    return n;
}

static void deliver(struct client *c, const struct vbus_frame *f) {
    if (c->waiting_rcvid != -1) {                 /* listener is blocked: wake it now */
        int rcvid = c->waiting_rcvid;
        c->waiting_rcvid = -1;
        if (MsgReply(rcvid, EOK, f, sizeof *f) == -1) c->used = 0;   /* client vanished */
        return;
    }
    if (c->head - c->tail == QLEN) { c->tail++; dropped++; c->lost++; }   /* full: drop oldest */
    c->q[c->head++ % QLEN] = *f;
}

/* Ground truth only: the newest recent ECU frame with exactly these bytes, or 0. */
static uint32_t copy_of(const struct vbus_frame *f) {
    unsigned n = ecu_n < ECU_HIST ? ecu_n : ECU_HIST;
    for (unsigned k = 1; k <= n; k++) {
        unsigned i = (ecu_n - k) % ECU_HIST;
        if (ecu_hist[i].can_id == f->can_id && memcmp(ecu_hist[i].data, f->data, 8) == 0) return ecu_hist[i].seq;
    }
    return 0;
}

static void broadcast(const struct vbus_frame *f, const struct client *sender) {
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (clients[i].used && clients[i].listen && &clients[i] != sender)
            deliver(&clients[i], f);
}

static void drop(struct client *c) {
    if (c->waiting_rcvid != -1) MsgError(c->waiting_rcvid, EPIPE);
    c->used = 0;
}

int main(int argc, char **argv) {
    int opt;
    while ((opt = getopt(argc, argv, "v")) != -1)
        if (opt == 'v') verbose = 1;

    name_attach_t *att = name_attach(NULL, VBUS_NAME, 0);
    if (!att) { perror("vbus: name_attach"); return 1; }
    printf("vbus: listening as \"%s\"\n", VBUS_NAME);
    fflush(stdout);

    union {
        struct _pulse   pulse;
        uint16_t        type;
        struct vbus_msg m;
    } msg;
    struct _msg_info info;

    for (;;) {
        int rcvid = MsgReceive(att->chid, &msg, sizeof msg, &info);
        if (rcvid == -1) { if (errno == EINTR) continue; perror("vbus: MsgReceive"); break; }

        if (rcvid == 0) {                                         /* pulse */
            if (msg.pulse.code == _PULSE_CODE_DISCONNECT) {      /* a client PROCESS went away */
                for (int i = 0; i < MAX_CLIENTS; i++)
                    if (clients[i].used && clients[i].scoid == msg.pulse.scoid) clients[i].used = 0;
                ConnectDetach(msg.pulse.scoid);
            } else if (msg.pulse.code == _PULSE_CODE_UNBLOCK) {  /* blocked client hit by a signal */
                int r = msg.pulse.value.sival_int;
                for (int i = 0; i < MAX_CLIENTS; i++)
                    if (clients[i].used && clients[i].waiting_rcvid == r) clients[i].waiting_rcvid = -1;
                MsgError(r, EINTR);
            }
            continue;
        }

        if (msg.type == _IO_CONNECT) { MsgReply(rcvid, EOK, NULL, 0); continue; }   /* from name_open() */
        if (msg.type < VBUS_HELLO || info.msglen < (_Ssize64t)sizeof msg.m) { MsgError(rcvid, ENOSYS); continue; }

        struct client *c = add(info.scoid, info.coid);
        if (!c) { MsgError(rcvid, EAGAIN); continue; }
        if (msg.type != VBUS_HELLO && msg.type != VBUS_INFO && msg.type != VBUS_BYE && c->role == 0) {
            MsgError(rcvid, EPERM);                       /* say HELLO first */
            continue;
        }

        switch (msg.type) {
        case VBUS_HELLO:
            c->role = msg.m.role;
            c->listen = msg.m.listen;
            if (verbose) printf("vbus: client scoid %d role %d listen %d\n", c->scoid, c->role, c->listen);
            MsgReply(rcvid, EOK, NULL, 0);
            break;
        case VBUS_SEND: {
            struct vbus_frame f = msg.m.f;
            f.src = (uint8_t)c->role;                     /* stamped by the bus, not trusted from the client */
            f.seq = ++frames;
            f.copy_of = 0;
            if (f.src == VBUS_SRC_ECU) {                  /* remember it for copy_of */
                unsigned i = ecu_n++ % ECU_HIST;
                ecu_hist[i].seq = f.seq;
                ecu_hist[i].can_id = f.can_id;
                memcpy(ecu_hist[i].data, f.data, 8);
            } else {
                f.copy_of = copy_of(&f);
            }
            MsgReply(rcvid, EOK, NULL, 0);                /* release the sender first */
            broadcast(&f, c);
            break;
        }
        case VBUS_RECV:
            if (!c->listen) { MsgError(rcvid, EPERM); break; }              /* would never get a frame */
            if (c->waiting_rcvid != -1) { MsgError(rcvid, EBUSY); break; }  /* one RECV per connection */
            if (c->head != c->tail) {
                struct vbus_frame f = c->q[c->tail++ % QLEN];
                MsgReply(rcvid, EOK, &f, sizeof f);
            } else {
                c->waiting_rcvid = rcvid;                 /* stay blocked until a frame arrives */
            }
            break;
        case VBUS_INFO: {
            struct vbus_info i = { listeners(), frames, dropped, c->lost };
            MsgReply(rcvid, EOK, &i, sizeof i);
            break;
        }
        case VBUS_EOF: {
            if (c->role != VBUS_SRC_ECU) { MsgError(rcvid, EPERM); break; } /* only an ECU ends the test */
            struct vbus_frame f;
            memset(&f, 0, sizeof f);
            f.src = VBUS_SRC_CONTROL;
            f.seq = ++frames;
            MsgReply(rcvid, EOK, NULL, 0);
            broadcast(&f, c);
            if (verbose) printf("vbus: EOF after %u frames (%u dropped)\n", frames, dropped);
            break;
        }
        case VBUS_BYE:
            MsgReply(rcvid, EOK, NULL, 0);
            drop(c);
            break;
        default:
            MsgError(rcvid, ENOSYS);
        }
    }
    name_detach(att, 0);
    return 0;
}
