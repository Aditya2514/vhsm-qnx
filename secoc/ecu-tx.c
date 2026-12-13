/* ecu-tx.c - vHSM for QNX: sending ECU. Every period (default 10 ms) it builds
 * a SecOC Profile 1 frame (CMAC via /dev/crypto) and puts it on vbus.
 *
 * Timing: a POSIX timer delivers a PULSE to our own channel each period and
 * the thread runs at SCHED_FIFO, so the period is kept by the QNX scheduler,
 * not by sleep().
 *
 *   ecu-tx [-n frames] [-p period_ms] [-P priority] [-w listeners] [-i data_id]
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include "secoc.h"
#include "vbus.h"
#include "demo-key.h"

#define PULSE_TICK (_PULSE_CODE_MINAVAIL + 1)

static int64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

int main(int argc, char **argv) {
    long frames = 10000, period_ms = 10, wait_listeners = 0;
    int prio = 20, opt;
    uint16_t data_id = DEMO_DATA_ID;
    while ((opt = getopt(argc, argv, "n:p:P:w:i:")) != -1) {
        switch (opt) {
        case 'n': frames = atol(optarg); break;
        case 'p': period_ms = atol(optarg); break;
        case 'P': prio = atoi(optarg); break;
        case 'w': wait_listeners = atol(optarg); break;
        case 'i': data_id = (uint16_t)strtoul(optarg, NULL, 0); break;
        default:
            fprintf(stderr, "usage: ecu-tx [-n frames] [-p period_ms] [-P prio] [-w listeners] [-i data_id]\n");
            return 2;
        }
    }
    if (frames < 1 || period_ms < 1 || period_ms > 60000 || prio < 1 || prio > 255) {
        fprintf(stderr, "ecu-tx: need -n >= 1, 1 <= -p <= 60000 ms, 1 <= -P <= 255\n");
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);

    struct secoc s;
    int e = secoc_open(&s, demo_key, data_id, 0);
    if (e) { fprintf(stderr, "ecu-tx: /dev/crypto CMAC session: %s (is devcrypto running with devcrypto-virtio.so?)\n", strerror(e)); return 1; }

    int bus = vbus_connect(VBUS_SRC_ECU, 0);
    if (bus == -1) { perror("ecu-tx: vbus_connect (is vbus running?)"); return 1; }

    /* Wait until the receivers are on the bus, so frame 1 is not lost. */
    for (int t = 0; wait_listeners > 0; t++) {
        struct vbus_info i = { 0 };
        if (vbus_info(bus, &i) == 0 && i.listeners >= wait_listeners) break;
        if (t == 3000) { fprintf(stderr, "ecu-tx: still only %u of %ld listeners after 30 s, giving up\n",
                                 i.listeners, wait_listeners); return 1; }
        usleep(10000);
    }

    /* Real-time priority for this thread. */
    struct sched_param sp = { .sched_priority = prio };
    e = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    if (e) fprintf(stderr, "ecu-tx: SCHED_FIFO %d: %s (continuing)\n", prio, strerror(e));

    /* Periodic timer -> pulse on our own private channel. */
    int chid = ChannelCreate(_NTO_CHF_PRIVATE);
    int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, coid, prio, PULSE_TICK, 0);
    timer_t timer;
    if (chid == -1 || coid == -1 || timer_create(CLOCK_MONOTONIC, &ev, &timer) == -1) {
        perror("ecu-tx: timer setup"); return 1;
    }
    /* tv_nsec must stay below 1e9: split the period into seconds + nanoseconds
     * (a 1000 ms period used to become tv_nsec = 1e9, which the timer rejects). */
    struct timespec per = { period_ms / 1000, (period_ms % 1000) * 1000000 };
    struct itimerspec its = { per, per };
    if (timer_settime(timer, 0, &its, NULL) == -1) { perror("ecu-tx: timer_settime"); return 1; }

    printf("ecu-tx: %ld frames every %ld ms, SCHED_FIFO %d, Data ID 0x%04x\n", frames, period_ms, prio, data_id);
    int64_t period = period_ms * 1000000, prev = 0, max_jitter = 0, max_work = 0, sum_work = 0;
    long sent = 0, errors = 0;
    /* crypto outages (devcrypto restarting): frames we could not authenticate */
    long dropped = 0, outages = 0;
    int64_t outage_start = 0, outage_ns = 0, longest_ns = 0;
    for (long n = 1; n <= frames; n++) {
        struct _pulse p;
        if (MsgReceivePulse(chid, &p, sizeof p, NULL) == -1) { perror("ecu-tx: MsgReceivePulse"); break; }
        int64_t t0 = now_ns();
        if (prev) {
            int64_t j = t0 - prev - period;
            if (j < 0) j = -j;
            if (j > max_jitter) max_jitter = j;
        }
        prev = t0;

        /* Payload: a simulated sensor value (here just the frame number, big-endian). */
        uint8_t payload[4] = { (uint8_t)(n >> 24), (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n };
        uint8_t frame[8];
        e = secoc_protect(&s, payload, frame);
        if (e == EAGAIN) {                             /* /dev/crypto not back yet: drop this frame */
            if (!outage_start) {
                outage_start = t0;
                outages++;
                fprintf(stderr, "ecu-tx: frame %ld: crypto unavailable, dropping frames until it is back\n", n);
            }
            dropped++;
            continue;
        }
        if (!e && outage_start) {                      /* recovered */
            int64_t d = t0 - outage_start;
            outage_ns += d;
            if (d > longest_ns) longest_ns = d;
            fprintf(stderr, "ecu-tx: frame %ld: crypto back after %.1f ms (%ld frames dropped so far, reconnects %lu)\n",
                    n, d / 1e6, dropped, s.reconnects);
            outage_start = 0;
        }
        if (!e) e = vbus_send(bus, DEMO_CAN_ID, frame);
        if (e) {                                       /* bus gone (or a real crypto error): stop */
            fprintf(stderr, "ecu-tx: frame %ld: %s, stopping\n", n, strerror(e));
            errors++;
            break;
        }
        sent++;
        int64_t w = now_ns() - t0;
        sum_work += w;
        if (w > max_work) max_work = w;
    }
    timer_delete(timer);
    /* Give the attacker time to react to our last frame before ending the
     * test, so every injected attack is counted by ecu-rx. */
    usleep(3 * period_ms * 1000);
    vbus_eof(bus);

    printf("ecu-tx: sent %ld frames (%ld errors); period jitter max %.1f us; "
           "CMAC+send per frame avg %.1f us, max %.1f us\n",
           sent, errors, max_jitter / 1e3, sent ? sum_work / 1e3 / sent : 0.0, max_work / 1e3);
    if (outages || s.reconnects)
        printf("ecu-tx: crypto outages %ld, frames dropped %ld, total outage %.1f ms (longest %.1f ms), reconnects %lu\n",
               outages, dropped, outage_ns / 1e6, longest_ns / 1e6, s.reconnects);
    secoc_close(&s);
    vbus_close(bus);
    return errors ? 1 : 0;
}
