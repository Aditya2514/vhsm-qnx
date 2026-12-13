/* attacker.c - vHSM for QNX: an attacker on the bus WITHOUT the key.
 *
 * It sniffs genuine frames and, after each one, injects one attack in turn:
 *   replay-latest  resend the frame it just saw
 *   replay-old     resend a random older frame (2..300 frames old)
 *   tamper         flip one random payload bit of the latest frame AND set the
 *                  FV byte to the next expected value, so the freshness check
 *                  passes and only the MAC can catch it
 * It never includes demo-key.h and never touches /dev/crypto.
 *
 *   attacker [-s seed]
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include "vbus.h"

#define HIST 512

static uint64_t rng;
static uint64_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

int main(int argc, char **argv) {
    int opt;
    rng = (uint64_t)time(NULL) | 1;
    while ((opt = getopt(argc, argv, "s:")) != -1)
        if (opt == 's') rng = strtoull(optarg, NULL, 0) | 1;

    int bus = vbus_connect(VBUS_SRC_ATTACKER, 1);
    if (bus == -1) { perror("attacker: vbus_connect (is vbus running?)"); return 1; }

    static uint8_t hist[HIST][8];
    unsigned long seen = 0, replay_latest = 0, replay_old = 0, tamper = 0, errors = 0;
    for (;;) {
        struct vbus_frame f;
        int e = vbus_recv_timeout(bus, &f, seen ? 5000000000ULL : 60000000000ULL);
        if (e == ETIMEDOUT) { fprintf(stderr, "attacker: bus silent, stopping\n"); break; }
        if (e) { fprintf(stderr, "attacker: vbus_recv: %s\n", strerror(e)); break; }
        if (f.src == VBUS_SRC_CONTROL) break;
        if (f.src != VBUS_SRC_ECU) continue;
        memcpy(hist[seen % HIST], f.data, 8);
        seen++;

        uint8_t evil[8];
        switch (seen % 3) {
        case 0:                                             /* replay what we just saw */
            memcpy(evil, f.data, 8);
            replay_latest++;
            break;
        case 1: {                                           /* replay an older frame   */
            unsigned long max_age = seen - 1 < 300 ? seen - 1 : 300;
            if (max_age < 2) { memcpy(evil, f.data, 8); replay_latest++; break; }
            unsigned long age = 2 + rnd() % (max_age - 1);
            memcpy(evil, hist[(seen - 1 - age) % HIST], 8);
            replay_old++;
            break;
        }
        default: {                                          /* forge: flip a payload bit, bump FV */
            memcpy(evil, f.data, 8);
            unsigned bit = (unsigned)(rnd() % 32);
            evil[bit / 8] ^= (uint8_t)(1u << (bit % 8));
            evil[4] = (uint8_t)(evil[4] + 1);
            tamper++;
            break;
        }
        }
        if (vbus_send(bus, f.can_id, evil) != 0) errors++;
    }
    printf("attacker: saw %lu genuine frames, injected %lu attacks "
           "(replay-latest %lu, replay-old %lu, tamper %lu), %lu send errors\n",
           seen, replay_latest + replay_old + tamper, replay_latest, replay_old, tamper, errors);
    vbus_close(bus);
    return 0;
}
