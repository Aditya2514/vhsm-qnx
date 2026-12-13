/* ecu-rx.c - vHSM for QNX: receiving ECU. Verifies every frame on vbus with
 * SecOC Profile 1 (CMAC via /dev/crypto) and counts the outcomes.
 *
 * The accept/reject DECISION uses only the 8 frame bytes. The bus's ground
 * truth tag (did the ECU or the attacker really send it?) is used only to
 * SCORE the decisions: attacks accepted (must be 0) and genuine frames
 * rejected (must be 0).
 *
 * Two cases the score treats specially:
 *  - BUS OVERFLOW: if vbus had to drop frames from our queue (we fell behind),
 *    the receiver never saw part of the traffic, so neither PASS nor FAIL means
 *    anything. The run then ends "FAIL(environment)" (exit 3), not a verdict.
 *  - RELAYED GENUINE: an attacker frame that is a byte-identical copy of a
 *    genuine frame we never received (the bus dropped it) and that we accept
 *    delivers the ECU's own frame for the first time. It is counted as
 *    "relayed genuine (first delivery)", not as an accepted attack. A second
 *    copy is always rejected: secoc_verify() accepts a counter only if it is
 *    newer than the last accepted one, and the MAC covers the full counter.
 *    Which genuine frames we received is ground truth (bus seq), scoring only.
 *
 *   ecu-rx [-v] [-W window] [-m min_genuine] [-i data_id] [-t silence_s]
 *     -v   live one-screen counter view
 *     -t   stop if no frame arrives for this many seconds (default 5; the
 *          first frame may take up to 60 s), e.g. when the sender died
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include "secoc.h"
#include "vbus.h"
#include "demo-key.h"

static struct {
    uint64_t frames, accepted, replayed, tampered, errors;  /* by decision           */
    uint64_t unverified;                                    /* crypto unavailable: no decision */
    uint64_t genuine, genuine_ok, genuine_rejected, genuine_unverified;   /* scored by ground truth */
    uint64_t attacks, attacks_rejected, attacks_accepted, attacks_unverified;
    uint64_t relayed;                                       /* copies of genuine frames we never got */
    uint32_t lost;                                          /* frames vbus dropped from our queue */
    uint8_t  last_payload[4];
} st;

static uint16_t data_id = DEMO_DATA_ID;
static uint32_t window = 16;

/* Ground truth only: bus seq numbers of the genuine frames we received. */
static uint8_t *got;
static size_t got_bytes;
static void mark_got(uint32_t seq) {
    size_t need = seq / 8 + 1;
    if (need > got_bytes) {
        size_t n = got_bytes ? got_bytes : 4096;
        while (n < need) n *= 2;
        uint8_t *p = realloc(got, n);
        if (!p) return;                                     /* unknown = treated as received (strict) */
        memset(p + got_bytes, 0, n - got_bytes);
        got = p; got_bytes = n;
    }
    got[seq / 8] |= (uint8_t)(1u << (seq % 8));
}
static int was_got(uint32_t seq) {
    return seq / 8 >= got_bytes ? 0 : (got[seq / 8] >> (seq % 8)) & 1;
}

static void update_lost(int bus) {
    struct vbus_info i;
    if (vbus_info(bus, &i) == 0) st.lost = i.mine;
}

static double now_s(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void draw(const struct secoc *s, double elapsed, int final) {
    printf("\033[H\033[2J");                                  /* home + clear screen */
    printf("vHSM for QNX - SecOC receiver (ecu-rx)%s\n", final ? "   [finished]" : "");
    printf("AES-128-CMAC via /dev/crypto -> devcrypto-virtio.so -> virtio-crypto\n");
    printf("Profile 1: 4B payload | 8-bit FV | 24-bit MAC   Data ID 0x%04x   window %u\n\n", data_id, window);
    printf("  latest FV        %llu\n", (unsigned long long)s->fv);
    printf("  last payload     %02x %02x %02x %02x\n", st.last_payload[0], st.last_payload[1],
           st.last_payload[2], st.last_payload[3]);
    printf("  elapsed          %.1f s\n\n", elapsed);
    if (st.lost) printf("  BUS OVERFLOW: %u frames lost; results not valid for this run\n\n", st.lost);
    printf("  DECISIONS (from frame bytes only)\n");
    printf("  frames received  %8llu\n", (unsigned long long)st.frames);
    printf("  accepted         %8llu\n", (unsigned long long)st.accepted);
    printf("  rejected by freshness check  %8llu\n", (unsigned long long)st.replayed);
    printf("  rejected by MAC check        %8llu\n", (unsigned long long)st.tampered);
    if (st.unverified) printf("  not verifiable   %8llu   crypto unavailable (devcrypto restarting), reconnects %lu\n",
                              (unsigned long long)st.unverified, s->reconnects);
    if (st.errors) printf("  crypto errors    %8llu\n", (unsigned long long)st.errors);
    printf("\n  SCORE (bus ground truth)\n");
    printf("  genuine frames   %8llu   accepted %llu   rejected %llu\n", (unsigned long long)st.genuine,
           (unsigned long long)st.genuine_ok, (unsigned long long)st.genuine_rejected);
    if (st.relayed) printf("  relayed genuine (first delivery) %llu\n", (unsigned long long)st.relayed);
    printf("  attack frames    %8llu   rejected %llu   accepted %llu\n", (unsigned long long)st.attacks,
           (unsigned long long)st.attacks_rejected, (unsigned long long)st.attacks_accepted);
    fflush(stdout);
}

int main(int argc, char **argv) {
    int live = 0, opt;
    double silence = 5.0;
    unsigned long long min_genuine = 10000;
    while ((opt = getopt(argc, argv, "vW:m:i:t:")) != -1) {
        switch (opt) {
        case 'v': live = 1; break;
        case 'W': window = (uint32_t)atol(optarg); break;
        case 'm': min_genuine = strtoull(optarg, NULL, 0); break;
        case 'i': data_id = (uint16_t)strtoul(optarg, NULL, 0); break;
        case 't': silence = atof(optarg); break;
        default:
            fprintf(stderr, "usage: ecu-rx [-v] [-W window] [-m min_genuine] [-i data_id] [-t silence_s]\n");
            return 2;
        }
    }

    if (window < 1 || window > 255) {     /* 8-bit truncated FV: window must be 1..255 */
        fprintf(stderr, "ecu-rx: -W must be 1..255 (the FV is truncated to 8 bits)\n");
        return 2;
    }
    struct secoc s;
    int e = secoc_open(&s, demo_key, data_id, window);
    if (e) { fprintf(stderr, "ecu-rx: /dev/crypto CMAC session: %s (is devcrypto running with devcrypto-virtio.so?)\n", strerror(e)); return 1; }
    int bus = vbus_connect(VBUS_SRC_ECU, 1);
    if (bus == -1) { perror("ecu-rx: vbus_connect (is vbus running?)"); return 1; }

    double start = 0, last_draw = 0;
    for (;;) {
        struct vbus_frame f;
        double wait = start ? silence : 60.0;
        e = vbus_recv_timeout(bus, &f, (uint64_t)(wait * 1e9));
        if (e == ETIMEDOUT) { fprintf(stderr, "ecu-rx: no frame for %.0f s (sender gone?), stopping\n", wait); break; }
        if (e) { fprintf(stderr, "ecu-rx: vbus_recv: %s\n", strerror(e)); break; }
        if (f.src == VBUS_SRC_CONTROL) break;                    /* end of test */
        if (!start) start = now_s();

        uint8_t payload[4];
        int v = secoc_verify(&s, f.data, payload);              /* the decision */
        st.frames++;
        if (v == -EAGAIN) {                                      /* cannot check it right now */
            st.unverified++;
            if (f.src == VBUS_SRC_ECU) { mark_got(f.seq); st.genuine++; st.genuine_unverified++; }
            else { st.attacks++; st.attacks_unverified++; }
            continue;
        }
        if (v == SECOC_ACCEPT) { st.accepted++; memcpy(st.last_payload, payload, 4); }
        else if (v == SECOC_REJECT_FRESHNESS) st.replayed++;
        else if (v == SECOC_REJECT_MAC) st.tampered++;
        else st.errors++;

        if (f.src == VBUS_SRC_ECU) {                             /* the score */
            mark_got(f.seq);
            st.genuine++;
            if (v == SECOC_ACCEPT) st.genuine_ok++;
            else if (st.genuine_rejected++ < 5)
                fprintf(stderr, "ecu-rx: GENUINE frame seq %u rejected (verdict %d)\n", f.seq, v);
        } else if (v == SECOC_ACCEPT && f.copy_of && !was_got(f.copy_of)) {
            /* f.copy_of: Test oracle for scoring only: never used in the accept/reject decision,
             * which sees only the 8 frame bytes. */
            st.relayed++;                                        /* the ECU's frame, delivered once */
            mark_got(f.copy_of);
        } else {
            st.attacks++;
            if (v == SECOC_ACCEPT) {
                if (st.attacks_accepted++ < 5)
                    fprintf(stderr, "ecu-rx: ATTACK frame seq %u ACCEPTED\n", f.seq);
            } else {
                st.attacks_rejected++;
            }
        }

        double t = now_s();
        if (live && t - last_draw >= 0.2) { update_lost(bus); draw(&s, t - start, 0); last_draw = t; }
    }

    double elapsed = start ? now_s() - start : 0;
    update_lost(bus);
    if (live) draw(&s, elapsed, 1);

    int pass = st.attacks > 0 && st.attacks_accepted == 0 && st.genuine_rejected == 0 &&
               st.genuine >= min_genuine && st.errors == 0;
    printf("\necu-rx: %llu frames in %.1f s: %llu accepted, %llu rejected by freshness check, %llu rejected by MAC check, %llu errors\n",
           (unsigned long long)st.frames, elapsed, (unsigned long long)st.accepted,
           (unsigned long long)st.replayed, (unsigned long long)st.tampered, (unsigned long long)st.errors);
    printf("ecu-rx: attacks rejected %llu/%llu (%.2f%%), genuine rejected %llu/%llu\n",
           (unsigned long long)st.attacks_rejected, (unsigned long long)(st.attacks - st.attacks_unverified),
           st.attacks > st.attacks_unverified ? 100.0 * st.attacks_rejected / (st.attacks - st.attacks_unverified) : 0.0,
           (unsigned long long)st.genuine_rejected, (unsigned long long)st.genuine);
    if (st.unverified || s.reconnects)
        printf("ecu-rx: reconnected to /dev/crypto %lu time(s); %llu frames not verifiable meanwhile "
               "(%llu genuine, %llu attack) - neither accepted nor rejected\n", s.reconnects,
               (unsigned long long)st.unverified, (unsigned long long)st.genuine_unverified,
               (unsigned long long)st.attacks_unverified);
    if (st.relayed)
        printf("ecu-rx: relayed genuine (first delivery) %llu: attacker copies of genuine frames this receiver "
               "never got, accepted once\n", (unsigned long long)st.relayed);
    int rc = pass ? 0 : 1;
    if (st.lost) {
        printf("ecu-rx: BUS OVERFLOW: %u frames lost; results not valid for this run\n", st.lost);
        printf("ecu-rx: FAIL(environment) (the receiver fell behind and vbus dropped frames: no security verdict)\n");
        rc = 3;
    } else {
        printf("ecu-rx: %s (need: 100%% attacks rejected, 0 genuine rejected, >= %llu genuine frames)\n",
               pass ? "PASS" : "FAIL", min_genuine);
    }

    secoc_close(&s);
    vbus_close(bus);
    free(got);
    return rc;
}
