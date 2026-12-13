/* dashboard.c - vHSM for QNX: live terminal dashboard for the SecOC demos.
 *
 *   dashboard -r RX_LOG [-t TX_LOG] [-a ATTACKER_LOG] [-e EVENTS] [-n FRAMES] [-p RX_PID]
 *
 * A read-only VIEWER: it only reads what the demo already produces and never
 * talks to the crypto path:
 *   - RX_LOG: ecu-rx's own live view (ecu-rx -v) redirected to a file; the
 *     last complete screen is parsed (decisions + bus ground truth)
 *   - vbus INFO (frames on the bus, listeners), asked like any vbus client
 *   - TX_LOG: ecu-tx's "crypto unavailable" / "crypto back" lines
 *   - devcrypto's state from /dev/crypto: present or gone, and its inode number,
 *     which changes when a new devcrypto registers it (works without root)
 *   - EVENTS: lines the demo script writes (e.g. "kill -9 devcrypto ...")
 * Redraws in place about 5 times a second with plain ANSI escapes (no curses);
 * /dev/crypto is checked every 5 ms in between, because a restart by SLM is
 * shorter than one redraw. RESTARTING is shown only while /dev/crypto is really
 * absent (a redraw may never catch that). Once a new instance is seen, the state
 * reads "UP - RESTARTED by SLM (new instance)", highlighted for HOLD_NS so it is
 * visible at all: a display hold, not a measurement. Counts only, no durations.
 *
 * Exit status: 0 when ecu-rx finished; 2 not a terminal / bad arguments;
 * 3 nothing to show (no ecu-rx output). The demo scripts then fall back to
 * their plain output, so the dashboard can never break a demo.
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include "vbus.h"

#define TICK_NS  200000000L            /* redraw ~5 Hz */
#define POLL_NS    5000000L            /* /dev/crypto check between redraws */
#define HOLD_NS 3000000000L            /* highlight "RESTARTED" this long (~15 redraws) after /dev/crypto is back */
#define TAIL     16384                 /* bytes of the rx log looked at each tick */

/* ---------- terminal ---------- */
static volatile sig_atomic_t stop;
static void on_signal(int sig) { (void)sig; stop = 1; }
static void restore_terminal(void) { fputs("\033[?25h", stdout); fflush(stdout); }   /* cursor back on */

#define GREEN  "\033[32m"
#define RED    "\033[31m"
#define YELLOW "\033[33m"
#define BOLD   "\033[1m"
#define DIM    "\033[2m"
#define RESET  "\033[0m"

/* ---------- ecu-rx's live screen ---------- */
struct rx {
    int valid, finished;
    unsigned long long frames, accepted, replayed, tampered, unverified;
    unsigned long long genuine, genuine_ok, genuine_rej, attacks, attacks_rej, attacks_acc;
    unsigned long long lost, relayed;                 /* bus overflow at ecu-rx; relayed genuine */
};

static unsigned long long num_after(const char *block, const char *label) {
    const char *p = strstr(block, label);
    return p ? strtoull(p + strlen(label), NULL, 10) : 0;
}

/* Parse the last COMPLETE screen ecu-rx drew (it ends with the "attack frames" line). */
static int read_rx(const char *path, struct rx *r) {
    static char buf[TAIL + 1];
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    off_t size = lseek(fd, 0, SEEK_END);
    off_t from = size > TAIL ? size - TAIL : 0;
    ssize_t n = pread(fd, buf, TAIL, from);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = 0;
    for (ssize_t i = n; i-- > 0; ) {                  /* newest screen first */
        if (buf[i] != '\033' || strncmp(buf + i, "\033[H\033[2J", 7) != 0) continue;
        const char *b = buf + i;
        const char *att = strstr(b, "  attack frames");
        if (!att || !strchr(att, '\n')) continue;    /* still being written: take an older one */
        memset(r, 0, sizeof *r);
        r->valid = 1;
        r->finished   = strstr(b, "[finished]") && strstr(b, "[finished]") < att;
        r->frames     = num_after(b, "frames received");
        r->accepted   = num_after(b, "\n  accepted");
        r->replayed   = num_after(b, "rejected by freshness check");
        r->tampered   = num_after(b, "rejected by MAC check");
        r->unverified = num_after(b, "not verifiable");
        r->genuine    = num_after(b, "genuine frames");
        r->genuine_ok = num_after(strstr(b, "genuine frames"), "accepted");
        r->genuine_rej= num_after(strstr(b, "genuine frames"), "rejected");
        r->attacks    = num_after(att, "attack frames");
        r->attacks_rej= num_after(att, "rejected");
        r->attacks_acc= num_after(att, "accepted");
        r->lost       = num_after(b, "BUS OVERFLOW:");
        r->relayed    = num_after(b, "relayed genuine (first delivery)");
        return 0;
    }
    return -1;
}

/* ---------- ecu-tx's log ---------- */
struct tx { int holding, outages, finished; long dropped, sent; };

static void read_tx(const char *path, struct tx *t) {
    memset(t, 0, sizeof *t);
    FILE *f = path ? fopen(path, "r") : NULL;
    if (!f) return;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        const char *p;
        if (strstr(line, "crypto unavailable")) { t->holding = 1; t->outages++; }
        if ((p = strstr(line, "crypto back"))) {
            t->holding = 0;
            const char *q = strstr(p, "(");           /* "(N frames dropped so far" */
            if (q) t->dropped = atol(q + 1);
        }
        if ((p = strstr(line, "frames dropped "))) t->dropped = atol(p + 15);   /* final summary */
        if ((p = strstr(line, "ecu-tx: sent "))) { t->sent = atol(p + 13); t->finished = 1; }
    }
    fclose(f);
}

/* ---------- attacker's final summary (only exists at the end) ---------- */
static int read_attacker(const char *path, long *latest, long *old, long *tamper) {
    FILE *f = path ? fopen(path, "r") : NULL;
    if (!f) return 0;
    char line[512];
    int ok = 0;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "%*[^(](replay-latest %ld, replay-old %ld, tamper %ld", latest, old, tamper) == 3) ok = 1;
    fclose(f);
    return ok;
}

/* ---------- devcrypto, seen through /dev/crypto ---------- */
static int alive(pid_t pid) { return pid > 0 && (kill(pid, 0) == 0 || errno == EPERM); }
static long long now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000LL + t.tv_nsec; }

static struct { ino_t ino; int known, restarts; long long hold_until; int down; } dc;

/* One check: gone -> restarting. Back after being gone, or a different inode
 * (a restart too quick to see as "gone") -> a new instance. A new instance may
 * get the same inode number, so "gone, then back" counts on its own. */
static void check_devcrypto(void) {
    struct stat st;
    if (stat("/dev/crypto", &st) != 0) { dc.down = 1; return; }
    if (dc.known && (dc.down || st.st_ino != dc.ino)) {
        dc.restarts++;
        dc.hold_until = now_ns() + HOLD_NS;
    }
    dc.down = 0;
    dc.ino = st.st_ino;
    dc.known = 1;
}

/* ---------- events written by the demo script ---------- */
#define NEV   4                        /* event lines shown */
#define EVMAX 16                       /* event lines kept (the demo writes a handful) */
static int read_events(const char *path, char ev[EVMAX][128]) {
    FILE *f = path ? fopen(path, "r") : NULL;
    if (!f) return 0;
    char line[128];
    int n = 0;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        if (!line[0]) continue;
        if (n == EVMAX) break;
        snprintf(ev[n++], sizeof ev[0], "%s", line);
    }
    fclose(f);
    return n;
}

static void bar(unsigned long long done, long total) {
    int w = 20, fill = total > 0 ? (int)(done * w / (unsigned long long)total) : 0;
    if (fill > w) fill = w;
    putchar('[');
    for (int i = 0; i < w; i++) putchar(i < fill ? '#' : '-');
    putchar(']');
}

int main(int argc, char **argv) {
    const char *rx_log = NULL, *tx_log = NULL, *att_log = NULL, *events = NULL;
    long total = 0;
    pid_t rx_pid = 0;
    int opt;
    while ((opt = getopt(argc, argv, "r:t:a:e:n:p:")) != -1) {
        switch (opt) {
        case 'r': rx_log = optarg; break;
        case 't': tx_log = optarg; break;
        case 'a': att_log = optarg; break;
        case 'e': events = optarg; break;
        case 'n': total = atol(optarg); break;
        case 'p': rx_pid = (pid_t)atol(optarg); break;
        default:  return 2;
        }
    }
    if (!rx_log || !isatty(STDOUT_FILENO)) return 2;   /* not interactive: caller prints plain output */

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);
    atexit(restore_terminal);

    int bus = -1;                                     /* vbus INFO, optional */
    int waited = 0;
    char ev[EVMAX][128], own_ev[NEV][128];            /* script events, our own events */
    int own_at[NEV], n_own = 0, own_restarts = 0;     /* own event i comes after script event own_at[i] */
    struct rx r = { 0 };

    fputs("\033[?25l\033[H\033[2J", stdout);          /* hide cursor, clear once */
    while (!stop) {
        struct rx now;
        if (read_rx(rx_log, &now) == 0) r = now;
        if (!r.valid) {                               /* ecu-rx has not drawn yet */
            if (++waited > 5 * 60) return 3;          /* nothing for a minute: give up */
        }
        struct tx t; read_tx(tx_log, &t);

        check_devcrypto();
        int just_restarted = !dc.down && dc.restarts && now_ns() < dc.hold_until;
        if (dc.restarts > own_restarts) {             /* our own event line, in arrival order */
            own_restarts = dc.restarts;
            if (n_own < NEV) {
                own_at[n_own] = read_events(events, ev);
                snprintf(own_ev[n_own], sizeof own_ev[0], "devcrypto is back: new instance (restart %d)", dc.restarts);
                n_own++;
            }
        }

        struct vbus_info bi = { 0 };
        int have_bus = 0;
        if (bus < 0) bus = name_open(VBUS_NAME, 0);
        if (bus >= 0) {
            if (vbus_info(bus, &bi) == 0) have_bus = 1;
            else { name_close(bus); bus = -1; }
        }

        /* merge: the script's events, with ours inserted where they happened */
        char all[EVMAX + NEV][128];
        int nfile = read_events(events, ev), nall = 0;
        for (int i = 0, k = 0; i <= nfile; i++) {
            for (; k < n_own && own_at[k] <= i; k++) memcpy(all[nall++], own_ev[k], sizeof own_ev[0]);
            if (i < nfile) memcpy(all[nall++], ev[i], sizeof ev[0]);
        }
        int first = nall > NEV ? nall - NEV : 0;
        long a_latest = 0, a_old = 0, a_tamper = 0;
        int have_att = read_attacker(att_log, &a_latest, &a_old, &a_tamper);
        int finished = r.finished || (rx_pid > 0 && !alive(rx_pid) && r.valid);

        /* ---- draw (home, overwrite each line, clear the rest) ---- */
        printf("\033[H");
        printf(BOLD " vHSM for QNX - SecOC live dashboard" RESET "%s\033[K\n", finished ? "   [finished]" : "   [running]");
        printf(DIM " CAN frames + AES-128-CMAC on the virtio-crypto device, via /dev/crypto" RESET "\033[K\n");
        printf(" ------------------------------------------------------------------------\033[K\n");
        if (!dc.known)
            printf(" CRYPTO SERVICE   devcrypto " RED BOLD "NOT RUNNING" RESET "  (no /dev/crypto)\033[K\n");
        else if (dc.down)
            printf(" CRYPTO SERVICE   devcrypto " YELLOW BOLD "RESTARTING" RESET "  (/dev/crypto gone)\033[K\n");
        else if (just_restarted)
            printf(" CRYPTO SERVICE   devcrypto " YELLOW BOLD "UP - RESTARTED by SLM (new instance)" RESET "\033[K\n");
        else
            printf(" CRYPTO SERVICE   devcrypto " GREEN BOLD "UP" RESET "%s\033[K\n",
                   dc.restarts ? "   (new instance, restarted by SLM)" : "");
        printf("                  restarts seen %d\033[K\n", dc.restarts);
        if (t.finished)
            printf(" ECU-TX           finished: %ld genuine frames sent\033[K\n", t.sent);
        else if (t.holding)
            printf(" ECU-TX           " YELLOW "crypto down: dropping frames" RESET "\033[K\n");
        else
            printf(" ECU-TX           sending\033[K\n");
        /* ecu-tx drops a frame it cannot authenticate (EAGAIN) before vbus_send() */
        printf("                  dropped %ld (fail-closed: never sent without a MAC)\033[K\n", t.dropped);
        if (r.lost)
            printf(" BUS              " RED BOLD "BUS OVERFLOW: %llu frames lost; results not valid for this run" RESET "\033[K\n", r.lost);
        else if (have_bus) printf(" BUS              %u frames on the bus, %u listeners\033[K\n", bi.frames, bi.listeners);
        else          printf(" BUS              %s\033[K\n", finished ? "closed" : "-");
        printf("\033[K\n");
        printf(BOLD " RECEIVER (ecu-rx)" RESET "\033[K\n");
        printf("   genuine frames   %8llu   accepted %8llu   rejected %s%llu" RESET "\033[K\n",
               r.genuine, r.genuine_ok, r.genuine_rej ? RED BOLD : GREEN, r.genuine_rej);
        printf("   attack frames    %8llu   rejected %8llu   accepted %s%llu" RESET "\033[K\n",
               r.attacks, r.attacks_rej, r.attacks_acc ? RED BOLD : GREEN, r.attacks_acc);
        /* by the CHECK that rejected the frame, not by attack type: a replay old enough for its
         * 8-bit freshness value to wrap back into the window passes freshness and fails the MAC */
        printf("     rejected by freshness check  %8llu\033[K\n", r.replayed);
        printf("     rejected by MAC check        %8llu\033[K\n", r.tampered);
        printf(DIM "     (freshness: counter not new; MAC: tag does not match frame + full counter)" RESET "\033[K\n");
        if (have_att)
            printf("     attacker sent: replay-latest %ld, replay-old %ld, tamper %ld\033[K\n", a_latest, a_old, a_tamper);
        else
            printf("\033[K\n");
        printf("   not verifiable   %8llu   (crypto down: no verdict)\033[K\n", r.unverified);
        if (r.relayed) printf("   relayed genuine (first delivery) %llu   (copies of frames the bus lost)\033[K\n", r.relayed);
        else printf("\033[K\n");
        /* handled = verified by ecu-rx + dropped (fail-closed) by ecu-tx */
        unsigned long long handled = r.genuine + (unsigned long long)t.dropped;
        printf(" PROGRESS  ");
        bar(handled, total);
        printf(" %llu", handled);
        if (total) printf(" / %ld", total);
        if (t.dropped) printf(" (%ld dropped while crypto was down)", t.dropped);
        else printf(" genuine frames");
        printf("\033[K\n");
        printf(BOLD " EVENTS" RESET "\033[K\n");
        for (int i = 0; i < NEV; i++) printf("   %s\033[K\n", first + i < nall ? all[first + i] : "");
        printf("\033[J");
        fflush(stdout);

        if (finished) break;
        for (long slept = 0; slept < TICK_NS && !stop; slept += POLL_NS) {   /* sample /dev/crypto */
            struct timespec d = { 0, POLL_NS };
            nanosleep(&d, NULL);
            check_devcrypto();
        }
    }
    if (bus >= 0) name_close(bus);
    printf("\n");
    return 0;
}
