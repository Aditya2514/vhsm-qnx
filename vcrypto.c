/* vcrypto.c - vHSM for QNX: virtio-crypto driver core.
 *
 * Same bring-up as vcrypto-init.c (step 2), turned into a library, plus the
 * data-queue cipher request. See vcrypto-init.c for a register-by-register
 * walk-through of the init sequence.
 *
 * Completion: MSI-X + an interrupt service thread (InterruptAttachThread /
 * InterruptWait) by default, busy-poll/sleep with VC_OPEN_POLL (or when MSI-X
 * is not available). Several requests can be in flight per queue: every
 * request slot owns DESC_PER_SLOT fixed descriptors, so the used ring's
 * descriptor id tells which slot completed.
 *
 * Struct layouts follow the virtio 1.2 spec and the BSD-licensed
 * virtio_crypto.h; the code is written from scratch.
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include "vcrypto.h"

#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include <stdatomic.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/syspage.h>
#include <pci/pci.h>
#include <pci/cap_msix.h>
#include <semaphore.h>

#define VIRTIO_VENDOR  0x1af4
#define VIRTIO_CRYPTO  0x1054
#define PCI_CAP_VNDR   0x09
#define PCI_CMD_MEM    (1u << 1)
#define PCI_CMD_MASTER (1u << 2)

#define R8(b, o)      (*(volatile uint8_t  *)((b) + (o)))
#define R16(b, o)     (*(volatile uint16_t *)((b) + (o)))
#define R32(b, o)     (*(volatile uint32_t *)((b) + (o)))
#define W8(b, o, v)   (*(volatile uint8_t  *)((b) + (o)) = (v))
#define W16(b, o, v)  (*(volatile uint16_t *)((b) + (o)) = (v))
#define W32(b, o, v)  (*(volatile uint32_t *)((b) + (o)) = (v))

/* virtio_pci_common_cfg offsets */
enum {
    CC_DFSELECT = 0x00, CC_DF = 0x04, CC_GFSELECT = 0x08, CC_GF = 0x0C,
    CC_MSIX_CONFIG = 0x10, CC_NUM_QUEUES = 0x12, CC_STATUS = 0x14,
    CC_Q_SELECT = 0x16, CC_Q_SIZE = 0x18, CC_Q_MSIX = 0x1A, CC_Q_ENABLE = 0x1C, CC_Q_NOFF = 0x1E,
    CC_Q_DESCLO = 0x20, CC_Q_DESCHI = 0x24, CC_Q_AVAILLO = 0x28, CC_Q_AVAILHI = 0x2C,
    CC_Q_USEDLO = 0x30, CC_Q_USEDHI = 0x34,
    CC_MIN_LEN = 0x38,                      /* we use registers up to here */
};
#define S_ACKNOWLEDGE 0x01
#define S_DRIVER      0x02
#define S_DRIVER_OK   0x04
#define S_FEATURES_OK 0x08
#define S_NEEDS_RESET 0x40
#define S_FAILED      0x80
#define VIRTIO_F_VERSION_1_HI (1u << 0)
#define VIRTIO_MSI_NO_VECTOR  0xFFFF

/* split virtqueue */
struct vring_desc  { uint64_t addr; uint32_t len; uint16_t flags; uint16_t next; };
struct vring_avail { uint16_t flags; uint16_t idx; uint16_t ring[]; };
struct vring_used_elem { uint32_t id; uint32_t len; };
struct vring_used  { uint16_t flags; uint16_t idx; struct vring_used_elem ring[]; };
#define VRING_DESC_F_NEXT  1
#define VRING_DESC_F_WRITE 2
#define VRING_AVAIL_F_NO_INTERRUPT 1

/* ---- control queue messages ---- */
#define OPC_CIPHER_ENCRYPT         0x000
#define OPC_CIPHER_DECRYPT         0x001
#define OPC_CIPHER_CREATE_SESSION  0x002
#define OPC_CIPHER_DESTROY_SESSION 0x003
#define SYM_OP_CIPHER 1

struct ctrl_req {                                   /* virtio_crypto_op_ctrl_req */
    struct { uint32_t opcode, algo, flag, queue_id; } header;
    union {
        struct {
            uint32_t algo, keylen, op, pad0;        /* off 16, 20, 24 */
            uint8_t  pad1[32];
            uint32_t op_type, pad2;                 /* off 64 */
        } create;
        struct { uint64_t session_id; uint8_t pad[48]; } destroy;
        uint8_t padding[56];
    } u;
};
struct session_input { uint64_t session_id; uint32_t status, pad; };
_Static_assert(sizeof(struct ctrl_req) == 72, "op_ctrl_req is 72 bytes");
_Static_assert(offsetof(struct ctrl_req, u.create.op_type) == 64, "op_type @64");

/* ---- data queue message ---- */
struct data_req {                                   /* virtio_crypto_op_data_req */
    struct {
        uint32_t opcode, algo;                      /* off 0, 4 */
        uint64_t session_id;                        /* off 8    */
        uint32_t flag, pad;                         /* off 16   */
    } header;                                       /* 24 bytes */
    union {
        struct {                                    /* sym_data_req, cipher-only */
            uint32_t iv_len, src_len, dst_len, pad0; /* off 24, 28, 32 */
            uint8_t  pad1[24];
            uint32_t op_type, pad2;                 /* off 64 */
        } cipher;
        uint8_t padding[48];
    } u;
};
_Static_assert(sizeof(struct data_req) == 72, "op_data_req is 72 bytes");
_Static_assert(offsetof(struct data_req, header.session_id) == 8, "session_id @8");
_Static_assert(offsetof(struct data_req, u.cipher.iv_len) == 24, "cipher para @24");
_Static_assert(offsetof(struct data_req, u.cipher.op_type) == 64, "op_type @64");

/* ======================= driver state ======================= */
struct dma { void *va; uint64_t pa; size_t len; };

/* Queue geometry: every request slot owns DESC_PER_SLOT consecutive
 * descriptors (header, key/IV, src, dst, status at most), so a completed
 * chain's head id / DESC_PER_SLOT is its slot number. */
#define QSZ_MAX       64
#define DESC_PER_SLOT 5
#define DATA_SLOTS    8          /* requests in flight on the data queue    */
#define CTRL_SLOTS    4          /* ... and on the control queue            */
#define MAX_SLOTS     8

/* Per-slot DMA buffers (each slot has its own, so slots never share memory):
 *   0x0000 request header (72 B)          device-readable
 *   0x0080 key or IV (<= 64 B)            device-readable
 *   0x0100 session_input / status byte    device-writable
 *   0x1000 src (<= VC_MAX_DATA)           device-readable   (data slots only)
 *   0x1000 + VC_MAX_DATA  dst             device-writable   (data slots only) */
#define SL_REQ   0x0000
#define SL_KEYIV 0x0080
#define SL_RESP  0x0100
#define SL_SRC   0x1000
#define SL_DST   (SL_SRC + VC_MAX_DATA)
#define SL_DATA_SIZE (SL_DST + VC_MAX_DATA)
#define SL_CTRL_SIZE 0x1000

enum { SLOT_FREE, SLOT_BUSY, SLOT_INFLIGHT, SLOT_DONE };
struct slot { struct dma mem; int state; uint32_t used_len; };

struct vq {
    uint16_t index, size, last_used, avail_idx;
    struct dma mem;                       /* desc @0, avail @1024, used @2048 */
    struct vring_desc  *desc;
    struct vring_avail *avail;
    struct vring_used  *used;
    volatile uint16_t  *notify;
    int nslots, inflight;
    struct slot slot[MAX_SLOTS];
    pthread_mutex_t lock;                 /* ring indexes + slot states       */
    pthread_cond_t  cv;                   /* slot completed / slot freed       */
    int sync_ready;
};

/* QEMU's builtin backend numbers sessions 0..255. vc_open() destroys that
 * whole range to reclaim sessions leaked by a previous owner (they survive a
 * device reset!). Unknown ids just return ERR, so this is harmless elsewhere. */
#define SWEEP_IDS     256
#define MAX_TRACKED   1024               /* sessions we remember for vc_close() */

/* Lock order: `lock` (state) before a queue lock. Queue functions and the IST
 * take only queue locks, never `lock`, and `lock` is never held while a
 * request waits for the device (except inside vc_open/vc_close). */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  idle_cv;          /* dev.inflight dropped to 0 */
static pthread_once_t  once = PTHREAD_ONCE_INIT;
static sem_t ist_ready;                  /* posted once the IST is attached (or failed); outside
                                            `dev` because teardown() wipes `dev` */

/* Session handle = generation (16 bits) | serial (24 bits) | device id (24 bits).
 * The device reuses small ids: after a destroy (and after a reset, which loses
 * every session) the NEXT session gets the same id. Without more than the id,
 * a dead handle would address someone else's new session and key, and
 * destroying it twice would destroy that session ("ABA"). So:
 *   generation: +1 on every successful vc_open() -> handles from before a
 *               reset are refused without even looking them up;
 *   serial:     +1 on every create, stored with the tracked session -> a handle
 *               only matches the exact session it was created for.
 * Both mismatches give VC_INVSESS and never reach the device. */
#define DEV_BITS 24
#define SER_BITS 24
#define DEV_MASK ((1ULL << DEV_BITS) - 1)
#define SER_MASK ((1ULL << SER_BITS) - 1)
static uint64_t generation;                /* survives teardown() on purpose */
static uint64_t serial;

static uint64_t make_handle(uint64_t devsid, uint64_t ser) {
    return ((generation & 0xFFFF) << (DEV_BITS + SER_BITS)) | ((ser & SER_MASK) << DEV_BITS) | devsid;
}
static int      handle_gen_ok(uint64_t h) { return (h >> (DEV_BITS + SER_BITS)) == (generation & 0xFFFF); }
static uint64_t handle_dev(uint64_t h)    { return h & DEV_MASK; }
static uint64_t handle_ser(uint64_t h)    { return (h >> DEV_BITS) & SER_MASK; }

static struct {
    int open, closing, verbose, poll;      /* poll: 1 = polling, 0 = MSI-X + IST */
    int self_reap;                         /* waiters reap themselves (polling, or open's sweep) */
    atomic_int broken;
    pci_devhdl_t h;
    pci_bdf_t bdf;
    pci_cap_t msix;
    uint8_t msix_off;                      /* MSI-X capability in config space (0 = unknown) */
    int irq;                               /* MSI-X vector 0's interrupt number */
    pthread_t ist;
    int ist_running;
    atomic_int ist_stop;
    volatile uint8_t *common;
    struct vq dataq, ctrlq;
    void *bar_va[6]; uint64_t bar_len[6];
    /* Sessions we created: destroyed by vc_close(), and used to check that a
     * request's algo/op match the session (the device ignores the request's). */
    struct tracked { uint64_t sid, ser; uint32_t algo, op; int dying; } live[MAX_TRACKED];   /* sid = device id */
    int nlive;
    int inflight;                          /* public calls currently using the device */
} dev;

#define LOG(...) do { if (dev.verbose) printf(__VA_ARGS__); } while (0)

const char *vc_status_name(int s) {
    static const char *n[] = { "OK", "ERR", "BADMSG", "NOTSUPP", "INVSESS", "NOSPC", "KEY_REJECTED" };
    if (s == VC_E_IO)  return "E_IO";
    if (s == VC_E_ARG) return "E_ARG";
    return (s >= 0 && s < 7) ? n[s] : "?";
}

static uint8_t status_get(void)      { return R8(dev.common, CC_STATUS); }
static void    status_add(uint8_t b) { W8(dev.common, CC_STATUS, status_get() | b); }

static void init_once(void) {
    pthread_condattr_t a;
    pthread_condattr_init(&a);
    pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    pthread_cond_init(&idle_cv, &a);
    pthread_condattr_destroy(&a);
    sem_init(&ist_ready, 0, 0);
}

/* ======================= PCI discovery ======================= */
struct vcap { int found; uint8_t bar; uint32_t off, len, mult; };
enum { CAP_COMMON = 1, CAP_NOTIFY = 2, CAP_ISR = 3, CAP_DEVICE = 4 };

static void try_cap(pci_bdf_t bdf, unsigned off, struct vcap *caps) {
    uint8_t vndr = 0, len = 0, type = 0, bar = 0;
    if (pci_device_cfg_rd8(bdf, off, &vndr) != PCI_ERR_OK || vndr != PCI_CAP_VNDR) return;
    pci_device_cfg_rd8(bdf, off + 2, &len);
    pci_device_cfg_rd8(bdf, off + 3, &type);
    pci_device_cfg_rd8(bdf, off + 4, &bar);
    if (type < 1 || type > 5 || bar > 5 || len < 16) return;
    struct vcap *c = &caps[type];
    if (c->found) return;
    c->found = 1;
    c->bar = bar;
    pci_device_cfg_rd32(bdf, off + 8,  &c->off);
    pci_device_cfg_rd32(bdf, off + 12, &c->len);
    if (type == CAP_NOTIFY) pci_device_cfg_rd32(bdf, off + 16, &c->mult);
}

/* Map the BAR a capability lives in (each BAR at most once) and check that the
 * capability's window really fits inside it. */
static volatile uint8_t *map_cap(pci_ba_t *ba, int nba, const struct vcap *c, uint32_t need) {
    if (c->len < need) { fprintf(stderr, "vcrypto: capability too small (0x%x < 0x%x)\n", c->len, need); return NULL; }
    for (int i = 0; i < nba; i++) {
        if (ba[i].bar_num != c->bar) continue;
        if (ba[i].type != pci_asType_e_MEM) {
            fprintf(stderr, "vcrypto: capability in BAR%u, which is not a memory BAR\n", c->bar);
            return NULL;
        }
        if ((uint64_t)c->off + c->len > ba[i].size) {
            fprintf(stderr, "vcrypto: capability 0x%x+0x%x outside BAR%u (0x%llx)\n",
                    c->off, c->len, c->bar, (unsigned long long)ba[i].size);
            return NULL;
        }
        if (!dev.bar_va[c->bar]) {
            void *p = mmap_device_memory(NULL, ba[i].size, PROT_READ | PROT_WRITE | PROT_NOCACHE, 0, ba[i].addr);
            if (p == MAP_FAILED) { perror("vcrypto: mmap_device_memory"); return NULL; }
            dev.bar_va[c->bar] = p;
            dev.bar_len[c->bar] = ba[i].size;
        }
        return (volatile uint8_t *)dev.bar_va[c->bar] + c->off;
    }
    fprintf(stderr, "vcrypto: BAR%u not found\n", c->bar);
    return NULL;
}

/* ======================= DMA ======================= */
static int dma_alloc(struct dma *d, size_t len) {
    d->len = len;
    d->va = mmap(NULL, len, PROT_READ | PROT_WRITE | PROT_NOCACHE,
                 MAP_SHARED | MAP_PHYS | MAP_ANON, NOFD, 0);
    if (d->va == MAP_FAILED) { d->va = NULL; perror("vcrypto: mmap DMA"); return -1; }
    off64_t pa; size_t contig;
    if (mem_offset64(d->va, NOFD, len, &pa, &contig) == -1 || contig < len) {
        fprintf(stderr, "vcrypto: DMA area not physically contiguous\n");
        munmap(d->va, len); d->va = NULL;
        return -1;
    }
    d->pa = (uint64_t)pa;
    memset(d->va, 0, len);
    return 0;
}

static void dma_free(struct dma *d) {
    if (d->va) { memset(d->va, 0, d->len); munmap(d->va, d->len); }   /* wipe keys/data */
    memset(d, 0, sizeof *d);
}

/* ======================= virtqueues ======================= */
#define SPIN_US     200    /* polling mode: busy-poll this long before sleeping */
#define TIMEOUT_MS  2000   /* give up on the device after this                  */
#define IST_TICK_MS 20     /* IST safety-net wakeup (lost interrupt, NEEDS_RESET, stop) */

static void mark_broken(void) { atomic_store(&dev.broken, 1); }

static int vq_setup(struct vq *q, uint16_t index, volatile uint8_t *notify_base,
                    uint32_t notify_len, uint32_t mult, int want_slots, size_t slot_size,
                    uint16_t vector) {
    volatile uint8_t *c = dev.common;
    q->index = index;
    if (!q->sync_ready) {
        pthread_condattr_t a;
        pthread_condattr_init(&a);
        pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
        pthread_mutex_init(&q->lock, NULL);
        pthread_cond_init(&q->cv, &a);
        pthread_condattr_destroy(&a);
        q->sync_ready = 1;
    }
    W16(c, CC_Q_SELECT, index);
    uint16_t max = R16(c, CC_Q_SIZE);
    if (max == 0) { fprintf(stderr, "vcrypto: queue %u not available\n", index); return -1; }
    /* Our ring indexes wrap with % size on a 16-bit counter, so the size must be
     * a power of two (it is for split rings); round down just in case. */
    uint16_t size = QSZ_MAX;
    while (size > max) size >>= 1;
    q->size = size;
    W16(c, CC_Q_SIZE, q->size);

    q->nslots = q->size / DESC_PER_SLOT;
    if (q->nslots > want_slots) q->nslots = want_slots;
    if (q->nslots < 1) { fprintf(stderr, "vcrypto: queue %u too small\n", index); return -1; }

    uint16_t noff = R16(c, CC_Q_NOFF);
    if ((uint64_t)noff * mult + 2 > notify_len) {
        fprintf(stderr, "vcrypto: vq%u doorbell outside notify window\n", index); return -1;
    }
    if (dma_alloc(&q->mem, 4096) < 0) return -1;
    q->desc  = (struct vring_desc  *)((uint8_t *)q->mem.va + 0);
    q->avail = (struct vring_avail *)((uint8_t *)q->mem.va + 1024);
    q->used  = (struct vring_used  *)((uint8_t *)q->mem.va + 2048);
    /* polling: ask the device not to interrupt us at all */
    q->avail->flags = dev.poll ? VRING_AVAIL_F_NO_INTERRUPT : 0;
    q->last_used = 0;
    q->avail_idx = 0;
    q->inflight = 0;
    for (int k = 0; k < q->nslots; k++) {
        if (dma_alloc(&q->slot[k].mem, slot_size) < 0) return -1;
        q->slot[k].state = SLOT_FREE;
    }

    uint64_t pd = q->mem.pa, pa = q->mem.pa + 1024, pu = q->mem.pa + 2048;
    W32(c, CC_Q_DESCLO,  (uint32_t)pd); W32(c, CC_Q_DESCHI,  (uint32_t)(pd >> 32));
    W32(c, CC_Q_AVAILLO, (uint32_t)pa); W32(c, CC_Q_AVAILHI, (uint32_t)(pa >> 32));
    W32(c, CC_Q_USEDLO,  (uint32_t)pu); W32(c, CC_Q_USEDHI,  (uint32_t)(pu >> 32));
    /* queue_msix_vector: our MSI-X vector, or NO_VECTOR when polling. The
     * device answers NO_VECTOR if it could not use the vector. */
    W16(c, CC_Q_MSIX, vector);
    if (R16(c, CC_Q_MSIX) != vector) {
        fprintf(stderr, "vcrypto: vq%u refused MSI-X vector %u\n", index, vector); return -1;
    }
    q->notify = (volatile uint16_t *)(notify_base + (uint32_t)noff * mult);
    W16(c, CC_Q_ENABLE, 1);
    LOG("  vq%u: size=%u (max %u) slots=%d ring@0x%llx notify_off=%u vector=%s\n",
        index, q->size, max, q->nslots, (unsigned long long)pd, noff,
        vector == VIRTIO_MSI_NO_VECTOR ? "none (polling)" : "0");
    return 0;
}

static void vq_free(struct vq *q) {
    for (int k = 0; k < MAX_SLOTS; k++) dma_free(&q->slot[k].mem);
    dma_free(&q->mem);
    q->nslots = 0;
}

/* Collect completions (caller holds q->lock): match each used entry to its
 * slot by descriptor id. Anything unexpected marks the device broken. */
static void reap(struct vq *q) {
    int any = 0;
    while (*(volatile uint16_t *)&q->used->idx != q->last_used) {
        atomic_thread_fence(memory_order_acquire);          /* idx before contents */
        struct vring_used_elem *e = &q->used->ring[q->last_used % q->size];
        uint32_t id = e->id, len = e->len;
        uint32_t k = id / DESC_PER_SLOT;
        if (id % DESC_PER_SLOT || k >= (uint32_t)q->nslots || q->slot[k].state != SLOT_INFLIGHT || len > INT32_MAX) {
            fprintf(stderr, "vcrypto: bad used entry on vq%u (id %u, len %u)\n", q->index, id, len);
            mark_broken();
            break;
        }
        q->slot[k].used_len = len;
        q->slot[k].state = SLOT_DONE;
        q->inflight--;
        q->last_used++;
        any = 1;
    }
    if (any) pthread_cond_broadcast(&q->cv);
}

static void deadline_in(struct timespec *t, long ms) {
    clock_gettime(CLOCK_MONOTONIC, t);
    t->tv_sec += ms / 1000;
    t->tv_nsec += (ms % 1000) * 1000000;
    if (t->tv_nsec >= 1000000000) { t->tv_sec++; t->tv_nsec -= 1000000000; }
}

/* Take a free slot (waits while all are in use). Returns its index or VC_E_IO. */
static int slot_get(struct vq *q) {
    pthread_mutex_lock(&q->lock);
    for (;;) {
        if (atomic_load(&dev.broken)) { pthread_mutex_unlock(&q->lock); return VC_E_IO; }
        for (int k = 0; k < q->nslots; k++)
            if (q->slot[k].state == SLOT_FREE) {
                q->slot[k].state = SLOT_BUSY;
                pthread_mutex_unlock(&q->lock);
                return k;
            }
        struct timespec t;
        deadline_in(&t, 50);                    /* re-check `broken` regularly */
        pthread_cond_timedwait(&q->cv, &q->lock, &t);
    }
}

static void slot_put(struct vq *q, int k) {
    pthread_mutex_lock(&q->lock);
    q->slot[k].state = SLOT_FREE;
    pthread_cond_broadcast(&q->cv);
    pthread_mutex_unlock(&q->lock);
}

static uint8_t *slot_va(struct vq *q, int k, unsigned off) { return (uint8_t *)q->slot[k].mem.va + off; }
static uint64_t slot_pa(struct vq *q, int k, unsigned off) { return q->slot[k].mem.pa + off; }

struct buf { uint64_t pa; uint32_t len; };

/* Post slot k's chain (`nout` device-readable, then `nin` device-writable
 * buffers) on its own descriptors, ring the doorbell, and wait for THIS slot
 * to complete. Returns the bytes the device wrote, or VC_E_IO / VC_E_ARG.
 * Any failure marks the device broken: after a timeout the device may still
 * complete the request later, so nothing may be reused until a reset. */
static int slot_run(struct vq *q, int k, const struct buf *out, int nout, const struct buf *in, int nin) {
    int n = nout + nin;
    if (n > DESC_PER_SLOT || n < 1) return VC_E_ARG;
    uint16_t head = (uint16_t)(k * DESC_PER_SLOT);

    pthread_mutex_lock(&q->lock);
    if (atomic_load(&dev.broken)) { pthread_mutex_unlock(&q->lock); return VC_E_IO; }
    for (int i = 0; i < n; i++) {
        const struct buf *b = i < nout ? &out[i] : &in[i - nout];
        struct vring_desc *d = &q->desc[head + i];
        d->addr  = b->pa;
        d->len   = b->len;
        d->flags = (i < nout ? 0 : VRING_DESC_F_WRITE) | (i + 1 < n ? VRING_DESC_F_NEXT : 0);
        d->next  = i + 1 < n ? (uint16_t)(head + i + 1) : 0;
    }
    q->slot[k].state = SLOT_INFLIGHT;
    q->inflight++;
    q->avail->ring[q->avail_idx % q->size] = head;
    atomic_thread_fence(memory_order_release);              /* ring contents before idx */
    q->avail->idx = ++q->avail_idx;
    atomic_thread_fence(memory_order_seq_cst);              /* idx before doorbell      */
    *q->notify = q->index;

    const uint64_t cps   = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    const uint64_t spin  = cps / 1000000 * SPIN_US;
    const uint64_t limit = cps / 1000 * TIMEOUT_MS;
    const uint64_t start = ClockCycles();
    while (q->slot[k].state != SLOT_DONE && !atomic_load(&dev.broken)) {
        uint64_t elapsed = ClockCycles() - start;
        if (elapsed > limit) {
            fprintf(stderr, "vcrypto: timeout on vq%u (status=0x%02x)\n", q->index, status_get());
            mark_broken();
            break;
        }
        if (dev.self_reap) {
            /* Polling: whoever waits reaps the used ring. Busy-poll first (the
             * device usually answers within tens of us; sleeping costs a whole
             * clock tick), then check NEEDS_RESET (MMIO) and sleep a little. */
            reap(q);
            if (q->slot[k].state == SLOT_DONE) break;
            pthread_mutex_unlock(&q->lock);
            if (elapsed >= spin) {
                if (status_get() & S_NEEDS_RESET) {
                    fprintf(stderr, "vcrypto: device NEEDS_RESET (malformed request?)\n");
                    mark_broken();
                } else {
                    usleep(100);
                }
            }
            pthread_mutex_lock(&q->lock);
        } else {
            /* Interrupts: the IST reaps and wakes us. Wake up regularly anyway to
             * notice `broken` and the timeout. */
            struct timespec t;
            deadline_in(&t, 50);
            pthread_cond_timedwait(&q->cv, &q->lock, &t);
        }
    }
    int r;
    if (q->slot[k].state == SLOT_DONE) {
        r = (int)q->slot[k].used_len;
        q->slot[k].state = SLOT_BUSY;                       /* still ours until slot_put */
    } else {
        r = VC_E_IO;                                        /* slot stays INFLIGHT: the device
                                                               may still own it until reset */
    }
    pthread_mutex_unlock(&q->lock);
    return r;
}

/* ======================= interrupt service thread ======================= */
static int any_inflight(void) {
    int n;
    pthread_mutex_lock(&dev.dataq.lock); n = dev.dataq.inflight; pthread_mutex_unlock(&dev.dataq.lock);
    if (n) return 1;
    pthread_mutex_lock(&dev.ctrlq.lock); n = dev.ctrlq.inflight; pthread_mutex_unlock(&dev.ctrlq.lock);
    return n != 0;
}

static atomic_ulong ist_irqs, ist_ticks;   /* IST wakeups: by interrupt / by timer tick */

static void reap_all(void) {
    pthread_mutex_lock(&dev.dataq.lock); reap(&dev.dataq); pthread_mutex_unlock(&dev.dataq.lock);
    pthread_mutex_lock(&dev.ctrlq.lock); reap(&dev.ctrlq); pthread_mutex_unlock(&dev.ctrlq.lock);
}

/* MSI-X still enabled in the device? If something else switches it off (for
 * instance our PCI ownership going away), interrupts stop and requests would
 * crawl on the IST tick; better to notice and reset. */
static int msix_still_on(void) {
    uint16_t ctl = 0;
    if (!dev.msix_off) return 1;
    if (pci_device_cfg_rd16(dev.bdf, dev.msix_off + 2, &ctl) != PCI_ERR_OK) return 1;
    return (ctl & 0x8000) != 0;
}

static void *ist_main(void *arg) {
    (void)arg;
    /* Run above ordinary request threads so completions are delivered promptly. */
    struct sched_param sp = { .sched_priority = 30 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);

    int id = InterruptAttachThread(dev.irq, 0);
    if (id == -1) {
        perror("vcrypto: InterruptAttachThread");
        mark_broken();
        sem_post(&ist_ready);
        return NULL;
    }
    sem_post(&ist_ready);              /* open may return: completions now reach us */
    while (!atomic_load(&dev.ist_stop)) {
        uint64_t t = (uint64_t)IST_TICK_MS * 1000000;
        TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_INTR, NULL, &t, NULL);
        int r = InterruptWait(0, NULL);    /* on an interrupt the kernel masks it */
        atomic_fetch_add(r != -1 ? &ist_irqs : &ist_ticks, 1);
        if (atomic_load(&dev.ist_stop)) { if (r != -1) InterruptUnmask(dev.irq, id); break; }
        /* One vector serves both queues and config changes (NEEDS_RESET). Only
         * read the status register (an MMIO read) when it can matter. */
        if ((r != -1 || any_inflight()) && (status_get() & S_NEEDS_RESET)) {
            fprintf(stderr, "vcrypto: device NEEDS_RESET (malformed request?)\n");
            mark_broken();
        }
        if (r == -1 && !atomic_load(&dev.broken) && !msix_still_on()) {
            fprintf(stderr, "vcrypto: MSI-X was switched off, resetting\n");
            mark_broken();
        }
        reap_all();
        if (r != -1) {
            /* Unmask, then look again: a completion that arrived while the
             * interrupt was masked may not raise a new one, so it must not be
             * left waiting for the next tick. Anything after this second look
             * interrupts normally. */
            InterruptUnmask(dev.irq, id);
            reap_all();
        }
    }
    InterruptDetach(id);
    return NULL;
}

/* ======================= session bookkeeping (under `lock`) ======================= */
static void track_add(uint64_t sid, uint64_t ser, uint32_t algo, uint32_t op) {
    if (dev.nlive < MAX_TRACKED) dev.live[dev.nlive++] = (struct tracked){ sid, ser, algo, op, 0 };
}
/* Entries are matched by device id AND serial: while one thread's destroy of
 * id X is finishing, the device may already have given X to another thread's
 * new session, so two entries can briefly share a device id. */
static struct tracked *track_find(uint64_t sid, uint64_t ser) {
    for (int i = 0; i < dev.nlive; i++)
        if (dev.live[i].sid == sid && dev.live[i].ser == ser) return &dev.live[i];
    return NULL;
}
static void track_del(uint64_t sid, uint64_t ser) {
    struct tracked *t = track_find(sid, ser);
    if (t) *t = dev.live[--dev.nlive];
}
/* The live tracked session a handle refers to, or NULL if the handle is stale,
 * dead, being destroyed, or was never ours. */
static struct tracked *track_handle(uint64_t h) {
    if (!handle_gen_ok(h)) return NULL;
    struct tracked *t = track_find(handle_dev(h), handle_ser(h));
    return t && !t->dying ? t : NULL;
}

/* ======================= control-queue operations (no `lock` needed) ======================= */
static int ctrl_create(uint32_t algo, uint32_t op, const uint8_t *key, uint32_t keylen,
                       uint64_t *devsid, int *status) {
    struct vq *q = &dev.ctrlq;
    int k = slot_get(q);
    if (k < 0) return k;
    struct ctrl_req *req = (struct ctrl_req *)slot_va(q, k, SL_REQ);
    struct session_input *sin = (struct session_input *)slot_va(q, k, SL_RESP);
    memset(req, 0, sizeof *req);
    req->header.opcode    = OPC_CIPHER_CREATE_SESSION;
    req->header.algo      = algo;
    req->header.queue_id  = dev.dataq.index;
    req->u.create.algo    = algo;
    req->u.create.keylen  = keylen;
    req->u.create.op      = op;
    req->u.create.op_type = SYM_OP_CIPHER;
    memcpy(slot_va(q, k, SL_KEYIV), key, keylen);
    sin->status = 0xFF;
    struct buf out[2] = { { slot_pa(q, k, SL_REQ), sizeof *req }, { slot_pa(q, k, SL_KEYIV), keylen } };
    struct buf in[1]  = { { slot_pa(q, k, SL_RESP), sizeof *sin } };
    int r = slot_run(q, k, out, 2, in, 1);
    memset(slot_va(q, k, SL_KEYIV), 0, keylen);            /* don't leave the key lying around */
    if (r < 0) return r;                                    /* slot stays with the broken device */
    if ((size_t)r < sizeof *sin) { mark_broken(); return VC_E_IO; }
    *status = (int)sin->status;
    *devsid = sin->session_id;
    slot_put(q, k);
    return 0;
}

static int ctrl_destroy(uint64_t devsid) {
    struct vq *q = &dev.ctrlq;
    int k = slot_get(q);
    if (k < 0) return k;
    struct ctrl_req *req = (struct ctrl_req *)slot_va(q, k, SL_REQ);
    volatile uint8_t *st = slot_va(q, k, SL_RESP);
    memset(req, 0, sizeof *req);
    req->header.opcode   = OPC_CIPHER_DESTROY_SESSION;
    req->header.queue_id = dev.dataq.index;
    req->u.destroy.session_id = devsid;
    *st = 0xFF;
    struct buf out[1] = { { slot_pa(q, k, SL_REQ), sizeof *req } };
    struct buf in[1]  = { { slot_pa(q, k, SL_RESP), 1 } };
    int r = slot_run(q, k, out, 1, in, 1);
    if (r < 0) return r;
    if (r < 1) { mark_broken(); return VC_E_IO; }
    int status = *st;
    slot_put(q, k);
    return status;
}

/* ======================= open / close ======================= */
static void device_reset(void) {
    W8(dev.common, CC_STATUS, 0);
    for (int t = 0; status_get() != 0 && t < 1000; t++) usleep(1000);
}

/* Undo whatever open_locked managed to set up. Caller holds `lock`. */
static void teardown(int reset) {
    if (dev.ist_running) {
        atomic_store(&dev.ist_stop, 1);
        pthread_join(dev.ist, NULL);
        dev.ist_running = 0;
    }
    if (reset && dev.common) device_reset();               /* device stops using our memory */
    if (dev.msix) pci_device_cfg_cap_disable(dev.h, pci_reqType_e_MANDATORY, dev.msix);
    vq_free(&dev.dataq);
    vq_free(&dev.ctrlq);
    for (int b = 0; b < 6; b++)
        if (dev.bar_va[b]) { munmap_device_memory(dev.bar_va[b], dev.bar_len[b]); dev.bar_va[b] = NULL; }
    if (dev.h) pci_device_detach(dev.h);
    /* keep the queues' mutexes/condvars (initialised once) */
    struct vq dq = dev.dataq, cq = dev.ctrlq;
    int verbose = dev.verbose;
    memset(&dev, 0, sizeof dev);
    dev.verbose = verbose;
    dev.dataq.lock = dq.lock; dev.dataq.cv = dq.cv; dev.dataq.sync_ready = dq.sync_ready;
    dev.ctrlq.lock = cq.lock; dev.ctrlq.cv = cq.cv; dev.ctrlq.sync_ready = cq.sync_ready;
}

/* Try to switch the device to MSI-X. Returns 0 (dev.irq set) or -1 (use polling). */
static int msix_setup(pci_bdf_t bdf) {
    /* pci-server keeps its capability modules in /proc/boot on this target;
     * libpci looks in /lib/dll/pci unless told otherwise. */
    if (!getenv("PCI_CAP_MODULE_DIR")) setenv("PCI_CAP_MODULE_DIR", "/proc/boot", 0);
    int_t idx = pci_device_find_capid(bdf, CAPID_MSIX);
    if (idx < 0) { fprintf(stderr, "vcrypto: no MSI-X capability, polling\n"); return -1; }
    pci_cap_t cap = NULL;
    pci_err_t err = pci_device_read_cap(bdf, &cap, (uint_t)idx);
    if (err != PCI_ERR_OK) { fprintf(stderr, "vcrypto: MSI-X read_cap: %s, polling\n", pci_strerror(err)); return -1; }
    err = pci_device_cfg_cap_enable(dev.h, pci_reqType_e_MANDATORY, cap);
    if (err != PCI_ERR_OK) { fprintf(stderr, "vcrypto: MSI-X enable: %s, polling\n", pci_strerror(err)); return -1; }
    dev.msix = cap;
    pci_irq_t irq[4];
    int_t n = 4;
    err = pci_device_read_irq(dev.h, &n, irq);
    if (err != PCI_ERR_OK || n < 1) {
        fprintf(stderr, "vcrypto: MSI-X read_irq: %s, polling\n", pci_strerror(err));
        pci_device_cfg_cap_disable(dev.h, pci_reqType_e_MANDATORY, cap);
        dev.msix = NULL;
        return -1;
    }
    dev.irq = irq[0];
    dev.bdf = bdf;
    for (uint8_t p = 0, id = 0, hop = 0; hop < 48; hop++) {   /* config-space offset, for msix_still_on() */
        if (pci_device_cfg_rd8(bdf, hop ? p + 1 : 0x34, &p) != PCI_ERR_OK || p < 0x40) break;
        if (pci_device_cfg_rd8(bdf, p, &id) == PCI_ERR_OK && id == CAPID_MSIX) { dev.msix_off = p; break; }
    }
    /* The table entries start out masked in the device; unmask the one we use
     * (mask first, so the unmask is really written even if the bookkeeping
     * already thinks it is unmasked). */
    pci_err_t e1 = cap_msix_mask_irq_entry(dev.h, cap, 0);
    pci_err_t e2 = cap_msix_unmask_irq_entry(dev.h, cap, 0);
    LOG("MSI-X enabled: %d vector(s), using interrupt %d for both queues + config (entry 0 mask %s, unmask %s)\n",
        (int)n, dev.irq, pci_strerror(e1), pci_strerror(e2));
    return 0;
}

static int open_locked(int flags, int after_reset) {
    if (ThreadCtl(_NTO_TCTL_IO, 0) == -1) {
        perror("vcrypto: ThreadCtl(_NTO_TCTL_IO) (needs root)"); return VC_E_IO;
    }
    dev.poll = (flags & VC_OPEN_POLL) || getenv("VCRYPTO_POLL") != NULL;

    pci_err_t err;
    pci_bdf_t bdf = pci_device_find(0, VIRTIO_VENDOR, VIRTIO_CRYPTO, PCI_CCODE_ANY);
    if (bdf == PCI_BDF_NONE) { fprintf(stderr, "vcrypto: 1af4:1054 not found\n"); return VC_E_IO; }
    dev.h = pci_device_attach(bdf, pci_attachFlags_EXCLUSIVE_OWNER, &err);
    if (dev.h == NULL && err == PCI_ERR_SERVER_NOT_AVAILABLE)   /* stale pci-server connection */
        dev.h = pci_device_attach(bdf, pci_attachFlags_EXCLUSIVE_OWNER, &err);   /* (e.g. after daemonizing) */
    if (dev.h == NULL) { fprintf(stderr, "vcrypto: attach: %s\n", pci_strerror(err)); return VC_E_IO; }
    LOG("found virtio-crypto, bdf=0x%x\n", (unsigned)bdf);

    pci_ba_t ba[7];
    int_t nba = 7;
    if ((err = pci_device_read_ba(dev.h, &nba, ba, pci_reqType_e_UNSPECIFIED)) != PCI_ERR_OK) {
        fprintf(stderr, "vcrypto: read_ba: %s\n", pci_strerror(err)); goto fail;
    }

    struct vcap caps[6] = { 0 };
    uint8_t ptr = 0;
    if (pci_device_cfg_rd8(bdf, 0x34, &ptr) == PCI_ERR_OK && ptr >= 0x40) {
        for (int n = 0; ptr >= 0x40 && n < 48; n++) {
            uint8_t cur = ptr & 0xfc;
            try_cap(bdf, cur, caps);
            if (pci_device_cfg_rd8(bdf, cur + 1, &ptr) != PCI_ERR_OK) break;
        }
    } else {
        for (unsigned off = 0x40; off <= 0xfc; off += 4) try_cap(bdf, off, caps);
    }
    if (!caps[CAP_COMMON].found || !caps[CAP_NOTIFY].found) {
        fprintf(stderr, "vcrypto: virtio capabilities missing\n"); goto fail;
    }

    /* Memory decode + bus master (DMA) */
    pci_cmd_t cmd = 0;
    pci_device_read_cmd(bdf, &cmd);
    if ((cmd & (PCI_CMD_MEM | PCI_CMD_MASTER)) != (PCI_CMD_MEM | PCI_CMD_MASTER)) {
        pci_cmd_t nc = 0;
        if (pci_device_write_cmd(dev.h, cmd | PCI_CMD_MEM | PCI_CMD_MASTER, &nc) != PCI_ERR_OK ||
            !(nc & PCI_CMD_MASTER)) { fprintf(stderr, "vcrypto: cannot enable bus master\n"); goto fail; }
        LOG("PCI command 0x%04x -> 0x%04x\n", cmd, nc);
    }

    dev.common = map_cap(ba, nba, &caps[CAP_COMMON], CC_MIN_LEN);
    volatile uint8_t *notify_base = map_cap(ba, nba, &caps[CAP_NOTIFY], 2);
    if (!dev.common || !notify_base) goto fail;

    /* reset -> ACK -> DRIVER -> features (VERSION_1 only) -> FEATURES_OK */
    device_reset();
    if (status_get() != 0) { fprintf(stderr, "vcrypto: reset timeout\n"); goto fail; }
    status_add(S_ACKNOWLEDGE);
    status_add(S_DRIVER);
    W32(dev.common, CC_DFSELECT, 1);
    if (!(R32(dev.common, CC_DF) & VIRTIO_F_VERSION_1_HI)) { fprintf(stderr, "vcrypto: no VERSION_1\n"); goto fail_status; }
    W32(dev.common, CC_GFSELECT, 0); W32(dev.common, CC_GF, 0);
    W32(dev.common, CC_GFSELECT, 1); W32(dev.common, CC_GF, VIRTIO_F_VERSION_1_HI);
    status_add(S_FEATURES_OK);
    if (!(status_get() & S_FEATURES_OK)) { fprintf(stderr, "vcrypto: features rejected\n"); goto fail_status; }

    /* Interrupts: MSI-X vector 0 for config changes and both queues. */
    if (!dev.poll && msix_setup(bdf) != 0) dev.poll = 1;
    uint16_t vec = dev.poll ? VIRTIO_MSI_NO_VECTOR : 0;
    W16(dev.common, CC_MSIX_CONFIG, vec);
    if (R16(dev.common, CC_MSIX_CONFIG) != vec) {
        fprintf(stderr, "vcrypto: device refused MSI-X config vector, polling\n");
        dev.poll = 1;
        vec = VIRTIO_MSI_NO_VECTOR;
        W16(dev.common, CC_MSIX_CONFIG, vec);
    }

    /* queues: 0 = data, last = control */
    uint16_t nq = R16(dev.common, CC_NUM_QUEUES);
    if (nq < 2) { fprintf(stderr, "vcrypto: only %u queues\n", nq); goto fail_status; }
    if (vq_setup(&dev.dataq, 0, notify_base, caps[CAP_NOTIFY].len, caps[CAP_NOTIFY].mult,
                 DATA_SLOTS, SL_DATA_SIZE, vec) < 0 ||
        vq_setup(&dev.ctrlq, nq - 1, notify_base, caps[CAP_NOTIFY].len, caps[CAP_NOTIFY].mult,
                 CTRL_SLOTS, SL_CTRL_SIZE, vec) < 0) goto fail_status;

    status_add(S_DRIVER_OK);
    LOG("DRIVER_OK (status=0x%02x), completion by %s\n", status_get(), dev.poll ? "polling" : "MSI-X interrupt thread");

    dev.open = 1;
    generation++;                                  /* handles from earlier opens are now stale */

    /* Reclaim sessions a previous owner leaked. We are the exclusive owner, so
     * anything still open belongs to a process that died without vc_close().
     * These are 256 requests in a row from this one thread: poll for them
     * (interrupts suppressed, no interrupt thread yet) instead of paying an
     * interrupt + thread wake-up per request. Interrupt mode starts afterwards. */
    dev.self_reap = 1;
    dev.ctrlq.avail->flags = VRING_AVAIL_F_NO_INTERRUPT;
    int reclaimed = 0;
    for (uint64_t id = 0; id < SWEEP_IDS; id++) {
        int r = ctrl_destroy(id);
        if (r < 0) goto fail_status;
        reclaimed += r == VC_OK;
    }
    if (!dev.poll) {
        dev.ctrlq.avail->flags = 0;                /* interrupts from here on */
        atomic_thread_fence(memory_order_seq_cst);
        dev.self_reap = 0;
        atomic_store(&dev.ist_stop, 0);
        while (sem_trywait(&ist_ready) == 0) { }  /* drop a post left by an earlier IST */
        if (pthread_create(&dev.ist, NULL, ist_main, NULL) != 0) { fprintf(stderr, "vcrypto: IST thread\n"); goto fail_status; }
        dev.ist_running = 1;
        /* Don't return before the IST is attached: an interrupt for a request
         * sent before that would be lost (and wait for the IST's timer tick). */
        struct timespec t;
        clock_gettime(CLOCK_REALTIME, &t);
        t.tv_sec += 1;
        if (sem_timedwait(&ist_ready, &t) != 0 || atomic_load(&dev.broken)) {
            fprintf(stderr, "vcrypto: interrupt thread did not start\n");
            goto fail_status;
        }
    }
    if (reclaimed && after_reset)
        LOG("vcrypto: destroyed %d session(s) from before the reset\n", reclaimed);   /* our own */
    else if (reclaimed)
        fprintf(stderr, "vcrypto: reclaimed %d session(s) leaked by a previous owner\n", reclaimed);
    if (atomic_load(&dev.broken)) goto fail_status;
    return 0;

fail_status:
    status_add(S_FAILED);
fail:
    teardown(1);
    return VC_E_IO;
}

/* Wait until no public call is using the device. Caller holds `lock`. */
static void drain_locked(void) {
    while (dev.inflight > 0) pthread_cond_wait(&idle_cv, &lock);
}

/* Wait while another thread resets or closes the device (it drops `lock`
 * while draining), so callers see the result instead of a half-done state.
 * Caller holds `lock`. */
static void wait_not_closing(void) {
    while (dev.closing) pthread_cond_wait(&idle_cv, &lock);
}

int vc_open(int flags) {
    pthread_once(&once, init_once);
    pthread_mutex_lock(&lock);
    wait_not_closing();
    int r = 0, after_reset = 0;
    if (dev.open && atomic_load(&dev.broken)) {    /* broken (timeout / NEEDS_RESET): start over */
        dev.closing = 1;
        drain_locked();
        int poll = dev.poll;
        teardown(1);
        if (poll) flags |= VC_OPEN_POLL;           /* keep the mode we were in */
        after_reset = 1;
    }
    if (!dev.open) { dev.verbose = flags & VC_OPEN_VERBOSE; r = open_locked(flags, after_reset); }
    pthread_cond_broadcast(&idle_cv);              /* teardown() cleared `closing` */
    pthread_mutex_unlock(&lock);
    return r;
}

void vc_close(void) {
    pthread_once(&once, init_once);
    pthread_mutex_lock(&lock);
    wait_not_closing();
    if (dev.open) {
        dev.closing = 1;
        drain_locked();
        /* Sessions survive a device reset, so destroy ours explicitly first. */
        while (dev.nlive > 0 && !atomic_load(&dev.broken)) {
            struct tracked t = dev.live[dev.nlive - 1];
            ctrl_destroy(t.sid);
            track_del(t.sid, t.ser);
        }
        teardown(1);
    }
    pthread_cond_broadcast(&idle_cv);
    pthread_mutex_unlock(&lock);
}

int vc_irq_mode(void) {
    pthread_mutex_lock(&lock);
    int r = dev.open && !dev.poll;
    pthread_mutex_unlock(&lock);
    return r;
}

/* Start / end a public call that uses the device. begin() returns 0 or an error
 * with `lock` released; on success the caller must call end(). */
/* Argument and handle errors are reported before "device broken" (VC_E_IO),
 * so callers check those first and then call begin_locked(). */
static int begin_locked(void) {
    if (!dev.open) return VC_E_ARG;
    if (atomic_load(&dev.broken)) return VC_E_IO;
    dev.inflight++;
    return 0;
}
static void end_locked(void) {
    if (--dev.inflight == 0) pthread_cond_broadcast(&idle_cv);
}

/* ======================= sessions + cipher ======================= */
int vc_session_create(uint32_t algo, uint32_t op, const uint8_t *key, uint32_t keylen,
                      uint64_t *session_id) {
    if (!key || !session_id || keylen == 0 || keylen > VC_MAX_KEY ||
        (op != VC_OP_ENCRYPT && op != VC_OP_DECRYPT)) return VC_E_ARG;
    pthread_mutex_lock(&lock);
    wait_not_closing();
    int ret = begin_locked();
    pthread_mutex_unlock(&lock);
    if (ret) return ret;

    uint64_t devsid = 0;
    int status = 0;
    ret = ctrl_create(algo, op, key, keylen, &devsid, &status);

    pthread_mutex_lock(&lock);
    if (ret == 0) {
        ret = status;
        if (status == VC_OK) {
            if (devsid > DEV_MASK) {               /* cannot encode it: give it back */
                ctrl_destroy(devsid);
                ret = VC_E_IO;
            } else {
                uint64_t ser = ++serial & SER_MASK;
                track_add(devsid, ser, algo, op);
                *session_id = make_handle(devsid, ser);
            }
        }
    }
    end_locked();
    pthread_mutex_unlock(&lock);
    return ret;
}

int vc_session_valid(uint64_t session_id) {
    pthread_mutex_lock(&lock);
    int ok = dev.open && track_handle(session_id) != NULL;
    pthread_mutex_unlock(&lock);
    return ok;
}

int vc_session_destroy(uint64_t session_id) {
    pthread_mutex_lock(&lock);
    wait_not_closing();
    int ret = 0;
    struct tracked *t = NULL;
    if (!dev.open) ret = VC_E_ARG;
    else if (!(t = track_handle(session_id))) ret = VC_INVSESS;   /* stale/dead/foreign: never touch the device */
    else ret = begin_locked();
    uint64_t devsid = handle_dev(session_id);
    if (!ret) t->dying = 1;                        /* nobody else may use or destroy it now */
    pthread_mutex_unlock(&lock);
    if (ret) return ret;

    ret = ctrl_destroy(devsid);

    pthread_mutex_lock(&lock);
    struct tracked *u = track_find(devsid, handle_ser(session_id));
    if (u) {
        if (ret == VC_OK || ret < 0) track_del(devsid, handle_ser(session_id));   /* gone (or being reset) */
        else u->dying = 0;
    }
    end_locked();
    pthread_mutex_unlock(&lock);
    return ret;
}

/* Data-queue cipher request:
 *   device-readable : op_data_req (72 B) | IV (iv_len, omitted if 0) | src (len)
 *   device-writable : dst (len) | status (1 B)
 * The device finds the status byte as the LAST byte of the writable part. */
int vc_cipher(uint64_t session_id, uint32_t algo, uint32_t op,
              const uint8_t *iv, uint32_t iv_len,
              const uint8_t *src, uint8_t *dst, uint32_t len) {
    if (!src || !dst || len == 0 || len > VC_MAX_DATA) return VC_E_ARG;
    if (op != VC_OP_ENCRYPT && op != VC_OP_DECRYPT) return VC_E_ARG;
    if (algo == VC_CIPHER_AES_CBC && (iv_len != VC_AES_BLOCK || !iv)) return VC_E_ARG;
    if (algo == VC_CIPHER_AES_ECB && iv_len != 0) return VC_E_ARG;
    if (algo != VC_CIPHER_AES_CBC && algo != VC_CIPHER_AES_ECB) return VC_E_ARG;

    pthread_mutex_lock(&lock);
    wait_not_closing();
    int ret = 0;
    if (!dev.open) ret = VC_E_ARG;
    else {
        /* The device takes algo AND direction from the session and ignores the
         * request's, so a mismatch would silently do the wrong thing (e.g. encrypt
         * when the caller asked to decrypt). Refuse it. A session we did not create
         * is refused here too (we are the exclusive owner and vc_open() cleared the
         * table), so no request ever reaches the device with an algo/IV combination
         * its session doesn't expect. */
        struct tracked *t = track_handle(session_id);
        if (!t) ret = VC_INVSESS;
        else if (t->algo != algo || t->op != op) ret = VC_E_ARG;
        else ret = begin_locked();
    }
    pthread_mutex_unlock(&lock);
    if (ret) return ret;

    struct vq *q = &dev.dataq;
    int k = slot_get(q);
    if (k < 0) { ret = k; goto out; }
    struct data_req *req = (struct data_req *)slot_va(q, k, SL_REQ);
    volatile uint8_t *st = slot_va(q, k, SL_RESP);
    memset(req, 0, sizeof *req);
    req->header.opcode     = (op == VC_OP_DECRYPT) ? OPC_CIPHER_DECRYPT : OPC_CIPHER_ENCRYPT;
    req->header.algo       = algo;
    req->header.session_id = handle_dev(session_id);
    req->u.cipher.iv_len   = iv_len;
    req->u.cipher.src_len  = len;
    req->u.cipher.dst_len  = len;                 /* QEMU requires dst_len == src_len */
    req->u.cipher.op_type  = SYM_OP_CIPHER;
    if (iv_len) memcpy(slot_va(q, k, SL_KEYIV), iv, iv_len);
    memcpy(slot_va(q, k, SL_SRC), src, len);
    memset(slot_va(q, k, SL_DST), 0, len);
    *st = 0xFF;

    struct buf out[3];
    int nout = 0;
    out[nout++] = (struct buf){ slot_pa(q, k, SL_REQ), sizeof *req };
    if (iv_len) out[nout++] = (struct buf){ slot_pa(q, k, SL_KEYIV), iv_len };
    out[nout++] = (struct buf){ slot_pa(q, k, SL_SRC), len };
    struct buf in[2] = { { slot_pa(q, k, SL_DST), len }, { slot_pa(q, k, SL_RESP), 1 } };

    int r = slot_run(q, k, out, nout, in, 2);
    if (r < 0) { ret = r; goto out; }             /* slot stays with the broken device */
    /* The device reports dst + status bytes written. Anything less means the
     * output is incomplete. */
    if ((uint32_t)r < len + 1) { mark_broken(); ret = VC_E_IO; goto out; }
    ret = *st;
    if (ret == VC_OK) memcpy(dst, slot_va(q, k, SL_DST), len);
    memset(slot_va(q, k, SL_SRC), 0, len);        /* don't leave plaintext in DMA memory */
    memset(slot_va(q, k, SL_DST), 0, len);
    slot_put(q, k);
out:
    pthread_mutex_lock(&lock);
    end_locked();
    pthread_mutex_unlock(&lock);
    return ret;
}

#ifdef VC_TESTING
/* Test hook: post a data request with NO device-writable buffer. The device
 * cannot report a status for this, so it must flag NEEDS_RESET. */
int vc_test_malformed(uint64_t session_id) {
    pthread_mutex_lock(&lock);
    wait_not_closing();
    int ret = begin_locked();
    pthread_mutex_unlock(&lock);
    if (ret) return ret;
    struct vq *q = &dev.dataq;
    int k = slot_get(q);
    if (k >= 0) {
        struct data_req *req = (struct data_req *)slot_va(q, k, SL_REQ);
        memset(req, 0, sizeof *req);
        req->header.opcode     = OPC_CIPHER_ENCRYPT;
        req->header.algo       = VC_CIPHER_AES_ECB;
        req->header.session_id = handle_dev(session_id);
        req->u.cipher.src_len  = 16;
        req->u.cipher.dst_len  = 16;
        req->u.cipher.op_type  = SYM_OP_CIPHER;
        struct buf out[2] = { { slot_pa(q, k, SL_REQ), sizeof *req }, { slot_pa(q, k, SL_SRC), 16 } };
        ret = slot_run(q, k, out, 2, NULL, 0);
        if (ret >= 0) slot_put(q, k);
    } else {
        ret = k;
    }
    pthread_mutex_lock(&lock);
    end_locked();
    pthread_mutex_unlock(&lock);
    return ret;
}

/* Test hook: IST wakeups by interrupt and by timer tick since load. */
void vc_test_ist_counts(unsigned long *irqs, unsigned long *ticks) {
    *irqs = atomic_load(&ist_irqs);
    *ticks = atomic_load(&ist_ticks);
}

/* Test hook: number of sessions the library is tracking for vc_close(). */
int vc_test_tracked(void) {
    pthread_mutex_lock(&lock);
    int n = dev.nlive;
    pthread_mutex_unlock(&lock);
    return n;
}
#endif
