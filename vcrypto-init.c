/* vcrypto-init.c - vHSM for QNX, step 2.
 *
 * Bring QEMU's virtio-crypto device (PCI 1af4:1054) from reset to DRIVER_OK,
 * set up its two split virtqueues in physically contiguous DMA memory, then
 * talk to it for real: create one AES-128-CBC encrypt session on the control
 * queue, print the session_id, destroy it again, and reset the device.
 *
 * Everything is polled (no interrupts). Struct layouts follow the virtio 1.2
 * spec and the BSD-licensed virtio_crypto.h; the code is written from scratch.
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdatomic.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <pci/pci.h>

#define VIRTIO_VENDOR  0x1af4
#define VIRTIO_CRYPTO  0x1054
#define PCI_CAP_VNDR   0x09                 /* vendor-specific capability = virtio */
#define PCI_CMD_MEM    (1u << 1)            /* PCI command reg: decode memory BARs */
#define PCI_CMD_MASTER (1u << 2)            /* PCI command reg: device may do DMA  */

/* ---- MMIO access helpers (volatile = the compiler must really do each access) ---- */
#define R8(b, o)      (*(volatile uint8_t  *)((b) + (o)))
#define R16(b, o)     (*(volatile uint16_t *)((b) + (o)))
#define R32(b, o)     (*(volatile uint32_t *)((b) + (o)))
#define W8(b, o, v)   (*(volatile uint8_t  *)((b) + (o)) = (v))
#define W16(b, o, v)  (*(volatile uint16_t *)((b) + (o)) = (v))
#define W32(b, o, v)  (*(volatile uint32_t *)((b) + (o)) = (v))

/* ---- virtio_pci_common_cfg register offsets (virtio spec 4.1.4.3) ---- */
enum {
    CC_DFSELECT    = 0x00,  /* le32 device_feature_select: which 32-bit half to read */
    CC_DF          = 0x04,  /* le32 device_feature (RO)                               */
    CC_GFSELECT    = 0x08,  /* le32 driver_feature_select: which half we write        */
    CC_GF          = 0x0C,  /* le32 driver_feature                                    */
    CC_MSIX_CONFIG = 0x10,  /* le16 config change MSI-X vector                        */
    CC_NUM_QUEUES  = 0x12,  /* le16 num_queues (RO)                                   */
    CC_STATUS      = 0x14,  /* u8   device_status                                     */
    CC_CFGGEN      = 0x15,  /* u8   config_generation (RO)                            */
    CC_Q_SELECT    = 0x16,  /* le16 queue_select: the Q_* registers below refer to it */
    CC_Q_SIZE      = 0x18,  /* le16 queue_size                                        */
    CC_Q_MSIX      = 0x1A,  /* le16 queue_msix_vector                                 */
    CC_Q_ENABLE    = 0x1C,  /* le16 queue_enable                                      */
    CC_Q_NOFF      = 0x1E,  /* le16 queue_notify_off (RO)                             */
    CC_Q_DESCLO    = 0x20, CC_Q_DESCHI  = 0x24,   /* le64 descriptor table address   */
    CC_Q_AVAILLO   = 0x28, CC_Q_AVAILHI = 0x2C,   /* le64 driver (avail) ring address */
    CC_Q_USEDLO    = 0x30, CC_Q_USEDHI  = 0x34,   /* le64 device (used) ring address  */
};

/* device_status bits (virtio spec 2.1) */
#define S_ACKNOWLEDGE  0x01   /* "I see a virtio device"         */
#define S_DRIVER       0x02   /* "and I know how to drive it"    */
#define S_DRIVER_OK    0x04   /* "driver is ready, go"           */
#define S_FEATURES_OK  0x08   /* "I'm done negotiating features" */
#define S_NEEDS_RESET  0x40   /* device hit an error it can't recover from */
#define S_FAILED       0x80   /* driver gave up                  */

#define VIRTIO_F_VERSION_1_HI  (1u << 0)   /* feature bit 32 = bit 0 of the high half */
#define VIRTIO_MSI_NO_VECTOR   0xFFFF

/* ---- split virtqueue structures (virtio spec 2.7) ---- */
struct vring_desc  { uint64_t addr; uint32_t len; uint16_t flags; uint16_t next; };
struct vring_avail { uint16_t flags; uint16_t idx; uint16_t ring[]; };
struct vring_used_elem { uint32_t id; uint32_t len; };
struct vring_used  { uint16_t flags; uint16_t idx; struct vring_used_elem ring[]; };
_Static_assert(sizeof(struct vring_desc) == 16, "vring_desc must be 16 bytes");

#define VRING_DESC_F_NEXT        1   /* chain continues at .next             */
#define VRING_DESC_F_WRITE       2   /* device writes this buffer (else reads) */
#define VRING_AVAIL_F_NO_INTERRUPT 1 /* we poll, so please don't interrupt us */

/* ---- virtio-crypto control-queue messages (virtio spec 5.9.7.2) ---- */
#define VC_CIPHER_CREATE_SESSION   0x002
#define VC_CIPHER_DESTROY_SESSION  0x003
#define VC_CIPHER_AES_CBC          3
#define VC_OP_ENCRYPT              1
#define VC_SYM_OP_CIPHER           1

struct vc_ctrl_header { uint32_t opcode, algo, flag, queue_id; };          /* 16 bytes */
struct vc_op_ctrl_req {
    struct vc_ctrl_header header;
    union {
        struct {                       /* sym_create_session, cipher-only flavour */
            uint32_t algo;             /* off 16 */
            uint32_t keylen;           /* off 20 */
            uint32_t op;               /* off 24: encrypt or decrypt, fixed per session */
            uint32_t pad0;
            uint8_t  pad1[32];         /* rest of the 48-byte inner union          */
            uint32_t op_type;          /* off 64: SYM_OP_CIPHER                     */
            uint32_t pad2;
        } create;
        struct { uint64_t session_id; uint8_t pad[48]; } destroy;
        uint8_t padding[56];
    } u;
};
struct vc_session_input { uint64_t session_id; uint32_t status; uint32_t pad; };
_Static_assert(sizeof(struct vc_op_ctrl_req) == 72, "op_ctrl_req must be 72 bytes");
_Static_assert(offsetof(struct vc_op_ctrl_req, u.create.op_type) == 64, "op_type @64");
_Static_assert(sizeof(struct vc_session_input) == 16, "session_input must be 16 bytes");

static const char *vc_status_name(uint32_t s) {
    static const char *n[] = { "OK", "ERR", "BADMSG", "NOTSUPP", "INVSESS", "NOSPC", "KEY_REJECTED" };
    return s < 7 ? n[s] : "?";
}

/* ======================= PCI discovery (same as vprobe) ======================= */
struct vcap { int found; uint8_t bar; uint32_t off, len, mult; };
static struct vcap caps[6];                         /* indexed by cfg_type 1..5 */
enum { CAP_COMMON = 1, CAP_NOTIFY = 2, CAP_ISR = 3, CAP_DEVICE = 4 };

static void try_cap(pci_bdf_t bdf, unsigned off) {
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

static volatile uint8_t *bar_va[6];                 /* each BAR mapped at most once */
static volatile uint8_t *map_bar(pci_ba_t *ba, int nba, uint8_t bar) {
    if (bar_va[bar]) return bar_va[bar];
    for (int i = 0; i < nba; i++) {
        if (ba[i].bar_num != bar) continue;
        void *p = mmap_device_memory(NULL, ba[i].size,
                                     PROT_READ | PROT_WRITE | PROT_NOCACHE, 0, ba[i].addr);
        if (p == MAP_FAILED) { perror("mmap_device_memory"); return NULL; }
        return bar_va[bar] = (volatile uint8_t *)p;
    }
    fprintf(stderr, "BAR%u not found\n", bar);
    return NULL;
}

/* ============================ DMA memory ============================ */
/* Physically contiguous, uncached memory the device can read/write by physical
 * address. There is no IOMMU here, so "bus address" == physical address. */
struct dma { void *va; uint64_t pa; size_t len; };

static int dma_alloc(struct dma *d, size_t len) {
    d->len = len;
    d->va = mmap(NULL, len, PROT_READ | PROT_WRITE | PROT_NOCACHE,
                 MAP_SHARED | MAP_PHYS | MAP_ANON, NOFD, 0);
    if (d->va == MAP_FAILED) { perror("mmap DMA"); return -1; }
    off64_t pa; size_t contig;
    if (mem_offset64(d->va, NOFD, len, &pa, &contig) == -1) { perror("mem_offset64"); return -1; }
    if (contig < len) { fprintf(stderr, "DMA buffer not contiguous\n"); return -1; }
    d->pa = (uint64_t)pa;
    memset(d->va, 0, len);
    return 0;
}

/* ============================ virtqueues ============================ */
#define QSZ_MAX 16          /* we never need more than a few descriptors in flight */

struct vq {
    uint16_t index, size, last_used, free_head;
    struct dma mem;                     /* one page: desc @0, avail @1024, used @2048 */
    struct vring_desc  *desc;
    struct vring_avail *avail;
    struct vring_used  *used;
    volatile uint16_t  *notify;         /* where to write to "ring the doorbell" */
};

static volatile uint8_t *common;        /* common config registers (in BAR4) */

static uint8_t status_get(void)       { return R8(common, CC_STATUS); }
static void    status_add(uint8_t b)  { W8(common, CC_STATUS, status_get() | b); }

/* Error exit once the device knows our ring addresses: mark FAILED, then reset
 * so it forgets them before the OS frees that memory at process exit. */
static int fail_reset(void) {
    status_add(S_FAILED);
    W8(common, CC_STATUS, 0);
    for (int t = 0; status_get() != 0 && t < 1000; t++) usleep(1000);
    fprintf(stderr, "device reset after error\n");
    return 1;
}

/* Set up one queue (virtio spec 4.1.5.1.3). Must happen before DRIVER_OK. */
static int vq_setup(struct vq *q, uint16_t index, volatile uint8_t *notify_base, uint32_t mult) {
    q->index = index;

    /* queue_select: every Q_* register below now refers to queue `index`. */
    W16(common, CC_Q_SELECT, index);

    /* queue_size: read = the device's maximum; 0 means the queue doesn't exist. */
    uint16_t max = R16(common, CC_Q_SIZE);
    if (max == 0) { fprintf(stderr, "queue %u not available\n", index); return -1; }
    q->size = max < QSZ_MAX ? max : QSZ_MAX;   /* both are powers of 2 */

    /* queue_size: write = we choose a smaller ring (allowed for split rings). */
    W16(common, CC_Q_SIZE, q->size);

    if (dma_alloc(&q->mem, 4096) < 0) return -1;
    q->desc  = (struct vring_desc  *)((uint8_t *)q->mem.va + 0);
    q->avail = (struct vring_avail *)((uint8_t *)q->mem.va + 1024);
    q->used  = (struct vring_used  *)((uint8_t *)q->mem.va + 2048);
    q->avail->flags = VRING_AVAIL_F_NO_INTERRUPT;  /* we poll used->idx instead */

    /* Free list: desc[i].next = i+1, so we can grab chains from free_head. */
    for (uint16_t i = 0; i < q->size; i++) q->desc[i].next = i + 1;
    q->free_head = 0;
    q->last_used = 0;

    /* queue_desc / queue_driver / queue_device: tell the device the PHYSICAL
     * addresses of the 3 ring parts. 64-bit registers are written as two 32-bit
     * halves because QEMU's common-config region only accepts <= 4-byte accesses. */
    uint64_t pa_desc = q->mem.pa, pa_avail = q->mem.pa + 1024, pa_used = q->mem.pa + 2048;
    W32(common, CC_Q_DESCLO,  (uint32_t)pa_desc);   W32(common, CC_Q_DESCHI,  (uint32_t)(pa_desc  >> 32));
    W32(common, CC_Q_AVAILLO, (uint32_t)pa_avail);  W32(common, CC_Q_AVAILHI, (uint32_t)(pa_avail >> 32));
    W32(common, CC_Q_USEDLO,  (uint32_t)pa_used);   W32(common, CC_Q_USEDHI,  (uint32_t)(pa_used  >> 32));

    /* queue_msix_vector = NO_VECTOR: this queue raises no MSI-X interrupt (we poll). */
    W16(common, CC_Q_MSIX, VIRTIO_MSI_NO_VECTOR);

    /* queue_notify_off (RO): this queue's doorbell is at
     *   notify_base + queue_notify_off * notify_off_multiplier. */
    uint16_t noff = R16(common, CC_Q_NOFF);
    q->notify = (volatile uint16_t *)(notify_base + (uint32_t)noff * mult);

    /* queue_enable = 1: the device may now use this queue. */
    W16(common, CC_Q_ENABLE, 1);

    printf("  vq%u: size=%u (max %u) desc=0x%llx avail=0x%llx used=0x%llx notify_off=%u\n",
           index, q->size, max, (unsigned long long)pa_desc, (unsigned long long)pa_avail,
           (unsigned long long)pa_used, noff);
    return 0;
}

/* Post one descriptor chain: `nout` device-readable buffers followed by
 * `nin` device-writable ones. Then ring the doorbell and poll for completion.
 * Returns the number of bytes the device says it wrote, or -1. */
struct buf { uint64_t pa; uint32_t len; };

static int vq_submit_and_wait(struct vq *q, const struct buf *out, int nout,
                              const struct buf *in, int nin) {
    int n = nout + nin;
    if (n > q->size) return -1;

    /* 1. Fill descriptors. Simple scheme: one request at a time, chain starts at 0. */
    uint16_t head = 0;
    for (int i = 0; i < n; i++) {
        const struct buf *b = i < nout ? &out[i] : &in[i - nout];
        q->desc[i].addr  = b->pa;
        q->desc[i].len   = b->len;
        q->desc[i].flags = (i < nout ? 0 : VRING_DESC_F_WRITE) | (i + 1 < n ? VRING_DESC_F_NEXT : 0);
        q->desc[i].next  = i + 1 < n ? i + 1 : 0;
    }

    /* 2. Put the chain's head into the next avail ring slot. */
    uint16_t aidx = q->avail->idx;
    q->avail->ring[aidx % q->size] = head;

    /* 3. Release fence: descriptors + ring slot must be visible BEFORE the device
     *    can see the new avail->idx, otherwise it may read a half-written entry. */
    atomic_thread_fence(memory_order_release);
    q->avail->idx = aidx + 1;

    /* 4. Full fence, then ring the doorbell: write our queue index to the notify
     *    address. This MMIO write traps into QEMU, which processes the queue. */
    atomic_thread_fence(memory_order_seq_cst);
    *q->notify = q->index;

    /* 5. Poll used->idx (up to ~2 s). Also watch for NEEDS_RESET, which is how the
     *    device reports a malformed chain (it gives no status byte in that case). */
    for (int t = 0; t < 2000; t++) {
        if (*(volatile uint16_t *)&q->used->idx != q->last_used) {
            /* Acquire fence: read the used entry and response buffers only AFTER
             * we have seen the index move. */
            atomic_thread_fence(memory_order_acquire);
            struct vring_used_elem *e = &q->used->ring[q->last_used % q->size];
            q->last_used++;
            if (e->id != head) { fprintf(stderr, "used id %u != head %u\n", e->id, head); return -1; }
            return (int)e->len;
        }
        if (status_get() & S_NEEDS_RESET) { fprintf(stderr, "device set NEEDS_RESET\n"); return -1; }
        usleep(1000);
    }
    fprintf(stderr, "timeout waiting on vq%u (status=0x%02x)\n", q->index, status_get());
    return -1;
}

/* ================================ main ================================ */
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);       /* keep output even if we crash */

    /* I/O privilege: libpci config reads use x86 port I/O in our process, and
     * MAP_PHYS / mmap_device_memory need it too. */
    if (ThreadCtl(_NTO_TCTL_IO, 0) == -1) { perror("ThreadCtl(_NTO_TCTL_IO)"); return 1; }

    /* ---- 1. Find + attach the PCI device ---- */
    pci_err_t err;
    pci_bdf_t bdf = pci_device_find(0, VIRTIO_VENDOR, VIRTIO_CRYPTO, PCI_CCODE_ANY);
    if (bdf == PCI_BDF_NONE) { fprintf(stderr, "virtio-crypto 1af4:1054 not found\n"); return 1; }
    pci_devhdl_t h = pci_device_attach(bdf, pci_attachFlags_EXCLUSIVE_OWNER, &err);
    if (h == NULL) { fprintf(stderr, "attach failed: %s\n", pci_strerror(err)); return 1; }
    printf("found virtio-crypto, bdf=0x%x\n", (unsigned)bdf);

    pci_ba_t ba[7];
    int_t nba = 7;
    if ((err = pci_device_read_ba(h, &nba, ba, pci_reqType_e_UNSPECIFIED)) != PCI_ERR_OK) {
        fprintf(stderr, "read_ba failed: %s\n", pci_strerror(err)); return 1;
    }

    uint8_t ptr = 0;
    if (pci_device_cfg_rd8(bdf, 0x34, &ptr) == PCI_ERR_OK && ptr >= 0x40) {
        for (int n = 0; ptr >= 0x40 && n < 48; n++) {
            uint8_t cur = ptr & 0xfc;
            try_cap(bdf, cur);
            if (pci_device_cfg_rd8(bdf, cur + 1, &ptr) != PCI_ERR_OK) break;
        }
    } else {
        for (unsigned off = 0x40; off <= 0xfc; off += 4) try_cap(bdf, off);
    }
    if (!caps[CAP_COMMON].found || !caps[CAP_NOTIFY].found || !caps[CAP_DEVICE].found) {
        fprintf(stderr, "COMMON/NOTIFY/DEVICE capability missing\n"); return 1;
    }

    /* PCI command register: enable memory decoding + BUS MASTER. Without bus
     * mastering, the device's DMA reads of our rings fail and it goes NEEDS_RESET. */
    pci_cmd_t cmd = 0;
    pci_device_read_cmd(bdf, &cmd);
    if ((cmd & (PCI_CMD_MEM | PCI_CMD_MASTER)) != (PCI_CMD_MEM | PCI_CMD_MASTER)) {
        pci_cmd_t newcmd = 0;
        err = pci_device_write_cmd(h, cmd | PCI_CMD_MEM | PCI_CMD_MASTER, &newcmd);
        printf("PCI command 0x%04x -> 0x%04x (%s)\n", cmd, newcmd, pci_strerror(err));
        if (err != PCI_ERR_OK || !(newcmd & PCI_CMD_MASTER)) return 1;
    } else {
        printf("PCI command 0x%04x (memory + bus master already on)\n", cmd);
    }

    volatile uint8_t *cb = map_bar(ba, nba, caps[CAP_COMMON].bar);
    volatile uint8_t *nb = map_bar(ba, nba, caps[CAP_NOTIFY].bar);
    if (!cb || !nb) return 1;
    common = cb + caps[CAP_COMMON].off;
    volatile uint8_t *notify_base = nb + caps[CAP_NOTIFY].off;

    /* ---- 2. Reset: write 0 to device_status, then wait until it reads back 0
     *         (the device finishes resetting before it reports 0). ---- */
    W8(common, CC_STATUS, 0);
    for (int t = 0; status_get() != 0; t++) {
        if (t > 1000) { fprintf(stderr, "reset timeout\n"); return 1; }
        usleep(1000);
    }
    printf("reset ok (status=0x%02x)\n", status_get());

    /* ---- 3. ACKNOWLEDGE, then DRIVER ---- */
    status_add(S_ACKNOWLEDGE);
    status_add(S_DRIVER);

    /* ---- 4. Feature negotiation: accept ONLY VERSION_1 (bit 32) ---- */
    W32(common, CC_DFSELECT, 0); uint32_t f_lo = R32(common, CC_DF);
    W32(common, CC_DFSELECT, 1); uint32_t f_hi = R32(common, CC_DF);
    printf("device features 0x%08x%08x\n", f_hi, f_lo);
    if (!(f_hi & VIRTIO_F_VERSION_1_HI)) { fprintf(stderr, "no VERSION_1\n"); status_add(S_FAILED); return 1; }
    W32(common, CC_GFSELECT, 0); W32(common, CC_GF, 0);                       /* bits 0-31: none */
    W32(common, CC_GFSELECT, 1); W32(common, CC_GF, VIRTIO_F_VERSION_1_HI);   /* bit 32 only     */

    /* FEATURES_OK, then read it back: if the device cleared it, it rejected our set. */
    status_add(S_FEATURES_OK);
    if (!(status_get() & S_FEATURES_OK)) { fprintf(stderr, "device rejected features\n"); status_add(S_FAILED); return 1; }
    printf("features ok: driver accepted 0x%08x%08x (status=0x%02x)\n", VIRTIO_F_VERSION_1_HI, 0u, status_get());

    /* No config-change interrupts either. */
    W16(common, CC_MSIX_CONFIG, VIRTIO_MSI_NO_VECTOR);

    /* ---- 5. Virtqueues: 0 = data queue, 1 = control queue ---- */
    uint16_t nq = R16(common, CC_NUM_QUEUES);
    if (nq < 2) { fprintf(stderr, "expected >= 2 queues, got %u\n", nq); return 1; }
    struct vq dataq, ctrlq;
    if (vq_setup(&dataq, 0, notify_base, caps[CAP_NOTIFY].mult) < 0 ||
        vq_setup(&ctrlq, nq - 1, notify_base, caps[CAP_NOTIFY].mult) < 0) {
        return fail_reset();
    }

    /* ---- 6. DRIVER_OK: the device is live ---- */
    status_add(S_DRIVER_OK);
    printf("DRIVER_OK (status=0x%02x)\n", status_get());

    /* ---- 7. Create an AES-128-CBC encrypt session on the control queue ----
     * One DMA page holds all buffers:
     *   +0    op_ctrl_req (72 B)     device-readable
     *   +128  AES key     (16 B)     device-readable
     *   +256  session_input (16 B)   device-writable  */
    struct dma msg;
    if (dma_alloc(&msg, 4096) < 0) return fail_reset();
    struct vc_op_ctrl_req   *req = (struct vc_op_ctrl_req *)msg.va;
    uint8_t                 *key = (uint8_t *)msg.va + 128;
    struct vc_session_input *sin = (struct vc_session_input *)((uint8_t *)msg.va + 256);

    static const uint8_t k[16] = {   /* NIST SP 800-38A F.2.1 AES-128 key */
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
    memcpy(key, k, sizeof k);

    memset(req, 0, sizeof *req);
    req->header.opcode   = VC_CIPHER_CREATE_SESSION;
    req->header.algo     = VC_CIPHER_AES_CBC;
    req->header.queue_id = dataq.index;          /* data queue this session will be used on */
    req->u.create.algo    = VC_CIPHER_AES_CBC;
    req->u.create.keylen  = sizeof k;
    req->u.create.op      = VC_OP_ENCRYPT;
    req->u.create.op_type = VC_SYM_OP_CIPHER;
    sin->status = 0xFF;                           /* sentinel: proves the device wrote it */

    struct buf out[2] = { { msg.pa, sizeof *req }, { msg.pa + 128, sizeof k } };
    struct buf in[1]  = { { msg.pa + 256, sizeof *sin } };
    int got = vq_submit_and_wait(&ctrlq, out, 2, in, 1);
    if (got < 0) { return fail_reset(); }
    printf("create session: device wrote %d bytes, status=%u (%s)\n",
           got, sin->status, vc_status_name(sin->status));
    if (sin->status != 0) return fail_reset();
    uint64_t sid = sin->session_id;
    printf("AES-128-CBC encrypt session_id = %llu (0x%llx)\n",
           (unsigned long long)sid, (unsigned long long)sid);

    /* ---- 8. Destroy the session (second round-trip on the ctrl queue) ----
     *   OUT = op_ctrl_req, IN = 1-byte status (virtio_crypto_inhdr) */
    memset(req, 0, sizeof *req);
    req->header.opcode   = VC_CIPHER_DESTROY_SESSION;
    req->header.queue_id = dataq.index;
    req->u.destroy.session_id = sid;
    volatile uint8_t *dstat = (uint8_t *)msg.va + 256;
    *dstat = 0xFF;
    struct buf dout[1] = { { msg.pa, sizeof *req } };
    struct buf din[1]  = { { msg.pa + 256, 1 } };
    got = vq_submit_and_wait(&ctrlq, dout, 1, din, 1);
    if (got < 0) { return fail_reset(); }
    printf("destroy session: status=%u (%s)\n", *dstat, vc_status_name(*dstat));

    /* ---- 9. Reset before exit: the rings live in OUR process memory, which the
     *         OS frees when we exit. Reset makes the device forget those addresses
     *         so it can never DMA into memory that has been reused. ---- */
    W8(common, CC_STATUS, 0);
    while (status_get() != 0) usleep(1000);
    printf("device reset, done\n");

    pci_device_detach(h);
    return 0;
}
