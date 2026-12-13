/* vprobe.c - vHSM for QNX, step 1.
 * Find QEMU's virtio-crypto device (PCI 1af4:1054), list its BARs,
 * locate the virtio capabilities, and print the device's crypto config.
 * Read-only: the only write is to the feature_select register.
 */
#include <stdio.h>
#include <stdint.h>
#include <sys/mman.h>
#include <pci/pci.h>
#include <sys/neutrino.h>

#define VIRTIO_VENDOR  0x1af4
#define VIRTIO_CRYPTO  0x1054
#define PCI_CAP_VNDR   0x09          /* vendor-specific capability = virtio */

#define R8(b, o)     (*(volatile uint8_t  *)((b) + (o)))
#define R16(b, o)    (*(volatile uint16_t *)((b) + (o)))
#define R32(b, o)    (*(volatile uint32_t *)((b) + (o)))
#define W32(b, o, v) (*(volatile uint32_t *)((b) + (o)) = (v))

struct vcap { int found; uint8_t bar; uint32_t off, len, mult; };
static struct vcap caps[6];          /* indexed by cfg_type 1..5 */

static const char *cap_name(int t) {
    static const char *n[] = { "?", "COMMON", "NOTIFY", "ISR", "DEVICE", "PCI_CFG" };
    return (t >= 1 && t <= 5) ? n[t] : "?";
}

/* If config offset `off` holds a valid virtio capability, record it. */
static void try_cap(pci_bdf_t bdf, unsigned off) {
    uint8_t vndr = 0, len = 0, type = 0, bar = 0;
    if (pci_device_cfg_rd8(bdf, off, &vndr) != PCI_ERR_OK || vndr != PCI_CAP_VNDR) return;
    pci_device_cfg_rd8(bdf, off + 2, &len);
    pci_device_cfg_rd8(bdf, off + 3, &type);
    pci_device_cfg_rd8(bdf, off + 4, &bar);
    if (type < 1 || type > 5 || bar > 5 || len < 16) return;   /* reject false matches */
    struct vcap *c = &caps[type];
    if (c->found) return;                                       /* use the first of each type */
    c->found = 1;
    c->bar = bar;
    pci_device_cfg_rd32(bdf, off + 8,  &c->off);
    pci_device_cfg_rd32(bdf, off + 12, &c->len);
    if (type == 2) pci_device_cfg_rd32(bdf, off + 16, &c->mult);
    printf("  cap @0x%02x %-7s bar=%u offset=0x%x len=0x%x", off, cap_name(type), bar, c->off, c->len);
    if (type == 2) printf(" notify_off_multiplier=%u", c->mult);
    printf("\n");
}

/* Map the whole BAR that a capability points into. */
static volatile uint8_t *map_bar(pci_ba_t *ba, int nba, uint8_t bar) {
    for (int i = 0; i < nba; i++) {
        if (ba[i].bar_num != bar) continue;
        void *p = mmap_device_memory(NULL, ba[i].size,
                                     PROT_READ | PROT_WRITE | PROT_NOCACHE, 0, ba[i].addr);
        if (p == MAP_FAILED) { perror("mmap_device_memory"); return NULL; }
        return (volatile uint8_t *)p;
    }
    fprintf(stderr, "BAR%u not found\n", bar);
    return NULL;
}

int main(void) {
    pci_err_t err; setvbuf(stdout, NULL, _IONBF, 0); fprintf(stderr, "[start]\n");
    if (ThreadCtl(_NTO_TCTL_IO, 0) == -1) { perror("ThreadCtl(_NTO_TCTL_IO)"); return 1; }

    /* 1. Find the device */
    pci_bdf_t bdf = pci_device_find(0, VIRTIO_VENDOR, VIRTIO_CRYPTO, PCI_CCODE_ANY);
    if (bdf == PCI_BDF_NONE) { fprintf(stderr, "virtio-crypto 1af4:1054 not found\n"); return 1; }
    printf("found virtio-crypto, bdf=0x%x\n", (unsigned)bdf);

    fprintf(stderr, "[before step 2]\n");
    /* 2. Attach as exclusive owner (needed to read BARs) */
    pci_devhdl_t h = pci_device_attach(bdf, pci_attachFlags_EXCLUSIVE_OWNER, &err);
    if (h == NULL) { fprintf(stderr, "attach failed: %s\n", pci_strerror(err)); return 1; }

    fprintf(stderr, "[before step 3]\n");
    /* 3. List BARs (memory regions) */
    pci_ba_t ba[7];
    int_t nba = 7;
    err = pci_device_read_ba(h, &nba, ba, pci_reqType_e_UNSPECIFIED);
    if (err != PCI_ERR_OK) { fprintf(stderr, "read_ba failed: %s\n", pci_strerror(err)); return 1; }
    for (int i = 0; i < nba; i++)
        printf("  BAR%d addr=0x%llx size=0x%llx %s\n", ba[i].bar_num,
               (unsigned long long)ba[i].addr, (unsigned long long)ba[i].size,
               ba[i].type == pci_asType_e_MEM ? "MEM" : "IO");

    fprintf(stderr, "[before step 4]\n");
    /* 4. Find virtio capabilities: follow the list from 0x34 if QNX lets us
     *    read it, otherwise scan 0x40-0xFC (QNX limits cfg reads to >= 0x40). */
    uint8_t ptr = 0;
    if (pci_device_cfg_rd8(bdf, 0x34, &ptr) == PCI_ERR_OK && ptr >= 0x40) {
        printf("walking capability list from 0x%02x\n", ptr);
        for (int n = 0; ptr >= 0x40 && n < 48; n++) {
            uint8_t cur = ptr & 0xfc;
            try_cap(bdf, cur);
            if (pci_device_cfg_rd8(bdf, cur + 1, &ptr) != PCI_ERR_OK) break;
        }
    } else {
        printf("0x34 not readable, scanning 0x40-0xfc\n");
        for (unsigned off = 0x40; off <= 0xfc; off += 4) try_cap(bdf, off);
    }
    if (!caps[1].found || !caps[4].found) { fprintf(stderr, "COMMON or DEVICE cap missing\n"); return 1; }

    fprintf(stderr, "[before step 5]\n");
    /* 5. Common config: queue count, features, status */
    volatile uint8_t *cbar = map_bar(ba, nba, caps[1].bar);
    if (!cbar) return 1;
    volatile uint8_t *common = cbar + caps[1].off;
    W32(common, 0, 0); uint32_t f_lo = R32(common, 4);
    W32(common, 0, 1); uint32_t f_hi = R32(common, 4);
    printf("common: num_queues=%u device_status=0x%02x features=0x%08x%08x (VERSION_1=%s)\n",
           R16(common, 18), R8(common, 20), f_hi, f_lo, (f_hi & 1) ? "yes" : "NO");

    fprintf(stderr, "[before step 6]\n");
    /* 6. Device config: what the crypto device says it supports */
    volatile uint8_t *dbar = map_bar(ba, nba, caps[4].bar);
    if (!dbar) return 1;
    volatile uint8_t *dev = dbar + caps[4].off;
    uint32_t cipher = R32(dev, 12);
    printf("crypto: status=%u dataqueues=%u services=0x%x cipher_l=0x%x hash=0x%x mac_l=0x%x\n",
           R32(dev, 0), R32(dev, 4), R32(dev, 8), cipher, R32(dev, 20), R32(dev, 24));
    printf("        advertised: AES-ECB=%d AES-CBC=%d AES-CTR=%d AES-XTS=%d\n",
           !!(cipher & (1u << 2)), !!(cipher & (1u << 3)), !!(cipher & (1u << 4)), !!(cipher & (1u << 13)));
    printf("        max_cipher_key_len=%u max_auth_key_len=%u max_size=%llu\n",
           R32(dev, 36), R32(dev, 40),
           (unsigned long long)R32(dev, 48) | ((unsigned long long)R32(dev, 52) << 32));

    fprintf(stderr, "[done]\n");
    pci_device_detach(h);
    return 0;
}
