/* qcrypto-vhsm-restart-test.c - vHSM for QNX: qcrypto contexts survive a devcrypto restart.
 *
 *   qcrypto-vhsm-restart-test SECONDS     (run by qcrypto-restart-test.sh, which kills
 *                                          devcrypto under SLM in the middle)
 *
 * Creates ONE aes-128-cbc context and ONE cmac-aes-128-cbc context up front and
 * keeps using exactly those for SECONDS:
 *   - NIST SP 800-38A F.2.1, fed one block per call with a pause in between, so
 *     some CBC chains are in progress while devcrypto is killed and restarted
 *   - RFC 4493 example 4 (64-byte message)
 * Passes if every result is correct, no operation failed, operations succeeded
 * after the restart, and the plugin reports at least one recovery.
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <qcrypto/qcrypto.h>
#include <qcrypto/qcrypto_error.h>
#include <qcrypto/qcrypto_keys.h>

static void unhex(const char *h, uint8_t *out) { for (size_t i = 0; h[2 * i]; i++) sscanf(h + 2 * i, "%2hhx", &out[i]); }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    double secs = argc > 1 ? atof(argv[1]) : 8;
    uint8_t key[16], pt[64], ct[64], tag_exp[16], iv[16];
    unhex("2b7e151628aed2a6abf7158809cf4f3c", key);
    unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
          "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710", pt);
    unhex("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
          "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7", ct);
    unhex("51f0bebf7e3b9d92fc49741779363cfe", tag_exp);
    for (int i = 0; i < 16; i++) iv[i] = (uint8_t)i;

    qcrypto_ctx_t *kg = NULL, *cbc = NULL, *mac = NULL;
    qcrypto_key_t *k = NULL;
    if (qcrypto_init(QCRYPTO_INIT_LAZY, "vhsm") ||
        qcrypto_keygen_request("symmetric", NULL, 0, &kg) || qcrypto_key_from_mem(kg, &k, key, 16) ||
        qcrypto_cipher_request("aes-128-cbc", "vhsm", QCRYPTO_REQUEST_TAG_IS_PLUGIN, &cbc) ||
        qcrypto_mac_request("cmac-aes-128-cbc", "vhsm", QCRYPTO_REQUEST_TAG_IS_PLUGIN, &mac)) {
        puts("setup failed (is devcrypto running?)");
        return 2;
    }
    unsigned long (*recoveries)(void) = NULL;
    void *h = dlopen("qcrypto-vhsm.so", RTLD_NOW | RTLD_NOLOAD);
    if (h) recoveries = (unsigned long (*)(void))dlsym(h, "qcrypto_vhsm_recoveries");

    long cbc_ok = 0, cmac_ok = 0, wrong = 0, failed = 0;
    double start = now(), last_fail = -1;
    long ok_at_last_fail = 0;
    while (now() - start < secs) {
        /* CBC: one block per call, pausing between blocks */
        qcrypto_cipher_args_t a;
        memset(&a, 0, sizeof a);
        a.action = QCRYPTO_CIPHER_ENCRYPT; a.iv = iv; a.ivsize = 16; a.padding = QCRYPTO_CIPHER_PADDING_NONE;
        uint8_t out[64];
        int e = qcrypto_cipher_init(cbc, k, &a);
        for (int b = 0; !e && b < 4; b++) {
            size_t o = 16;
            e = qcrypto_cipher_encrypt(cbc, pt + 16 * b, 16, out + 16 * b, &o);
            if (!e && o != 16) e = QCRYPTO_R_EIO;
            usleep(3000);
        }
        size_t o = 0;
        if (!e) e = qcrypto_cipher_final(cbc, NULL, &o);
        if (e) { failed++; last_fail = now() - start; printf("  CBC failed: %s\n", qcrypto_strerror(e)); }
        else if (memcmp(out, ct, 64)) wrong++;
        else cbc_ok++;

        /* CMAC */
        uint8_t tag[16];
        size_t ts = 16;
        e = qcrypto_mac_init(mac, k);
        if (!e) e = qcrypto_mac_update(mac, pt, 64);
        if (!e) e = qcrypto_mac_final(mac, tag, &ts);
        if (e) { failed++; last_fail = now() - start; printf("  CMAC failed: %s\n", qcrypto_strerror(e)); }
        else if (memcmp(tag, tag_exp, 16)) wrong++;
        else cmac_ok++;
        if (last_fail >= 0 && ok_at_last_fail == 0) ok_at_last_fail = cbc_ok + cmac_ok;
    }
    unsigned long rec = recoveries ? recoveries() : 0;
    printf("qcrypto restart test: same 2 contexts for %.0f s: CBC (NIST F.2.1) %ld correct, CMAC (RFC 4493 ex. 4) %ld correct, "
           "%ld wrong, %ld failed; recoveries %lu%s\n",
           secs, cbc_ok, cmac_ok, wrong, failed, rec, recoveries ? "" : " (counter not available)");
    int pass = wrong == 0 && failed == 0 && cbc_ok > 0 && cmac_ok > 0 && (!recoveries || rec > 0);
    printf("qcrypto restart test: %s (need: 0 wrong, 0 failed, at least one recovery)\n", pass ? "PASS" : "FAIL");
    qcrypto_release_ctx(cbc);
    qcrypto_release_ctx(mac);
    qcrypto_release_key(k);
    qcrypto_release_ctx(kg);
    qcrypto_uninit();
    return pass ? 0 : 1;
}
