# vHSM for QNX. Run from bash with the SDP env sourced:
#   bash -c 'source ~/qnx800/qnxsdp-env.sh && make'
CC     = qcc -Vgcc_ntox86_64
CFLAGS = -Wall -Wextra -O2 -g
LDLIBS = -lpci
# Target to copy to / run on. Override for another VM, e.g. the throwaway one from tools/testvm.sh:
#   make run-suites VM=qnxuser@127.0.0.1 SSHFLAGS="-p 2222" SCPFLAGS="-P 2222"
VM       ?= qnxuser@192.168.122.146
SSHFLAGS ?=
SCPFLAGS ?=

PROGS = vprobe vcrypto-init vcrypto-test vcrypto-stress vcrypto-devtest devcrypto-virtio.so \
        vbus ecu-tx ecu-rx attacker dashboard vcrypto-model devcrypto-stress qcrypto-vhsm.so qcrypto-vhsm-test qcrypto-vhsm-restart-test

all: $(PROGS)

vprobe: vprobe.c
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

vcrypto-init: vcrypto-init.c
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

vcrypto-test: vcrypto-test.c vcrypto.c cmac.c vcrypto.h cmac.h
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# Deep tests: differential fuzzing vs OpenSSL (test-only), edge cases, recovery,
# leaks, threads. -DVC_TESTING enables the malformed-request hook in vcrypto.c.
vcrypto-stress: vcrypto-stress.c vcrypto.c cmac.c vcrypto.h cmac.h
	$(CC) $(CFLAGS) -DVC_TESTING -o $@ $(filter %.c,$^) $(LDLIBS) -lcrypto

# Model-based test of libvcrypto on the real device (root): every return code
# vs the library contract, every output vs OpenSSL, device breaks and reopens.
vcrypto-model: tests/vcrypto-model.c vcrypto.c vcrypto.h
	$(CC) $(CFLAGS) -DVC_TESTING -I. -o $@ $(filter %.c,$^) $(LDLIBS) -lcrypto

# devcrypto plugin: libvcrypto + CMAC inside a shared object devcrypto dlopen()s.
#   on the VM:  sh /tmp/vhsm-ctl.sh start /tmp/devcrypto-virtio.so   (make stop stops it)
devcrypto-virtio.so: devcrypto-virtio.c vcrypto.c cmac.c sha256.c vcrypto.h cmac.h sha256.h
	$(CC) $(CFLAGS) -shared -fPIC -o $@ $(filter %.c,$^) $(LDLIBS)

# Test build: -o faultevery=N breaks the real device every Nth cipher call
devcrypto-virtio-faulty.so: devcrypto-virtio.c vcrypto.c cmac.c sha256.c vcrypto.h cmac.h sha256.h
	$(CC) $(CFLAGS) -DVC_TESTING -shared -fPIC -o $@ $(filter %.c,$^) $(LDLIBS)

# /dev/crypto under load: threads, shared sessions, capacity, killed clients
devcrypto-stress: tests/devcrypto-stress.c
	$(CC) $(CFLAGS) -o $@ $^ -ldevcr-ioctl -lcrypto

# Client test through /dev/crypto only (cryptodev ioctls need libdevcr-ioctl)
vcrypto-devtest: vcrypto-devtest.c
	$(CC) $(CFLAGS) -o $@ $^ -ldevcr-ioctl -lcrypto

# SecOC demo (secoc/): libsecoc + simulated CAN bus over QNX message passing.
# The ECUs use /dev/crypto (-ldevcr-ioctl); the attacker has no key and no crypto.
SECOC_H = secoc/secoc.h secoc/vbus.h secoc/demo-key.h
vbus: secoc/vbus.c secoc/vbus.h
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^)
ecu-tx: secoc/ecu-tx.c secoc/secoc.c $(SECOC_H)
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) -ldevcr-ioctl
ecu-rx: secoc/ecu-rx.c secoc/secoc.c $(SECOC_H)
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) -ldevcr-ioctl
# Stop what our targets started on the VM: ONLY the pids recorded in /tmp/vhsm.pids
# (devcrypto, our SLM instance), and wait until they have exited. Every run-* target
# does this first, so the targets work in any order.
# Copy files into /tmp on the VM by copy-then-rename: a binary or plugin that is in
# use (or was until a moment ago) cannot be overwritten in place on QNX, but it can
# be replaced; the old process keeps its copy.
VHSM_COPY = ssh $(SSHFLAGS) $(VM) 'mkdir -p /tmp/vhsm-new' && scp -q $(SCPFLAGS) $(1) $(VM):/tmp/vhsm-new/ && \
	ssh $(SSHFLAGS) $(VM) 'for f in /tmp/vhsm-new/*; do mv -f "$$f" /tmp/; done'
VHSM_STOP = $(call VHSM_COPY,tools/vhsm-ctl.sh) && ssh $(SSHFLAGS) $(VM) 'sh /tmp/vhsm-ctl.sh stop'
stop:
	$(VHSM_STOP)

# qcrypto bridge: a qcrypto plugin that forwards AES-ECB/CBC and AES-CMAC to /dev/crypto,
# so applications using QNX's qcrypto API reach the device. Loaded per application with
# qcrypto_init(..., "vhsm"); the test runs it from /tmp via LD_LIBRARY_PATH (no system changes).
qcrypto-vhsm.so: qcrypto/qcrypto-vhsm.c
	$(CC) $(CFLAGS) -shared -fPIC -o $@ $< -Wl,--whole-archive -lqcrypto_pluginS -Wl,--no-whole-archive \
	    -lqcrypto -ldevcr-ioctl
qcrypto-vhsm-test: qcrypto/qcrypto-vhsm-test.c
	$(CC) $(CFLAGS) -o $@ $< -lqcrypto
# DEVCRYPTO=0: do not start/stop devcrypto, use whatever is running (e.g. a negative test without it)
DEVCRYPTO ?= 1
run-qcrypto-test: devcrypto-virtio.so qcrypto-vhsm.so qcrypto-vhsm-test
ifeq ($(DEVCRYPTO),1)
	$(VHSM_STOP)
	$(call VHSM_COPY,$^)
	ssh $(SSHFLAGS) $(VM) 'sh /tmp/vhsm-ctl.sh start /tmp/devcrypto-virtio.so || exit 1; \
	    cd /tmp && LD_LIBRARY_PATH=/tmp ./qcrypto-vhsm-test; rc=$$?; sh /tmp/vhsm-ctl.sh stop >/dev/null; exit $$rc'
else
	$(call VHSM_COPY,qcrypto-vhsm.so qcrypto-vhsm-test)
	ssh $(SSHFLAGS) $(VM) 'cd /tmp && LD_LIBRARY_PATH=/tmp ./qcrypto-vhsm-test'
endif

# qcrypto contexts survive a devcrypto restart: kill -9 under SLM while the same contexts are in use
qcrypto-vhsm-restart-test: qcrypto/qcrypto-vhsm-restart-test.c
	$(CC) $(CFLAGS) -o $@ $< -lqcrypto
run-qcrypto-restart-test: devcrypto-virtio.so qcrypto-vhsm.so qcrypto-vhsm-restart-test
	$(VHSM_STOP)
	$(call VHSM_COPY,$^ secoc/vhsm-slm.xml qcrypto/qcrypto-restart-test.sh)
	ssh $(SSHFLAGS) $(VM) 'sh /tmp/qcrypto-restart-test.sh 8 3'

# Live terminal dashboard for the SecOC demos (read-only viewer)
dashboard: secoc/dashboard.c secoc/vbus.h
	$(CC) $(CFLAGS) -Isecoc -o $@ secoc/dashboard.c
attacker: secoc/attacker.c secoc/vbus.h
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^)

# Copy the demo to the VM and run it:  make run-secoc  (N=10000 frames)
N ?= 10000
run-secoc: devcrypto-virtio.so vbus ecu-tx ecu-rx attacker dashboard
	$(VHSM_STOP)
	$(call VHSM_COPY,$^ secoc/secoc-demo.sh)
	ssh -t $(SSHFLAGS) $(VM) 'sh /tmp/secoc-demo.sh $(N)'

# Host tests (Linux gcc, ASan + UBSan, OpenSSL as the reference): libsecoc logic,
# incremental CMAC, and the devcrypto plugin with fault injection. The QNX
# plugin header is only linked into build/, never copied into the repo.
#   bash -c 'source ~/qnx800/qnxsdp-env.sh && make host-test'
HOSTCC    = gcc
HOSTFLAGS = -std=gnu11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra
host-test:
	mkdir -p build/qnxinc/crypto
	for h in devcrypto_plugin.h devcrypto.h cryptodev.h; do \
	    ln -sf $(QNX_TARGET)/usr/include/crypto/$$h build/qnxinc/crypto/$$h; done
	$(HOSTCC) $(HOSTFLAGS) -Isecoc -o build/test-secoc-host secoc/test-secoc-host.c secoc/secoc.c -lcrypto
	$(HOSTCC) $(HOSTFLAGS) -I. -o build/cmac-fuzz tests/host/cmac-fuzz.c tests/host/mock-vcrypto.c cmac.c -lcrypto
	$(HOSTCC) $(HOSTFLAGS) -DEOK=0 -Ibuild/qnxinc -I. -o build/plugin-harness \
	    tests/host/plugin-harness.c devcrypto-virtio.c cmac.c sha256.c -lcrypto
	$(HOSTCC) $(HOSTFLAGS) -Wno-deprecated-declarations -I. -o build/sha256-test tests/host/sha256-test.c sha256.c -lcrypto
	./build/sha256-test
	./build/test-secoc-host
	./build/cmac-fuzz
	./build/plugin-harness 200000 1 0
	./build/plugin-harness 200000 2 20
	./build/plugin-harness 200000 3 3
	./build/plugin-harness 200000 4 20 999999999999 12 claim-at-init

# devcrypto under SLM: kill it mid-run, SLM restarts it, the ECUs reconnect
run-slm-demo: devcrypto-virtio.so vbus ecu-tx ecu-rx attacker dashboard
	$(VHSM_STOP)
	$(call VHSM_COPY,$^ secoc/vhsm-slm.xml secoc/slm-restart-demo.sh)
	ssh -t $(SSHFLAGS) $(VM) 'sh /tmp/slm-restart-demo.sh 3000 10'

# Copy to the VM and run with sudo, e.g.  make run-vcrypto-test
run-%: %
	$(VHSM_STOP)
	$(call VHSM_COPY,$<)
	ssh $(SSHFLAGS) $(VM) 'sudo /tmp/$<'

# Every on-target suite (MODE=irq or MODE=poll); prints one summary line per suite
SUITE_BINS = vcrypto-test vcrypto-stress vcrypto-model vcrypto-devtest devcrypto-stress devcrypto-virtio.so \
             devcrypto-virtio-faulty.so vbus ecu-tx ecu-rx attacker
run-suites: $(SUITE_BINS)
	$(VHSM_STOP)
	$(call VHSM_COPY,$^ secoc/secoc-demo.sh tools/run-suites.sh)
	ssh $(SSHFLAGS) $(VM) 'sh /tmp/run-suites.sh $(or $(MODE),irq)'

# Mixed load on one devcrypto (8 clients, shared sessions, qcrypto loop, SecOC at the 10 ms demo
# interval; tools/stress-mixed.sh explains why not 1 ms), then kill -9 of devcrypto under SLM
# while SecOC and a qcrypto application both run
STRESS_BINS = devcrypto-stress devcrypto-virtio.so qcrypto-vhsm.so qcrypto-vhsm-test qcrypto-vhsm-restart-test \
              vbus ecu-tx ecu-rx attacker
run-stress: $(STRESS_BINS)
	$(VHSM_STOP)
	$(call VHSM_COPY,$^ secoc/secoc-demo.sh secoc/vhsm-slm.xml tools/stress-mixed.sh)
	ssh $(SSHFLAGS) $(VM) 'sh /tmp/stress-mixed.sh $(or $(SECS),60)'

# Compare the test vectors in vcrypto-test.c with the official NIST/RFC documents
check-vectors:
	python3 tools/check-vectors.py

clean:
	rm -f $(PROGS) *.o devcrypto-virtio-faulty.so
	rm -rf build

.PHONY: stop all clean check-vectors run-secoc run-slm-demo host-test run-suites run-qcrypto-test run-qcrypto-restart-test run-stress
