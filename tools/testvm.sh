#!/bin/bash
# testvm.sh QEMU_BINARY  - vHSM for QNX: boot a THROWAWAY copy of the mkqnximage QNX image under any
# QEMU build (e.g. one you compiled yourself), next to the normal VM, to run the suites on it.
#   -snapshot: every guest write goes to a temporary overlay, the image file is never modified;
#   file.locking=off: lets it open the image while the normal VM is running (read-only use only).
#   user-mode network: ssh -p 2222 qnxuser@127.0.0.1 ; no display; serial console in $LOG.
# Stop it with: kill $(cat $PIDFILE)
#
# Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
Q=${1:?usage: testvm.sh QEMU_BINARY}; IMG=${IMG:-~/qnx800/images/qemu/qemu/output}
LOG=${LOG:-${TMPDIR:-/tmp}/testvm-serial.log}; PIDFILE=${PIDFILE:-${TMPDIR:-/tmp}/testvm.pid}
exec "$Q" -snapshot -smp 4 -enable-kvm -cpu host -m 2G \
  -drive file=$IMG/disk-qemu,format=raw,if=ide,id=drv0,file.locking=off -kernel $IMG/ifs.bin \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=net0,mac=52:54:00:aa:bb:01 \
  -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
  -object cryptodev-backend-builtin,id=cd0 -device virtio-crypto-pci,cryptodev=cd0 \
  -display none -vga none -serial file:$LOG -monitor none -pidfile $PIDFILE
