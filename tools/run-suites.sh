#!/bin/sh
# run-suites.sh MODE  - vHSM for QNX: every on-target suite, one summary line each.
#   MODE = irq (MSI-X + interrupt thread, default) | poll (polling fallback)
# Runs ON THE QNX TARGET from /tmp, with the binaries from `make all devcrypto-virtio-faulty.so`
# and secoc/secoc-demo.sh, tools/vhsm-ctl.sh copied there. Needs passwordless sudo (the device
# suites run as root). Checks every result: prints FAIL lines and exits 1 if anything failed.
#
# Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
M=${1:-irq}; ENVP=""; PO=""
[ "$M" = poll ] && { ENVP="VCRYPTO_POLL=1"; PO="-o poll"; }
RC=0
fail() { echo "FAIL: $*"; RC=1; }
has() { case "$1" in *"$2"*) return 0 ;; esac; return 1; }
# "N ops, W wrong, E errors" totals of the threadsfd logs, and a check that it ran and was clean
procs() { cat "$@" 2>/dev/null | grep 'threads (' | awk '{o+=$8; w+=$10; e+=$12} END {print o+0 " ops, " w+0 " wrong, " e+0 " errors"}'; }
clean_procs() { has "$1" " 0 wrong, 0 errors" && ! has "$1" "^0 ops" && [ "${1%% *}" -gt 0 ]; }
shared_ok() { has "$1" ", 0 wrong" && ! has "$1" ": 0 ops"; }

sh /tmp/vhsm-ctl.sh stop >/dev/null
echo "######## mode: $M"
r=$(sudo env $ENVP /tmp/vcrypto-test 2>&1 | grep '^==')
echo "vcrypto-test:   $r"; has "$r" ", 0 failed" || fail vcrypto-test
out=$(sudo env $ENVP /tmp/vcrypto-stress 501 2000 2>&1)
r=$(echo "$out" | grep '== '); echo "vcrypto-stress: $r"; echo "$out" | grep FAIL
has "$r" ", 0 failed" || fail vcrypto-stress
r=$(sudo env $ENVP /tmp/vcrypto-model 30000 51 2>/dev/null | tail -1)
echo "vcrypto-model:  $r"; has "$r" ": 0 failures" || fail vcrypto-model

sh /tmp/vhsm-ctl.sh start $PO /tmp/devcrypto-virtio.so || fail "devcrypto did not start"
r=$(/tmp/vcrypto-devtest | grep '^=='); echo "vcrypto-devtest: $r"; has "$r" ", 0 failed" || fail vcrypto-devtest
echo "plugin mode:    $(sudo slog2info | grep 'device opened, completions by' | tail -1 | sed 's/^.*completions by //')"
r=$(/tmp/devcrypto-stress churn 2000); echo "churn:          $r"; has "$r" "cycles OK" || fail churn
a=$(/tmp/devcrypto-stress shared 5); b=$(/tmp/devcrypto-stress sharedmac 5); c=$(/tmp/devcrypto-stress sharedhmac 5)
echo "shared:         $a / $b / $c"
for x in "$a" "$b" "$c"; do shared_ok "$x" || fail "shared session: $x"; done
rm -f /tmp/p*.log
i=0; while [ $i -lt 16 ]; do /tmp/devcrypto-stress threadsfd 1 20 > /tmp/p$i.log 2>&1 & i=$((i+1)); done; wait
r=$(procs /tmp/p*.log); echo "16 processes:   $r"; clean_procs "$r" || fail "16 processes"
r=$(/tmp/secoc-demo.sh 2000 2>&1 | grep -e 'ecu-rx: PASS' -e 'ecu-rx: FAIL')
echo "SecOC 10ms:     $r"; has "$r" "ecu-rx: PASS" || fail "SecOC 10 ms"
r=$(SECOC_PERIOD_MS=1 /tmp/secoc-demo.sh 20000 2>&1 | grep -e 'genuine' -e 'ecu-rx: PASS' -e 'ecu-rx: FAIL' | tr '\n' ' ')
echo "SecOC 1ms:      $r"; has "$r" "ecu-rx: PASS" || fail "SecOC 1 ms"
echo "ecu-tx 1ms:     $(tail -2 /tmp/ecu-tx.log | tr '\n' ' ')"
sh /tmp/vhsm-ctl.sh stop >/dev/null

# Fault injection: the test build breaks the real device every 50th request.
# Its stderr goes to a fresh file we own, so the reset count is from this run only.
FO="-o faultevery=50"; [ "$M" = poll ] && FO="-o faultevery=50,poll"
: > /tmp/vhsm-faulty.err
VHSM_ERR=/tmp/vhsm-faulty.err sh /tmp/vhsm-ctl.sh start $FO /tmp/devcrypto-virtio-faulty.so || fail "faulty devcrypto did not start"
a=$(/tmp/devcrypto-stress shared 5); b=$(/tmp/devcrypto-stress sharedmac 5)
echo "FAULTS shared:  $a / $b"
for x in "$a" "$b"; do shared_ok "$x" || fail "FAULTS shared session: $x"; done
rm -f /tmp/p*.log
i=0; while [ $i -lt 8 ]; do /tmp/devcrypto-stress threadsfd 1 20 > /tmp/p$i.log 2>&1 & i=$((i+1)); done; wait
r=$(procs /tmp/p[0-7].log); echo "FAULTS 8 procs: $r"; clean_procs "$r" || fail "FAULTS 8 processes"
n=$(grep -c NEEDS_RESET /tmp/vhsm-faulty.err)
echo "FAULTS resets:  $n device resets forced"; [ "$n" -gt 0 ] || fail "no device resets were forced"
sh /tmp/vhsm-ctl.sh stop >/dev/null
r=$(sudo /tmp/vcrypto-test 2>&1 | grep -e reclaimed -e '^==' | tr '\n' ' ')
echo "device clean:   $r"; has "$r" ", 0 failed" || fail "device clean"

[ $RC -eq 0 ] && echo "== run-suites $M: PASS ==" || echo "== run-suites $M: FAIL =="
exit $RC
