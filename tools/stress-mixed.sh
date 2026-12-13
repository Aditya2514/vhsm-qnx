#!/bin/sh
# stress-mixed.sh - vHSM for QNX: mixed load on one devcrypto, then a restart under load.
#   sh /tmp/stress-mixed.sh [seconds]       (on the target, files in /tmp; make run-stress)
#
# Part 1, everything at once against one devcrypto for SECONDS:
#   8 devcrypto-stress processes (random AES/CMAC/SHA/HMAC vs OpenSSL), shared CBC and
#   shared CMAC sessions, the qcrypto bridge test in a loop, and SecOC at the demo's
#   10 ms configured send interval. Every part must report 0 wrong / 0 errors / PASS.
#   (SecOC at 1 ms is tested on its own in run-suites; under this much extra load the
#   simulated bus overflows and drops frames, so 1 ms is not used here.)
# Part 2, devcrypto under our own SLM instance is killed with kill -9 while a SecOC run
#   (libsecoc reconnects) and the qcrypto restart test (the qcrypto plugin reconnects)
#   are both in progress. Both must PASS.
# Stops only what it started (vhsm-ctl.sh, pidfile). Exit 0 = everything passed.
#
# Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
S=${1:-60}
D=/tmp
RC=0
fail() { echo "FAIL: $*"; RC=1; }
cd $D || exit 1
sh $D/vhsm-ctl.sh stop >/dev/null

echo "== part 1: mixed load for $S s"
sh $D/vhsm-ctl.sh start $D/devcrypto-virtio.so || { echo "FAIL: devcrypto did not start"; exit 1; }
rm -f $D/mx-*.log
i=0; while [ $i -lt 8 ]; do $D/devcrypto-stress threadsfd 1 $S > $D/mx-p$i.log 2>&1 & i=$((i + 1)); done
$D/devcrypto-stress shared $S > $D/mx-shared.log 2>&1 &
$D/devcrypto-stress sharedmac $S > $D/mx-sharedmac.log 2>&1 &
( end=$(( $(date +%s) + S )); n=0; bad=0
  while [ $(date +%s) -lt $end ]; do
      LD_LIBRARY_PATH=$D $D/qcrypto-vhsm-test > $D/mx-q.out 2>&1 || bad=$((bad + 1)); n=$((n + 1))
  done; echo "qcrypto test runs $n, failed $bad" > $D/mx-qcrypto.log ) &
SECOC_DASH=0 SECOC_PERIOD_MS=10 sh $D/secoc-demo.sh $((S * 90)) > $D/mx-secoc.log 2>&1 &
wait
r=$(cat $D/mx-p*.log | grep 'threads (' | awk '{o+=$8; w+=$10; e+=$12} END {print o+0 " ops, " w+0 " wrong, " e+0 " errors"}')
echo "8 processes:    $r"; case "$r" in "0 ops"*) fail "8 processes did not run" ;; *" 0 wrong, 0 errors") ;; *) fail "8 processes" ;; esac
for f in shared sharedmac; do
    r=$(cat $D/mx-$f.log); echo "$f:$(printf '%*s' $((14 - ${#f})) '')$r"
    case "$r" in *", 0 wrong"*) ;; *) fail "$f" ;; esac
done
r=$(cat $D/mx-qcrypto.log); echo "qcrypto:        $r"; case "$r" in *"failed 0") ;; *) fail qcrypto ;; esac
r=$(grep -e 'ecu-rx: attacks' -e 'ecu-rx: PASS' -e 'ecu-rx: FAIL' $D/mx-secoc.log | tr '\n' ' ')
echo "SecOC 10 ms:    $r"; case "$r" in *"ecu-rx: PASS"*) ;; *) fail "SecOC 10 ms" ;; esac
sh $D/vhsm-ctl.sh stop >/dev/null

echo "== part 2: kill -9 devcrypto under SLM while SecOC and a qcrypto application both run"
sudo slm -n /dev/slm-vhsm -R 10/min $D/vhsm-slm.xml </dev/null >$D/slm.log 2>&1 &
i=0; while [ ! -e /dev/crypto ] && [ $i -lt 50 ]; do sleep 1; i=$((i + 1)); done
[ -e /dev/crypto ] || { echo "FAIL: SLM did not start devcrypto"; exit 1; }
dc() { sudo pidin -F "%a %N" | awk '{ n = $2; sub(".*/", "", n); if (n == "devcrypto") print $1 }'; }
sh $D/vhsm-ctl.sh record slm "$(sudo pidin arg | awk '/slm -n \/dev\/slm-vhsm/ && !/sudo|awk|pidin/ {print $1}')"
OLD=$(dc); sh $D/vhsm-ctl.sh record devcrypto "$OLD"
$D/vbus > $D/mx2-vbus.log 2>&1 & VB=$!
sleep 1
$D/attacker > $D/mx2-attacker.log 2>&1 & AT=$!
$D/ecu-tx -n 3000 -w 2 > $D/mx2-tx.log 2>&1 & TX=$!
$D/ecu-rx -m 2700 > $D/mx2-rx.log 2>&1 & RX=$!
LD_LIBRARY_PATH=$D $D/qcrypto-vhsm-restart-test 12 > $D/mx2-q.log 2>&1 & Q=$!
sleep 4
echo "kill -9 devcrypto (pid $OLD)"
sudo kill -9 "$OLD"
i=0; NEW=
while [ $i -lt 30 ]; do NEW=$(dc); [ -n "$NEW" ] && [ "$NEW" != "$OLD" ] && [ -e /dev/crypto ] && break; sleep 1; i=$((i + 1)); done
[ -n "$NEW" ] && sh $D/vhsm-ctl.sh record devcrypto "$NEW"
echo "SLM restarted devcrypto: new pid $NEW"
wait $RX; wait $TX; wait $AT; wait $Q; QRC=$?
kill $VB 2>/dev/null
r=$(grep -e 'ecu-rx: attacks' -e 'ecu-rx: PASS' -e 'ecu-rx: FAIL' $D/mx2-rx.log | tr '\n' ' ')
echo "SecOC:          $r"; case "$r" in *"ecu-rx: PASS"*) ;; *) fail "SecOC across the restart" ;; esac
r=$(grep 'restart test: ' $D/mx2-q.log | tail -1)
echo "qcrypto:        $r"; [ $QRC -eq 0 ] || fail "qcrypto across the restart"
sh $D/vhsm-ctl.sh stop >/dev/null
[ $RC -eq 0 ] && echo "== stress-mixed: PASS ==" || echo "== stress-mixed: FAIL =="
exit $RC
