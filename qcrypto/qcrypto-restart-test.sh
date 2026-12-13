#!/bin/sh
# qcrypto-restart-test.sh - vHSM for QNX: kill devcrypto under SLM while a qcrypto
# application keeps using the same contexts; they must keep working.
#   ./qcrypto-restart-test.sh [seconds] [kill_after_s]
# Expects next to this script: qcrypto-vhsm.so, qcrypto-vhsm-restart-test, vhsm-slm.xml, vhsm-ctl.sh;
# the devcrypto plugin in /tmp (vhsm-slm.xml starts /tmp/devcrypto-virtio.so).
# Starts ITS OWN SLM instance (-n /dev/slm-vhsm), records it and devcrypto in the pidfile,
# and stops exactly those pids at the end (vhsm-ctl.sh stop); nothing system-wide.
#
# Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
T=${1:-8}
K=${2:-3}
D=$(cd "$(dirname "$0")" && pwd)
dc_pid() { pidin -F "%a %N" 2>/dev/null | awk '$2 == "devcrypto" {print $1}'; }
stop_slm() { sh "$D/vhsm-ctl.sh" stop; }      # ONLY the recorded pids: our SLM, then devcrypto
record_slm_and_dc() {                          # record our SLM instance and its devcrypto
    S=$(sudo pidin arg | awk '/slm -n \/dev\/slm-vhsm/ && !/sudo/ && !/awk/ {print $1}')
    [ -n "$S" ] && sh "$D/vhsm-ctl.sh" record slm "$S"
    C=$(sudo sh -c "$(typeset -f dc_pid); dc_pid")
    [ -n "$C" ] && sh "$D/vhsm-ctl.sh" record devcrypto "$C"
}

if [ -e /dev/crypto ]; then echo "devcrypto is already running; stop it first (make stop)"; exit 1; fi
sudo slm -n /dev/slm-vhsm -R 10/min "$D/vhsm-slm.xml" </dev/null >/tmp/slm.log 2>&1 &
i=0; while [ ! -e /dev/crypto ] && [ $i -lt 50 ]; do sleep 1; i=$((i+1)); done
[ -e /dev/crypto ] || { echo "SLM did not start devcrypto"; exit 1; }
record_slm_and_dc
trap 'stop_slm; exit 130' INT TERM

LD_LIBRARY_PATH="$D" "$D/qcrypto-vhsm-restart-test" "$T" &
APP=$!
sleep "$K"
OLD=$(sudo sh -c "$(typeset -f dc_pid); dc_pid")
echo "kill -9 devcrypto (pid $OLD) at t=${K} s, while the qcrypto application runs"
sudo kill -9 "$OLD"
i=0
while [ $i -lt 50 ]; do
    NEW=$(sudo sh -c "$(typeset -f dc_pid); dc_pid")
    if [ -n "$NEW" ] && [ "$NEW" != "$OLD" ] && [ -e /dev/crypto ]; then break; fi
    sleep 1; i=$((i+1))
done
[ -n "$NEW" ] && sh "$D/vhsm-ctl.sh" record devcrypto "$NEW"
echo "SLM restarted devcrypto: new pid $NEW"
wait $APP; RC=$?
stop_slm
exit $RC
