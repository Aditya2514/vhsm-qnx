#!/bin/sh
# secoc-demo.sh - vHSM for QNX: run the SecOC demo on the QNX target.
#   ./secoc-demo.sh [frames] [rx-options]     e.g.  ./secoc-demo.sh 10000 -v
#   SECOC_PERIOD_MS=1 ./secoc-demo.sh 10000     transmit period (default 10 ms)
#   SECOC_DASH=0 ./secoc-demo.sh 10000          plain output instead of the live dashboard
# Expects devcrypto-virtio.so, vbus, ecu-tx, ecu-rx, attacker, vhsm-ctl.sh (and optionally
# dashboard) next to this script. A devcrypto it starts is stopped again at the end. The live dashboard is used when stdout is a terminal, the
# dashboard binary is there and no ecu-rx options are given; if it is not used or
# stops, the plain output below is printed as before.
# Only devcrypto needs root (it owns the PCI device); the ECUs run as a normal user.
#
# Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
N=${1:-10000}
PERIOD=${SECOC_PERIOD_MS:-10}
[ $# -gt 0 ] && shift
D=$(dirname "$0")

# Start devcrypto if it is not running, and stop it again at the end (only if we
# started it): vhsm-ctl.sh records its pid, starts it detached and stops by pid.
STARTED=
if [ ! -e /dev/crypto ]; then
    echo "starting devcrypto with $D/devcrypto-virtio.so (root)"
    sh "$D/vhsm-ctl.sh" start "$D/devcrypto-virtio.so" || exit 1
    STARTED=1
fi
stop_ours() { [ -n "$STARTED" ] && sh "$D/vhsm-ctl.sh" stop >/dev/null; STARTED=; }

DASH=
if [ $# -eq 0 ] && [ -t 1 ] && [ -x "$D/dashboard" ] && [ "${SECOC_DASH:-1}" != 0 ]; then DASH=1; fi

VBUS= ATT= TX= RX= DB=
cleanup() { kill $DB $RX $TX $ATT $VBUS 2>/dev/null; stop_ours; }
# Ctrl-C / kill: stop everything we started. Every program runs in the
# background and the script waits, because sh only runs a trap once the
# current FOREGROUND command has finished.
trap 'cleanup; exit 130' INT TERM

"$D/vbus" > /tmp/vbus.log 2>&1 &
VBUS=$!
sleep 1
"$D/attacker" > /tmp/attacker.log 2>&1 &
ATT=$!
"$D/ecu-tx" -n "$N" -p "$PERIOD" -w 2 > /tmp/ecu-tx.log 2>&1 &   # waits for 2 listeners (attacker + ecu-rx)
TX=$!
if [ -n "$DASH" ]; then
    # ecu-rx draws its own live counters (-v) into a file; the dashboard only reads it
    "$D/ecu-rx" -v -m "$N" > /tmp/ecu-rx.log 2>&1 &
    RX=$!
    "$D/dashboard" -r /tmp/ecu-rx.log -t /tmp/ecu-tx.log -a /tmp/attacker.log -n "$N" -p $RX &
    DB=$!
    DBRC=0; wait $DB || DBRC=$?
    wait $RX
    RC=$?
else
    "$D/ecu-rx" -m "$N" "$@" &                      # ecu-rx's own live view with -v
    RX=$!
    wait $RX
    RC=$?
fi
if [ $RC -ne 0 ] && [ $RC -ne 1 ]; then kill $TX $ATT 2>/dev/null; fi   # rx could not run at all
wait $TX
wait $ATT
kill $VBUS 2>/dev/null
echo
if [ -n "$DASH" ] && [ "$DBRC" = 0 ]; then         # dashboard drew the run: summary as counts only
    sed -n '/^ecu-rx:/p' /tmp/ecu-rx.log | sed 's/ in [0-9.]* s//'   # counts only (no timings)
    sed -e 's/ after [0-9.]* ms//' -e 's/; period jitter.*//' -e 's/, total outage [^)]*)//' \
        -e '/SCHED_FIFO/d' /tmp/ecu-tx.log; cat /tmp/attacker.log
else
    [ -n "$DASH" ] && { echo "(dashboard stopped; plain output follows)"; sed -n '/^ecu-rx:/p' /tmp/ecu-rx.log; }
    cat /tmp/ecu-tx.log /tmp/attacker.log
fi
stop_ours
exit $RC
