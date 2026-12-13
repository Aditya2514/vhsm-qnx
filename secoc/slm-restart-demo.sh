#!/bin/sh
# slm-restart-demo.sh - vHSM for QNX: kill devcrypto in the middle of a SecOC run;
# SLM restarts it, the ECUs reconnect and their counters continue.
#   ./slm-restart-demo.sh [frames] [kill_after_s]     (files next to this script, plugin in /tmp)
#   SECOC_DASH=0 ./slm-restart-demo.sh                plain output instead of the live dashboard
# The live dashboard is used when stdout is a terminal and the dashboard binary is
# next to this script; if it is not used or stops, the plain output is printed as before.
#
# Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
N=${1:-3000}
K=${2:-10}
D=$(dirname "$0")
dc_pid() { pidin -F "%a %N" 2>/dev/null | awk '$2 == "devcrypto" {print $1}'; }
# Stop OUR slm instance first (so it does not restart devcrypto), then devcrypto.
# (root processes' arguments are only visible to pidin under sudo)
stop_slm() { sh "$D/vhsm-ctl.sh" stop; }      # ONLY the recorded pids: our SLM, then devcrypto
record_slm_and_dc() {                          # record our SLM instance and its devcrypto
    S=$(sudo pidin arg | awk '/slm -n \/dev\/slm-vhsm/ && !/sudo/ && !/awk/ {print $1}')
    [ -n "$S" ] && sh "$D/vhsm-ctl.sh" record slm "$S"
    C=$(sudo sh -c "$(typeset -f dc_pid); dc_pid")
    [ -n "$C" ] && sh "$D/vhsm-ctl.sh" record devcrypto "$C"
}

DASH=
if [ -t 1 ] && [ -x "$D/dashboard" ] && [ "${SECOC_DASH:-1}" != 0 ]; then DASH=1; fi
EV=/tmp/slm-demo.events
: > $EV
DB=
# Announcements go to the terminal, or to the events file while the dashboard is drawing.
say() { if [ -n "$DB" ] && kill -0 $DB 2>/dev/null; then echo "$*" >> $EV; else echo "$*"; fi; }

if [ -e /dev/crypto ]; then echo "devcrypto is already running; stop it first (make stop)"; exit 1; fi
sudo slm -n /dev/slm-vhsm -R 10/min "$D/vhsm-slm.xml" </dev/null >/tmp/slm.log 2>&1 &
i=0; while [ ! -e /dev/crypto ] && [ $i -lt 50 ]; do sleep 1; i=$((i+1)); done
[ -e /dev/crypto ] || { echo "SLM did not start devcrypto"; exit 1; }
record_slm_and_dc
MSG="SLM started devcrypto (pid $(sudo sh -c "$(typeset -f dc_pid); dc_pid"))"
echo "$MSG"; echo "$MSG" >> $EV

VBUS= ATT= TX= RX=
cleanup() { kill $DB $RX $TX $ATT $VBUS 2>/dev/null; stop_slm; }
trap 'cleanup; exit 130' INT TERM
"$D/vbus" > /tmp/vbus.log 2>&1 & VBUS=$!
sleep 1
"$D/attacker" > /tmp/attacker.log 2>&1 & ATT=$!
"$D/ecu-tx" -n "$N" -w 2 > /tmp/ecu-tx.log 2>&1 & TX=$!
# frames dropped during the outage are never sent, so require 90% of N here
# (security criteria are unchanged: 0 genuine rejected, 0 attacks accepted)
if [ -n "$DASH" ]; then
    # ecu-rx draws its own live counters (-v) into the log; the dashboard only reads it
    "$D/ecu-rx" -v -m $((N * 9 / 10)) > /tmp/ecu-rx.log 2>&1 & RX=$!
    "$D/dashboard" -r /tmp/ecu-rx.log -t /tmp/ecu-tx.log -a /tmp/attacker.log -e $EV -n "$N" -p $RX & DB=$!
else
    "$D/ecu-rx" -m $((N * 9 / 10)) > /tmp/ecu-rx.log 2>&1 & RX=$!
fi

sleep "$K"
OLD=$(sudo sh -c "$(typeset -f dc_pid); dc_pid")
say "kill -9 devcrypto (pid $OLD) at t=${K} s"
sudo kill -9 "$OLD"
i=0
while [ $i -lt 50 ]; do                      # just confirm the restart; ecu-tx measures the outage
    NEW=$(sudo sh -c "$(typeset -f dc_pid); dc_pid")
    if [ -n "$NEW" ] && [ "$NEW" != "$OLD" ] && [ -e /dev/crypto ]; then break; fi
    sleep 1
    i=$((i+1))
done
[ -n "$NEW" ] && sh "$D/vhsm-ctl.sh" record devcrypto "$NEW"
say "SLM restarted devcrypto: new pid $NEW"

wait $RX; RC=$?
wait $TX; wait $ATT
kill $VBUS 2>/dev/null
DBRC=1; [ -n "$DB" ] && { DBRC=0; wait $DB || DBRC=$?; }
if [ -n "$DB" ] && [ "$DBRC" = 0 ]; then           # dashboard drew the run (events included)
    echo
    sed -n '/^ecu-rx:/p' /tmp/ecu-rx.log | sed 's/ in [0-9.]* s//'   # counts only (no timings)
    sed -e 's/ after [0-9.]* ms//' -e 's/; period jitter.*//' -e 's/, total outage [^)]*)//' \
        -e '/SCHED_FIFO/d' /tmp/ecu-tx.log; cat /tmp/attacker.log
elif [ -n "$DB" ]; then                              # dashboard stopped: plain output as before
    echo "(dashboard stopped; plain output follows)"; cat $EV
    echo; sed -n '/^ecu-rx:/p' /tmp/ecu-rx.log
    cat /tmp/ecu-tx.log /tmp/attacker.log
else
    echo
    cat /tmp/ecu-rx.log /tmp/ecu-tx.log /tmp/attacker.log
fi
stop_slm
exit $RC
