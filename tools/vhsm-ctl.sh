#!/bin/sh
# vhsm-ctl.sh - vHSM for QNX: start / stop OUR devcrypto (and our SLM instance) on the target.
#
#   vhsm-ctl.sh start [devcrypto options] PLUGIN   start devcrypto detached, record its pid
#   vhsm-ctl.sh record NAME PID                    record a process we started (slm, devcrypto)
#   vhsm-ctl.sh stop                               stop ONLY the recorded processes, wait until gone
#   vhsm-ctl.sh status                             show the recorded processes
#
# Every process this project starts is recorded in $PIDFILE ("name pid" per line).
# stop never kills by name: it stops exactly those pids (SLM first, so it cannot restart
# devcrypto), after checking that each pid still belongs to a process of that name.
# SIGTERM first (devcrypto then frees its device sessions), SIGKILL only if it lingers.
# Set VHSM_ERR=file to keep devcrypto's stderr (default /dev/null).
#
# Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
PIDFILE=${PIDFILE:-/tmp/vhsm.pids}

name_of() {                                  # name of pid $1, empty if not running
    sudo pidin -F "%a %N" 2>/dev/null | awk -v p="$1" '$1 == p { n = $2; sub(".*/", "", n); print n; exit }'
}
devcrypto_pids() {
    sudo pidin -F "%a %N" 2>/dev/null | awk '{ n = $2; sub(".*/", "", n); if (n == "devcrypto") print $1 }'
}
record() { echo "$1 $2" >> "$PIDFILE"; }

stop_one() {                                 # stop_one NAME PID
    [ -n "$2" ] || return 0
    n=$(name_of "$2")
    [ -z "$n" ] && return 0                  # already gone
    if [ "$n" != "$1" ]; then echo "vhsm-ctl: pid $2 is now '$n', not $1: left alone"; return 0; fi
    sudo kill "$2" 2>/dev/null
    i=0
    while [ -n "$(name_of "$2")" ] && [ $i -lt 10 ]; do sleep 1; i=$((i + 1)); done
    if [ -n "$(name_of "$2")" ]; then
        sudo kill -9 "$2" 2>/dev/null
        i=0
        while [ -n "$(name_of "$2")" ] && [ $i -lt 5 ]; do sleep 1; i=$((i + 1)); done
    fi
    [ -z "$(name_of "$2")" ] && echo "vhsm-ctl: stopped $1 (pid $2)" || { echo "vhsm-ctl: $1 (pid $2) did not exit"; return 1; }
}

case "$1" in
start)
    shift
    before=$(devcrypto_pids)
    sudo devcrypto "$@" </dev/null >/dev/null 2>"${VHSM_ERR:-/dev/null}" || exit 1
    new=
    for p in $(devcrypto_pids); do
        case " $(echo $before) " in *" $p "*) ;; *) new=$p ;; esac
    done
    [ -n "$new" ] || { echo "vhsm-ctl: devcrypto did not start"; exit 1; }
    record devcrypto "$new"
    i=0; while [ ! -e /dev/crypto ] && [ $i -lt 10 ]; do sleep 1; i=$((i + 1)); done
    [ -e /dev/crypto ] || { echo "vhsm-ctl: no /dev/crypto"; exit 1; }
    ;;
record)
    record "$2" "$3"
    ;;
stop)
    [ -f "$PIDFILE" ] || exit 0
    rc=0
    for p in $(awk '$1 == "slm" { print $2 }' "$PIDFILE"); do stop_one slm "$p" || rc=1; done
    for p in $(awk '$1 == "devcrypto" { print $2 }' "$PIDFILE"); do stop_one devcrypto "$p" || rc=1; done
    [ $rc -eq 0 ] && rm -f "$PIDFILE"
    exit $rc
    ;;
status)
    [ -f "$PIDFILE" ] && while read -r n p; do echo "$n $p: $(name_of "$p" | sed 's/^$/(gone)/')"; done < "$PIDFILE"
    ;;
*)
    echo "usage: vhsm-ctl.sh start [opts] PLUGIN | record NAME PID | stop | status"; exit 2
    ;;
esac
