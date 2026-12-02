#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# QSplintNX in front of a STOCK QNX driver, run ON a QNX 8.0 target.
#
# The protected driver is devc-ser8250 from the QNX 8.0 boot image. The image's
# own startup script starts it and it serves /dev/ser1 (console) and /dev/ser2.
# This script never starts, stops, relocates or reconfigures that driver.
# splintd shadows /dev/ser2 only (_RESMGR_FLAG_BEFORE on the same path), loads
# a signed ruleset that freezes the port's line settings and modem-control
# lines, and the data path keeps working. The console on /dev/ser1 is the
# terminal this script runs on, so it doubles as a check that nothing outside
# the shadowed path is affected.
#
# Under QEMU, start the VM with a second UART (tools: bootp2.sh adds
# "-serial file:ser2.out"); the marker lines written by sertest then show up in
# that host file, which is the outside evidence that data reached the UART.
#
# Environment:
#   SECPOL  if 1 (a --secpol=secure image), start splintd as splintd_t, splintctl
#           as splintctl_t, and the clients of the protected path as
#           ser_client_t, the type the policy lets reach /dev/ser2 only
#           through splintd. The unprotected steps (baseline, after removal)
#           run as the console shell, which may still talk to the driver.
#   PACE    seconds to pause before each step (default: none)
#   CLEAR   if 1, clear the screen before each step (for screen recordings)
#   BIN   directory with the binaries and rules (default: the script's dir)
#
PUBLIC=/dev/ser2
CTL=/dev/splint/ctl
RULES=stock-ser2.rules

BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)}   # absolute: see docs/qemu-validation.md
cd "$BIN" || exit 1

RC=0
fail() { echo "  !! $*"; RC=1; }

run_as() {   # run_as TYPE cmd...   (TYPE used only when SECPOL=1)
    _t=$1; shift
    if [ "$SECPOL" = 1 ]; then on -T "$_t" "$@"; else "$@"; fi
}

cleanup() {
    [ -n "$SPLINTD_PID" ] && { kill "$SPLINTD_PID" 2>/dev/null; slay -f splintd >/dev/null 2>&1; }
}
trap cleanup EXIT INT TERM

banner() {   # PACE/CLEAR only change presentation, for recording the demo
    [ -n "$PACE" ] && sleep "$PACE"
    [ "$CLEAR" = 1 ] && printf '\033[H\033[2J'
    echo; echo "=== $* ==="
}

drv_pid() {   # pid of the stock serial driver, digits only
    pidin -p devc-ser8250 -F "%a" 2>/dev/null | grep -E '^ *[0-9]+ *$' | tr -d ' ' | head -1
}

banner "1. the protected driver is the stock one from the boot image"
DRV0=$(drv_pid)
[ -n "$DRV0" ] || { echo "devc-ser8250 is not running"; exit 1; }
pidin -p devc-ser8250 arg
ls -l /proc/boot/devc-ser8250
ls -l /dev/ser1 /dev/ser2
echo "driver pid: $DRV0 (started by the image, not by this script)"

banner "2. baseline, no splintd: the driver accepts line changes"
./sertest -a -p "$PUBLIC" || fail "baseline sertest"

banner "3. splintd shadows $PUBLIC with a signed ruleset"
run_as splintd_t ./splintd -s "$PUBLIC" -r "$RULES" -c "$CTL" >/tmp/splintd_ser.log 2>&1 &
SPLINTD_PID=$!
sleep 1
cat /tmp/splintd_ser.log
kill -0 "$SPLINTD_PID" 2>/dev/null || { fail "splintd did not start"; exit 1; }

banner "4. through splintd: data passes, line changes are refused"
run_as ser_client_t ./sertest -e -p "$PUBLIC" || fail "patched sertest"

banner "5. the stock stty utility gets the same answer"
if [ "$SECPOL" = 1 ]; then
    # stty reads the port the shell opened for it on stdin, so the open would
    # be the console's, not ser_client_t's; sertest above made the same call.
    echo "skipped with SECPOL=1 (the shell, not stty, would open $PUBLIC)"
else
    # QNX stty exits 0 even when its tcsetattr() fails, so its exit status says
    # nothing. What matters is the speed the driver reports afterwards.
    baud_of() { stty < "$PUBLIC" 2>/dev/null | sed -n 's/.*baud=\([0-9]*\).*/\1/p'; }
    B0=$(baud_of)
    echo "driver reports baud=$B0"
    stty baud=9600 < "$PUBLIC"
    B1=$(baud_of)
    echo "after 'stty baud=9600': driver reports baud=$B1"
    [ -n "$B0" ] && [ "$B0" = "$B1" ] || fail "stty changed the line speed through splintd"
fi

banner "6. what splintd recorded"
run_as splintctl_t ./splintctl -c "$CTL" stats
run_as splintctl_t ./splintctl -c "$CTL" events -n 8

banner "7. the driver was never restarted"
DRV1=$(drv_pid)
echo "driver pid before: $DRV0  now: $DRV1"
[ "$DRV0" = "$DRV1" ] || fail "driver pid changed"

banner "8. remove the shadow: behaviour returns to baseline"
# With SECPOL=1 the pid in $! is `on`'s, not splintd's, so stop it by name.
kill "$SPLINTD_PID" 2>/dev/null; slay -f splintd >/dev/null 2>&1; SPLINTD_PID=
sleep 1
./sertest -a -p "$PUBLIC" || fail "post-removal sertest"
DRV2=$(drv_pid)
[ "$DRV0" = "$DRV2" ] || fail "driver pid changed after removal"

banner "done"
echo "STOCKDRV_RC=$RC"
exit $RC
