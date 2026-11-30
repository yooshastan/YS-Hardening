#!/system/bin/sh
# Opt-in polling only. Never rewrites unknown chains; pause on non-lock failure.
set -u
umask 077
MODDIR=${0%/*}
PATH=/system/bin:/system/xbin
export PATH
STATE=/data/adb/ys_hardening_state
LOCK=/dev/.ys-hardening-monitor
mkdir "$LOCK" 2>/dev/null || exit 0
trap 'rm -rf "$LOCK"' EXIT
trap 'exit 0' HUP INT TERM
printf '%s\n' "$" > "$LOCK/pid"
. "$MODDIR/worker-metrics.sh"
while [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] && [ ! -e "$STATE/auto-paused" ] && grep -qx 'mode=auto' "$STATE/config"; do
    heartbeat
    if [ -e "$STATE/fast-poll-enabled" ]; then sleep 3; else sleep 8; fi
    [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] && grep -qx 'mode=auto' "$STATE/config" || break
    metric_begin
    /system/bin/sh "$MODDIR/control.sh" auto-tick > "$LOCK/result" 2>&1
    rc=$?
    metric_end "$rc"
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 75 ]; then
        cp "$LOCK/result" "$STATE/auto-error.log"
        touch "$STATE/auto-paused"
        break
    fi
done
