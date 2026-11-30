#!/system/bin/sh
# Read-only periodic integrity audit. No automatic repair or third-party mutation.
set -u
umask 077
MODDIR=${0%/*}
PATH=/system/bin:/system/xbin
export PATH
STATE=/data/adb/ys_hardening_state
LOCK=/dev/.ys-hardening-audit
mkdir "$LOCK" 2>/dev/null || exit 0
trap 'rm -f "$LOCK/heartbeat" "$LOCK/heartbeat-uptime" "$LOCK/metrics" "$LOCK/.metrics" "$LOCK/epoch" "$LOCK/pid" "$LOCK/repair-result"; rmdir "$LOCK"' EXIT
trap 'exit 0' HUP INT TERM
printf '%s\n' "$" > "$LOCK/pid"
. "$MODDIR/worker-metrics.sh"
active(){ [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] && [ -e "$STATE/watch-enabled" ]; }
while active; do
    heartbeat
    metric_begin
    /system/bin/sh "$MODDIR/control.sh" audit-check >/dev/null 2>&1
    audit_rc=$?
    metric_end "$audit_rc"
    if active && [ -e "$STATE/repair-enabled" ] && [ ! -e "$STATE/repair-paused" ]; then
        metric_begin
        /system/bin/sh "$MODDIR/control.sh" repair-tick > "$LOCK/repair-result" 2>&1
        rc=$?
        metric_end "$rc"
        if [ "$rc" -ne 0 ] && [ "$rc" -ne 75 ]; then cp "$LOCK/repair-result" "$STATE/repair-error.log"; touch "$STATE/repair-paused"; fi
    fi
    sleep 60
done
