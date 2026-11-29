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
trap 'rmdir "$LOCK"' EXIT
trap 'exit 0' HUP INT TERM
active(){ [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] && [ -e "$STATE/watch-enabled" ]; }
while active; do
    /system/bin/sh "$MODDIR/control.sh" audit-check >/dev/null 2>&1
    sleep 60
done
