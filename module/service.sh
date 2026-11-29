#!/system/bin/sh
# Magisk late_start adapter: keep the accepted after-boot lifecycle.
# APatch and KernelSU use their native boot-completed.sh callback.
MODDIR=${0%/*}
umask 077
STATE=/data/adb/ys_hardening_state
boot_stage=$(/system/bin/getprop sys.boot_completed 2>/dev/null) || boot_stage=unknown
if [ -e "$STATE/early-enabled" ] && [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] && { [ -z "$boot_stage" ] || [ "$boot_stage" = 0 ]; }; then
    # No blocking post-fs-data hook. Only attempt a conservative profile once.
    if /system/bin/sh "$MODDIR/control.sh" early-apply > "$MODDIR/early.log" 2>&1; then result=attempt-completed; else result=attention; fi
    printf 'early_result=%s\nearly_time=%s\n' "$result" "$(date +%s)" > "$STATE/.early-result"
    mv "$STATE/.early-result" "$STATE/early-result"
fi
[ "$(cat "$MODDIR/manager-family" 2>/dev/null)" = magisk ] || exit 0
n=0
while [ "$n" -lt 300 ]; do
    [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || exit 0
    if [ "$(/system/bin/getprop sys.boot_completed)" = 1 ]; then
        exec /system/bin/sh "$MODDIR/boot-completed.sh"
    fi
    n=$((n+1))
    sleep 1
done
printf '%s\n' 'Magisk boot-completed wait expired; check status and apply offline.' > "$MODDIR/boot.log"
exit 1
