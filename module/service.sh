#!/system/bin/sh
# Magisk late_start adapter: keep the accepted after-boot lifecycle.
# APatch and KernelSU use their native boot-completed.sh callback.
MODDIR=${0%/*}
umask 077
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
