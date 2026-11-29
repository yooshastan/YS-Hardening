#!/system/bin/sh
MODDIR=${0%/*}
umask 077
[ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || exit 0
# Early late-start work or a manager callback may hold the controller lock.
# Retry only a busy result, not an unknown/partially committed firewall state.
n=0
while [ "$n" -lt 30 ]; do
    [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || exit 0
    /system/bin/sh "$MODDIR/control.sh" apply > "$MODDIR/boot.log" 2>&1
    rc=$?
    [ "$rc" = 75 ] || exit "$rc"
    n=$((n+1))
    sleep 1
done
exit 75
