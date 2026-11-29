#!/system/bin/sh
MODDIR=${0%/*}
umask 077
[ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || exit 0
/system/bin/sh "$MODDIR/control.sh" apply > "$MODDIR/boot.log" 2>&1
