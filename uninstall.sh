#!/system/bin/sh
MODDIR=${0%/*}
# Never remove unknown or altered rules. Reboot offline to clear runtime state if refused.
/system/bin/sh "$MODDIR/control.sh" remove
