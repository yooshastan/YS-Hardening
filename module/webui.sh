#!/system/bin/sh
# Only expose the module's constrained controller verbs. Never evaluate user input.
set -eu
MODDIR=${0%/*}
[ "$#" -gt 0 ] || exit 2
case "$1" in
 status|diagnostics|counters|apply|stop|backup|restore-config|audit-check) [ "$#" = 1 ] || exit 2;;
 profile) [ "$#" = 2 ] || exit 2; case "$2" in home|public|cellular) :;; *) exit 2;; esac;;
 auto|watch) [ "$#" = 2 ] || exit 2; case "$2" in on|off) :;; *) exit 2;; esac;;
 network) [ "$#" = 2 ] || exit 2; case "$2" in enroll|clear) :;; *) exit 2;; esac;;
 device) [ "$#" = 3 ] || exit 2; case "$2" in add|remove) :;; *) exit 2;; esac; case "$3" in ''|*[!0-9a-fA-F:.]*) exit 2;; esac; [ "${#3}" -le 39 ] || exit 2;;
 *) exit 2;;
esac
exec /system/bin/sh "$MODDIR/control.sh" "$@"
