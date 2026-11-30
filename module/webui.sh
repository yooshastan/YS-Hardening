#!/system/bin/sh
# Only expose the module's constrained controller verbs. Never evaluate user input.
set -eu
MODDIR=${0%/*}
[ "$#" -gt 0 ] || exit 2
case "$1" in
 status|evidence|diagnostics|counters|apply|stop|backup|restore-config|audit-check) [ "$#" = 1 ] || exit 2;;
 profile) [ "$#" = 2 ] || exit 2; case "$2" in home|public|cellular) :;; *) exit 2;; esac;;
 auto|watch|early|repair|fast-poll) [ "$#" = 2 ] || exit 2; case "$2" in on|off) :;; *) exit 2;; esac;;
 network) [ "$#" = 2 ] || exit 2; case "$2" in enroll|forget|clear) :;; *) exit 2;; esac;;
 device) [ "$#" = 3 ] || exit 2; case "$2" in add|remove) :;; *) exit 2;; esac; case "$3" in ''|*[!0-9a-fA-F:.]*) exit 2;; esac; [ "${#3}" -le 39 ] || exit 2;;
 service) [ "$#" = 5 ] || exit 2; case "$2" in add|remove) :;; *) exit 2;; esac; case "$3" in ''|*[!0-9a-fA-F:.]*) exit 2;; esac; case "$4" in tcp|udp) :;; *) exit 2;; esac; case "$5" in ''|*[!0-9]*) exit 2;; esac;;
 policy) [ "$#" = 6 ] || exit 2; case "$2" in add|remove) :;; *) exit 2;; esac; case "$3" in home|public|cellular) :;; *) exit 2;; esac; case "$4" in wlan|eth|rmnet) :;; *) exit 2;; esac; case "$5" in tcp|udp) :;; *) exit 2;; esac; case "$6" in ''|*[!0-9]*) exit 2;; esac;;
 *) exit 2;;
esac
exec /system/bin/sh "$MODDIR/control.sh" "$@"
