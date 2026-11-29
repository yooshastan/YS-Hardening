#!/system/bin/sh
# YS Hardening: own only the exact YS_AFW_IN chain and three INPUT jumps per family.
set -eu
umask 077
MODDIR=${0%/*}
PATH=/system/bin:/system/xbin
export PATH
STATE=/data/adb/ys_hardening_state
LOCK=/dev/.ys-hardening-lock
fail(){ echo "FAILED: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail 'root required'
mode=${1:-status}
case "$mode" in
 status|apply|stop|remove|counters|diagnostics|auto-tick|audit-check|backup|restore-config) [ "$#" -le 1 ] || exit 2;;
 profile|auto|network|watch) [ "$#" = 2 ] || exit 2;;
 device) [ "$#" = 3 ] || exit 2;;
 *) fail 'Usage: status | apply | stop | remove | counters | diagnostics | backup | restore-config | watch on/off | profile home/public/cellular | auto on/off | network enroll/clear | device add/remove ADDRESS';;
esac
mkdir "$LOCK" 2>/dev/null || { echo 'BUSY: another operation or stale lock' >&2; exit 75; }
trap 'rm -rf "$LOCK"' EXIT
trap 'exit 1' HUP INT TERM
[ ! -L "$STATE" ] || fail 'State path is a symlink'
mkdir -p "$STATE"; chmod 700 "$STATE"
valid_profile(){ case "$1" in home|public|cellular) return 0;; *) return 1;; esac; }
canon(){ printf '%s\n' "$1" | awk -f "$MODDIR/address.awk"; }
config_ok(){
    # Fixed records; never source config as shell. Reject malformed or duplicate fields.
    awk -F= 'BEGIN{p=m=n=d=0} $1=="profile"&&($2=="home"||$2=="public"||$2=="cellular")&&NF==2{p++;next} $1=="mode"&&($2=="manual"||$2=="auto")&&NF==2{m++;next} $1=="network"&&($2=="none"||($2~/^[0-9a-f]+$/&&length($2)==64))&&NF==2{n++;next} ($1=="device4"||$1=="device6")&&NF==2&&$2!=""{if(seen[$0]++)exit 1;d++;next} {exit 1} END{if(p!=1||m!=1||n!=1||d>32)exit 1}' "$1" || return 1
    while IFS='=' read -r k v; do
        case "$k" in device4|device6) c=$(canon "$v") || return 1; [ "$c" = "${k#device} $v" ] || return 1;; esac
    done < "$1"
}
val(){ sed -n "s/^$2=//p" "$1"; }
setval(){ sed "/^$2=/d" "$1" > "$LOCK/edit"; printf '%s=%s\n' "$2" "$3" >> "$LOCK/edit"; mv "$LOCK/edit" "$1"; }
CURRENT=$STATE/config
PENDING=$STATE/pending
if [ ! -f "$CURRENT" ]; then
    initial=home
    if [ -f "$MODDIR/profile.conf" ]; then initial=$(cat "$MODDIR/profile.conf"); valid_profile "$initial" || fail 'Invalid old profile'; fi
    printf 'profile=%s\nmode=manual\nnetwork=none\n' "$initial" > "$STATE/.initial"
    mv "$STATE/.initial" "$CURRENT"
fi
config_ok "$CURRENT" || fail 'Invalid saved configuration; no rule changes'
if [ -e "$PENDING" ]; then config_ok "$PENDING" || fail 'Invalid pending configuration'; fi
cp "$CURRENT" "$LOCK/desired"
DESIRED=$LOCK/desired
netkind=unknown; fingerprint=none
network_observe(){
    netkind=unknown; fingerprint=none
    if timeout 5 dumpsys connectivity > "$LOCK/connectivity" 2>/dev/null; then
        observed=$(awk -f "$MODDIR/network.awk" "$LOCK/connectivity") || observed=unknown\|
    else observed=unknown\|; fi
    case "$observed" in wifi\|*|cellular\|*|unknown\|*) ;; *) observed=unknown\|;; esac
    netkind=${observed%%|*}; material=${observed#*|}
    if [ "$netkind" = wifi ] && [ -n "$material" ]; then
        fingerprint=$(printf '%s' "$material" | sha256sum | awk '{print $1}') || fingerprint=none
        case "$fingerprint" in ''|*[!0-9a-f]*) fingerprint=none;; esac
        [ "${#fingerprint}" = 64 ] || fingerprint=none
    fi
}
choose(){
    if [ "$(val "$1" mode)" = manual ]; then val "$1" profile; return; fi
    if [ "$netkind" = cellular ]; then echo cellular
    elif [ "$netkind" = wifi ] && [ "$fingerprint" != none ] && [ "$fingerprint" = "$(val "$1" network)" ]; then echo home
    else echo public; fi
}
# Generate exact canonical owned rules. Exceptions only for local Wi-Fi IPs,
# Home profile, and NEW KDE Connect traffic. Existing TCP invalid checks remain first.
generate(){ (
    cfg=$1; p=$2; f=$3; out=$4
    if [ "$p" != home ]; then cp "$MODDIR/$p$f.txt" "$out"; exit; fi
    awk -v family="$f" -v cfg="$cfg" '
    BEGIN { while((getline l < cfg)>0){if(index(l,"device" family "=")==1){sub(/^device[46]=/,"",l);dev[++n]=l}}close(cfg) }
    /--tcp-flags FIN,SYN,RST,ACK SYN/ { for(i=1;i<=n;i++){suffix=family==4?"/32":"/128";pre="-A YS_AFW_IN -s " dev[i] suffix " -i wlan+ -p ";print pre "tcp -m tcp --dport 1714:1764 -m conntrack --ctstate NEW -j RETURN";print pre "udp -m udp --dport 1716 -m conntrack --ctstate NEW -j RETURN"} }
    {print}' "$MODDIR/home$f.txt" > "$out"
); }
inspect(){ (
    fam=$1; prefix=$2
    case "$fam" in 4) ipt=/system/bin/iptables;; 6) ipt=/system/bin/ip6tables;; esac
    "$ipt" -w 10 -S > "$prefix.all" || exit 1
    if ! grep -qw YS_AFW_IN "$prefix.all"; then echo absent > "$prefix.kind"; : > "$prefix.owned"; : > "$prefix.rules"; exit 0; fi
    grep -w YS_AFW_IN "$prefix.all" > "$prefix.owned" || exit 1
    grep '^-A YS_AFW_IN ' "$prefix.all" > "$prefix.rules" || exit 1
    kind=
    for p in home public cellular; do
        if cmp -s "$prefix.rules" "$MODDIR/$p$fam.txt"; then kind=$p; break; fi
    done
    if [ -z "$kind" ]; then
        for cfg in "$CURRENT" "$PENDING" "$DESIRED"; do
            [ -f "$cfg" ] || continue
            generate "$cfg" home "$fam" "$prefix.candidate"
            if cmp -s "$prefix.rules" "$prefix.candidate"; then kind=home; break; fi
        done
    fi
    [ -n "$kind" ] || exit 1
    { echo '-N YS_AFW_IN'; cat "$prefix.rules" "$MODDIR/hooks.txt"; } | sort > "$prefix.expected"
    sort "$prefix.owned" > "$prefix.sorted"
    cmp -s "$prefix.expected" "$prefix.sorted" || exit 1
    echo "$kind" > "$prefix.kind"
); }
read_states(){
    bad=0
    for family in 4 6; do
        if inspect "$family" "$LOCK/live$family"; then
            echo "ipv$family=$(cat "$LOCK/live$family.kind")"
        else echo "ipv$family=mismatch"; bad=1; fi
    done
    [ "$bad" = 0 ] || fail 'Unknown or duplicate rules. No automatic rewrite; stay offline.'
}
restore(){ (
    case "$1" in 4) bin=/system/bin/iptables-restore;; 6) bin=/system/bin/ip6tables-restore;; esac
    if [ "$2" = test ]; then "$bin" --wait 10 --test --noflush < "$LOCK/txn$1"
    else "$bin" --wait 10 --noflush < "$LOCK/txn$1"; fi
); }
record(){ printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$STATE/activity.log"; tail -n 100 "$STATE/activity.log" > "$STATE/.activity"; mv "$STATE/.activity" "$STATE/activity.log"; }
start_monitor(){ /system/bin/sh "$MODDIR/monitor.sh" </dev/null >/dev/null 2>&1 & }
start_audit(){ /system/bin/sh "$MODDIR/audit.sh" </dev/null >/dev/null 2>&1 & }
network_observe
saved=$(val "$CURRENT" profile); savedmode=$(val "$CURRENT" mode)
case "$mode" in
 status|diagnostics|audit-check)
    echo 'version=2.1.0-beta1'; case "$(cat "$MODDIR/manager-family" 2>/dev/null)" in apatch-family) echo 'manager_family=apatch-family';; kernelsu-family) echo 'manager_family=kernelsu-family';; magisk) echo 'manager_family=magisk';; *) echo 'manager_family=unknown';; esac; echo "android_api=$(/system/bin/getprop ro.build.version.sdk 2>/dev/null || true)"; echo "kernel_release=$(uname -r 2>/dev/null || true)"; echo "profile=$saved"; echo "mode=$savedmode"; echo "detected=$netkind"; echo "target=$(choose "$CURRENT")"
    if [ "$(val "$CURRENT" network)" = none ]; then echo 'network_enrolled=no'; else echo 'network_enrolled=yes'; fi
    if [ "$fingerprint" != none ] && [ "$fingerprint" = "$(val "$CURRENT" network)" ]; then echo 'network_match=yes'; else echo 'network_match=no'; fi
    grep '^device[46]=' "$CURRENT" || :
    if [ -e "$PENDING" ]; then echo 'pending=yes'; else echo 'pending=no'; fi
    if [ -e "$MODDIR/disable" ] || [ -e "$MODDIR/remove" ]; then echo 'enabled=no'; else echo 'enabled=yes'; fi
    if [ -e "$STATE/auto-paused" ]; then echo 'auto_paused=yes'; else echo 'auto_paused=no'; fi
    if [ -d /dev/.ys-hardening-monitor ]; then echo 'monitor_lock=present'; else echo 'monitor_lock=absent'; fi
    echo "selinux=$(getenforce 2>/dev/null || echo unknown)"
    if [ -e "$STATE/watch-enabled" ]; then echo 'watch=yes'; else echo 'watch=no'; fi
    if [ -f "$STATE/audit-result" ]; then cat "$STATE/audit-result"; else echo 'audit_result=not-run'; fi
    if [ -f "$STATE/backup.conf" ]; then echo 'backup=yes'; else echo 'backup=no'; fi
    if [ "$mode" = audit-check ]; then
        # Record attention before inspection so an unknown chain or interrupted audit cannot report a fresh pass.
        printf 'audit_result=attention\naudit_time=%s\n' "$(date +%s)" > "$LOCK/audit"; mv "$LOCK/audit" "$STATE/audit-result"
    fi
    read_states
    target=$(choose "$CURRENT")
    for family in 4 6; do
        generate "$CURRENT" "$target" "$family" "$LOCK/goal$family"
        echo "rules$family=$(wc -l < "$LOCK/live$family.rules" | tr -d ' ')"
        if cmp -s "$LOCK/goal$family" "$LOCK/live$family.rules"; then echo "match$family=yes"; else echo "match$family=no"; fi
        case "$family" in 4) ipt=/system/bin/iptables;; 6) ipt=/system/bin/ip6tables;; esac
        if "$ipt" -w 10 -S OUTPUT > "$LOCK/output$family"; then
            if grep -q 'WNE.*_anchor' "$LOCK/output$family"; then echo "wonhee$family=anchor-present"; else echo "wonhee$family=not-observed"; fi
            if grep -q -- '-j afwall$' "$LOCK/output$family"; then echo "afwall$family=anchor-present"; else echo "afwall$family=not-observed"; fi
        fi
    done
    if [ "$mode" = diagnostics ]; then
        echo '===== Owned chains and hooks ====='; cat "$LOCK/live4.owned" "$LOCK/live6.owned"
        echo '===== INPUT/OUTPUT hook order ====='
        for family in 4 6; do case "$family" in 4) ipt=/system/bin/iptables;; 6) ipt=/system/bin/ip6tables;; esac; "$ipt" -w 10 -S INPUT; "$ipt" -w 10 -S OUTPUT; "$ipt" -w 10 -S afwall-input || :; done
        echo '===== Recent local events ====='; [ ! -f "$STATE/activity.log" ] || tail -n 40 "$STATE/activity.log"
    fi
    if [ ! -e "$PENDING" ] && [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] && cmp -s "$LOCK/goal4" "$LOCK/live4.rules" && cmp -s "$LOCK/goal6" "$LOCK/live6.rules"; then integrity=pass; else integrity=attention; fi
    echo "integrity=$integrity"
    if [ "$mode" = audit-check ]; then
        printf 'audit_result=%s\naudit_time=%s\n' "$integrity" "$(date +%s)" > "$LOCK/audit"; mv "$LOCK/audit" "$STATE/audit-result"
    fi
    exit 0;;
 backup)
    [ ! -e "$PENDING" ] || fail 'Resolve pending configuration first'
    cp "$CURRENT" "$LOCK/backup"; mv "$LOCK/backup" "$STATE/backup.conf"; record 'configuration backup saved'; echo 'PASS: local configuration backed up'; exit 0;;
 watch)
    case "$2" in
      on) [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || fail 'Module disabled'; touch "$STATE/watch-enabled"; rm -f "$STATE/audit-result"; start_audit;;
      off) rm -f "$STATE/watch-enabled";;
      *) fail 'Expected on/off';;
    esac
    echo "PASS: audit watch $2"; exit 0;;
 counters)
    for family in 4 6; do
        case "$family" in 4) ipt=/system/bin/iptables;; 6) ipt=/system/bin/ip6tables;; esac
        echo "===== IPv$family ====="; "$ipt" -w 10 -L YS_AFW_IN -n -v -x --line-numbers || :
    done
    echo '===== Activity ====='; [ ! -f "$STATE/activity.log" ] || tail -n 40 "$STATE/activity.log"; exit 0;;
esac
case "$mode" in
 stop) touch "$MODDIR/disable" || fail 'Cannot disable future boot installation';;
 remove) touch "$MODDIR/disable" || fail 'Cannot disable future boot installation';;
 *) [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || fail 'Module disabled or pending removal';;
esac
if [ -e "$PENDING" ]; then case "$mode" in apply|stop|remove) :;; *) fail 'Pending configuration; run apply offline to reconcile';; esac; fi
if [ "$mode" = auto-tick ]; then
    [ "$savedmode" = auto ] && [ ! -e "$STATE/auto-paused" ] || exit 0
    target=$(choose "$CURRENT")
    [ ! -f "$STATE/last-target" ] || [ "$(cat "$STATE/last-target")" != "$target" ] || exit 0
fi
change=no
case "$mode" in
 restore-config) [ -f "$STATE/backup.conf" ] || fail 'No local backup'; config_ok "$STATE/backup.conf" || fail 'Invalid backup'; cp "$STATE/backup.conf" "$DESIRED"; change=yes;;
 profile) valid_profile "$2" || fail 'Invalid profile'; setval "$DESIRED" profile "$2"; setval "$DESIRED" mode manual; change=yes;;
 auto) case "$2" in on) setval "$DESIRED" mode auto;; off) setval "$DESIRED" profile "$(choose "$CURRENT")"; setval "$DESIRED" mode manual;; *) fail 'Expected on/off';; esac; change=yes;;
 network) case "$2" in enroll) [ "$netkind" = wifi ] && [ "$fingerprint" != none ] || fail 'No validated, identifiable default Wi-Fi'; setval "$DESIRED" network "$fingerprint";; clear) setval "$DESIRED" network none;; *) fail 'Expected enroll/clear';; esac; change=yes;;
 device)
    canonical=$(canon "$3") || fail 'Invalid address: use private IPv4, IPv6 ULA or link-local literal'
    family=${canonical%% *}; address=${canonical#* }; entry="device$family=$address"
    case "$2" in add) if ! grep -Fxq "$entry" "$DESIRED"; then printf '%s\n' "$entry" >> "$DESIRED"; fi;; remove) grep -Fxv "$entry" "$DESIRED" > "$LOCK/edit"; mv "$LOCK/edit" "$DESIRED";; *) fail 'Expected add/remove';; esac; change=yes;;
esac
config_ok "$DESIRED" || fail 'Invalid proposed configuration (maximum 32 trusted entries)'
case "$mode" in stop|remove) goal=absent;; *) goal=$(choose "$DESIRED");; esac
read_states
for family in 4 6; do
    state=$(cat "$LOCK/live$family.kind")
    txn=$LOCK/txn$family
    if [ "$goal" = absent ]; then
        [ "$state" = absent ] || cp "$MODDIR/remove$family.restore" "$txn"
    else
        generate "$DESIRED" "$goal" "$family" "$LOCK/goal$family"
        if ! cmp -s "$LOCK/goal$family" "$LOCK/live$family.rules"; then
            { echo '*filter'; if [ "$state" = absent ]; then echo ':YS_AFW_IN - [0:0]'; else echo '-F YS_AFW_IN'; fi; cat "$LOCK/goal$family"; if [ "$state" = absent ]; then printf '%s\n' '-I INPUT 1 -i wlan+ -j YS_AFW_IN' '-I INPUT 1 -i rmnet+ -j YS_AFW_IN' '-I INPUT 1 -i eth+ -j YS_AFW_IN'; fi; echo COMMIT; } > "$txn"
        fi
    fi
    [ ! -f "$txn" ] || restore "$family" test || fail "IPv$family dry-run failed; no commits made"
done
if [ "$change" = yes ]; then cp "$DESIRED" "$STATE/.pending"; mv "$STATE/.pending" "$PENDING"; fi
for family in 4 6; do
    [ -f "$LOCK/txn$family" ] || continue
    inspect "$family" "$LOCK/recheck$family" || fail "IPv$family changed before commit; partial state possible"
    cmp -s "$LOCK/live$family.owned" "$LOCK/recheck$family.owned" || fail "IPv$family owned rules changed; partial state possible"
    restore "$family" commit || fail "IPv$family commit failed; partial state possible; saved config unchanged"
done
read_states
for family in 4 6; do
    if [ "$goal" = absent ]; then [ "$(cat "$LOCK/live$family.kind")" = absent ] || fail 'Removal verification failed'
    else cmp -s "$LOCK/goal$family" "$LOCK/live$family.rules" || fail "IPv$family post-commit verification failed"; fi
done
if [ "$change" = yes ]; then mv "$PENDING" "$CURRENT"; else rm -f "$PENDING"; fi
printf '%s\n' "$goal" > "$STATE/.target"; mv "$STATE/.target" "$STATE/last-target"
if [ "$mode" = apply ] || [ "$change" = yes ]; then rm -f "$STATE/auto-paused"; fi
record "$mode -> $goal"
echo "PASS: both families $goal (structural verification only)"
if [ "$goal" != absent ] && [ -e "$STATE/watch-enabled" ] && [ "$mode" != auto-tick ]; then start_audit; fi
if [ "$goal" != absent ] && [ "$(val "$CURRENT" mode)" = auto ] && [ "$mode" != auto-tick ]; then start_monitor; fi
