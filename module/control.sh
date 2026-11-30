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
 status|evidence|apply|stop|remove|counters|diagnostics|auto-tick|audit-check|backup|restore-config|early-apply|repair-tick) [ "$#" -le 1 ] || exit 2;;
 profile|auto|network|watch|early|repair|fast-poll) [ "$#" = 2 ] || exit 2;;
 device) [ "$#" = 3 ] || exit 2;;
 service) [ "$#" = 5 ] || exit 2;;
 policy) [ "$#" = 6 ] || exit 2;;
 *) fail 'Usage: status | evidence | apply | stop | remove | counters | diagnostics | backup | restore-config | watch/early/repair/fast-poll on/off | profile home/public/cellular | auto on/off | network enroll/forget/clear | device add/remove ADDRESS | service add/remove ADDRESS PROTO PORT | policy add/remove PROFILE IFACE PROTO PORT';;
esac
mkdir "$LOCK" 2>/dev/null || { echo 'BUSY: another operation or stale lock' >&2; exit 75; }
trap 'rm -rf "$LOCK"' EXIT
trap 'exit 1' HUP INT TERM
[ ! -L "$STATE" ] || fail 'State path is a symlink'
mkdir -p "$STATE"; chmod 700 "$STATE"
if [ "$mode" = audit-check ]; then
    printf 'audit_result=attention\naudit_time=%s\n' "$(date +%s)" > "$LOCK/audit"; mv "$LOCK/audit" "$STATE/audit-result"
fi
valid_profile(){ case "$1" in home|public|cellular) return 0;; *) return 1;; esac; }
canon(){ printf '%s\n' "$1" | awk -f "$MODDIR/address.awk"; }
port_ok(){ case "$1" in ''|*[!0-9]*|0*) return 1;; esac; [ "${#1}" -le 5 ] && [ "$1" -ge 1024 ] && [ "$1" -le 65535 ]; }
proto_ok(){ case "$1" in tcp|udp) return 0;; *) return 1;; esac; }
iface_ok(){ case "$1" in wlan|eth|rmnet) return 0;; *) return 1;; esac; }
config_ok(){
    # Fixed records only. New fields are optional; original config remains valid.
    awk -F= 'NF!=2||seen[$0]++{exit 1} $1=="profile"&&($2=="home"||$2=="public"||$2=="cellular"){p++;next} $1=="mode"&&($2=="manual"||$2=="auto"){m++;next} $1=="network"&&($2=="none"||($2~/^[0-9a-f]+$/&&length($2)==64)){n++;primary=$2;next} $1=="network_extra"&&$2~/^[0-9a-f]+$/&&length($2)==64{x++;extra[$2]=1;next} ($1=="device4"||$1=="device6")&&$2!=""{d++;next} $1=="deny"{b++;next} $1=="grant4"||$1=="grant6"{g++;next} {exit 1} END{if(p!=1||m!=1||n!=1||d>32||x>15||b>32||g>32||primary in extra||(primary=="none"&&x))exit 1}' "$1" || return 1
    while IFS='=' read -r k v; do
        case "$k" in
         device4|device6) c=$(canon "$v") || return 1; [ "$c" = "${k#device} $v" ] || return 1;;
         deny) IFS=, read -r prof iface proto port <<EOF
$v
EOF
             [ "$v" = "$prof,$iface,$proto,$port" ] && valid_profile "$prof" && iface_ok "$iface" && proto_ok "$proto" && port_ok "$port" || return 1;;
         grant4|grant6) IFS=, read -r addr proto port <<EOF
$v
EOF
             [ "$v" = "$addr,$proto,$port" ] && proto_ok "$proto" && port_ok "$port" || return 1
             c=$(canon "$addr") || return 1; [ "$c" = "${k#grant} $addr" ] && grep -Fxq "device${k#grant}=$addr" "$1" || return 1;;
        esac
    done < "$1"
}
network_match(){ [ "$fingerprint" != none ] && grep -Eq "^network(_extra)?=$fingerprint$" "$1"; }
edit_entry(){ if [ "$1" = add ]; then grep -Fxq "$2" "$DESIRED" || printf '%s\n' "$2" >> "$DESIRED"; elif [ "$1" = remove ]; then grep -Fxv "$2" "$DESIRED" > "$LOCK/edit"; mv "$LOCK/edit" "$DESIRED"; else fail 'Expected add/remove'; fi; }
val(){ sed -n "s/^$2=//p" "$1"; }
setval(){ sed "/^$2=/d" "$1" > "$LOCK/edit"; printf '%s=%s\n' "$2" "$3" >> "$LOCK/edit"; mv "$LOCK/edit" "$1"; }
CURRENT=$STATE/config
PENDING=$STATE/pending
if [ ! -f "$CURRENT" ]; then
    [ "$mode" != evidence ] || fail 'No saved configuration; evidence unavailable'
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
    # Android sh can misinterpret an unquoted pipe in parameter expansion.
    # Only split the short parser result, never the full connectivity dump.
    material=
    case "$observed" in
        'wifi|'*) netkind=wifi; material=$(printf '%s\n' "$observed" | cut -d '|' -f 2-) || material=;;
        'cellular|'*) netkind=cellular;;
        *) netkind=unknown;;
    esac
    if [ "$netkind" = wifi ] && [ -n "$material" ]; then
        fingerprint=$(printf '%s' "$material" | sha256sum | awk '{print $1}') || fingerprint=none
        case "$fingerprint" in ''|*[!0-9a-f]*) fingerprint=none;; esac
        [ "${#fingerprint}" = 64 ] || fingerprint=none
    fi
}
choose(){
    if [ "$(val "$1" mode)" = manual ]; then val "$1" profile; return; fi
    if [ "$netkind" = cellular ]; then echo cellular
    elif [ "$netkind" = wifi ] && network_match "$1"; then echo home
    else echo public; fi
}
# Generate exact canonical owned rules. Exceptions only for local Wi-Fi IPs,
# Home profile, and NEW KDE Connect traffic. Existing TCP invalid checks remain first.
generate(){ (
    cfg=$1; p=$2; f=$3; out=$4
    awk -v family="$f" -v cfg="$cfg" -v profile="$p" '
    BEGIN { while((getline l < cfg)>0){if(index(l,"device" family "=")==1){sub(/^device[46]=/,"",l);dev[++n]=l} else if(index(l,"deny=")==1){sub(/^deny=/,"",l);split(l,a,",");if(a[1]==profile){deny[++b]="-A YS_AFW_IN -i " a[2] "+ -p " a[3] " -m " a[3] " --dport " a[4] " -m conntrack --ctstate NEW -j DROP"}} else if(index(l,"grant" family "=")==1){sub(/^grant[46]=/,"",l);grant[++g]=l}}close(cfg) }
    /--tcp-flags FIN,SYN,RST,ACK SYN/ { for(i=1;i<=b;i++)print deny[i]; if(profile=="home"){suffix=family==4?"/32":"/128";for(i=1;i<=n;i++){pre="-A YS_AFW_IN -s " dev[i] suffix " -i wlan+ -p ";print pre "tcp -m tcp --dport 1714:1764 -m conntrack --ctstate NEW -j RETURN";print pre "udp -m udp --dport 1716 -m conntrack --ctstate NEW -j RETURN"}for(i=1;i<=g;i++){split(grant[i],a,",");print "-A YS_AFW_IN -s " a[1] suffix " -i wlan+ -p " a[2] " -m " a[2] " --dport " a[3] " -m conntrack --ctstate NEW -j RETURN"}} }
    {print}' "$MODDIR/$p$f.txt" > "$out"
); }
read_target=none
prepare_read_goals(){
    read_target=$(choose "$CURRENT")
    for family in 4 6; do generate "$CURRENT" "$read_target" "$family" "$LOCK/read-goal$family"; done
}
inspect(){ (
    fam=$1; prefix=$2
    case "$fam" in 4) ipt=/system/bin/iptables;; 6) ipt=/system/bin/ip6tables;; esac
    "$ipt" -w 10 -S > "$prefix.all" || exit 1
    if ! grep -qw YS_AFW_IN "$prefix.all"; then echo absent > "$prefix.kind"; : > "$prefix.owned"; : > "$prefix.rules"; cp "$MODDIR/hooks.txt" "$prefix.missing"; echo 0 > "$prefix.preceding"; echo unknown > "$prefix.placement"; exit 0; fi
    grep -w YS_AFW_IN "$prefix.all" > "$prefix.owned" || exit 1
    grep '^-A YS_AFW_IN ' "$prefix.all" > "$prefix.rules" || exit 1
    kind=
    for p in home public cellular; do
        if cmp -s "$prefix.rules" "$MODDIR/$p$fam.txt"; then kind=$p; break; fi
    done
    if [ -z "$kind" ]; then
        for cfg in "$CURRENT" "$PENDING" "$DESIRED"; do
            [ -f "$cfg" ] || continue
            if [ "$cfg" = "$DESIRED" ] && cmp -s "$CURRENT" "$DESIRED"; then continue; fi
            for p in home public cellular; do
                candidate=$prefix.candidate
                if [ "$cfg" = "$CURRENT" ] && [ "$p" = "$read_target" ] && [ -f "$LOCK/read-goal$fam" ]; then
                    candidate=$LOCK/read-goal$fam
                else generate "$cfg" "$p" "$fam" "$candidate"; fi
                if cmp -s "$prefix.rules" "$candidate"; then kind=$p; break 2; fi
            done
        done
    fi
    [ -n "$kind" ] || exit 1
    # Exact chain plus a subset of exact hooks is recognizable. Duplicates,
    # foreign references and malformed hooks remain a hard refusal.
    : > "$prefix.missing"; : > "$prefix.present"
    while IFS= read -r hook; do
        count=$(grep -Fxc -- "$hook" "$prefix.owned" || :)
        case "$count" in 0) printf '%s\n' "$hook" >> "$prefix.missing";; 1) printf '%s\n' "$hook" >> "$prefix.present";; *) exit 1;; esac
    done < "$MODDIR/hooks.txt"
    { echo '-N YS_AFW_IN'; cat "$prefix.rules" "$prefix.present"; } | sort > "$prefix.expected"
    sort "$prefix.owned" > "$prefix.sorted"
    cmp -s "$prefix.expected" "$prefix.sorted" || exit 1
    awk '/^-A INPUT /{if(/-j YS_AFW_IN$/){last=other;badlast=bad}else{other++;if($0!="-A INPUT -j afwall-input")bad++}}END{print last+0; if(last==0)print "first";else if(last==1&&badlast==0)print "afwall-before";else print "preceding-rules"}' "$prefix.all" > "$prefix.order"
    { read -r n; read -r p; printf '%s\n' "$n" > "$prefix.preceding"; printf '%s\n' "$p" > "$prefix.placement"; } < "$prefix.order"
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
case "$mode" in
 early-apply|evidence) :;;
 audit-check) [ "$(val "$CURRENT" mode)" = manual ] || network_observe;;
 *) network_observe;;
esac
# Local snapshot only; deliberately not a Core protocol, token or transport.
# Never output peer addresses, rule text, configuration hashes or raw errors.
if [ "$mode" = evidence ]; then
    start=$(awk 'NR==1 && $1~/^[0-9]+[.][0-9]+$/{print int($1);exit}' /proc/uptime 2>/dev/null || :)
    [ -n "$start" ] || start=unknown
    [ "$(val "$CURRENT" mode)" = manual ] || network_observe
    prepare_read_goals
    target=$read_target
    echo 'schema=ys-local-evidence-2'
    echo 'source=local-controller'
    echo 'core=not-connected'
    echo 'packet_behavior=not-tested'
    echo "start_uptime_s=$start"
    enabled=yes
    if [ -e "$MODDIR/disable" ] || [ -e "$MODDIR/remove" ]; then enabled=no; fi
    echo "enabled=$enabled"
    pending=no
    [ ! -e "$PENDING" ] || pending=yes
    echo "pending=$pending"
    combined=match
    [ "$enabled" = yes ] && [ "$pending" = no ] || combined=attention
    for family in 4 6; do
        result=unknown
        placement=unknown
        if inspect "$family" "$LOCK/evidence$family" 2>/dev/null; then
            if [ "$(cat "$LOCK/evidence$family.kind")" = absent ]; then
                result=absent
            elif [ -s "$LOCK/evidence$family.missing" ]; then
                result=missing-hooks
            elif cmp -s "$LOCK/read-goal$family" "$LOCK/evidence$family.rules"; then
                result=match
                placement=$(cat "$LOCK/evidence$family.placement")
            else result=profile-mismatch; fi
        fi
        echo "ipv$family=$result"
        echo "placement$family=$placement"
        [ "$result" = match ] && [ "$placement" = first ] || combined=attention
    done
    end=$(awk 'NR==1 && $1~/^[0-9]+[.][0-9]+$/{print int($1);exit}' /proc/uptime 2>/dev/null || :)
    [ -n "$end" ] || end=unknown
    echo "end_uptime_s=$end"
    if [ "$start" = unknown ] || [ "$end" = unknown ]; then combined=attention
    elif [ "$end" -lt "$start" ] || [ "$((end-start))" -gt 30 ]; then combined=attention; fi
    echo "structural_result=$combined"
    echo 'placement_does_not_prove_traversal=yes'
    echo 'coverage=owned-rules-only'
    exit 0
fi
# Periodic audit needs structural checks, not interactive status.
if [ "$mode" = audit-check ]; then
    prepare_read_goals
    read_states
    target=$read_target
    integrity=pass
    if [ -e "$PENDING" ] || [ -e "$MODDIR/disable" ] || [ -e "$MODDIR/remove" ]; then integrity=attention; fi
    for family in 4 6; do
        if [ -s "$LOCK/live$family.missing" ] || ! cmp -s "$LOCK/read-goal$family" "$LOCK/live$family.rules"; then integrity=attention; fi
    done
    printf 'audit_result=%s\naudit_time=%s\n' "$integrity" "$(date +%s)" > "$LOCK/audit"; mv "$LOCK/audit" "$STATE/audit-result"
    echo "integrity=$integrity"
    exit 0
fi
saved=$(val "$CURRENT" profile); savedmode=$(val "$CURRENT" mode)
case "$mode" in
 status|diagnostics)
    echo 'version=2.3.0-rc1'; case "$(cat "$MODDIR/manager-family" 2>/dev/null)" in apatch-family) echo 'manager_family=apatch-family';; kernelsu-family) echo 'manager_family=kernelsu-family';; magisk) echo 'manager_family=magisk';; *) echo 'manager_family=unknown';; esac; echo "android_api=$(/system/bin/getprop ro.build.version.sdk 2>/dev/null || true)"; echo "kernel_release=$(uname -r 2>/dev/null || true)"; echo "profile=$saved"; echo "mode=$savedmode"; echo "detected=$netkind"; echo "target=$(choose "$CURRENT")"
    if [ "$(val "$CURRENT" network)" = none ]; then echo 'network_enrolled=no'; else echo 'network_enrolled=yes'; fi
    if [ "$fingerprint" != none ]; then echo 'fingerprint_available=yes'; else echo 'fingerprint_available=no'; fi
    if network_match "$CURRENT"; then echo 'network_match=yes'; else echo 'network_match=no'; fi
    grep -E '^(device[46]|deny|grant[46])=' "$CURRENT" || :
    echo "network_count=$(grep -Ec '^network(_extra)?=[0-9a-f]{64}$' "$CURRENT" || :)"
    for flag in early repair fast-poll; do if [ -e "$STATE/$flag-enabled" ]; then echo "$flag=yes" | tr '-' '_'; else echo "$flag=no" | tr '-' '_'; fi; done
    for worker in monitor audit; do
        worker_dir=/dev/.ys-hardening-$worker
        hb=$worker_dir/heartbeat
        worker_pid=$(cat "$worker_dir/pid" 2>/dev/null || :)
        worker_state=not-observed
        case "$worker_pid" in ''|*[!0-9]*|0) :;; *)
            if kill -0 "$worker_pid" 2>/dev/null && [ -r "/proc/$worker_pid/cmdline" ] && tr '\000' '\n' < "/proc/$worker_pid/cmdline" 2>/dev/null | grep -Fxq "$MODDIR/$worker.sh"; then worker_state=observed; else worker_state=unverified; fi;;
        esac
        echo "${worker}_process=$worker_state"
        age=unknown
        if [ -f "$worker_dir/heartbeat-uptime" ]; then
            stamp=$(cat "$worker_dir/heartbeat-uptime" 2>/dev/null || :)
            now=$(awk 'NR==1{print int($1);exit}' /proc/uptime 2>/dev/null || :)
            case "$stamp:$now" in *[!0-9:]*|:*|*:) :;; *)
                if [ "$now" -ge "$stamp" ] 2>/dev/null; then age=$((now-stamp)); fi;;
            esac
        fi
        echo "$worker"_age="$age"
        if [ "$worker_state" = observed ] && [ -r "$worker_dir/metrics" ]; then
            epoch=$(cat "$worker_dir/epoch" 2>/dev/null || :)
            case "$epoch" in ''|*[!0-9a-f-]*) :;; *) echo "$worker"_epoch="$epoch";; esac
            awk -v w="$worker" 'NF==4&&$1~/^[0-9]+$/&&$2~/^[0-9]+$/&&$3~/^[0-9]+$/&&$4~/^[0-9]+$/ {print w "_attempts=" $1;print w "_busy=" $2;print w "_errors=" $3;print w "_elapsed_s=" $4}' "$worker_dir/metrics" || :
        fi
    done
    if [ -e "$STATE/repair-paused" ]; then echo 'repair_paused=yes'; else echo 'repair_paused=no'; fi
    if [ -f "$STATE/early-result" ]; then cat "$STATE/early-result"; fi
    if [ -f "$STATE/activity.log" ]; then tail -n 8 "$STATE/activity.log" | sed 's/^/event=/'; fi
    if [ -e "$PENDING" ]; then echo 'pending=yes'; else echo 'pending=no'; fi
    if [ -e "$MODDIR/disable" ] || [ -e "$MODDIR/remove" ]; then echo 'enabled=no'; else echo 'enabled=yes'; fi
    if [ -e "$STATE/auto-paused" ]; then echo 'auto_paused=yes'; else echo 'auto_paused=no'; fi
    if [ -d /dev/.ys-hardening-monitor ]; then echo 'monitor_lock=present'; else echo 'monitor_lock=absent'; fi
    echo "selinux=$(getenforce 2>/dev/null || echo unknown)"
    if [ -e "$STATE/watch-enabled" ]; then echo 'watch=yes'; else echo 'watch=no'; fi
    if [ -f "$STATE/audit-result" ]; then cat "$STATE/audit-result"; else echo 'audit_result=not-run'; fi
    if [ -f "$STATE/backup.conf" ]; then echo 'backup=yes'; else echo 'backup=no'; fi
    prepare_read_goals
    read_states
    target=$read_target
    for family in 4 6; do
        cp "$LOCK/read-goal$family" "$LOCK/goal$family"
        echo "rules$family=$(wc -l < "$LOCK/live$family.rules" | tr -d ' ')"
        echo "missing$family=$(wc -l < "$LOCK/live$family.missing" | tr -d ' ')"
        echo "preceding$family=$(cat "$LOCK/live$family.preceding")"
        echo "placement$family=$(cat "$LOCK/live$family.placement")"
        if cmp -s "$LOCK/goal$family" "$LOCK/live$family.rules"; then echo "match$family=yes"; else echo "match$family=no"; fi
        # Use the same inspected snapshot; avoid an extra netfilter query per family.
        if grep -E '^(-P OUTPUT |\-A OUTPUT )' "$LOCK/live$family.all" > "$LOCK/output$family"; then
            if grep -q 'WNE.*_anchor' "$LOCK/output$family"; then echo "wonhee$family=anchor-present"; else echo "wonhee$family=not-observed"; fi
            if grep -q -- '-j afwall$' "$LOCK/output$family"; then echo "afwall$family=anchor-present"; else echo "afwall$family=not-observed"; fi
        fi
    done
    if [ "$mode" = diagnostics ]; then
        echo '===== Owned chains and hooks ====='; cat "$LOCK/live4.owned" "$LOCK/live6.owned"
        echo '===== INPUT/OUTPUT hook order ====='
        for family in 4 6; do case "$family" in 4) ipt=/system/bin/iptables;; 6) ipt=/system/bin/ip6tables;; esac; "$ipt" -w 10 -S INPUT; "$ipt" -w 10 -S OUTPUT; "$ipt" -w 10 -S afwall-input || :; done
        echo '===== Recent local events ====='; [ ! -f "$STATE/activity.log" ] || tail -n 40 "$STATE/activity.log"
        if [ -f "$STATE/repair-error.log" ]; then echo '===== Last automatic repair refusal ====='; tail -n 20 "$STATE/repair-error.log"; fi
    fi
    if [ ! -e "$PENDING" ] && [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] && [ ! -s "$LOCK/live4.missing" ] && [ ! -s "$LOCK/live6.missing" ] && cmp -s "$LOCK/goal4" "$LOCK/live4.rules" && cmp -s "$LOCK/goal6" "$LOCK/live6.rules"; then integrity=pass; else integrity=attention; fi
    echo "integrity=$integrity"
    exit 0;;
 backup)
    [ ! -e "$PENDING" ] || fail 'Resolve pending configuration first'
    cp "$CURRENT" "$LOCK/backup"; mv "$LOCK/backup" "$STATE/backup.conf"; record 'configuration backup saved'; echo 'PASS: local configuration backed up'; exit 0;;
 early|repair|fast-poll)
    case "$2" in
      on) [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || fail 'Module disabled'; if [ "$mode" = repair ]; then [ -e "$STATE/watch-enabled" ] || fail 'Enable integrity watch first'; rm -f "$STATE/repair-paused"; fi; touch "$STATE/$mode-enabled";;
      off) rm -f "$STATE/$mode-enabled";; *) fail 'Expected on/off';;
    esac
    record "$mode $2"; echo "PASS: $mode $2"; exit 0;;
 watch)
    case "$2" in
      on) [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || fail 'Module disabled'; touch "$STATE/watch-enabled"; rm -f "$STATE/audit-result"; start_audit;;
      off) rm -f "$STATE/watch-enabled" "$STATE/repair-enabled";;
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
if [ "$mode" = early-apply ]; then
    [ -e "$STATE/early-enabled" ] || exit 0
    boot_stage=$(/system/bin/getprop sys.boot_completed 2>/dev/null) || fail 'Cannot determine boot stage'
    case "$boot_stage" in ''|0) :;; *) fail 'Boot stage is no longer early; defer to normal apply';; esac
    [ ! -e "$PENDING" ] || fail 'Pending config; defer to boot completion'
fi
if [ "$mode" = repair-tick ]; then
    [ -e "$STATE/repair-enabled" ] && [ -e "$STATE/watch-enabled" ] && [ ! -e "$STATE/repair-paused" ] || exit 0
    [ ! -e "$PENDING" ] || fail 'Pending configuration; recovery paused'
fi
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
 network) case "$2" in
    enroll) [ "$netkind" = wifi ] && [ "$fingerprint" != none ] || fail 'No validated, identifiable default Wi-Fi'; if ! network_match "$DESIRED"; then if [ "$(val "$DESIRED" network)" = none ]; then setval "$DESIRED" network "$fingerprint"; else printf 'network_extra=%s\n' "$fingerprint" >> "$DESIRED"; fi; fi;;
    forget) [ "$netkind" = wifi ] && [ "$fingerprint" != none ] || fail 'No identifiable current Wi-Fi'; if [ "$fingerprint" = "$(val "$DESIRED" network)" ]; then first=$(val "$DESIRED" network_extra | head -n 1); if [ -n "$first" ]; then edit_entry remove "network_extra=$first"; else first=none; fi; setval "$DESIRED" network "$first"; else edit_entry remove "network_extra=$fingerprint"; fi;;
    clear) sed '/^network_extra=/d' "$DESIRED" > "$LOCK/edit"; mv "$LOCK/edit" "$DESIRED"; setval "$DESIRED" network none;; *) fail 'Expected enroll/forget/clear';; esac; change=yes;;
 policy) valid_profile "$3" && iface_ok "$4" && proto_ok "$5" && port_ok "$6" || fail 'Invalid policy; use profile, interface, tcp/udp and port 1024-65535'; edit_entry "$2" "deny=$3,$4,$5,$6"; change=yes;;
 service) canonical=$(canon "$3") || fail 'Invalid local IP'; family=${canonical%% *}; address=${canonical#* }; proto_ok "$4" && port_ok "$5" || fail 'Invalid protocol/port'; grep -Fxq "device$family=$address" "$DESIRED" || fail 'Register device first'; edit_entry "$2" "grant$family=$address,$4,$5"; change=yes;;
 device)
    canonical=$(canon "$3") || fail 'Invalid address: use private IPv4, IPv6 ULA or link-local literal'
    family=${canonical%% *}; address=${canonical#* }; entry="device$family=$address"
    case "$2" in add) if ! grep -Fxq "$entry" "$DESIRED"; then printf '%s\n' "$entry" >> "$DESIRED"; fi;; remove) grep -Fxv "$entry" "$DESIRED" > "$LOCK/edit"; mv "$LOCK/edit" "$DESIRED"; awk -v prefix="grant$family=$address," 'index($0,prefix)!=1' "$DESIRED" > "$LOCK/edit"; mv "$LOCK/edit" "$DESIRED";; *) fail 'Expected add/remove';; esac; change=yes;;
esac
config_ok "$DESIRED" || fail 'Invalid proposed configuration (maximum 32 trusted entries)'
case "$mode" in stop|remove) goal=absent;; early-apply) goal=cellular;; *) goal=$(choose "$DESIRED");; esac
read_states
if [ "$mode" = repair-tick ]; then
    # Recovery is only missing hooks or an entirely absent owned chain.
    # A known but different profile is a configuration/transition issue, not a repair target.
    needs=no
    for family in 4 6; do
        generate "$CURRENT" "$goal" "$family" "$LOCK/repairgoal$family"
        if [ "$(cat "$LOCK/live$family.kind")" != absent ]; then cmp -s "$LOCK/repairgoal$family" "$LOCK/live$family.rules" || { echo 'Recovery skipped: different known profile'; exit 0; }; fi
        [ ! -s "$LOCK/live$family.missing" ] || needs=yes
    done
    [ "$needs" = yes ] || exit 0
    countfile=/dev/.ys-hardening-repair-count
    count=$(cat "$countfile" 2>/dev/null || echo 0); case "$count" in ''|*[!0-9]*) fail 'Invalid recovery budget';; esac
    [ "$count" -lt 3 ] || fail 'Three automatic repair attempts per boot exhausted'
    printf '%s\n' "$((count+1))" > "$countfile"
fi
for family in 4 6; do
    state=$(cat "$LOCK/live$family.kind")
    txn=$LOCK/txn$family
    if [ "$goal" = absent ]; then
        if [ "$state" != absent ]; then { echo '*filter'; sed 's/^-A INPUT /-D INPUT /' "$LOCK/live$family.present"; echo '-F YS_AFW_IN'; echo '-X YS_AFW_IN'; echo COMMIT; } > "$txn"; fi
    else
        generate "$DESIRED" "$goal" "$family" "$LOCK/goal$family"
        if ! cmp -s "$LOCK/goal$family" "$LOCK/live$family.rules" || [ -s "$LOCK/live$family.missing" ]; then
            { echo '*filter'; if [ "$state" = absent ]; then echo ':YS_AFW_IN - [0:0]'; cat "$LOCK/goal$family"; elif ! cmp -s "$LOCK/goal$family" "$LOCK/live$family.rules"; then echo '-F YS_AFW_IN'; cat "$LOCK/goal$family"; fi; sed 's/^-A INPUT /-I INPUT 1 /' "$LOCK/live$family.missing" | awk '{a[NR]=$0}END{for(i=NR;i>0;i--)print a[i]}'; echo COMMIT; } > "$txn"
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
    else [ ! -s "$LOCK/live$family.missing" ] && cmp -s "$LOCK/goal$family" "$LOCK/live$family.rules" || fail "IPv$family post-commit verification failed"; fi
done
if [ "$change" = yes ]; then mv "$PENDING" "$CURRENT"; else rm -f "$PENDING"; fi
printf '%s\n' "$goal" > "$STATE/.target"; mv "$STATE/.target" "$STATE/last-target"
if [ "$mode" = apply ] || [ "$change" = yes ]; then rm -f "$STATE/auto-paused"; fi
record "$mode -> $goal"
echo "PASS: both families $goal (structural verification only)"
if [ "$goal" != absent ] && [ -e "$STATE/watch-enabled" ] && [ "$mode" != auto-tick ] && [ "$mode" != early-apply ] && [ "$mode" != repair-tick ]; then start_audit; fi
if [ "$goal" != absent ] && [ "$(val "$CURRENT" mode)" = auto ] && [ "$mode" != auto-tick ] && [ "$mode" != early-apply ] && [ "$mode" != repair-tick ]; then start_monitor; fi
