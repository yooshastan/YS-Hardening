#!/system/bin/sh
# Best-effort process-lifetime counters; elapsed seconds, not CPU.
attempts=0; busy_count=0; errors=0; elapsed=0
# Random local worker-lifetime marker. No persistence or cross-app trust.
if IFS= read -r epoch < /proc/sys/kernel/random/uuid; then
    case "$epoch" in ''|*[!0-9a-f-]*) :;; *) printf '%s\n' "$epoch" > "$LOCK/epoch" || :;; esac
fi
uptime_s(){
    IFS=' ' read -r up rest < /proc/uptime || return 1
    up=${up%%.*}
    case "$up" in ''|*[!0-9]*) return 1;; esac
    printf '%s\n' "$up"
}
heartbeat(){
    stamp=$(uptime_s) || return 0
    printf '%s\n' "$stamp" > "$LOCK/heartbeat-uptime" || :
}
metric_begin(){ begun=$(uptime_s) || begun=; }
metric_end(){
    rc_metric=$1
    attempts=$((attempts+1))
    case "$rc_metric" in 0) :;; 75) busy_count=$((busy_count+1));; *) errors=$((errors+1));; esac
    ended=$(uptime_s) || ended=
    if [ -n "$begun" ] && [ -n "$ended" ] && [ "$ended" -ge "$begun" ]; then elapsed=$((elapsed+ended-begun)); fi
    if printf '%s %s %s %s\n' "$attempts" "$busy_count" "$errors" "$elapsed" > "$LOCK/.metrics"; then mv "$LOCK/.metrics" "$LOCK/metrics" || :; fi
    return 0
}
