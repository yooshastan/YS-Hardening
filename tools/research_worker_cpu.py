#!/usr/bin/env python3
"""Local read-only YS Hardening 2.3.0 monitor accounting, no module install."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import time
import uuid

# Read only the monitor's own accounting. Do not enumerate other processes.
REMOTE = r"""
set -f
d=/dev/.ys-hardening-monitor
IFS= read -r epoch < "$d/epoch" || exit 2
IFS= read -r pid < "$d/pid" || exit 2
case "$pid" in ''|*[!0-9]*) exit 2;; esac
[ "${#pid}" -le 10 ] && [ "$pid" -gt 1 ] || exit 2
IFS=' ' read -r before rest < /proc/uptime || exit 2
IFS= read -r stat < "/proc/$pid/stat" || exit 2
[ "${stat%% *}" = "$pid" ] || exit 2
tail=${stat##*) }
[ "$tail" != "$stat" ] || exit 2
set -- $tail
[ "$#" -ge 20 ] || exit 2
shift 11
# Original proc stat fields 14,15,16,17,22 (own and waited child CPU ticks, start time).
u=$1; s=$2; cu=$3; cs=$4; start=$9
IFS= read -r hb < "$d/heartbeat-uptime" || exit 2
IFS= read -r counters < "$d/metrics" || exit 2
IFS=' ' read -r after rest < /proc/uptime || exit 2
IFS= read -r pid2 < "$d/pid" || exit 2
IFS= read -r epoch2 < "$d/epoch" || exit 2
[ "$pid" = "$pid2" ] && [ "$epoch" = "$epoch2" ] || exit 3
printf '%s\n' "$epoch" "$pid $start" "$before $after" "$hb" "$counters" "$u $s $cu $cs"
"""
MAX = (1 << 63) - 1
COUNTERS = ("attempts", "busy", "errors", "elapsed_seconds",
            "monitor_user_ticks", "monitor_system_ticks", "waited_children_user_ticks",
            "waited_children_system_ticks")

def ints(line, n):
    parts = line.split()
    if len(parts) != n or any(not re.fullmatch(r"[0-9]{1,19}", x) for x in parts):
        raise ValueError("counter format")
    vals = tuple(map(int, parts))
    if any(x > MAX for x in vals):
        raise ValueError("counter range")
    return vals

def centiseconds(s):
    if not re.fullmatch(r"[0-9]{1,12}\.[0-9]{2}", s):
        raise ValueError("uptime format")
    a,b = s.split(".")
    return int(a)*100+int(b)

def parse(raw):
    if not isinstance(raw,str) or len(raw)>512:
        raise ValueError("report length")
    lines = raw.strip().splitlines()
    if len(lines)!=6:
        raise ValueError("report shape")
    epoch = uuid.UUID(lines[0])
    if epoch.version!=4 or str(epoch)!=lines[0]:
        raise ValueError("epoch")
    pid,start = ints(lines[1],2)
    if pid<=1 or pid>2**31-1 or start<=0:
        raise ValueError("worker identity")
    times = lines[2].split()
    if len(times)!=2:
        raise ValueError("uptime bracket")
    lo,hi = map(centiseconds,times)
    hb, = ints(lines[3],1)
    v = ints(lines[4],4)+ints(lines[5],4)
    if hi<lo or hi-lo>50 or hb*100>hi or hi-hb*100>3000:
        raise ValueError("stale or unbounded sample")
    if v[1]+v[2]>v[0]:
        raise ValueError("inconsistent counters")
    return (epoch,pid,start),lo,hi,v

def delta(first,last):
    if first is None or last is None:
        return None
    key,lo,hi,v = first
    key2,lo2,hi2,w = last
    if key!=key2 or lo2<=hi or any(b<a for a,b in zip(v,w)):
        return None
    diffs=tuple(b-a for a,b in zip(v,w))
    if diffs[1]+diffs[2]>diffs[0]:
        return None
    return {"start_uptime_bounds_ms":[lo*10,hi*10],
            "end_uptime_bounds_ms":[lo2*10,hi2*10],
            "interval_min_ms":(lo2-hi)*10,"interval_max_ms":(hi2-lo)*10,
            **dict(zip(COUNTERS,diffs))}

def read(serial):
    try:
        p=subprocess.run(["adb","-s",serial,"shell","su -c "+shlex.quote(REMOTE)],
                         capture_output=True,text=True,timeout=10,check=False)
        return parse(p.stdout) if p.returncode==0 else None
    except (OSError,ValueError,UnicodeError,subprocess.TimeoutExpired):
        return None

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--serial",required=True)
    p.add_argument("--root-read",action="store_true",required=True)
    p.add_argument("--seconds",type=int,default=60)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    if not 15<=a.seconds<=600 or a.output.exists():
        p.error("seconds must be 15..600 and output must not exist")
    first=read(a.serial)
    last=None
    if first is not None:
        time.sleep(a.seconds)
        last=read(a.serial)
    window=delta(first,last)
    report={"schema":1,"app":"ys_hardening","source":"worker_cpu_accounting_230",
            "status":"observed" if window is not None else "unavailable",
            "window":window,
            "limitations":"Monitor and waited children only; kernel CPU ticks, not milliseconds or percent. Live/unwaited children and independent audit worker excluded. Existing tick elapsed is whole seconds. Bracket is not atomic. No firewall correctness inference."}
    fd=os.open(a.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    return 0 if window is not None else 1

if __name__=="__main__":
    raise SystemExit(main())
