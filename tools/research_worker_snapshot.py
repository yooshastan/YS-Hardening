#!/usr/bin/env python3
"""Owner-authorized read-only snapshots of existing YS Hardening worker counters."""
import argparse
import json
import pathlib
import re
import shlex
import subprocess
import time
import uuid

# Fixed read-only command; no user-supplied paths, no worker invocation.
REMOTE = """
d=/dev/.ys-hardening-monitor
IFS= read -r a < "$d/epoch" || exit 2
IFS=' ' read -r up rest < /proc/uptime || exit 2
IFS= read -r hb < "$d/heartbeat-uptime" || exit 2
IFS= read -r m < "$d/metrics" || exit 2
IFS= read -r b < "$d/epoch" || exit 2
[ "$a" = "$b" ] || exit 3
printf '%s\n' "$a" "${up%%.*}" "$hb" "$m"
"""
MAX = (1 << 63) - 1
NAMES = ("attempts", "busy", "errors", "elapsed_seconds")
def parse(raw):
    if not isinstance(raw, str) or len(raw) > 256:
        raise ValueError("invalid length")
    lines = raw.strip().splitlines()
    if len(lines) != 4:
        raise ValueError("invalid shape")
    epoch = uuid.UUID(lines[0])
    if epoch.version != 4 or str(epoch) != lines[0]:
        raise ValueError("invalid worker epoch")
    fields = lines[1:3] + lines[3].split()
    if len(fields) != 6 or any(not re.fullmatch(r"[0-9]{1,19}", x) for x in fields):
        raise ValueError("invalid counters")
    up, hb, attempts, busy, errors, elapsed = map(int, fields)
    if max(up, hb, attempts, busy, errors, elapsed) > MAX or hb > up or up-hb > 30:
        raise ValueError("stale or invalid heartbeat")
    if busy + errors > attempts:
        raise ValueError("inconsistent counts")
    return epoch, up, (attempts, busy, errors, elapsed)

def delta(first, last):
    if first is None or last is None:
        return None
    e1, t1, v1 = first
    e2, t2, v2 = last
    if e1 != e2 or t2 <= t1 or any(b < a for a,b in zip(v1,v2)):
        return None
    values = tuple(b-a for a,b in zip(v1,v2))
    if values[1] + values[2] > values[0]:
        return None
    return {"device_interval_seconds":t2-t1, **dict(zip(NAMES, values))}

def read(serial):
    command = ["adb", "-s", serial, "shell", "su -c " + shlex.quote(REMOTE)]
    try:
        p = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
        if p.returncode != 0:
            return None
        return parse(p.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError, UnicodeError):
        return None

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--serial", required=True)
    p.add_argument("--root-read", action="store_true", required=True,
                   help="Explicitly permit only the fixed existing worker counter reads")
    p.add_argument("--seconds", type=int, default=60)
    p.add_argument("--output", type=pathlib.Path, required=True)
    a = p.parse_args()
    if not 15 <= a.seconds <= 600:
        p.error("seconds must be 15..600")
    if a.output.exists():
        p.error("output already exists")
    start = read(a.serial)
    if start is None:
        result = None
    else:
        time.sleep(a.seconds)
        result = delta(start, read(a.serial))
    report = {"schema":1, "app":"ys_hardening", "source":"existing_worker_counters",
              "status":"observed" if result is not None else "unavailable",
              "window":result, "limitations":"elapsed whole seconds, not CPU; same worker epoch required; not proof of firewall health or continuous activity"}
    # Local exclusive creation; no identifiers, epochs, paths or raw output.
    import os
    fd = os.open(a.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    return 0 if result is not None else 1

if __name__ == "__main__":
    raise SystemExit(main())
