#!/usr/bin/env python3
"""Read-only (no policy changes) Beta 2 ADB qualification collector."""
import argparse
import json
import pathlib
import re
import statistics
import subprocess
import time

MODULE = "/data/adb/modules/ys_hardening"
STATUS = {
    "version": r"2\.3\.0-beta2", "enabled": "yes|no", "pending": "yes|no",
    "mode": "auto|manual", "watch": "yes|no", "repair": "yes|no",
    "auto_paused": "yes|no", "repair_paused": "yes|no",
    "selinux": "Enforcing|Permissive|Disabled|unknown", "integrity": "pass|attention",
    "match4": "yes|no", "match6": "yes|no", "missing4": r"\d+", "missing6": r"\d+",
    "placement4": "first|afwall-before|preceding-rules|unknown",
    "placement6": "first|afwall-before|preceding-rules|unknown",
    "audit_result": "pass|attention|not-run",
}
for worker in ("monitor", "audit"):
    for field, pattern in (("process", "observed|unverified|not-observed"),
                           ("age", r"\d+|unknown"), ("attempts", r"\d+"),
                           ("busy", r"\d+"), ("errors", r"\d+"), ("elapsed_s", r"\d+")):
        STATUS[worker + "_" + field] = pattern
EVIDENCE = {
    "schema": "ys-local-evidence-2", "source": "local-controller",
    "core": "not-connected", "packet_behavior": "not-tested",
    "enabled": "yes|no", "pending": "yes|no",
    "ipv4": "match|absent|missing-hooks|profile-mismatch|unknown",
    "ipv6": "match|absent|missing-hooks|profile-mismatch|unknown",
    "placement4": "first|afwall-before|preceding-rules|unknown",
    "placement6": "first|afwall-before|preceding-rules|unknown",
    "start_uptime_s": r"\d+|unknown", "end_uptime_s": r"\d+|unknown",
    "structural_result": "match|attention",
    "coverage": "owned-rules-only", "placement_does_not_prove_traversal": "yes",
}

def select_fields(output, schema):
    values, invalid = {}, set()
    for line in output.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in schema:
            continue
        if key in values or key in invalid or not re.fullmatch(schema[key], value):
            invalid.add(key)
            values.pop(key, None)
        else:
            values[key] = value
    return values, sorted(invalid)

def evidence_ok(fields):
    return (set(EVIDENCE) <= fields.keys()
            and fields["ipv4"] == fields["ipv6"] == "match"
            and fields["enabled"] == "yes" and fields["pending"] == "no"
            and fields["placement4"] in ("first", "afwall-before")
            and fields["placement6"] in ("first", "afwall-before")
            and fields["structural_result"] == (
                "match" if fields["placement4"] == fields["placement6"] == "first" else "attention")
            and fields["start_uptime_s"].isdigit() and fields["end_uptime_s"].isdigit()
            and 0 <= int(fields["end_uptime_s"]) - int(fields["start_uptime_s"]) <= 30)

def worker_delta(before, after, worker):
    keys = [worker + "_" + k for k in ("attempts", "busy", "errors", "elapsed_s")]
    if not all(k in before and k in after for k in keys):
        return None
    delta = {k.split("_", 1)[1]: int(after[k])-int(before[k]) for k in keys}
    return delta if min(delta.values()) >= 0 else None

def collect(serial, command, schema):
    args = ["adb"] + (["-s", serial] if serial else [])
    start = time.monotonic()
    try:
        result = subprocess.run(args + ["shell", "su", "-c", "'" + command + "'"],
                                capture_output=True, text=True, timeout=75)
    except (OSError, subprocess.TimeoutExpired):
        return {"exit": None, "fields": {}, "invalid": [], "host_elapsed_s": None}
    elapsed = round(time.monotonic() - start, 3)
    fields, invalid = select_fields(result.stdout, schema)
    return {"exit": result.returncode, "fields": fields, "invalid": invalid,
            "host_elapsed_s": elapsed}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", help="Explicit adb device serial (not included in report)")
    parser.add_argument("--samples", type=int, choices=range(3, 11), default=5)
    parser.add_argument("--observe-seconds", type=int, default=70)
    parser.add_argument("--output", type=pathlib.Path, default=pathlib.Path("ys-hardening-beta2-qualification.json"))
    args = parser.parse_args()
    if not 0 <= args.observe_seconds <= 600:
        parser.error("observe-seconds must be 0–600")
    def status():
        return collect(args.serial, "sh " + MODULE + "/control.sh status", STATUS)
    def status_retry():
        result = status()
        for _ in range(3):
            if result["exit"] != 75:
                break
            time.sleep(2)
            result = status()
        return result
    def get_version():
        return collect(args.serial, "cat " + MODULE + "/module.prop",
                       {"id": "ys_hardening", "version": r"2\.3\.0-beta2", "versionCode": "23002"})
    version = get_version()
    if version["exit"] != 0 or len(version["fields"]) != 3 or version["invalid"]:
        parser.exit(2, "Wrong module version or ADB/root unavailable; no qualification performed.\n")
    first = status_retry()
    samples = []
    for _ in range(args.samples):
        sample = collect(args.serial, "sh " + MODULE + "/control.sh evidence", EVIDENCE)
        sample["structural_observation_ok"] = sample["exit"] == 0 and not sample["invalid"] and evidence_ok(sample["fields"])
        samples.append(sample)
        time.sleep(2)
    if args.observe_seconds:
        time.sleep(args.observe_seconds)
    last = status_retry()
    last_version = get_version()
    comparable = last_version["exit"] == 0 and last_version["fields"] == version["fields"] and not last_version["invalid"]
    good_times = [x["host_elapsed_s"] for x in samples if x["structural_observation_ok"]]
    report = {
        "schema": "ys-hardening-beta2-qualification-1",
        "version": version, "version_end": last_version,
        "status_start": first, "status_end": last, "evidence_samples": samples,
        "successful_structural_samples": len(good_times),
        "host_adb_elapsed_median_s": statistics.median(good_times) if good_times else None,
        "host_adb_elapsed_note": "Includes adb overhead; not directly comparable to device-only 2.79s baseline.",
        "worker_counter_deltas": {w: worker_delta(first["fields"], last["fields"], w)
                                  for w in ("monitor", "audit")} if comparable and first["exit"] == last["exit"] == 0 else {},
        "worker_counter_note": "Coarse elapsed work, not CPU or battery; worker restart may invalidate deltas.",
        "packet_enforcement": "not-tested",
        "functional_compatibility": "not-tested",
        "sustained_battery_impact": "not-tested",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive create: never overwrite a prior report.
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print("Report:", args.output)
    print("Structural samples:", len(good_times), "/", args.samples)
    print("Host/ADB median seconds:", report["host_adb_elapsed_median_s"])
    # Even perfect structure is not full acceptance.
    return 0 if comparable and len(good_times) == args.samples else 1

if __name__ == "__main__":
    raise SystemExit(main())
