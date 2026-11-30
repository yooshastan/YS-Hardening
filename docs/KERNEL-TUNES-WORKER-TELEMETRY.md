# YS Hardening research telemetry — existing counters only

Read-only Fedora collector against the RC2 worker-metrics implementation. No module files, firewall rules, poll intervals or boot behavior changed. No new module installation. Explicit owner --root-read authorizes reading existing fixed worker epoch, heartbeat, aggregate metrics and /proc/uptime. Missing worker, inaccessible files, stale heartbeat, epoch change, malformed data, nonmonotonic counters or invalid time yield unavailable, not zero. Bracketed worker epoch checks reduce restart confusion but are not proof against a compromised root environment. Whole-second elapsed tick time is not CPU time. No raw IDs, worker epoch, PID, logs, host serial, destinations, app contents or export to network. Reports are local and exclusive-created. No forced monitoring, no configuration change, no production telemetry. Only applicable if installed version already exposes the reviewed counters.

Host command: python3 tools/research_worker_snapshot.py --serial <ADB_SERIAL> --root-read --seconds 60 --output worker-summary.json

Run in parallel with the baseline scan if desired; the coarse interval is not precise cross-app clock alignment. Do not infer causality or firewall correctness. Device verification and overhead assessment remain pending. Tests exercise parser, heartbeat, restart and counter delta semantics only.
