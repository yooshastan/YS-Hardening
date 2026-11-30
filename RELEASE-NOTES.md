# YS Hardening 2.3.0 Beta 2 — performance and compatibility candidate

Version code 23002. Based on Beta 1 (a3cb8c4). Owner reported exact IPv4/IPv6 matches, no missing hooks, AFWall+ preceding the hooks, both workers observed, SELinux Enforcing, and evidence elapsed 2.79s. Packet enforcement and sustained overhead not established.

- Evidence schema 2 distinguishes exact sole AFWall+ predecessor from other earlier rules. Both remain attention for traversal uncertainty; no reordering or third-party policy changes.
- Periodic audit skips interactive status overhead, uses the same structural checks and retains attention-on-unknown. Manual evidence/audit omit connectivity dump; automatic selection remains unchanged. Duplicate desired/current candidate generation avoided.
- Worker heartbeats use monotonic uptime; process-lifetime attempts, busy exits, errors and coarse elapsed seconds count controller calls, not CPU or battery. Audit metrics include repair calls. Restart resets counts. No persistent telemetry.
- WebUI displays placement and worker metrics. No live Core communication, enrollment or KPM. Polling intervals and repair budget unchanged.

## Device acceptance
Keep Beta 1 and known-good rollback configuration. Install offline with Wonhee stopped and reboot. Verify version, configuration, SELinux Enforcing, both families, minimal evidence, worker metrics, audit state, actual inbound restrictions and normal AFWall+/Wonhee/LAN/Navidrome/RCS/Wi-Fi calling. Compare repeated evidence time and worker metrics under comparable conditions. Other root managers experimental. 2.2 final release acceptance remains independently outstanding; do not publish stable.
