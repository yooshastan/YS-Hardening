# YS Hardening 2.3.0 Beta 1 — independent diagnostic candidate

Version code 23001. Based on the unpublished 2.2.0 final candidate 4d04711; its final package and custom inbound packet acceptance remain outstanding. No change to rule generation, enforcement, repair budget, boot timing, update feed or Core enrollment.

- Minimal local evidence in Activity and controller `evidence`: fixed fields, separate IPv4/IPv6 result and placement, bounded observation time (uptime seconds), explicit attention for unknown, absent, missing, mismatched or preceding rules, disabled or pending state. Sequential observations, not atomic and not packet proof. No raw address, rule text, telemetry or Core IPC. No cross-app export protocol.
- Normal status uses the same netfilter snapshot for OUTPUT anchor observations rather than two extra commands per check. Performance improvement is not yet measured on device.
- WebUI distinguishes owned-rule match from packet behavior.
- Added host regression cases for privacy, missing config, partial/unknown evidence, preceding rules, disable and no policy/config mutation.

## Acceptance (offline first, FolkPatch Pixel 8a)
Retain known-good rollback ZIP and configuration. Complete 2.2 acceptance independently before upgrading. Stop Wonhee, go offline, install via manager, reboot and verify version, state preservation, both families, WebUI reports, SELinux Enforcing and rollback. Test new inbound TCP/UDP restriction with controlled LAN peer, both IP families where supported; use fresh connections and compare baseline. Exercise AFWall+, Wonhee, LAN/Navidrome, RCS/Wi-Fi calling, boot/recovery and monitor overhead. No stable release until measured results and compatibility pass. Other root managers experimental. Core remains disconnected; authenticated consumer work and performance optimization beyond snapshot reuse remain future work.
