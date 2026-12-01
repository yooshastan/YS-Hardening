# YS Hardening

**Yooshastan Studios · Independent inbound firewall hardening for rooted Android**

## Project intent and experimental status — 2026-11-30

YS Hardening is a standalone practical experiment in narrowly scoped inbound filtering on rooted Android, not a replacement for AFWall+, an additional VPN, or a required component of the studio ecosystem. The existing controller, configuration, release history and device-specific acceptance remain intact. If AFWall+ or the platform already meets a user's needs, there is no reason to install an additional module merely for ecosystem integration.

The useful question is whether this module's own inbound discovery restrictions, local trust profiles or optional diagnostics offer an incremental benefit over an otherwise identical setup. The [2.3.0 RC2 acceptance record](https://github.com/yooshastan/YS-Hardening/blob/research/kernel-tunes-telemetry-230/ACCEPTANCE-2.3.0.md) documents ten owner-reported passing checks on FolkPatch, including IPv4/IPv6 integrity, controlled restriction/restoration and AFWall+/Wonhee coexistence. This supports tested functionality, not universal compatibility, additional security effectiveness, continuous leak protection or quantitative performance improvement. Public release status is distinct from candidate acceptance.

Kernel Tunes telemetry research is suspended. Do not enable new collection, add a Core/KPM dependency, expand firewall ownership, or delay independent app releases for integration. Preserve historical research branches and local evidence. No cloud collection or data monetization is an active project goal.

If further investigation is requested, test a specific question on the owner's device: compare the same AFWall+/Wonhee setup with and without the relevant owned inbound policy, use controlled non-sensitive traffic, verify expected allow/deny and restoration, and document limitations. Only retain additional complexity if it solves a real problem. No broad automatic tuning or new privileged service is needed.

The original version-specific documentation below is retained as historical and operational context; it is not a claim that every branch or later candidate has been publicly released.

2.3.0 (23100) is the stable-version candidate based on RC2, for which the owner reported 10/10 acceptance checks passed on FolkPatch. The public release and automatic update feed remain at [2.0.0](https://github.com/yooshastan/YS-Hardening/releases/tag/v2.0.0) until publication verification. Other root managers remain experimental.

- Home, Public Wi-Fi and Cellular profiles; trusted networks and local device service permissions.
- Five-tab local WebUI; optional custom inbound restrictions and trusted-device exceptions under Settings > Advanced Firewall. Default protection does not require custom policies.
- Local structural evidence, compatibility diagnostics, worker counters, activity and backup/restore.
- Optional bounded recovery, non-blocking earlier boot and faster polling. No guarantee of continuous or pre-network protection.
- No additional VPN slot, LSPosed requirement, cloud service, Core dependency, KPM or global OUTPUT/DNS/routing/SELinux mutation.

See [release notes](RELEASE-NOTES.md), [owner acceptance](ACCEPTANCE-2.3.0.md), [release procedure](RELEASING.md) and [advanced feature boundaries](ADVANCED-BETA.md). Preserve a known-good rollback ZIP and compatible local configuration. Stop Wonhee and install offline through a supported root manager, then reboot.

## Development

```sh
for f in module/*.sh; do sh -n "$f" || exit; done
node --check module/webroot/app.js
python3 tests/test_controller.py
python3 tools/build.py
```

Host simulations do not touch the host firewall and are not Android device tests. Owner-reported no noticeable regression is not a quantitative battery/CPU measurement. Source license: Apache-2.0 (see LICENSE).
