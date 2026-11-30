# YS Hardening

**Yooshastan Studios · Independent inbound firewall hardening for rooted Android**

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
