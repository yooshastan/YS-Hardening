# YS Hardening

**Yooshastan Studios · Independent inbound firewall hardening for rooted Android**

This branch is the **v2.2.0 (22100) unpublished final candidate**, based on the owner-accepted v2.1.0 Beta 1 on FolkPatch. The public stable release remains [v2.0.0](https://github.com/yooshastan/YS-Hardening/releases/tag/v2.0.0), with the stable update feed unchanged. Other root-manager environments have not been device-verified.

Read [ADVANCED-BETA.md](ADVANCED-BETA.md) before installing or using the optional lifecycle and firewall features. Preserve a compatible rollback configuration before enabling new fields. [COMPATIBILITY-BETA.md](COMPATIBILITY-BETA.md) describes the preceding v2.1 compatibility work. See [RC1 device acceptance](RC1-ACCEPTANCE.md) for the current release gates. For stable installation details see the [v2.0.0 documentation](https://github.com/yooshastan/YS-Hardening/tree/v2.0.0).

- Home, Public Wi-Fi and Cellular profiles; multiple trusted networks and local device service permissions.
- Scoped NEW inbound port policies and optional bounded integrity recovery.
- Local module WebUI, timeline, compatibility diagnostics and backup/restore.
- Optional non-blocking earlier boot and faster polling; no guarantee of continuous or pre-network protection.
- No additional VPN slot, no LSPosed dependency, no cloud service, no global OUTPUT/DNS/routing/SELinux mutation.

## Development

```sh
for f in module/*.sh; do sh -n "$f" || exit; done
node --check module/webroot/app.js
python3 tests/test_controller.py
python3 tools/build.py
```

Host simulations do not touch the host firewall and are not Android device tests. See the advanced beta guide for boundaries and test requirements. Source license: Apache-2.0 (see LICENSE). Do not publish this candidate or advance the stable update manifest until final device acceptance and public asset verification.
