# YS Hardening — Experimental research

> **EXPERIMENTAL — not an active consumer product.** Development is on hold except for narrowly scoped, evidence-driven experiments. No app requires this project; existing source, releases and historical results are preserved. It is not part of the public studio product lineup.

**Yooshastan Studios · Independent inbound firewall hardening for rooted Android**

## Project intent and experimental status — 2026-11-30

YS Hardening is a standalone practical experiment in narrowly scoped inbound filtering on rooted Android, not a replacement for AFWall+, an additional VPN, or a required component of the studio ecosystem. The existing controller, configuration, release history and device-specific acceptance remain intact. If AFWall+ or the platform already meets a user's needs, there is no reason to install an additional module merely for ecosystem integration.

The useful question is whether this module's own inbound discovery restrictions, local trust profiles or optional diagnostics offer an incremental benefit over an otherwise identical setup. The [2.3.0 RC2 acceptance record](https://github.com/yooshastan/YS-Hardening/blob/research/kernel-tunes-telemetry-230/ACCEPTANCE-2.3.0.md) documents ten owner-reported passing checks on FolkPatch, including IPv4/IPv6 integrity, controlled restriction/restoration and AFWall+/Wonhee coexistence. This supports tested functionality, not universal compatibility, additional security effectiveness, continuous leak protection or quantitative performance improvement. Public release status is distinct from candidate acceptance.

Kernel Tunes telemetry research is suspended. Do not enable new collection, add a Core/KPM dependency, expand firewall ownership, or delay independent app releases for integration. Preserve historical research branches and local evidence. No cloud collection or data monetization is an active project goal.

If further investigation is requested, test a specific question on the owner's device: compare the same AFWall+/Wonhee setup with and without the relevant owned inbound policy, use controlled non-sensitive traffic, verify expected allow/deny and restoration, and document limitations. Only retain additional complexity if it solves a real problem. No broad automatic tuning or new privileged service is needed.

The original version-specific documentation below is retained as historical and operational context; it is not a claim that every branch or later candidate has been publicly released.

YS Hardening is a standalone, systemless APatch/FolkPatch module designed to coexist with AFWall+ application permissions and Wonhee VPN. It manages only its exact-owned `YS_AFW_IN` IPv4/IPv6 filter chains and three INPUT hooks per family. No global OUTPUT policies, DNS, routing, SELinux or third-party firewall chains are modified by its controller.

## Status

- v1.9.0 RC1 passed all eight owner-reported acceptance tests on a rooted Pixel 8a with FolkPatch. Retain that ZIP for rollback.
- v2.0.0 is the accepted stable build for the tested FolkPatch environment: unchanged filtering and controller behavior, updated metadata and documentation. Owner-reported device acceptance: 10/10 passed on Pixel 8a running FolkPatch, including upgrade/configuration preservation, WebUI/integrity monitoring, backup/restore, automatic profiles/trusted devices, emergency disable/removal, reenable/reboot restoration, AFWall+ compatibility, Wonhee routing/migration, sampled IP/DNS leak checks, and RCS/Wi-Fi calling. This is device-specific acceptance, not universal compatibility or continuous protection proof. Host simulations are not Android kernel tests.
- FolkPatch device-tested on RC1 and v2.0.0; APatch targeted but not separately device-tested. This installer requires the APatch-compatible installer environment. KernelSU and Magisk are not supported by this installer.

## Installation and first test

1. Preserve the v1.9.0 RC1 ZIP. Keep both AFWall+ custom script fields empty.
2. Stop Wonhee, turn on airplane mode and turn Wi-Fi off. Install the module ZIP through FolkPatch/APatch's module manager, reboot and unlock while offline.
3. Open YS Hardening from the manager's module WebUI entry. Refresh status. Initial configuration is manual Home unless a saved profile is migrated. No trusted devices or enrolled network initially. Exact baseline counts: Home 34, Public 38, Cellular 40 total rules; six hooks. Try manual switching offline first.
4. Reconnect on a trusted network and start Wonhee. Check Brave/Exit A, Chrome/Exit B, Moka/Home, AFWall+ rule application, IP/DNS leak tests, RCS/Wi-Fi calling. Use non-sensitive traffic for tests.
5. Only then enroll your own validated Wi-Fi, add a trusted test device, and opt into automatic selection. Verify on real Wi-Fi/cellular changes and unknown Wi-Fi, including return Home. Disable automatic mode if behavior is unexpected.

## WebUI

The bundled local `webroot/index.html` uses the manager's `ksu.exec` callback bridge, fixed command verbs, a shell allowlist, and literal IP validation. It has status, profiles, trusted networks/devices, activity/diagnostics and settings tabs, Candy Pink, dark, light and system themes. No CDN, analytics or network requests. If bridge is unavailable, use ADB. Reports may include trusted IP selectors; review before sharing.

## Profiles and network trust

Home without devices exactly matches v1.7.0. Public blocks NEW inbound UDP discovery destinations 1900, 1716, 5353, 5355 on `wlan+` and `eth+`; Cellular adds `rmnet+`. This is targeted inbound discovery restriction, not comprehensive isolation. Existing connections and essential DHCP/ICMPv6 behavior remain unchanged.

Trusted-device registry permits only literal RFC1918/link-local IPv4 (conservatively excluding final octets 0/255) or IPv6 ULA/link-local addresses. Each adds two Home-only Wi-Fi inbound NEW rules: TCP 1714–1764 and UDP 1716. RETURN continues downstream firewall enforcement. No general LAN allowlist, automatic peer authentication, or outbound exceptions. Address spoofing and IP changes are possible; use KDE Connect application authentication and revoke obsolete entries. Established traffic is not forcibly torn down when leaving Home.

Automatic mode is off on a fresh installation; upgrades preserve configuration. It observes Android's default physical network from `dumpsys connectivity` approximately every 8 seconds; missing/unrecognized output uses Public, mobile uses Cellular, matching enrolled Wi-Fi uses Home. Enrollment stores a local SHA-256 fingerprint of SSID/BSSID/IPv4 gateway from a validated Wi-Fi network. This is a heuristic, **not authenticated network identity**; a hostile network can spoof it, AP roaming can invalidate it, and there is a polling/transaction transition window. A manual Home selection explicitly overrides auto mode. No guarantee of continuous protection during a transition; only enable after testing. Auto changes do not rewrite unknown rule sets; a failure pauses the monitor. Status reports a monitor lock, not proof of process liveness. There is no continuous integrity repair watchdog.

## CLI

All commands can be run from Fedora using USB ADB. Substitute the desired arguments:

```sh
adb shell "su -c 'sh /data/adb/modules/ys_hardening/control.sh status'"
adb shell "su -c 'sh /data/adb/modules/ys_hardening/control.sh profile public'"
adb shell "su -c 'sh /data/adb/modules/ys_hardening/control.sh network enroll'"
adb shell "su -c 'sh /data/adb/modules/ys_hardening/control.sh device add 192.168.1.20'"
adb shell "su -c 'sh /data/adb/modules/ys_hardening/control.sh auto on'"
adb shell "su -c 'sh /data/adb/modules/ys_hardening/control.sh auto off'"
adb shell "su -c 'sh /data/adb/modules/ys_hardening/control.sh diagnostics'"
adb shell "su -c 'sh /data/adb/modules/ys_hardening/control.sh counters'"
```

`device remove ADDRESS`, `network clear`, `apply`, and `stop` are supported. Manual recovery: stop Wonhee, go offline, run `apply` to reconcile recognized rules to committed config or `stop` to disable and remove owned rules. If unexpected rules are refused, do not flush the firewall; disable the module and reboot offline. `stop` writes the manager disable marker. Reenable from the module manager and reboot offline. Manager disable alone may not remove live rules until reboot. Configuration is in root-only `/data/adb/ys_hardening_state`, retained across updates and removal. No automatic state deletion. Boot installation is after boot completion; no early-boot guarantee.

Both dry runs precede commits. IPv4 and IPv6 have separate transactions. A config change stages a pending file; if one commit fails, `apply` can reconcile known current/pending variants back to the last committed configuration. Unknown rules and duplicate hooks refuse mutation. No cross-family atomicity or protection guarantee against concurrent third-party changes. Never apply stale full-table snapshots.

## Development

```sh
python3 tests/test_controller.py
node --check module/webroot/app.js
python3 tools/build.py
```

The tests run a simulated netfilter in temporary files, not the host firewall. The build script packages only `module/` into a flashable APM ZIP and writes a SHA-256 file. CI builds the same artifacts; it does not flash devices. Source is prepared for `yooshastan/YS-Hardening`. The update feed references intended GitHub URLs; it becomes usable only after publication and asset verification. Source is licensed under Apache-2.0; see LICENSE. See `RELEASING.md`.

## Ecosystem

- AFWall+: app network permissions
- YS Hardening: inbound filtering and security profiles
- Wonhee VPN: encrypted DNS, multi-tunnel routing and leak protection

Keep those responsibilities independent. For details on risks and test coverage see `CHANGELOG.md` and `module/README.txt`.

## Monitoring and recovery

- `watch on` enables a separate read-only check approximately every 60 seconds (off by default). `watch off` stops future periodic checks; a running check may finish. `audit-check` performs a one-shot check and stores a timestamp and result. No automatic rule repair, no Android framework hooks, no rule changes by the audit. Failed inspection marks attention; lock contention can skip a check. A saved result is historical, not a continuous protection guarantee. The WebUI shows age and stale results on refresh.
- `backup` saves one root-only local configuration snapshot (overwrites previous slot). `restore-config` validates and stages the saved config through the existing controller transaction; it may restore automatic mode. Stop Wonhee and go offline for restore, then check status before reconnecting. Backup is configuration only, not kernel state. On a failed commit use `apply` offline to reconcile the last committed configuration.
- Upgrading preserves the existing root-only config; downgrading to 1.8.0 offline retains it too. Disable the audit watch before downgrade; its files are ignored by 1.8.0. Boot application remains post-boot, and no Magisk, KernelSU or LSPosed compatibility is claimed.
- LSPosed may be considered later for optional application API diagnostics. Kernel filtering remains authoritative; no LSPosed dependency or companion APK in this release.

## Updates and release status

The manager may check the HTTPS update manifest declared in `module.prop`. This is metadata only: the module and WebUI do not download or install updates. The intended GitHub URLs will not work until the repository and release are public. Install reviewed ZIPs manually in the meantime. A checksum detects corruption, not publisher authenticity. This build is not a universal firewall or VPN; no early-boot or continuous transition protection is promised.
