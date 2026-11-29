# YS Hardening

**Yooshastan Studios · Independent inbound firewall hardening for rooted Android**

YS Hardening is a standalone, systemless APatch/FolkPatch module designed to coexist with AFWall+ application permissions and Wonhee VPN. It manages only its exact-owned `YS_AFW_IN` IPv4/IPv6 filter chains and three INPUT hooks per family. No global OUTPUT policies, DNS, routing, SELinux or third-party firewall chains are modified by its controller.

## Status

- v1.7.0 is the device-accepted baseline: manual Home, Public Wi-Fi and Cellular profiles.
- v1.8.0-test is a device-test candidate, not a production or Magisk-certified release. It adds a local WebUI, trusted-device selectors, opt-in polling-based network selection and diagnostics. Host simulations are not Android kernel tests.
- FolkPatch/APatch only in this installer. KernelSU and Magisk support require separate installation/boot/WebUI validation.

## Installation and first test

1. Preserve the v1.7.0 ZIP. Keep both AFWall+ custom script fields empty.
2. Stop Wonhee, turn on airplane mode and turn Wi-Fi off. Install the module ZIP through FolkPatch/APatch's module manager, reboot and unlock while offline.
3. Open YS Hardening from the manager's module WebUI entry. Refresh status. Initial configuration is manual Home unless a saved profile is migrated. No trusted devices or enrolled network initially. Exact baseline counts: Home 34, Public 38, Cellular 40 total rules; six hooks. Try manual switching offline first.
4. Reconnect on a trusted network and start Wonhee. Check Brave/Exit A, Chrome/Exit B, Moka/Home, AFWall+ rule application, IP/DNS leak tests, RCS/Wi-Fi calling. Use non-sensitive traffic for tests.
5. Only then enroll your own validated Wi-Fi, add a trusted test device, and opt into automatic selection. Verify on real Wi-Fi/cellular changes and unknown Wi-Fi, including return Home. Disable automatic mode if behavior is unexpected.

## WebUI

The bundled local `webroot/index.html` uses the manager's `ksu.exec` callback bridge, fixed command verbs, a shell allowlist, and literal IP validation. It has status, profiles, trusted networks/devices, activity/diagnostics and settings tabs, Candy Pink, dark, light and system themes. No CDN, analytics or network requests. If bridge is unavailable, use ADB. Reports may include trusted IP selectors; review before sharing.

## Profiles and network trust

Home without devices exactly matches v1.7.0. Public blocks NEW inbound UDP discovery destinations 1900, 1716, 5353, 5355 on `wlan+` and `eth+`; Cellular adds `rmnet+`. This is targeted inbound discovery restriction, not comprehensive isolation. Existing connections and essential DHCP/ICMPv6 behavior remain unchanged.

Trusted-device registry permits only literal RFC1918/link-local IPv4 (conservatively excluding final octets 0/255) or IPv6 ULA/link-local addresses. Each adds two Home-only Wi-Fi inbound NEW rules: TCP 1714–1764 and UDP 1716. RETURN continues downstream firewall enforcement. No general LAN allowlist, automatic peer authentication, or outbound exceptions. Address spoofing and IP changes are possible; use KDE Connect application authentication and revoke obsolete entries. Established traffic is not forcibly torn down when leaving Home.

Automatic mode is off initially. It observes Android's default physical network from `dumpsys connectivity` approximately every 8 seconds; missing/unrecognized output uses Public, mobile uses Cellular, matching enrolled Wi-Fi uses Home. Enrollment stores a local SHA-256 fingerprint of SSID/BSSID/IPv4 gateway from a validated Wi-Fi network. This is a heuristic, **not authenticated network identity**; a hostile network can spoof it, AP roaming can invalidate it, and there is a polling/transaction transition window. A manual Home selection explicitly overrides auto mode. No guarantee of continuous protection during a transition; only enable after testing. Auto changes do not rewrite unknown rule sets; a failure pauses the monitor. Status reports a monitor lock, not proof of process liveness. There is no continuous integrity repair watchdog.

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

