# RC1 note

RC1 (22010) fixes Android shell network type extraction; it does not add new enforcement features. Check `detected=wifi`, `fingerprint_available=yes` (when all identifiers are available), then enroll only a known trusted network. Unrecognized or incomplete observations still default to Public in automatic mode. The following Beta 1 guide remains applicable; use the RC1 module ZIP for the new candidate. Preserve the original pre-v2.2 rollback configuration. No need to overwrite it.

# YS Hardening v2.2.0 Beta 1 — Advanced protection

Development preview based on the accepted v2.1.0 Beta 1 module. The public stable update feed remains v2.0.0. FolkPatch was owner-tested on v2.1.0 Beta 1; v2.2.0 and other root-manager environments still require device validation.

## Changes and boundaries

- Existing six IPv4/IPv6 profile templates are unchanged. With no new policies and lifecycle options disabled, the normal after-boot configuration and default filtering are preserved. The controller can now recognize missing exact-owned hooks and restore them on manual apply.
- Add up to 16 local Wi-Fi fingerprints; enroll/forget current or clear all. A trusted device IP and its permissions are shared across enrolled networks, not network-specific. SSID/BSSID/gateway fingerprints and IP addresses are spoofable, not authentication.
- Optional NEW inbound port restrictions (TCP/UDP, 1024–65535, one profile and wlan/eth/rmnet interface family, both IPv4 and IPv6). Established/related traffic still returns first. Restrictions precede trusted-device exceptions. No global firewall policy or OUTPUT changes.
- Optional Home-only service exceptions for a registered literal private/local IP, one protocol and port, Wi-Fi only. The default KDE Connect permissions remain unchanged. Explicit exceptions can override existing YS inbound port restrictions other than custom denies, but RETURN does not bypass downstream firewall processing; authenticate the application. Do not expose unneeded services. Removing a device removes its custom exceptions. Maximum 32 custom denies and 32 service exceptions.
- Optional earlier boot attempt from the manager's non-blocking late-start service. This uses the Cellular template (plus its configured denies), without Home grants, before normal boot reconciliation. It skips Android network observation, refuses unknown chains, and does not launch monitors. It is not a pre-network or early-init guarantee. Native boot completion or the Magisk adapter remains authoritative; retry only a busy controller lock. Actual ordering against Android netd and other modules remains unverified.
- Optional automatic repair requires the read-only watch, polls with it about every 60 seconds, and attempts restoration only for missing exact hooks or wholly absent owned chains. A present recognized chain must match the current desired rules. Unknown chains, duplicate hooks and pending configuration refuse; a known different profile is skipped. Maximum three attempts per boot, pausing on failure. It never removes or reorders other rules. No automatic repair of unknown rule sets. Manual apply/stop also recognizes exact partial hook sets. Other INPUT rules preceding owned hooks are counted for diagnostics, not assumed to be bypasses.
- Local monitor/audit heartbeat and PID/command-line observations, missing-hook counts, INPUT placement observations, recent activity timeline and existing diagnostic export via copy. These are sampled evidence, not continuous protection or independent certification. No automatic process restart, no stale-lock removal, and no automatic third-party firewall mutation.
- Optional fast profile polling (about 3 seconds versus 8 seconds); off by default, may increase power use. No measured battery improvement or event-driven transition guarantee. No LSPosed companion in this beta.
- Installer families and native WebUI bridge from v2.1 are retained. Other managers remain targets, not verified support. Magisk uses ADB if no compatible WebUI bridge exists.

## Upgrade and rollback

Keep USB ADB and the accepted v2.1.0 Beta 1 ZIP available. Stop Wonhee, enable airplane mode, disable Wi-Fi. Before installing the beta, confirm v2.1 integrity and no pending configuration, then preserve the old configuration in a separate root-only file (do not overwrite an existing rollback snapshot):

```sh
adb shell "su -c 'sh /data/adb/modules/ys_hardening/control.sh status'"
adb shell "su -c 'umask 077; S=/data/adb/ys_hardening_state; test ! -e \"\$S/pending\" && test ! -e \"\$S/rollback-v210.conf\" && cp \"\$S/config\" \"\$S/rollback-v210.conf\" && chmod 600 \"\$S/rollback-v210.conf\"'"
```

Install the v2.2 beta ZIP through FolkPatch, reboot offline and verify status, version `2.2.0-beta1`, both families, zero missing hooks, config retention and WebUI. New lifecycle flags are off initially. Test original behavior first; then enable one optional feature at a time. Backup/restore includes custom configuration fields, but not lifecycle flags. Do not test missing-hook injection on a connected production phone; use a lab and non-sensitive traffic. For real-device recovery testing use the existing offline stop/re-enable workflow. Early-boot verification needs boot logs/timestamps; a post-boot pass alone is insufficient.

Old versions reject new config fields. Before downgrade, while offline with Wonhee stopped, disable earlier boot, repair and fast polling, restore the preserved compatible configuration **using the v2.2 controller** (copy the root-only rollback snapshot into its backup slot, then run restore-config and verify status). This replaces the current backup slot; keep a separate copy first if needed. Stop the beta, verify owned chains are removed, install the previous ZIP through the manager, re-enable and reboot offline. If recovery refuses, disable the module in the manager and reboot offline; do not flush global rules. If downgrade is refused by your manager, leave the beta disabled until a compatible rollback can be installed. Never reconnect until you have verified the intended protection.

## CLI additions (root shell)

```sh
sh /data/adb/modules/ys_hardening/control.sh network enroll
sh /data/adb/modules/ys_hardening/control.sh network forget
sh /data/adb/modules/ys_hardening/control.sh policy add public wlan udp 9999
sh /data/adb/modules/ys_hardening/control.sh policy remove public wlan udp 9999
sh /data/adb/modules/ys_hardening/control.sh device add 192.168.1.20
sh /data/adb/modules/ys_hardening/control.sh service add 192.168.1.20 tcp 8080
sh /data/adb/modules/ys_hardening/control.sh service remove 192.168.1.20 tcp 8080
sh /data/adb/modules/ys_hardening/control.sh early on
sh /data/adb/modules/ys_hardening/control.sh watch on
sh /data/adb/modules/ys_hardening/control.sh repair on
sh /data/adb/modules/ys_hardening/control.sh fast-poll on
```

Use `off` for all three opt-in lifecycle switches. Use real trusted device addresses only on your own network. Status may expose local IP selectors; review reports before sharing.

## Verification

Local host simulations exercise baseline rules, configuration transactions, invalid inputs, trusted networks, custom policies, missing hooks, repair budget, early boot, rollback reconciliation, and manager installation/service routing. These do not validate Android kernel rule normalization, SELinux, physical boot ordering, browser bridge or actual traffic. See RC1-ACCEPTANCE.md for owner-reported device acceptance and remaining gates. Stable updates and tagged release assets are not modified.
