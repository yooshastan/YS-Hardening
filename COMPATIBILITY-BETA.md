# v2.1.0 Beta 1 — root-manager compatibility

This is a compatibility test build, not the stable update. The v2.0.0 public release and main update manifest stay unchanged. Do not retag or publish this beta as stable.

- FolkPatch/APatch: retain the existing native boot-completed callback.
- KernelSU and KernelSU Next: target the KSU installer family and native boot-completed callback.
- Magisk: install from the running manager app only. A bounded late-start service waits for Android boot completion, then calls the existing boot script. Recovery ZIP flashing is not supported.
- The local WebUI requires a compatible ksu.exec callback bridge. If unavailable, use the ADB controller; Magisk is not promised a native WebUI. No external companion is installed automatically.
- The installer records only the manager family, not a specific fork or version. Diagnostics show the family, Android API and kernel release. No SuperKey, credentials or device identifiers are collected.
- Firewall templates, routing, output rules, DNS and policy decisions remain unchanged. No new early-boot protection or continuous protection guarantee. Manager-specific installation and reboot tests are still required. Do not switch root managers on a working daily driver for this test.

## Regression test

Stop Wonhee, enable airplane mode and turn off Wi-Fi. Preserve the v2.0.0 ZIP and save a configuration backup. Install the beta via the current root manager, reboot offline and verify status:

    adb shell "su -c 'sh /data/adb/modules/ys_hardening/control.sh status'"

Expect version 2.1.0-beta1, the appropriate manager_family, Android API/kernel details and intact owned rules. Verify WebUI (where supported), manual and automatic profiles, trusted devices, backup/restore, read-only audit and emergency stop/re-enable. Test AFWall+ and Wonhee coexistence, network migration, sampled IP/DNS leaks and RCS/Wi-Fi calling before recommending the beta. Use v2.0.0 rollback offline if regression occurs. Inspect boot.log if the boot callback does not run.

Compatibility references:
- https://topjohnwu.github.io/Magisk/guides.html
- https://kernelsu.org/guide/module.html
- https://kernelsu.org/guide/module-webui.html
- https://apatch.dev/apm-guide.html

Host simulations cannot validate manager SELinux contexts, boot events, kernel netfilter, WebView bridge behavior or real device connectivity. Do not claim universal compatibility until separate physical-device checks pass.
