# Release procedure — 2.0.0

This is a release-preparation build, not a published release. RC1 passed eight owner-reported tests on a Pixel 8a running FolkPatch. Verify the exact 2.0.0 ZIP before distribution. Do not claim Magisk, KernelSU or standalone APatch testing. Source licensed under Apache-2.0; see LICENSE. Owner-reported device acceptance: 10/10 passed on Pixel 8a running FolkPatch, including upgrade/configuration preservation, WebUI/integrity monitoring, backup/restore, automatic profiles/trusted devices, emergency disable/removal, reenable/reboot restoration, AFWall+ compatibility, Wonhee routing/migration, sampled IP/DNS leak checks, and RCS/Wi-Fi calling. This is device-specific acceptance, not universal compatibility or continuous protection proof.

## Device release gate

Keep RC1 and USB ADB available. Stop Wonhee, enable airplane mode and turn Wi-Fi off. Install 2.0.0 over RC1 and reboot offline. Confirm `control.sh status` shows version 2.0.0, integrity pass and retained settings. If auto is enabled, offline detection may select Public. Check the WebUI and saved backup.

With the device still offline and Wonhee stopped, run the following commands in order:

```sh
adb shell "su -c 'sh /data/adb/modules/ys_hardening/control.sh status'"
adb shell "su -c 'sh /data/adb/modules/ys_hardening/control.sh stop'"
adb shell "su -c 'iptables -w 10 -S; ip6tables -w 10 -S; ls -l /data/adb/modules/ys_hardening/disable'"
```

Verify both IPv4 and IPv6 have no YS_AFW_IN chain or hooks, the disable marker exists, and AFWall+ rules are retained. Do not reconnect until you reenable the module in the manager, reboot offline and verify integrity. If removal refuses, disable the module and reboot offline; do not flush or forcibly delete chains. Restore RC1 offline if needed.

After reenabling, repeat the eight RC1 tests: upgrade/configuration, WebUI/audit, backup/restore, auto profiles/trusted devices, AFWall+ reapplication, Wonhee migration, IP/DNS leak checks, RCS/Wi-Fi calling. Use non-sensitive test traffic. Check that disabling audit and auto mode stops future periodic work. These are sampled checks, not a continuous protection guarantee.

## Build and publish

Run `python3 tests/test_controller.py`, `node --check module/webroot/app.js`, `python3 tools/build.py`. Verify `cd dist && sha256sum -c YS-Hardening-v2.0.0.zip.sha256`. CI runs host tests and produces artifacts, not device tests. Review the repository migration before merging. Never publish logs, saved configuration or private network identifiers.

After reviewing the Apache-2.0 license, completed device gate and reviewed branch merge, create a draft release from the exact verified main commit. Example from a clean main checkout:

```sh
python3 tools/build.py
gh release create v2.0.0 dist/YS-Hardening-v2.0.0.zip dist/YS-Hardening-v2.0.0.zip.sha256 LICENSE --draft --target "$(git rev-parse HEAD)" --title 'YS Hardening 2.0.0' --notes-file RELEASE-NOTES.md
```

Check assets and the tag, then publish in GitHub. Repository visibility and licensing are owner-controlled. The manifest at `update.json` becomes accessible to unauthenticated managers only when the repository is public. Check all URLs after publication and compare the downloaded asset checksum to the verified ZIP. For future releases, publish and verify the ZIP before advancing the manifest. The manager, not the module or WebUI, performs update checks. Do not include credentials in module files.

## Existing flat v1.8.0 repository migration

Extract the source archive into a directory separate from your clone. Clone the private repository with an authenticated GitHub CLI session. In a clean checkout create `release/v2.0.0`. Run the source directory's `tools/migrate_repo.py` against the checkout first without flags, then with `--apply` if the plan is correct. It refuses changed baseline files, dirty checkouts and conflicting destinations; it preserves unrelated files. It stages only exact v1.8.0 removals and new source files. Review `git diff --cached --stat` and `git diff --cached` before committing. Push the release branch and open a PR; do not force-push or replace main blindly. If the script refuses, inspect the differences manually rather than bypassing its checks.

## Host verification performed for this delivery

Eight simulated controller integration suites passed (including stop and refusal of unexpected rules), shell and JavaScript syntax passed, and the module ZIP verified. Compared all 36 module entries against the accepted RC1 package: only README.txt, module.prop, customize.sh, the version output in control.sh and the version label in webroot/index.html changed. The migration was exercised against a synthetic flat v1.8.0 git checkout and rebuilt the same module checksum. These host checks preceded the owner's subsequent successful v2.0.0 Android acceptance and release branch push.
