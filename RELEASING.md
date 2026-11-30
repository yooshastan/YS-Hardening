# Release procedure — 2.3.0 (23100)

RC2 owner acceptance: 10/10, including controlled inbound restriction/restoration and AFWall+/Wonhee compatibility. See ACCEPTANCE-2.3.0.md for scope. Exact stable packaging source 6211f2caaa215b9ea273c3d153683a1f1ad5f577 passed CI run 46505153316; artifact 15420995584. This documentation-only consolidation leaves module and build inputs unchanged. Public v2.0.0 feed is deliberately unchanged.

1. Download the stable ZIP and SHA-256 sidecar from the verified run; verify checksum locally and confirm module.prop version 2.3.0/23100. Preserve RC2 and known-good configuration.
2. Stop Wonhee, install offline and reboot. Confirm installed version, settings preservation, normal WebUI, SELinux Enforcing and both firewall families; restore normal connectivity. Record stable-package smoke result. RC2 acceptance already covers the unchanged firewall engine. Separate rollback exercise and quantitative sustained CPU/battery measurement remain unverified; do not claim them.
3. Review consolidated main-target PR and exact-head CI. Confirm no telemetry research files or Core activation, and compare package bytes/checksum with the accepted stable build. Merge only after the stable-package smoke result.
4. Create a draft v2.3.0 release from the verified source; attach the verified ZIP, checksum and LICENSE. Verify assets. Publish only after explicit publication approval.
5. Check public download and hash from the published release. Only then update main/update.json to 2.3.0/23100 with the actual verified release asset and tagged changelog URLs. Update the website after public verification.

Do not publish runtime reports, configurations, logs or personal network identifiers. Other root managers remain experimental. Kernel Tunes research and future YS Core integration stay separate from this release.
