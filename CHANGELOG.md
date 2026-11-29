# Changelog — v2.0.0

- Freeze RC1 firewall templates, controller logic, profile selection, monitor and WebUI behavior.
- Update module version to 2.0.0 (20000) and prepare manager update metadata.
- Document recovery, device verification, supported environments and publication steps.
- RC1 passed all eight owner-reported acceptance checks on FolkPatch. Owner-reported device acceptance: 10/10 passed on Pixel 8a running FolkPatch, including upgrade/configuration preservation, WebUI/integrity monitoring, backup/restore, automatic profiles/trusted devices, emergency disable/removal, reenable/reboot restoration, AFWall+ compatibility, Wonhee routing/migration, sampled IP/DNS leak checks, and RCS/Wi-Fi calling. This is device-specific acceptance, not universal compatibility or continuous protection proof. Public release pending.
- No new firewall restrictions, LSPosed dependency, early-boot guarantee or added root-manager support.

# v1.9.0-rc1

- Preserve all v1.8.0 firewall templates and profile selection logic.
- Add opt-in 60-second read-only integrity watch and timestamped one-shot audit.
- Add local configuration backup and transactional restore through CLI and WebUI.
- Add host simulation coverage of audit mismatch refusal and backup partial failure recovery (8 suites total).
- No early boot enforcement change, automatic integrity repair or LSPosed injection. Android acceptance still required.

# Changelog

## 1.8.0-test (10800)

- Local FolkPatch/APatch WebUI: status, manual profiles, trust enrollment, device registry, diagnostics, recovery, themes.
- Preserve the v1.7.0 baseline with an empty registry. Trusted local IPv4/IPv6 KDE Connect selectors are Home-only.
- Opt-in automatic network selection using a local fingerprint and default network observation; unknown defaults to Public. Polling and spoofability limitations apply.
- Root-only persistent configuration, pending config recovery, exact ownership validation, bounded local activity log.
- Host integration simulations and reproducible module packaging. No real-device v1.8.0 acceptance yet. No published repository, automatic updater, early-boot guarantee, or Magisk/KernelSU installer support yet.

## 1.7.0-test (10700)

Manual Home/Public/Cellular profiles; 12/12 reported acceptance tests on the project owner's Pixel 8a. This remains the rollback baseline.

## 1.6.4-test

Independent persistent root module; 11/11 reported acceptance tests. AFWall+ native batch reapplication retained by removing custom scripts.
