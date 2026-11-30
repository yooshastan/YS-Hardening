## 2.3.0 (23100)

- Promote owner-accepted RC2 behavior to stable-version packaging; no enforcement or configuration changes.
- 10/10 owner-reported RC2 acceptance checks passed. See ACCEPTANCE-2.3.0.md for scope and limitations.
- YS Core and Kernel Tunes integration remain separate, optional future work.

## 2.3.0 RC2 (23091)

- Five primary tabs; advanced inbound firewall controls moved into a collapsed Settings section with clearer explanations and empty states.
- Existing policies, command allowlists, profile behavior, rule templates and enforcement unchanged; version metadata updated.
- Owner reports RC1 functions and settings working; formal packet, rollback and resource qualification remain open. No Core activation.

## 2.3.0 RC1 (23090)

- Consolidated qualification candidate: reuse exact generated read-side targets, invalidate previous audit before config checks, worker lifetime markers and device elapsed benchmark. No change to enforcement, recovery policy or polling intervals.
- User reports Beta 2 trouble-free; packet enforcement and sustained resource acceptance pending.

## 2.3.0 Beta 2 (23002)

- Distinguish exact AFWall+ predecessor from unknown placement, without claiming packet traversal.
- Short structural periodic audit; skip network dump for manual audit/evidence only.
- Monotonic worker heartbeat and coarse per-worker attempt/busy/error/elapsed counters.
- Keep enforcement, polling intervals, recovery budgets and Core isolation unchanged.

## 2.3.0 Beta 1 (23001)

- Local-only bounded structural evidence, with independent family results and no raw peer records.
- Reuse existing firewall snapshot for compatibility anchors; no policy or recovery change.
- WebUI distinguishes structural match from tested packet behavior.
- Four regression tests; Core integration disabled.

# v2.2.0 (22100) — unpublished final candidate

- Final version labels and documentation; no enforcement logic changes from RC1.
- RC1 source synchronized; GitHub CI run 46236005646 succeeded. Owner-reported six of seven final acceptance checks passed; custom inbound restrictions pending real-device packet validation. Final package acceptance and public asset verification remain pending. Stable manifest unchanged.

# v2.2.0 RC1 (22010)

- Fix Android shell network type extraction by explicitly selecting the parser prefix and splitting only its short Wi-Fi fingerprint material with cut. Preserve the previous fingerprint bytes and conservative Public fallback. Add a fingerprint-availability boolean without exposing identifiers.
- Owner-reported Beta 1 lifecycle sample: early Cellular installation at 23:56:43, normal Public reconciliation at 23:57:02, both address families matched, both monitoring processes observed and audit passed. These observations do not establish pre-network or continuous protection.
- No change to firewall templates, recovery limits, or stable update manifest. RC1 owner-reported network detection, profile transitions, trusted-device permissions, bounded recovery and AFWall+/Wonhee coexistence passed. Custom inbound restrictions remain untested on device; GitHub CI and broader manager validation remain pending. See RC1-ACCEPTANCE.md.

# v2.2.0 Beta 1 (22001)

- Preserve the six baseline filtering templates and v2.1 manager installer families.
- Add optional multiple trusted networks, scoped inbound denies and Home-only trusted-device services.
- Add opt-in late-start Cellular protection attempt, missing-hook detection, bounded automatic recovery, worker heartbeat/PID signals, local timeline and optional faster polling.
- Extend host simulations; new physical-device acceptance remains pending. No stable update-feed change, no LSPosed dependency or measured battery improvement. See ADVANCED-BETA.md for limitations and rollback.

# Changelog — v2.0.0

- Freeze RC1 firewall templates, controller logic, profile selection, monitor and WebUI behavior.
- Update module version to 2.0.0 (20000) and prepare manager update metadata.
- Document recovery, device verification, supported environments and publication steps.
- RC1 passed all eight owner-reported acceptance checks on FolkPatch. Final v2.0.0 device acceptance passed (10/10 owner-reported) and the public release was published.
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
