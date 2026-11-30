# YS Hardening 2.3.0 Beta 2 — release candidate for final acceptance

Version code 22100. This unpublished package contains the RC1 enforcement and configuration logic unchanged, with final version labels and updated documentation.

- Earlier boot attempt using the Cellular profile, followed by normal boot reconciliation.
- Multiple trusted network fingerprints, scoped inbound service restrictions and Home-only trusted-device service permissions.
- Optional bounded recovery of recognized missing owned hooks/chains; unknown or duplicate rules are refused.
- Integrity watch, worker health observations and optional faster network polling.
- FolkPatch device acceptance on Pixel 8a: six of seven RC1 final checks passed, one untested (custom inbound service restrictions). See the RC1 acceptance report in the repository for details. The RC1 GitHub CI run 46236005646 completed successfully.
- APatch, Magisk and KernelSU-family support remains experimental. No guarantee of pre-network or continuous protection, battery savings or other manager compatibility.
- Independent inbound filtering; not a VPN or replacement for AFWall+. Network fingerprints and IP selectors are not authenticated identities.

Keep RC1 and the pre-v2.2 rollback configuration. Install via the root manager offline with Wonhee stopped. See the advanced protection guide in the repository for configuration, limitations and rollback instructions. No stable distribution until the final package passes device acceptance, including custom inbound restrictions, and the release asset is verified. The public update feed remains on 2.0.0.

Project: https://github.com/yooshastan/YS-Hardening
