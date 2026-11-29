# YS Hardening 2.0.0

Independent inbound firewall hardening for rooted Android by Yooshastan Studios.

- Home, Public and Cellular profiles, optional automatic selection and Home-only trusted KDE Connect exceptions.
- Local module WebUI with Candy Pink, dark and light themes, diagnostics and configuration recovery.
- Independent IPv4/IPv6 owned-chain installation; no global OUTPUT policy, DNS, routing or SELinux changes by the controller.
- Optional read-only integrity watch; no automatic rule repair.

FolkPatch on Pixel 8a was device-tested on RC1 (8/8) and v2.0.0 (10/10 owner-reported checks). APatch-compatible installer; Magisk and KernelSU not supported by this build. Final 2.0.0 device acceptance and recovery passed; release assets must be verified before publishing. Source license: Apache-2.0. Automatic selection is opt-in. Network fingerprints and trusted addresses are heuristic selectors, not authenticated identities. Installation occurs after boot completion; no guarantee of early-boot or continuous transition protection. Not a VPN or replacement for AFWall+ application permissions.

Install offline with Wonhee stopped. Keep AFWall+ custom script fields empty. Retain RC1 and verify integrity before reconnecting. See README and RELEASING for recovery.
