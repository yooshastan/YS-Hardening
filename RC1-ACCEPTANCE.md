# v2.2.0 RC1 — device acceptance (owner-reported)

FolkPatch on Pixel 8a / Android 16. RC1 version code 22010. Exact accepted module SHA-256: `f00b1aa63b183fb46e3252bf7e2439680fe33c78c707ecce61e8a65434fc68d1`.

- Early Cellular installation and normal Public reconciliation were observed 19 seconds apart on Beta 1; RC1 reports early attempt completed. This does not prove protection before all network activity.
- RC1 detects Wi-Fi, recognizes an enrolled network, selects Home, and reports integrity and audit pass.
- Home to Cellular, Cellular to Home, unenrolled Wi-Fi to Public: pass.
- Individual trusted-device permissions: pass.
- Bounded automatic integrity recovery: pass (owner-reported; detailed failure-injection log not provided).
- AFWall+ and Wonhee coexistence: pass.
- Custom inbound service restrictions: not yet tested on device. Host simulations exercise policy insertion, validation, precedence, scope and recovery, not packet delivery.

No reported failures in the final seven-item checklist: six passed, one untested. Other root managers remain experimental; battery savings and continuous protection are not established. The main update manifest stays at v2.0.0 pending the remaining device test, final version build and release asset verification.
