# 2.3.0 RC2 owner acceptance — 2026-11-30

Tested candidate: `0b578a2fb111c072e840fd19630859a92a3256d5`; CI 46469714869; version code 23091. Owner supplied the following results:

- Installation and configuration preservation: PASS
- Five-tab navigation: PASS
- Settings → Advanced Firewall expands correctly: PASS
- Existing policies retained: PASS
- Theme and appearance settings: PASS
- IPv4 and IPv6 firewall integrity: PASS
- Controlled inbound restriction and restoration: PASS
- AFWall+ and Wonhee compatibility: PASS
- Normal network and application functionality: PASS
- No noticeable performance regression: PASS

10/10 owner-reported checks. No detailed packet traces, quantitative sustained CPU/battery measurements, separate rollback exercise or other root-manager acceptance supplied. No independently verified device measurements implied. Stable packaging is version/metadata only; final package CI, checksum and installation smoke check still required. Public release/update feed unchanged pending explicit publication decision. Core and Kernel Tunes research remain separate.
