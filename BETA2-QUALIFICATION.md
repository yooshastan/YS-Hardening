# Beta 2 qualification — host tooling only

Use the unmodified CI-built Beta 2 ZIP (23002). The collector checks installed version, records allowlisted status and evidence, observes workers and reports host/ADB timing. It does not change firewall policy, settings, enrollment or network. Status uses the controller's normal temporary lock. It does not retain raw IPs, rules, command output or device serial; review before sharing.

Run `python3 tools/qualify_beta2.py --output ~/Downloads/ys-hardening-beta2-qualification.json` from the checkout. Use --serial when more than one device is connected. Existing output files are not overwritten. Default observation is 70 seconds after five samples. A busy exit is recorded, not a pass. A successful collector exit is not a security acceptance. Host timing includes ADB; use the earlier device-side time command for direct latency comparison. Worker deltas are coarse and restart may invalidate them.

## Physical acceptance (owner)
- Keep rollback ZIP/configuration; test with no sensitive traffic. Verify version, reboot and state preservation.
- Compare device-side elapsed evidence samples under comparable automatic mode/network conditions. Check worker errors, busy exits, freshness and audit status.
- On a controlled LAN with a test listener and consenting test peer, establish a successful fresh TCP connection (or application-confirmed UDP receipt) before adding a scoped inbound restriction; test new connections after restriction and after removal. Record family, interface, protocol, profile and baseline/denied/restored outcomes; do not claim a block if baseline fails. Repeat IPv4/IPv6 where available. Do not alter AFWall+ or Android rules to obtain a pass. Restore original test settings.
- Verify normal AFWall+, Wonhee connection/disconnection, LAN/Navidrome, RCS/Wi-Fi calling and SELinux Enforcing. Record not-tested if unavailable.
- Sustained battery and CPU require separate comparable observation; worker elapsed time is not CPU or battery.
- Core remains disconnected. No publish, merge, runtime authorization or new module from this host-only branch.
