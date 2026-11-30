# YS Hardening 2.3.0 RC2 — usability candidate

Version code 23091. RC1 owner reports all functions and settings work, but Policies purpose unclear. RC2 moves the existing controls to Settings > Advanced Firewall (collapsed by default), shows existing restriction/exception counts and clarifies that default protection needs no custom rules. No controller changes except version label; no command, config, enforcement, poll, worker or Core changes.

Use the existing RC1 qualification procedure with tools/qualify_rc2.py and RC2 version. Verify five tabs, expand/collapse, existing policies retained, add/remove controls, theme and normal navigation; complete controlled packet baseline/deny/restore, functional and rollback tests and resource observation. Keep RC1 rollback. Do not merge or publish stable until device acceptance. YS Core integration deferred to separate future review.
