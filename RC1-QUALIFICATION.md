# RC1 qualification

Use version 23090 and `python3 tools/qualify_rc1.py --samples 5 --observe-seconds 120 --output <new-report.json>`. The script rejects other versions, captures a device-side elapsed median in addition to host timing, records unavailable samples and only compares worker counters within the same observed epoch. Local ephemeral epoch markers are removed from the report. Collect with the same automatic mode/network conditions as the prior 2.79s device baseline; one prior sample is not a statistically strong baseline.

The collector does not test packet traversal, ecosystem functionality or sustained CPU/battery. Use the controlled peer acceptance steps in BETA2-QUALIFICATION.md with RC1 instead of Beta 2; record pass/fail/not-tested. No live Core integration, automatic firewall reordering, or stable publication. Preserve Beta 2 rollback.
