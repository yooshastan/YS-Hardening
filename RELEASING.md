# Release procedure — 2.2.0 (22100)

Unpublished final candidate. The public v2.0.0 update feed remains unchanged. See RELEASE-NOTES.md and RC1-ACCEPTANCE.md for actual reported acceptance. Other managers remain experimental.

1. Preserve the RC1 module and pre-v2.2 configuration; install the final ZIP offline with Wonhee stopped. Confirm 2.2.0 (22100), retained settings, WebUI and IPv4/IPv6 integrity. Use ADVANCED-BETA.md for downgrade/recovery.
2. Test custom inbound restrictions on a controlled local network using temporary UDP port 39999 and actual incoming packet counters; remove the test rule afterward and verify integrity. Repeat normal network/profile transitions and AFWall+/Wonhee coexistence. IPv6 packet testing is separate.
3. Verify CI success for the exact candidate commit and verify the artifact's SHA-256 sidecar. Review the final source diff and do not merge until acceptance is recorded.
4. After acceptance, merge the reviewed final branch and create a draft release for v2.2.0 from the verified source. Attach YS-Hardening-v2.2.0.zip, its .sha256 file and LICENSE. Verify the release assets before publication.
5. Publish and check unauthenticated download against the verified hash. Only then advance main/update.json to 2.2.0 (22100), with the verified ZIP and tagged changelog URLs. Update the website after public verification.

Host tests do not prove physical Android enforcement. Do not publish runtime logs, configurations or personal network identifiers. Source license: Apache-2.0.
