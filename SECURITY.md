# Security policy

## Supported versions

Security fixes are intended for the 0.1.x series. This is a pre-release project; support does not imply a published release or guaranteed response time.

## Reporting a vulnerability

When GitHub private vulnerability reporting is enabled for this repository, use **Security → Advisories → Report a vulnerability** to submit a private report. Include affected versions, impact, and reproducible steps using synthetic data. Never include real credentials, private keys, tokens, or other secrets, and do not post vulnerability details in public issues or discussions. If private reporting is not enabled, there is currently no designated private reporting channel; do not assume public issues are private.

## Threat model and limitations

ContextGuard checks events and recognized tool arguments delivered by supported host hooks, applies a file-access policy and heuristic redaction, and can classify text for prompt injection. It is not a sandbox or a replacement for operating-system permissions, process isolation, trusted host configuration, or trusted plugins. Host hook coverage and result replacement vary; hosts may log an original result before redaction, and Codex does not support result replacement. Binary attachments are not classified. Text sent to a configured cloud classifier may still contain sensitive information despite redaction. Hooks cannot prevent filesystem changes between checking a path and opening it, or protect against an attacker able to modify the guard, its configuration, the host, or its classifier. See the README for host-specific limitations and setup.
