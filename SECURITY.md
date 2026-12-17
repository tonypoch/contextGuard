# Security policy

## Supported versions

Security fixes are intended for the 0.1.x series. This is a pre-release project; support does not imply a published release or guaranteed response time.

## Reporting a vulnerability

When GitHub private vulnerability reporting is enabled for this repository, use **Security → Advisories → Report a vulnerability** to submit a private report. Include affected versions, impact, and reproducible steps using synthetic data. Never include real credentials, private keys, tokens, or other secrets, and do not post vulnerability details in public issues or discussions. If private reporting is not enabled, there is currently no designated private reporting channel; do not assume public issues are private.

## Repository and CI supply-chain controls

- Actions use full commit SHAs; the history scanner uses a digest-pinned Gitleaks image, no network during scanning, a read-only mount and filesystem, no Linux capabilities, and the runner's unprivileged UID. Digest pinning prevents tag drift; it does not prove that the original image is trustworthy.
- CI uses GitHub-hosted ephemeral runners, read-only `contents` permissions, no persisted checkout credentials, no repository secrets, no deployment keys, and no privileged `pull_request_target` execution. Never use self-hosted runners for untrusted PRs.
- Full-history scanning covers fetched refs, including merge-commit patches, with a bare repository outside the PR checkout. PR-controlled Gitleaks config, ignore files and inline exceptions are not used. Unreachable objects and remote refs not fetched by checkout are outside this coverage. Rotate any discovered credential even if subsequently removed from history.
- `.github/CODEOWNERS` assigns review ownership; GitHub rulesets must enforce it. Require code-owner approval, dismiss stale approvals, require approval of the latest push, require passing CI, disable force-push and tag replacement, and restrict ruleset bypass. Require 2FA for maintainers. Do not approve dependency or action updates automatically.
- A PR can modify its own workflow: a passing self-defined check is not an immutable security boundary. For enforced scanning, configure an organization ruleset requiring a workflow from a protected repository, or use an independently managed GitHub App checking the exact commit SHA. Review workflow changes before approving a fork's first run.
- Enable GitHub secret scanning, push protection and private vulnerability reporting where available. Restrict allowed Actions to reviewed publishers and enforce full-SHA pinning in repository or organization settings.
- Dependabot proposes weekly Action updates. Review upstream changes and provenance before merging. Runtime currently has no third-party npm dependencies. Semgrep's top-level version is pinned, but transitive Python packages and remote rule packs are not hash-locked; reproducible scanning additionally requires a reviewed, digest-pinned scanner environment and vendored rule snapshots.
- No workflow publishes packages, releases or containers. If automated publishing is added, use a protected release environment, short-lived OIDC credentials with narrow audience/repository/ref claims, and signed provenance/SBOMs bound to the exact release commit; do not expose publishing credentials to test jobs.

These GitHub settings require an actual repository and administrator access; files in this checkout do not enable them automatically.

## Threat model and limitations

ContextGuard checks events and recognized tool arguments delivered by supported host hooks, applies a file-access policy and heuristic redaction, and can classify text for prompt injection. It is not a sandbox or a replacement for operating-system permissions, process isolation, trusted host configuration, or trusted plugins. Host hook coverage and result replacement vary; hosts may log an original result before redaction, and Codex does not support result replacement. Binary attachments are not classified. Text sent to a configured cloud classifier may still contain sensitive information despite redaction. Hooks cannot prevent filesystem changes between checking a path and opening it, or protect against an attacker able to modify the guard, its configuration, the host, or its classifier. See the README for host-specific limitations and setup.
