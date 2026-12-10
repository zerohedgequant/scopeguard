# Security policy

ScopeGuard is a security product that runs inside our customers' networks, so we treat reports about it as top priority.

## Reporting a vulnerability

Email **security@YOUR-DOMAIN** with steps to reproduce, the version (`GET /health`) and your assessment of impact. Please do not open a public GitHub issue.

| | Target |
|---|---|
| Acknowledge your report | 2 business days |
| Initial assessment and severity | 5 business days |
| Notify affected customers of a high or critical issue | 72 hours after confirmation (our subscription terms) |
| Fix for critical / high | 14 / 30 days, or a documented workaround sooner |

We will credit you in the release notes unless you ask us not to. We will not take legal action against good-faith research that avoids privacy violations, data destruction and service disruption, and that stays within your own installation.

## Supported versions

The latest minor release receives security fixes. Customers on an older minor release get a backported fix for critical issues for 6 months after the next minor release.

## Verifying what you run

Every release image is signed with Sigstore cosign (keyless, from our GitHub Actions release workflow) and carries an SBOM and SLSA provenance attestation. The verify command is in each release's notes; see also [docs/RELEASING.md](docs/RELEASING.md).

## How we build

- Every change goes through a pull request with tests, dependency audit (`pip-audit`), static analysis (`bandit`), secret scanning (`gitleaks`), Helm lint and a container vulnerability scan (Trivy).
- Dependabot tracks Python, Docker and GitHub Actions dependencies weekly.
- The image runs as a non-root user with a read-only root filesystem and no Linux capabilities.
- Threat model and design decisions: [docs/DECISIONS.md](docs/DECISIONS.md).
