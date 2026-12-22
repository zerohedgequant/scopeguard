# Releasing ScopeGuard

A release is a git tag. GitHub Actions does the rest (`.github/workflows/release.yml`).

## Steps

1. On a branch, bump the version in all four places (CI fails if they differ):
   - `scopeguard/__init__.py` → `__version__`
   - `deploy/helm/scopeguard/Chart.yaml` → `version` and `appVersion`
   - `deploy/compose/.env.example` → `SCOPEGUARD_VERSION`
2. `python scripts/check_version.py` → open a PR → merge when green.
3. Tag main and push the tag:
   ```bash
   git checkout main && git pull
   git tag v0.3.0 && git push origin v0.3.0
   ```
4. Watch the `release` workflow. It:
   - re-runs tests, `pip-audit` and `bandit`, and checks the tag matches the version files;
   - builds `linux/amd64` + `linux/arm64` images and pushes `ghcr.io/<owner>/scopeguard:<version>` and `:latest`, with an SBOM attestation and SLSA provenance;
   - signs the image digest with cosign (keyless: the signature proves it came from this repo's release workflow at a `v*` tag);
   - fails the release if Trivy finds a fixable critical vulnerability;
   - pushes the Helm chart to `oci://ghcr.io/<owner>/charts/scopeguard`;
   - creates a GitHub Release with the digest, install and verify commands, a CycloneDX SBOM, the chart and `SHA256SUMS`.

Versioning: `MAJOR.MINOR.PATCH`. Patch = fixes only, safe to apply without reading notes. Minor = new features, additive schema changes (applied automatically at startup). Major = anything a customer must act on.

If a release fails after the image was pushed, fix forward with the next patch version. Never move or re-use a tag.

## For customers: verify before deploying

```bash
cosign verify ghcr.io/<owner>/scopeguard@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/<owner>/scopeguard/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Air-gapped customers

Many lenders cannot pull from the internet. Ship an offline bundle:

```bash
V=0.3.0; IMG=ghcr.io/<owner>/scopeguard
docker pull --platform linux/amd64 $IMG:$V
docker save $IMG:$V | gzip > scopeguard-$V-amd64.tar.gz
helm pull oci://ghcr.io/<owner>/charts/scopeguard --version $V
sha256sum scopeguard-$V-amd64.tar.gz scopeguard-$V.tgz > SHA256SUMS
```

Send the bundle plus the release's SBOM and the digest from the release notes. The customer loads it with `docker load` and pushes it to their internal registry; the digest in the release notes lets them confirm it is the signed build.
