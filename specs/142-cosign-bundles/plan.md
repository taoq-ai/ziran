# Implementation Plan: cosign keyless bundles for every release

**Spec**: [spec.md](spec.md). **Branch**: `ci/142-cosign-bundles`.

## Technical context

GitHub Actions YAML; Python 3.11+ contract test with PyYAML (already a dependency). No new runtime
or test dependency. cosign comes from `sigstore/cosign-installer` v4.1.4
(`881c63bd87e38389154debd8331404ce7ca8a3ab`), which installs cosign v3.1.5.

## Design

- New job `sign` between `build` and the publish jobs, a sibling of `attest`. It downloads `dist`
  and `sbom` (the artifacts `build` uploads), installs cosign, signs each file into
  `sigstore/<name>.sigstore.json`, verifies each bundle with the SECURITY.md command and uploads
  `sigstore/` as artifact `sigstore`.
- `publish-pypi` and `publish-testpypi` need `[build, attest, sign]`.
- `github-release` downloads `sigstore` and adds `sigstore/*.sigstore.json` to `files`.
- SECURITY.md: a cosign paragraph and command at the end of `## Verifying a release`.
- README: a static shields.io badge linking to `SECURITY.md#verifying-a-release`.

## Constitution check

No `ziran/` code changes, so architecture, typing and coverage gates are untouched. The contract
test is the quality gate for the workflow; ruff, ruff format and mypy run on it.

## Test plan

Extend `tests/unit/test_release_workflow.py` first (red), then change the workflow and docs
(green). Real signing needs a tag's OIDC token, so scenario 2 is checked at the next release.
