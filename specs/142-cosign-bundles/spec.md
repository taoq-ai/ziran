# Feature Specification: cosign keyless bundles for every release

**Feature Branch**: `ci/142-cosign-bundles`
**Created**: 2026-12-08
**Status**: Active
**Plan item**: ZIRAN-COSIGN (goal G-16). Closes #291.
**Base**: `develop` @ e57b4bd9.

## The promise in our own words

Spec 095 (PR #551) already ships SLSA provenance and SBOM attestations, the SBOM release asset and
PyPI's PEP 740 attestations. #291 still asks for a signature a user checks with cosign alone and a
badge that says releases are signed. From the next tag on:

1. A `sign` job in `release.yml`, after `build`, holding only `contents: read` and
   `id-token: write`, installs cosign with `sigstore/cosign-installer` pinned by commit and runs
   `cosign sign-blob --yes --bundle <file>.sigstore.json` for each file in `dist/` and the SBOM.
2. The same job runs the SECURITY.md `cosign verify-blob` command on every bundle, so a bundle that
   would not verify stops the release before anything is published (`publish-pypi` and
   `publish-testpypi` need `sign`).
3. `github-release` attaches every `.sigstore.json` bundle beside `dist/*` and the SBOM.
4. `SECURITY.md` shows `cosign verify-blob --bundle` with `--certificate-identity-regexp` for
   `release.yml` and `--certificate-oidc-issuer https://token.actions.githubusercontent.com`.
5. README carries a signed-releases badge that links to SECURITY.md's verify section.

## Acceptance scenarios

1. **Given** `release.yml`, **When** `tests/unit/test_release_workflow.py` runs, **Then** the cosign
   installer is pinned by commit, signing runs in a job holding only `contents: read` and
   `id-token: write`, and `github-release` attaches every `.sigstore.json` bundle.
2. **Given** the next tag, **When** the release workflow finishes, **Then** `cosign verify-blob`
   with the SECURITY.md command exits 0 on the wheel and the SBOM (checked in ZIRAN-RELEASE;
   unmeasured until then).

## Requirements

- **FR-001**: job `sign` needs `build`, holds exactly `contents: read` and `id-token: write`, and
  checks out no repository code.
- **FR-002**: `sign` installs cosign through `sigstore/cosign-installer@<40-hex sha> # v4.1.4` and
  writes `sigstore/<file>.sigstore.json` for each of `dist/*` and `sbom/*.cdx.json`.
- **FR-003**: `sign` verifies each bundle with the SECURITY.md identity regexp and issuer, then
  uploads `sigstore/` as artifact `sigstore`.
- **FR-004**: `publish-pypi` and `publish-testpypi` need `sign`.
- **FR-005**: `github-release` downloads `sigstore` and uploads `sigstore/*.sigstore.json`.
- **FR-006**: SECURITY.md `## Verifying a release` shows the cosign command; README links a badge
  to `SECURITY.md#verifying-a-release`.

## How this fails

1. cosign or Fulcio rejects the signing at the first tag. Then nothing publishes; the fix lands on
   `main` and `workflow_dispatch` with the tag re-runs the release.
2. The identity regexp does not match the certificate's SAN (for example a different ref form on
   `workflow_dispatch`). The in-job verify step fails the release before publish, the same recovery.

## Outside

Signing container images, keyed signatures, SLSA level claims, changing the `attest` job.

## Assumptions

- Signing runs in a new `sign` job, not in `attest`. Why: `attest` also holds
  `attestations: write`, and the acceptance asks for a job holding only `contents: read` and
  `id-token: write`; `attest` also keeps its no-`run`-step rule. Overturn: the owner wants one job.
- The installer's default cosign (v3.1.5 at v4.1.4) is used. Why: its bundles are the Sigstore
  bundle format `verify-blob --bundle` reads. Overturn: a cosign v3 bundle that fails to verify.
- The identity regexp ends in `@refs/(heads/main|tags/v[^/]+)$`, accepting tag pushes and
  `workflow_dispatch` re-runs from `main`, and refusing any other branch or a pull ref. Why: those
  two are the release paths (gate review on cc74203). Overturn: the owner wants tag refs only, or
  dispatches releases from another branch.
