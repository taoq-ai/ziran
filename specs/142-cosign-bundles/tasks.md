# Tasks: cosign keyless bundles for every release

Base: `origin/develop` @ e57b4bd9. Branch `ci/142-cosign-bundles`. Test first: T001 runs red
before T002.

## Phase 1 - Test

- [x] T001 `tests/unit/test_release_workflow.py`: `sign` scopes and needs, pinned installer,
      sign and verify commands, publish order, bundle attachment, SECURITY.md command, README badge.

## Phase 2 - Workflow (FR-001 to FR-005)

- [x] T002 `release.yml` `sign` job; `publish-pypi` and `publish-testpypi` need it.
- [x] T003 `release.yml` `github-release`: download and attach the bundles.

## Phase 3 - Docs (FR-006)

- [x] T004 `SECURITY.md`: the cosign verify command.
- [x] T005 `README.md`: the signed-releases badge.
