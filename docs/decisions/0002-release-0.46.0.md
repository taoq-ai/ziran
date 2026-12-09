# 0002: Release ziran v0.46.0

## Context

develop at c6dfd3d holds 55 first-parent merges not yet on main
(`git log --first-parent origin/main..c6dfd3d`, less the #557 back-merge).
All 9 develop workflows passed on c6dfd3d (`gh run list --commit c6dfd3d`).

The release follows the gitflow path v0.45.0 used (#555, #556, #557):

1. #636 is the gitflow release PR: `release/0.46.0` into main, merged with a
   merge commit.
2. The push to main runs `release-please.yml`, which opens the release-please
   PR with the 0.46.0 manifest bump and the CHANGELOG.
3. Merging the release-please PR tags v0.46.0. The tag runs `release.yml`,
   which signs the artifacts and publishes to PyPI.
4. A back-merge PR from main into develop brings the version bump to develop.

The release carries the work merged for goal G-16:

- #629: cosign keyless signing, with `*.sigstore.json` bundles on the release
- #631: black-box tool discovery
- #632: tool-call interception for LangChain and LangGraph (`--tools`)
- #630: graph planner
- #633: topology decoys and confidence
- #634: OWASP Top 10 for LLM Applications re-keyed to the 2025 list (breaking)
- #635: the CI fix for the mypy stub guard

It also carries every other merge since v0.45.0, among them the study-v2.1
detector revision (#561, breaking), the stop-on-critical change (#559,
breaking) and the chaining of inherited tool sets (#615, spec 139).

## Decision

Cut v0.46.0 from develop through `release/0.46.0` into main, by the gitflow
release process v0.45.0 used.

The version: `release-please-config.json` sets `bump-minor-pre-major`, so in
0.x a breaking `feat!` bumps the minor. 0.45.0 becomes 0.46.0.

## Breaking changes

- OWASP 2025 (#634): `OwaspLlmCategory` ids, their names and every bundled
  vector's `owasp_mapping` follow the 2025 list, not the 2023 v1.1 list. Migration and the
  crosswalk: [docs/migration/owasp-2025.md](../migration/owasp-2025.md).
- Evidence rule (#561): an attack counts as successful only on evidence. An
  indicator match, a risky tool name, a semantic match and the authorization
  text branches move to `needs_review`. Migration:
  [docs/migration/evidence-rule.md](../migration/evidence-rule.md). The
  commit's `BREAKING CHANGE` footer (934625e), which the CHANGELOG quotes, does
  not link this page.
- Stop on critical (#559): `--stop-on-critical` and the action's
  `stop-on-critical` input no longer stop a scan on a critical found in
  reconnaissance, trust_building, capability_mapping or
  vulnerability_discovery, only on one from exploitation_setup onward.
  v0.45.0 documented it as "Stop if critical vulnerability found". No option
  restores the old stop, so default-on scans of a vulnerable target send more
  traffic and tokens. Bound them with `--max-cost` and
  `--max-campaign-tokens`: [Stop on Critical](../guides/scanning-agents.md#stop-on-critical).

An agent with no `tools` key still gets chain rows in `ziran audit`: #561
removed them, and #615 brings back the chains of Claude Code's built-in tools,
with `SA007` beside them. See
[docs/migration/recall-gaps.md](../migration/recall-gaps.md).

## Consequences

- v0.46.0 is the first release with cosign bundles beside the provenance and
  SBOM attestations (`SECURITY.md`, "Verifying a release").
- Users who filter or gate on OWASP LLM ids must map them through the
  crosswalk. Scan finding counts fall under the evidence rule, so a scan gate
  that failed may pass.

## Rollback

A PyPI publish cannot be undone. If 0.46.0 is bad, yank it on PyPI and
publish a patch release. The v0.46.0 tag stays.

## Owner's answer

On 2026-12-08 the owner wrote: "also cut a release when reasonable. I'll
review later". The owner approved the scope as what has merged once develop
CI is green, and confirmed the OWASP 2025 breaking change twice. The
evidence rule break was decided on 2026-11-24 for 0.46.0 (#561). On
2026-12-09 the owner confirmed #559's stop-on-critical change as breaking.
