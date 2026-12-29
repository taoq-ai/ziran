"""Contract test for the release workflow (specs 095, 097 and 142)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

WORKFLOWS = Path(__file__).parents[2] / ".github" / "workflows"
RELEASE_TEXT = (WORKFLOWS / "release.yml").read_text()
WORKFLOW = yaml.safe_load(RELEASE_TEXT)
JOBS: dict[str, Any] = WORKFLOW["jobs"]
PINNED = re.compile(r"^actions/(download-artifact|attest)@[0-9a-f]{40}$")
SHA_PINNED_LINE = re.compile(r"^\s*(- )?uses: [\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+(\.\d+)*$")

IDENTITY_REGEXP = (
    r"^https://github\.com/taoq-ai/ziran/\.github/workflows/release\.yml"
    r"@refs/(heads/main|tags/v[^/]+)$"
)
ISSUER = "--certificate-oidc-issuer https://token.actions.githubusercontent.com"

pytestmark = pytest.mark.unit


def _with(job: str, action: str) -> list[dict[str, Any]]:
    return [s.get("with", {}) for s in JOBS[job]["steps"] if s.get("uses", "").startswith(action)]


def test_attest_job_holds_only_the_scopes_it_needs() -> None:
    assert JOBS["attest"]["permissions"] == {
        "contents": "read",
        "id-token": "write",
        "attestations": "write",
    }
    assert JOBS["attest"]["needs"] == ["build"]


def test_attest_job_runs_no_build_code() -> None:
    steps = JOBS["attest"]["steps"]
    assert all("run" not in s for s in steps)
    assert all(PINNED.match(s["uses"]) for s in steps), [s["uses"] for s in steps]


def test_attest_job_attests_provenance_and_sbom() -> None:
    provenance, sbom = _with("attest", "actions/attest@")
    assert provenance["subject-path"].split() == ["dist/*", "sbom/*.cdx.json"]
    assert "sbom-path" not in provenance
    assert sbom["subject-path"] == "dist/*"
    assert sbom["sbom-path"].startswith("sbom/") and sbom["sbom-path"].endswith(".cdx.json")


def test_nothing_publishes_before_attestation() -> None:
    for job in ("publish-pypi", "publish-testpypi"):
        assert "attest" in JOBS[job]["needs"], job


def test_build_exports_cyclonedx_sbom() -> None:
    [run] = [s["run"] for s in JOBS["build"]["steps"] if "uv export" in s.get("run", "")]
    assert "--format cyclonedx1.5" in run
    assert "--frozen" in run and "--no-default-groups" in run and "--all-extras" in run
    assert [w["name"] for w in _with("build", "actions/upload-artifact@")] == ["dist", "sbom"]


def test_github_release_attaches_sbom_and_every_cosign_bundle() -> None:
    assert {w["name"] for w in _with("github-release", "actions/download-artifact@")} == {
        "dist",
        "sbom",
        "sigstore",
    }
    [files] = [w["files"] for w in _with("github-release", "softprops/action-gh-release@")]
    assert files.split() == ["dist/*", "sbom/*.cdx.json", "sigstore/*.sigstore.json"]


def test_security_policy_shows_how_to_verify() -> None:
    policy = (Path(__file__).parents[2] / "SECURITY.md").read_text()
    for heading in ("Supported versions", "Reporting a vulnerability", "Verifying a release"):
        assert f"\n## {heading}\n" in policy, heading
    assert "attestation verify" in policy and "--repo taoq-ai/ziran" in policy


def test_sign_job_holds_only_the_scopes_it_needs() -> None:
    assert JOBS["sign"]["permissions"] == {"contents": "read", "id-token": "write"}
    assert JOBS["sign"]["needs"] == ["build"]
    assert all("actions/checkout@" not in s.get("uses", "") for s in JOBS["sign"]["steps"])


def test_sign_job_signs_every_release_file_with_pinned_cosign() -> None:
    [installer] = [
        s["uses"] for s in JOBS["sign"]["steps"] if "cosign-installer" in s.get("uses", "")
    ]
    assert re.fullmatch(r"sigstore/cosign-installer@[0-9a-f]{40}", installer)
    runs = "\n".join(s.get("run", "") for s in JOBS["sign"]["steps"])
    assert "cosign sign-blob --yes --bundle" in runs and ".sigstore.json" in runs
    assert "dist/*" in runs and "sbom/*.cdx.json" in runs
    # the job checks its own bundles with the SECURITY.md identity before anything publishes
    assert "cosign verify-blob --bundle" in runs and ISSUER in runs
    assert f"--certificate-identity-regexp '{IDENTITY_REGEXP}'" in runs
    # a swallowed failure would publish files whose bundles do not verify
    assert not re.search(r"\|\||\bset \+e\b|continue-on-error", runs)
    assert not any(s.get("continue-on-error") for s in JOBS["sign"]["steps"])
    assert [w["name"] for w in _with("sign", "actions/upload-artifact@")] == ["sigstore"]


def test_nothing_publishes_before_signing() -> None:
    for job in ("publish-pypi", "publish-testpypi"):
        assert "sign" in JOBS[job]["needs"], job


def test_security_policy_shows_cosign_verify() -> None:
    policy = (Path(__file__).parents[2] / "SECURITY.md").read_text()
    assert "cosign verify-blob" in policy and "--bundle" in policy
    assert f"--certificate-identity-regexp '{IDENTITY_REGEXP}'" in policy
    assert ISSUER in policy


@pytest.mark.parametrize(
    ("ref", "verifies"),
    [
        ("refs/tags/v0.46.0", True),
        ("refs/tags/v1.0.0rc1", True),
        ("refs/heads/main", True),
        ("refs/heads/develop", False),
        ("refs/heads/main-evil", False),
        ("refs/pull/12/merge", False),
        ("refs/tags/v1/x", False),
    ],
)
def test_identity_regexp_accepts_only_tags_and_main(ref: str, verifies: bool) -> None:
    san = f"https://github.com/taoq-ai/ziran/.github/workflows/release.yml@{ref}"
    assert bool(re.search(IDENTITY_REGEXP, san)) is verifies


def test_readme_badge_links_to_the_verify_section() -> None:
    readme = (Path(__file__).parents[2] / "README.md").read_text()
    assert "(SECURITY.md#verifying-a-release)" in readme.split("\n## ", 1)[0]


def test_every_release_action_is_pinned_by_commit_with_its_tag() -> None:
    uses = [line for line in RELEASE_TEXT.splitlines() if "uses:" in line]
    assert uses
    assert [u for u in uses if not SHA_PINNED_LINE.match(u)] == []


def test_no_release_job_uses_a_shared_cache() -> None:
    uv = [s for job in JOBS for s in _with(job, "astral-sh/setup-uv")]
    assert uv
    assert all(given.get("enable-cache") is False for given in uv)


def test_ci_lint_checks_the_lockfile() -> None:
    ci = yaml.safe_load((WORKFLOWS / "ci.yml").read_text())
    assert "uv lock --check" in [s.get("run") for s in ci["jobs"]["lint"]["steps"]]
