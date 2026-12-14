"""Check that CI suppressions match the pip risk register and remain current."""

import shlex
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def _pip_acceptances() -> list[dict[str, str]]:
    register = (ROOT / "docs/security/risk-acceptances.md").read_text(encoding="utf-8")
    rows = []
    for section in register.split("\n## Dependencies — ")[1:]:
        table = [
            [cell.strip() for cell in line.strip("|").split("|")]
            for line in section.splitlines()
            if line.startswith("|")
        ]
        header, _, *entries = table
        rows.extend(dict(zip(header, entry, strict=True)) for entry in entries)
    return rows


@pytest.mark.unit
def test_pip_audit_ignores_match_risk_register() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["dependency-audit"]["steps"]
    audit = next(step["run"] for step in steps if step.get("name") == "Python audit (pip-audit)")
    args = shlex.split(audit)
    ignored = Counter(args[index + 1] for index, arg in enumerate(args) if arg == "--ignore-vuln")
    accepted = Counter(row["Advisory"].split()[0] for row in _pip_acceptances())
    assert all(count == 1 for count in accepted.values()), "Duplicate pip advisories in register"
    assert ignored == accepted


@pytest.mark.unit
def test_dated_pip_acceptances_are_current() -> None:
    today = datetime.now(UTC).date()
    expired = []
    for row in _pip_acceptances():
        if "Reachable?" in row:
            revisit = datetime.strptime(row["Revisit date (UTC)"], "%Y-%m-%d").date()
            if today > revisit:
                expired.append(f"{row['Advisory']} (revisit {revisit})")
    assert not expired, f"Expired pip risk acceptances: {', '.join(expired)}"
