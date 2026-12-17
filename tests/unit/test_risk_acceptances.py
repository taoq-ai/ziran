"""Check that CI suppressions match the pip risk register and remain current."""

import shlex
from collections import Counter
from datetime import UTC, date, datetime
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def _pip_acceptances(*, owner_only: bool = False) -> list[dict[str, str]]:
    register = (ROOT / "docs/security/risk-acceptances.md").read_text(encoding="utf-8")
    rows = []
    for section in register.split("\n## Dependencies — ")[1:]:
        if owner_only and not section.startswith("owner-accepted reached risks\n"):
            continue
        table = [
            [cell.strip() for cell in line.strip("|").split("|")]
            for line in section.splitlines()
            if line.startswith("|")
        ]
        header, _, *entries = table
        rows.extend(dict(zip(header, entry, strict=True)) for entry in entries)
    return rows


def _audit_ignores(audit: str) -> Counter[str]:
    args = shlex.split(audit)
    for arg in args:
        assert "$" not in arg and "`" not in arg, "Use literal arguments and --ignore-vuln ID"
        if arg.startswith("--ig"):
            assert arg == "--ignore-vuln", "Use --ignore-vuln ID for each pip-audit waiver"
    return Counter(args[index + 1] for index, arg in enumerate(args) if arg == "--ignore-vuln")


@pytest.mark.unit
@pytest.mark.parametrize(
    "flag", ["--ignore-vuln=ID", "--ignore ID", "--ignore-v ID", "$IGN", "`cat file`"]
)
def test_rejects_noncanonical_ignores(flag: str) -> None:
    with pytest.raises(AssertionError, match="--ignore-vuln ID"):
        _audit_ignores(f"pip-audit {flag}")


@pytest.mark.unit
def test_pip_audit_ignores_match_risk_register() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["dependency-audit"]["steps"]
    audit = next(step["run"] for step in steps if step.get("name") == "Python audit (pip-audit)")
    ignored = _audit_ignores(audit)
    accepted = Counter(row["Advisory"].split()[0] for row in _pip_acceptances())
    assert all(count == 1 for count in accepted.values()), "Duplicate pip advisories in register"
    assert ignored == accepted


def _expired_acceptances(rows: list[dict[str, str]], today: date) -> list[str]:
    expired = []
    for row in rows:
        revisit = datetime.strptime(row["Revisit date (UTC)"], "%Y-%m-%d").date()
        if today > revisit:
            expired.append(f"{row['Advisory']} (revisit {revisit})")
    return expired


@pytest.mark.unit
def test_revisit_date_is_inclusive() -> None:
    rows = [{"Advisory": "ID", "Exposure": "yes", "Revisit date (UTC)": "2027-01-13"}]
    assert not _expired_acceptances(rows, date(2027, 1, 13))
    assert _expired_acceptances(rows, date(2027, 1, 14))


@pytest.mark.unit
def test_missing_revisit_date_is_rejected() -> None:
    with pytest.raises(KeyError, match="Revisit date"):
        _expired_acceptances(
            [{"Advisory": "ID", "Revisit by (UTC)": "2027-01-13"}], date(2027, 1, 14)
        )


@pytest.mark.unit
def test_dated_pip_acceptances_are_current() -> None:
    rows = _pip_acceptances(owner_only=True)
    # Spec 179 requires dated owner approval even if an advisory moves between tables.
    required = {"PYSEC-2026-4403", "PYSEC-2026-4405", "PYSEC-2026-4406"}
    assert required <= {row["Advisory"].split()[0] for row in rows}
    expired = _expired_acceptances(rows, datetime.now(UTC).date())
    assert not expired, f"Expired pip risk acceptances: {', '.join(expired)}"
