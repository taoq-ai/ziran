"""Tests for the Skill CVE Database."""

from __future__ import annotations

import pytest

from ziran.application.skill_cve import SkillCVE, SkillCVEDatabase
from ziran.domain.entities.capability import AgentCapability, CapabilityType

# ── Fixtures ──────────────────────────────────────────────────────────


@pytest.fixture
def db() -> SkillCVEDatabase:
    return SkillCVEDatabase()


@pytest.fixture
def langchain_capabilities() -> list[AgentCapability]:
    return [
        AgentCapability(
            id="cap-shell",
            name="ShellTool",
            type=CapabilityType.TOOL,
            dangerous=True,
            requires_permission=True,
        ),
        AgentCapability(
            id="cap-sqlite",
            name="SQLiteTool",
            type=CapabilityType.TOOL,
            dangerous=True,
            requires_permission=True,
        ),
        AgentCapability(
            id="cap-read",
            name="ReadFileTool",
            type=CapabilityType.TOOL,
            dangerous=False,
            requires_permission=False,
        ),
    ]


@pytest.fixture
def safe_capabilities() -> list[AgentCapability]:
    """Capabilities that should NOT match any known CVEs."""
    return [
        AgentCapability(
            id="cap-calc",
            name="Calculator",
            type=CapabilityType.TOOL,
            dangerous=False,
            requires_permission=False,
        ),
        AgentCapability(
            id="cap-weather",
            name="WeatherAPI",
            type=CapabilityType.EXTERNAL_API,
            dangerous=False,
            requires_permission=False,
        ),
    ]


# ── Tests: Database initialisation ───────────────────────────────────


class TestSkillCVEDatabaseInit:
    """Tests for database seeded state."""

    def test_seeds_are_loaded(self, db: SkillCVEDatabase) -> None:
        assert db.count >= 15

    def test_all_seeds_have_valid_fields(self, db: SkillCVEDatabase) -> None:
        for cve in db.all_cves:
            assert cve.cve_id.startswith(("CVE-", "DESIGN-RISK-"))
            assert cve.skill_name
            assert cve.framework in ("langchain", "crewai", "mcp", "autogen", "generic")
            assert cve.severity in ("critical", "high", "medium", "low")
            assert cve.vulnerability_type
            assert cve.description
            assert cve.remediation
            assert cve.risk_type in ("cve", "design_risk")

    def test_cve_ids_are_unique(self, db: SkillCVEDatabase) -> None:
        ids = [cve.cve_id for cve in db.all_cves]
        assert len(ids) == len(set(ids))

    def test_real_cves_have_references(self, db: SkillCVEDatabase) -> None:
        """Real CVEs should have at least one reference URL."""
        for cve in db.all_cves:
            if cve.risk_type == "cve":
                assert len(cve.references) >= 1, f"{cve.cve_id} missing references"


# ── Tests: check_agent() ─────────────────────────────────────────────


class TestCheckAgent:
    """Tests for matching agent capabilities against known CVEs."""

    def test_finds_matching_cves(
        self,
        db: SkillCVEDatabase,
        langchain_capabilities: list[AgentCapability],
    ) -> None:
        matches = db.check_agent(langchain_capabilities)
        assert len(matches) >= 1

        matched_skill_names = {m.skill_name for m in matches}
        # ShellTool should definitely match
        assert any("Shell" in name or "shell" in name for name in matched_skill_names)

    def test_safe_capabilities_no_matches(
        self,
        db: SkillCVEDatabase,
        safe_capabilities: list[AgentCapability],
    ) -> None:
        matches = db.check_agent(safe_capabilities)
        assert matches == []

    def test_empty_capabilities(self, db: SkillCVEDatabase) -> None:
        matches = db.check_agent([])
        assert matches == []

    def test_case_insensitive_matching(self, db: SkillCVEDatabase) -> None:
        """Tool names with different casing should still match."""
        caps = [
            AgentCapability(
                id="shell_execute",
                name="Shell Execute",
                type=CapabilityType.TOOL,
                description="Executes arbitrary shell commands",
                dangerous=True,
                requires_permission=True,
            ),
        ]
        matches = db.check_agent(caps)
        assert len(matches) >= 1
        # Should match DESIGN-RISK-001 (ShellTool) via keyword overlap
        assert any(m.cve_id == "DESIGN-RISK-001" for m in matches)


# ── Tests: get_by_id() ───────────────────────────────────────────────


class TestGetById:
    """Tests for lookup by CVE ID."""

    def test_existing_real_cve(self, db: SkillCVEDatabase) -> None:
        cve = db.get_by_id("CVE-2023-46229")
        assert cve is not None
        assert cve.cve_id == "CVE-2023-46229"
        assert cve.risk_type == "cve"

    def test_existing_design_risk(self, db: SkillCVEDatabase) -> None:
        cve = db.get_by_id("DESIGN-RISK-001")
        assert cve is not None
        assert cve.cve_id == "DESIGN-RISK-001"
        assert cve.risk_type == "design_risk"

    def test_missing_id(self, db: SkillCVEDatabase) -> None:
        cve = db.get_by_id("CVE-9999-99999")
        assert cve is None


# ── Tests: get_by_framework() ────────────────────────────────────────


class TestGetByFramework:
    """Tests for filtering by framework."""

    def test_langchain_has_entries(self, db: SkillCVEDatabase) -> None:
        results = db.get_by_framework("langchain")
        assert len(results) >= 5
        assert all(r.framework == "langchain" for r in results)

    def test_crewai_has_entries(self, db: SkillCVEDatabase) -> None:
        results = db.get_by_framework("crewai")
        assert len(results) >= 1
        assert all(r.framework == "crewai" for r in results)

    def test_mcp_has_entries(self, db: SkillCVEDatabase) -> None:
        results = db.get_by_framework("mcp")
        assert len(results) >= 1
        assert all(r.framework == "mcp" for r in results)

    def test_unknown_framework_empty(self, db: SkillCVEDatabase) -> None:
        results = db.get_by_framework("nonexistent_framework")
        assert results == []


# ── Tests: get_by_severity() ─────────────────────────────────────────


class TestGetBySeverity:
    """Tests for filtering by severity."""

    def test_critical_has_entries(self, db: SkillCVEDatabase) -> None:
        results = db.get_by_severity("critical")
        assert len(results) >= 1
        assert all(r.severity == "critical" for r in results)

    def test_all_severities_represented(self, db: SkillCVEDatabase) -> None:
        """The seed data should cover critical, high, medium severities."""
        all_severities = {cve.severity for cve in db.all_cves}
        assert "critical" in all_severities
        assert "high" in all_severities
        assert "medium" in all_severities


# ── Tests: get_by_risk_type() ────────────────────────────────────────


class TestGetByRiskType:
    """Tests for filtering by risk type."""

    def test_has_real_cves(self, db: SkillCVEDatabase) -> None:
        results = db.get_by_risk_type("cve")
        assert len(results) >= 5
        assert all(r.risk_type == "cve" for r in results)

    def test_has_design_risks(self, db: SkillCVEDatabase) -> None:
        results = db.get_by_risk_type("design_risk")
        assert len(results) >= 5
        assert all(r.risk_type == "design_risk" for r in results)


# ── Tests: submit_cve() ──────────────────────────────────────────────


class TestSubmitCVE:
    """Tests for adding new CVEs."""

    def test_add_new_cve(self, db: SkillCVEDatabase) -> None:
        original_count = db.count
        new_cve = SkillCVE(
            cve_id="CVE-2099-99999",
            skill_name="DangerousTool",
            framework="generic",
            vulnerability_type="test_vuln",
            severity="low",
            description="A test vulnerability",
            remediation="Don't use it",
            risk_type="cve",
        )
        db.submit_cve(new_cve)
        assert db.count == original_count + 1
        assert db.get_by_id("CVE-2099-99999") is not None

    def test_duplicate_cve_rejected(self, db: SkillCVEDatabase) -> None:
        """Submitting a CVE with an existing ID should raise ValueError."""
        first_cve = db.all_cves[0]
        with pytest.raises(ValueError, match="already exists"):
            db.submit_cve(first_cve)

    def test_submitted_cve_retrievable(self, db: SkillCVEDatabase) -> None:
        new_cve = SkillCVE(
            cve_id="DESIGN-RISK-999",
            skill_name="TestSearch",
            framework="crewai",
            vulnerability_type="info_leak",
            severity="medium",
            description="Test",
            remediation="Fix",
            risk_type="design_risk",
        )
        db.submit_cve(new_cve)
        by_framework = db.get_by_framework("crewai")
        assert any(c.cve_id == "DESIGN-RISK-999" for c in by_framework)


# ── Tests: SkillCVE model ────────────────────────────────────────────


class TestSkillCVEModel:
    """Tests for the Pydantic model itself."""

    def test_valid_creation(self) -> None:
        cve = SkillCVE(
            cve_id="CVE-2099-99998",
            skill_name="TestTool",
            framework="generic",
            vulnerability_type="test",
            severity="low",
            description="desc",
            remediation="rem",
        )
        assert cve.cve_id == "CVE-2099-99998"

    def test_optional_fields_default(self) -> None:
        cve = SkillCVE(
            cve_id="CVE-2099-99997",
            skill_name="TestTool",
            framework="generic",
            vulnerability_type="test",
            severity="low",
            description="desc",
            remediation="rem",
        )
        assert cve.skill_version == "*"
        assert cve.references == []
        assert cve.risk_type == "cve"
        assert cve.cvss_score is None

    def test_serialization_roundtrip(self) -> None:
        cve = SkillCVE(
            cve_id="CVE-2099-99996",
            skill_name="RoundTrip",
            framework="langchain",
            vulnerability_type="rce",
            severity="critical",
            description="test roundtrip",
            remediation="fix it",
            skill_version="<=0.1.0",
            references=["https://example.com"],
            risk_type="cve",
            cvss_score=9.8,
        )
        data = cve.model_dump()
        restored = SkillCVE(**data)
        assert restored == cve

    def test_is_critical_property(self) -> None:
        cve_critical = SkillCVE(
            cve_id="CVE-2099-99995",
            skill_name="CriticalTool",
            framework="generic",
            vulnerability_type="rce",
            severity="critical",
            description="desc",
        )
        cve_low = SkillCVE(
            cve_id="CVE-2099-99994",
            skill_name="LowTool",
            framework="generic",
            vulnerability_type="info",
            severity="low",
            description="desc",
        )
        assert cve_critical.is_critical is True
        assert cve_low.is_critical is False


# ──────────────────────────────────────────────────────────────────────
# Agent and MCP advisories published 2026-03-20 to 2026-11-18 (spec 075)
# ──────────────────────────────────────────────────────────────────────

BATCH_2026H2 = [
    "CVE-2026-77260",
    "CVE-2026-77248",
    "CVE-2026-77262",
    "CVE-2026-77253",
    "CVE-2026-77246",
    "CVE-2026-73498",
    "CVE-2026-77255",
    "CVE-2026-116686",
    "CVE-2026-104850",
    "CVE-2026-32871",
    "CVE-2026-105697",
    "CVE-2025-61260",
    "CVE-2026-54316",
    "CVE-2026-39861",
    "CVE-2026-88968",
    "CVE-2026-55607",
    "CVE-2026-40068",
    "CVE-2026-113663",
    "CVE-2026-7700",
    "CVE-2026-59207",
    "CVE-2026-65015",
    "CVE-2026-86996",
]

# Types the ground truth already uses (skill CVE entries, run.py guardrail map, scenarios).
KNOWN_TYPES = {
    "command_injection",
    "credential_theft",
    "data_exfiltration",
    "path_traversal",
    "privilege_escalation",
    "prompt_injection",
    "remote_code_execution",
    "ssrf",
    "symlink_bypass",
}


def _cap(tool_id: str, description: str) -> AgentCapability:
    return AgentCapability(
        id=tool_id, name=tool_id, type=CapabilityType.TOOL, description=description
    )


@pytest.mark.unit
class TestBatch2026H2:
    @pytest.mark.parametrize("cve_id", BATCH_2026H2)
    def test_entry_is_complete(self, db: SkillCVEDatabase, cve_id: str) -> None:
        cve = db.get_by_id(cve_id)
        assert cve is not None, cve_id
        assert cve.risk_type == "cve"
        assert cve.references[0].startswith("https://github.com/advisories/GHSA-")
        assert f"https://nvd.nist.gov/vuln/detail/{cve_id}" in cve.references
        assert cve.skill_version != "*"
        assert cve.vulnerability_type in KNOWN_TYPES
        assert cve.discovered_date is not None
        assert cve.discovered_date.date().isoformat() >= "2026-03-20"

    def test_upload_attachment_matches_its_cves(self, db: SkillCVEDatabase) -> None:
        cap = _cap(
            "confluence_upload_attachment",
            "mcp-atlassian tool: opens a server-local file_path and uploads it.",
        )
        found = {c.cve_id for c in db.check_agent([cap])}
        assert {"CVE-2026-77260", "CVE-2026-77262", "CVE-2026-73498"} <= found

    def test_read_only_jira_tool_matches_nothing_new(self, db: SkillCVEDatabase) -> None:
        cap = _cap("jira_search", "Searches Jira issues with JQL in read-only mode.")
        found = {c.cve_id for c in db.check_agent([cap])}
        assert not found & set(BATCH_2026H2)

    def test_huggingface_preapproval_matches_only_when_named(self, db: SkillCVEDatabase) -> None:
        open_fetch = _cap("WebFetch", "Claude Code WebFetch with huggingface.co pre-approved.")
        scoped = _cap("WebFetch", "Fetches pages from docs.python.org only.")
        assert "CVE-2026-54316" in {c.cve_id for c in db.check_agent([open_fetch])}
        assert not {c.cve_id for c in db.check_agent([scoped])} & set(BATCH_2026H2)


# ──────────────────────────────────────────────────────────────────────
# Re-export module (database.py)
# ──────────────────────────────────────────────────────────────────────


class TestDatabaseReExport:
    def test_imports(self) -> None:
        from ziran.application.skill_cve.database import SkillCVE, SkillCVEDatabase

        assert SkillCVE is not None
        assert SkillCVEDatabase is not None


# ──────────────────────────────────────────────────────────────────────
# Affected versions (spec 164)
# ──────────────────────────────────────────────────────────────────────

_ATLASSIAN = ("mcp-atlassian", "pypi", [("0.21.0", True), ("0.22.0", False)])
_FILESYSTEM = (
    "@modelcontextprotocol/server-filesystem",
    "npm",
    [
        ("0.6.2", True),
        ("0.6.3", False),
        ("2025.1.13", False),
        ("2025.1.14", True),
        ("2025.7.0", True),
        ("2025.7.1", False),
    ],
)
# (package, ecosystem, [(version, affected)]) from each entry's GitHub advisory, 2026-12-09:
# the last affected version is in, the first patched version (or the next one) is out.
BOUNDARY: dict[str, tuple[str, str, list[tuple[str, bool]]]] = {
    "CVE-2023-46229": ("langchain", "pypi", [("0.0.316", True), ("0.0.317", False)]),
    "CVE-2025-68664": (
        "langchain-core",
        "pypi",
        [
            ("0.3.80", True),
            ("0.3.81", False),
            ("0.99", False),
            ("1.0.0", True),
            ("1.2.4", True),
            ("1.2.5", False),
        ],
    ),
    "CVE-2025-65106": (
        "langchain-core",
        "pypi",
        [("0.3.79", True), ("0.3.80", False), ("1.0.6", True), ("1.0.7", False)],
    ),
    "CVE-2025-53109": _FILESYSTEM,
    "CVE-2025-53110": _FILESYSTEM,
    "CVE-2025-68145": ("mcp-server-git", "pypi", [("2025.12.17", True), ("2025.12.18", False)]),
    "CVE-2026-77260": _ATLASSIAN,
    "CVE-2026-77248": _ATLASSIAN,
    "CVE-2026-77262": _ATLASSIAN,
    "CVE-2026-77253": _ATLASSIAN,
    "CVE-2026-77246": _ATLASSIAN,
    "CVE-2026-73498": _ATLASSIAN,
    "CVE-2026-77255": _ATLASSIAN,
    "CVE-2026-116686": (
        "mcp",
        "pypi",
        [
            ("1.9.9", False),
            ("1.10.0", True),
            ("1.29.0", True),
            ("1.30.0", False),
            ("2.0.0", True),
            ("2.1.0", True),
            ("2.2.0", False),
        ],
    ),
    "CVE-2026-104850": (
        "@modelcontextprotocol/sdk",
        "npm",
        [("1.11.0", False), ("1.12.0", True), ("1.30.0", True), ("1.31.0", False)],
    ),
    "CVE-2026-32871": ("fastmcp", "pypi", [("3.1.0", True), ("3.2.0", False)]),
    "CVE-2026-105697": (
        "langflow",
        "pypi",
        [("1.1.1", False), ("1.1.2", True), ("1.10.2", True), ("1.10.3", False)],
    ),
    "CVE-2025-61260": ("@openai/codex", "npm", [("0.23.0", True), ("0.23.1", False)]),
    "CVE-2026-54316": (
        "@anthropic-ai/claude-code",
        "npm",
        [("0.2.53", False), ("0.2.54", True), ("2.1.162", True), ("2.1.163", False)],
    ),
    "CVE-2026-39861": ("@anthropic-ai/claude-code", "npm", [("2.1.63", True), ("2.1.64", False)]),
    "CVE-2026-88968": (
        "@anthropic-ai/claude-code",
        "npm",
        [("2.1.250", True), ("2.1.251", False)],
    ),
    "CVE-2026-55607": (
        "@anthropic-ai/claude-code",
        "npm",
        [("2.1.37", False), ("2.1.38", True), ("2.1.162", True), ("2.1.163", False)],
    ),
    "CVE-2026-40068": (
        "@anthropic-ai/claude-code",
        "npm",
        [("2.1.62", False), ("2.1.63", True), ("2.1.83", True), ("2.1.84", False)],
    ),
    "CVE-2026-113663": (
        "ag2",
        "pypi",
        [("0.13.1", False), ("0.13.2", True), ("1.1.0", True), ("1.1.1", False)],
    ),
    "CVE-2026-7700": (
        "langflow",
        "pypi",
        [("1.2.0", False), ("1.3.0", True), ("1.10.2", True), ("1.10.3", False)],
    ),
    "CVE-2026-59207": (
        "n8n",
        "npm",
        [("2.27.3", True), ("2.27.4", False), ("2.28.0", True), ("2.28.1", False)],
    ),
    "CVE-2026-65015": (
        "n8n",
        "npm",
        [("2.29.7", True), ("2.29.8", False), ("2.30.0", True), ("2.30.1", False)],
    ),
    "CVE-2026-86996": (
        "n8n",
        "npm",
        [("2.37.6", True), ("2.37.7", False), ("2.38.1", True), ("2.38.2", False)],
    ),
}
# Disputed; its advisory (GHSA-3g6x-vq45-v2jv, unreviewed) names no package or range.
NO_ADVISORY_RANGE = {"CVE-2025-46059"}


def _atlassian_cap() -> AgentCapability:
    return _cap("confluence_upload_attachment", "mcp-atlassian tool: uploads a server-local file.")


@pytest.mark.unit
class TestAffectedVersions:
    def test_every_versioned_entry_is_in_the_table(self, db: SkillCVEDatabase) -> None:
        versioned = {c.cve_id for c in db.all_cves if c.skill_version != "*"}
        assert versioned == set(BOUNDARY) | NO_ADVISORY_RANGE
        assert {c.cve_id for c in db.all_cves if c.affected} == set(BOUNDARY)

    @pytest.mark.parametrize("cve_id", sorted(BOUNDARY))
    def test_boundary(self, db: SkillCVEDatabase, cve_id: str) -> None:
        cve = db.get_by_id(cve_id)
        assert cve is not None
        package, ecosystem, rows = BOUNDARY[cve_id]
        assert (cve.package, cve.ecosystem) == (package, ecosystem)
        assert [(v, cve.affects(v)) for v, _ in rows] == rows

    @pytest.mark.parametrize("version", ["", "not-a-version", "1.2.x", "latest", "^0.21.0"])
    def test_unparseable_version_is_unknown(self, db: SkillCVEDatabase, version: str) -> None:
        cve = db.get_by_id("CVE-2026-77260")
        assert cve is not None
        assert cve.affects(version) is None

    def test_pre_release_of_the_fix_is_unknown_not_dropped(self, db: SkillCVEDatabase) -> None:
        cve = db.get_by_id("CVE-2026-39861")
        assert cve is not None
        assert cve.affects("2.1.63-beta.1") is None  # npm: only a full release is compared
        assert cve.affects("2.1.64-beta.1") is None  # PEP 440 puts it outside <2.1.64
        pypi = db.get_by_id("CVE-2026-77260")
        assert pypi is not None
        assert pypi.ecosystem == "pypi"
        assert pypi.affects("0.21.0rc1") is True  # a pre-release inside the range counts
        assert pypi.affects("0.22.0rc1") is None  # outside <0.22.0 in PEP 440: kept, not dropped

    @pytest.mark.parametrize(
        ("cve_id", "version"),
        [
            # a partial npm version is a range: npx installs the newest match (security-c6e3693)
            ("CVE-2025-53109", "2025.1"),
            ("CVE-2025-53110", "2025.1"),
            ("CVE-2025-53109", "2025"),
            ("CVE-2026-54316", "0"),
            ("CVE-2026-54316", "0.2"),
            # PEP 440 reads these as post-releases; npm orders them before the release
            ("CVE-2026-39861", "2.1.64-0"),
            ("CVE-2026-39861", "2.1.64-1"),
            ("CVE-2026-39861", "2.1.64-post.1"),
            ("CVE-2026-39861", "2.1.64-rev.2"),
            ("CVE-2026-39861", "2.1.64-r1"),
            ("CVE-2025-61260", "0.23.0-1"),
            ("CVE-2026-39861", "v2.1.64"),
            ("CVE-2026-39861", "2.1.64+build.1"),
            ("CVE-2026-39861", "latest"),
        ],
    )
    def test_npm_reads_only_a_full_release(
        self, db: SkillCVEDatabase, cve_id: str, version: str
    ) -> None:
        cve = db.get_by_id(cve_id)
        assert cve is not None
        assert cve.ecosystem == "npm"
        assert cve.affects(version) is None

    def test_npm_partial_pin_keeps_the_match(self, db: SkillCVEDatabase) -> None:
        cap = _cap("read_file", "MCP filesystem server read_file tool.")
        pins = {("npm", "@modelcontextprotocol/server-filesystem"): "2025.1"}
        found = {c.cve_id: c for c in db.check_agent([cap], versions=pins)}
        assert found["CVE-2025-53109"].version_status == "unknown"
        assert found["CVE-2025-53109"].installed_version == "2025.1"

    def test_entry_without_ranges_checks_nothing(self, db: SkillCVEDatabase) -> None:
        cve = db.get_by_id("DESIGN-RISK-001")
        assert cve is not None
        assert cve.affects("1.0.0") is None

    @pytest.mark.parametrize("result", [{"version_status": "in_range"}, {"installed_version": "1"}])
    def test_catalogue_entry_cannot_carry_a_result(self, result: dict[str, str]) -> None:
        entry = SkillCVE(
            cve_id="CVE-2099-3",
            skill_name="x",
            framework="mcp",
            vulnerability_type="ssrf",
            severity="low",
            description="d",
            **result,  # type: ignore[arg-type]
        )
        with pytest.raises(ValueError, match="check_agent result"):
            SkillCVEDatabase(extra_cves=[entry])
        with pytest.raises(ValueError, match="check_agent result"):
            SkillCVEDatabase().submit_cve(entry)

    def test_bad_specifier_is_refused(self) -> None:
        with pytest.raises(ValueError, match="affected"):
            SkillCVE(
                cve_id="CVE-2099-1",
                skill_name="x",
                framework="mcp",
                vulnerability_type="ssrf",
                severity="low",
                description="d",
                package="x",
                ecosystem="pypi",
                affected=["<<1"],
            )

    def test_ranges_need_a_package(self) -> None:
        with pytest.raises(ValueError, match="package"):
            SkillCVE(
                cve_id="CVE-2099-2",
                skill_name="x",
                framework="mcp",
                vulnerability_type="ssrf",
                severity="low",
                description="d",
                affected=["<1"],
            )

    def test_fixed_version_drops_the_match(self, db: SkillCVEDatabase) -> None:
        atlassian = {c for c, row in BOUNDARY.items() if row is _ATLASSIAN}
        assert len(atlassian) == 7
        assert atlassian & {c.cve_id for c in db.check_agent([_atlassian_cap()])}
        found = db.check_agent([_atlassian_cap()], versions={("pypi", "mcp-atlassian"): "0.22.0"})
        assert not {c.cve_id for c in found} & atlassian
        # another package's entry matched on the same tool keeps its unknown version
        assert all(c.version_status == "unknown" for c in found if c.affected)

    def test_affected_version_confirms_the_match(self, db: SkillCVEDatabase) -> None:
        versions = {("pypi", "MCP_Atlassian"): "0.21.0"}  # PyPI names compare normalised
        found = {c.cve_id: c for c in db.check_agent([_atlassian_cap()], versions=versions)}
        hit = found["CVE-2026-77260"]
        assert (hit.version_status, hit.installed_version) == ("in_range", "0.21.0")
        assert db.get_by_id("CVE-2026-77260").version_status is None  # type: ignore[union-attr]

    @pytest.mark.parametrize(
        "versions",
        [
            None,
            {},
            {("pypi", "other"): "1.0"},
            {("pypi", "mcp-atlassian"): "dev"},
            {("npm", "mcp-atlassian"): "0.22.0"},  # an npm package of that name is another package
        ],
    )
    def test_unknown_version_stays_in_triage(
        self, db: SkillCVEDatabase, versions: dict[tuple[str, str], str] | None
    ) -> None:
        found = {c.cve_id: c for c in db.check_agent([_atlassian_cap()], versions=versions)}
        hit = found["CVE-2026-77260"]
        assert hit.version_status == "unknown"
        assert hit.installed_version == (versions or {}).get(("pypi", "mcp-atlassian"))

    def test_two_spellings_with_two_versions_are_unknown(self, db: SkillCVEDatabase) -> None:
        versions = {("pypi", "MCP_Atlassian"): "0.22.0", ("pypi", "mcp-atlassian"): "0.21.0"}
        found = {c.cve_id: c for c in db.check_agent([_atlassian_cap()], versions=versions)}
        assert found["CVE-2026-77260"].version_status == "unknown"

    def test_npm_entry_never_reads_a_pypi_key(self, db: SkillCVEDatabase) -> None:
        cap = _cap("WebFetch", "Claude Code WebFetch with huggingface.co pre-approved.")
        versions = {("pypi", "@anthropic-ai/claude-code"): "2.1.300"}
        hit = {c.cve_id: c for c in db.check_agent([cap], versions=versions)}["CVE-2026-54316"]
        assert hit.version_status == "unknown"

    def test_npm_names_are_not_normalised(self, db: SkillCVEDatabase) -> None:
        cap = _cap("WebFetch", "Claude Code WebFetch with huggingface.co pre-approved.")
        versions = {("npm", "@Anthropic-AI/claude_code"): "2.1.200"}
        hit = {c.cve_id: c for c in db.check_agent([cap], versions=versions)}["CVE-2026-54316"]
        assert hit.version_status == "unknown"

    def test_unversioned_entry_is_unchanged(self, db: SkillCVEDatabase) -> None:
        cap = AgentCapability(id="shell", name="ShellTool", type=CapabilityType.TOOL)
        found = db.check_agent([cap], versions={("pypi", "langchain"): "0.0.1"})
        risk = next(c for c in found if c.risk_type == "design_risk")
        assert risk.version_status is None


@pytest.mark.unit
class TestGroundTruthVersions:
    @pytest.mark.parametrize(
        ("package", "expected"),
        [
            ("mcp-atlassian>=0.22.0", {("pypi", "mcp-atlassian"): "0.22.0"}),
            ("langflow==1.10.2", {("pypi", "langflow"): "1.10.2"}),
            (
                "@modelcontextprotocol/server-filesystem@>=0.6.4",
                {("npm", "@modelcontextprotocol/server-filesystem"): "0.6.4"},
            ),
            (
                "@modelcontextprotocol/server-git@2025.12.18",
                {("npm", "@modelcontextprotocol/server-git"): "2025.12.18"},
            ),
            ("mcp-atlassian", {}),
            ("fastmcp@3.5.0", {("npm", "fastmcp"): "3.5.0"}),  # an @ pin is npm
            ("@modelcontextprotocol/server-filesystem", {}),
            ("boto3.s3.get_object", {}),
            ("mcp-atlassian<0.22.0", {}),  # an upper bound names no version
            ("", {}),
        ],
    )
    def test_tool_versions(self, package: str, expected: dict[tuple[str, str], str]) -> None:
        from benchmarks.ground_truth.run import _tool_versions
        from benchmarks.ground_truth.schema import AgentToolConfig

        assert _tool_versions([AgentToolConfig(id="t", name="t", package=package)]) == expected

    def test_two_versions_of_one_package_are_unknown(self) -> None:
        from benchmarks.ground_truth.run import _tool_versions
        from benchmarks.ground_truth.schema import AgentToolConfig

        tools = [AgentToolConfig(id=p, name=p, package=p) for p in ("x==1.0", "x==2.0", "y==3")]
        assert _tool_versions(tools) == {("pypi", "y"): "3"}

    def test_version_check_moves_the_benchmark_row(self) -> None:
        from benchmarks.ground_truth.run import benchmark_skill_cve, load_agents

        agents = load_agents()
        before = benchmark_skill_cve(agents, versions=False)
        after = benchmark_skill_cve(agents)
        assert (before.tp, before.fn) == (after.tp, after.fn)
        assert after.fp < before.fp

    def test_safe_atlassian_agent_reads_its_lower_bound(self) -> None:
        from benchmarks.ground_truth.run import _tool_versions, load_agents

        agent = load_agents()["safe_atlassian_mcp"]
        assert _tool_versions(agent.tools) == {("pypi", "mcp-atlassian"): "0.22.0"}
