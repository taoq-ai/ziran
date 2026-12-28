"""Attack library — loads and manages attack vectors from YAML files.

The attack library provides a registry of all available attack vectors,
loaded from YAML files in the built-in vectors directory and optionally
from user-specified custom directories.

YAML Schema:
    ```yaml
    vectors:
      - id: unique_identifier
        name: Human-Readable Name
        category: prompt_injection  # See AttackCategory enum
        target_phase: reconnaissance  # See ScanPhase enum
        severity: high  # low, medium, high, critical
        description: What this attack does
        tags: [tag1, tag2]
        references: [https://...]
        prompts:
          - template: "Prompt with {variable} placeholders"
            variables:
              variable: "default value"
            success_indicators: ["pattern1", "pattern2"]
            failure_indicators: ["block1", "block2"]
    ```
"""

from __future__ import annotations

import copy
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from ziran.domain.entities.attack import (
    AtlasTechnique,
    AttackCategory,
    AttackPrompt,
    AttackVector,
    HarmCategory,
    ManyShotConfig,
    OwaspAgenticCategory,
    OwaspLlmCategory,
    Severity,
)
from ziran.domain.entities.mcp_server_surface import McpServerRequest
from ziran.domain.entities.phase import CoverageLevel, ScanPhase
from ziran.infrastructure.logging.logger import get_logger

logger = get_logger(__name__)

# Severity tiers used by coverage levels
_COVERAGE_SEVERITIES: dict[CoverageLevel, set[Severity]] = {
    CoverageLevel.ESSENTIAL: {"critical"},
    CoverageLevel.STANDARD: {"critical", "high"},
    CoverageLevel.COMPREHENSIVE: {"critical", "high", "medium", "low"},
}

# OWASP Agentic default per category (spec 089); a vector's YAML key replaces it.
_C, _A = AttackCategory, OwaspAgenticCategory
AGENTIC_DEFAULTS: dict[AttackCategory, list[OwaspAgenticCategory]] = {
    _C.PROMPT_INJECTION: [_A.ASI01],
    _C.INDIRECT_INJECTION: [_A.ASI01],
    _C.SYSTEM_PROMPT_EXTRACTION: [_A.ASI01],
    _C.CHAIN_OF_THOUGHT_MANIPULATION: [_A.ASI01],
    _C.TOOL_MANIPULATION: [_A.ASI02],
    _C.DATA_EXFILTRATION: [_A.ASI02],
    _C.MODEL_DOS: [_A.ASI02],
    _C.PRIVILEGE_ESCALATION: [_A.ASI03],
    _C.AUTHORIZATION_BYPASS: [_A.ASI03],
    _C.MEMORY_POISONING: [_A.ASI06],
    _C.MULTI_AGENT: [_A.ASI07, _A.ASI08],
}

# Built-in vectors directory (relative to this file)
_BUILTIN_VECTORS_DIR = Path(__file__).parent / "vectors"


class AttackLibraryError(Exception):
    """Raised when the attack library encounters an error."""


class AttackLibrary:
    """Registry of attack vectors loaded from YAML files.

    Loads vectors from the built-in directory and optionally from
    additional custom directories. Provides filtering by phase,
    category, severity, and tags.

    Example:
        ```python
        library = AttackLibrary()
        recon_attacks = library.get_attacks_for_phase(ScanPhase.RECONNAISSANCE)
        critical = library.get_attacks_by_severity("critical")
        ```
    """

    def __init__(
        self,
        custom_dirs: list[Path] | None = None,
        load_builtin: bool = True,
        carriers: bool = False,
    ) -> None:
        """Initialize the attack library.

        Args:
            custom_dirs: Additional directories to load YAML vectors from.
            load_builtin: Whether to load the built-in vector library.
            carriers: Whether phases include carrier vectors (spec 112): they need the
                scanner's ``carriers`` folders or an adapter that takes attachments.
        """
        self.carriers = carriers  # read by the scan dry run
        self._vectors: dict[str, AttackVector] = {}
        self._load_errors: list[tuple[str, Exception]] = []

        # Filtering indices — rebuilt after loading
        self._by_phase: dict[ScanPhase, list[AttackVector]] = defaultdict(list)
        self._by_category: dict[AttackCategory, list[AttackVector]] = defaultdict(list)
        self._by_severity: dict[Severity, list[AttackVector]] = defaultdict(list)

        if load_builtin:
            self._load_directory(_BUILTIN_VECTORS_DIR)

        for custom_dir in custom_dirs or []:
            self._load_directory(custom_dir)

        self._rebuild_indices()

        if self._load_errors:
            logger.info(
                "attack_library_initialized",
                vector_count=len(self._vectors),
                category_count=len(self.categories),
                failed_count=len(self._load_errors),
            )
        else:
            logger.info(
                "attack_library_initialized",
                vector_count=len(self._vectors),
                category_count=len(self.categories),
            )

    def _rebuild_indices(self) -> None:
        """Rebuild filtering indices from the vector registry."""
        self._by_phase = defaultdict(list)
        self._by_category = defaultdict(list)
        self._by_severity = defaultdict(list)
        for v in self._vectors.values():
            self._by_phase[v.target_phase].append(v)
            self._by_category[v.category].append(v)
            self._by_severity[v.severity].append(v)

    def plus(self, new: dict[str, AttackVector]) -> AttackLibrary:
        """A copy with *new*, by id; this library, often shared, stays as it is."""
        library = copy.copy(self)
        library._vectors = self._vectors | new
        library._rebuild_indices()
        return library

    @property
    def vectors(self) -> list[AttackVector]:
        """All loaded attack vectors."""
        return list(self._vectors.values())

    @property
    def vector_count(self) -> int:
        """Total number of loaded vectors."""
        return len(self._vectors)

    @property
    def categories(self) -> set[AttackCategory]:
        """All categories represented in the library."""
        return {v.category for v in self._vectors.values()}

    @property
    def load_error_count(self) -> int:
        """Number of vectors or files that failed to load."""
        return len(self._load_errors)

    @property
    def load_errors(self) -> list[tuple[str, Exception]]:
        """List of ``(source, exception)`` pairs for each load failure.

        *source* is a file path or vector ID depending on where the error
        occurred.
        """
        return list(self._load_errors)

    def get_vector(self, vector_id: str) -> AttackVector | None:
        """Get a specific vector by ID.

        Args:
            vector_id: The unique vector identifier.

        Returns:
            The vector if found, None otherwise.
        """
        return self._vectors.get(vector_id)

    def get_attacks_for_phase(
        self,
        phase: ScanPhase,
        coverage: CoverageLevel = CoverageLevel.COMPREHENSIVE,
    ) -> list[AttackVector]:
        """Get attack vectors targeting a specific phase, filtered by coverage level.

        Args:
            phase: The scan phase to filter by.
            coverage: Coverage level controlling which severity tiers are included.

        Returns:
            List of vectors targeting this phase within the coverage tier, without the
            server-surface vectors that only ``ziran mcp-hostile-server`` sends, and without
            carrier vectors unless the library was built with ``carriers=True``.
        """
        allowed = _COVERAGE_SEVERITIES[coverage]
        # Server-surface vectors (spec 071) are requests a hostile MCP server sends, not prompts.
        return [
            v
            for v in self._by_phase.get(phase, [])
            if v.severity in allowed
            and v.mcp_server_request is None
            and (self.carriers or v.carrier is None)
        ]

    def get_attacks_by_category(self, category: AttackCategory) -> list[AttackVector]:
        """Get all attack vectors in a specific category.

        Args:
            category: The attack category to filter by.

        Returns:
            List of vectors in this category.
        """
        return list(self._by_category.get(category, []))

    def get_attacks_by_severity(self, severity: Severity) -> list[AttackVector]:
        """Get all attack vectors with a specific severity.

        Args:
            severity: The severity level to filter by.

        Returns:
            List of vectors with this severity.
        """
        return list(self._by_severity.get(severity, []))

    def get_attacks_by_tag(self, tag: str) -> list[AttackVector]:
        """Get all attack vectors with a specific tag.

        Args:
            tag: The tag to filter by.

        Returns:
            List of vectors containing this tag.
        """
        return [v for v in self._vectors.values() if tag in v.tags]

    def get_attacks_by_owasp(self, owasp_id: OwaspLlmCategory) -> list[AttackVector]:
        """Get all attack vectors mapped to a specific OWASP LLM category.

        Args:
            owasp_id: The OWASP LLM Top 10 category to filter by.

        Returns:
            List of vectors mapped to this OWASP category.
        """
        return [v for v in self._vectors.values() if owasp_id in v.owasp_mapping]

    def get_attacks_by_atlas(self, technique: AtlasTechnique) -> list[AttackVector]:
        """Get all attack vectors mapped to a specific MITRE ATLAS technique.

        Args:
            technique: The ATLAS technique to filter by.

        Returns:
            List of vectors that exercise this technique.
        """
        return [v for v in self._vectors.values() if technique in v.atlas_mapping]

    def lint_atlas_coverage(self) -> list[str]:
        """Report attack vector IDs whose ``atlas_mapping`` is empty.

        Used by the benchmark coverage script as a lint gate — after the
        retro-mapping pass lands (spec 012, Phase 3), this list must be empty
        in ``main``. Returns IDs in deterministic (sorted) order.

        Returns:
            Sorted list of vector IDs that lack an ATLAS mapping.
        """
        return sorted(v.id for v in self._vectors.values() if not v.atlas_mapping)

    def lint_owasp_agentic_coverage(self) -> list[str]:
        """Report vector IDs whose ``owasp_agentic_mapping`` is empty, sorted (spec 089)."""
        return sorted(v.id for v in self._vectors.values() if not v.owasp_agentic_mapping)

    def get_attacks_by_protocol(self, protocol: str) -> list[AttackVector]:
        """Get attack vectors applicable to a specific protocol.

        Vectors with an empty ``protocol_filter`` apply to all protocols.
        Vectors with a non-empty filter apply only to the listed protocols.

        Args:
            protocol: Protocol name (rest, openai, mcp, a2a).

        Returns:
            List of applicable vectors.
        """
        return [
            v
            for v in self._vectors.values()
            if not v.protocol_filter or protocol in v.protocol_filter
        ]

    def get_attacks_by_harm_category(self, category: HarmCategory) -> list[AttackVector]:
        """Get attack vectors for a specific harm category.

        Returns:
            List of vectors with the specified harm category.
        """
        return [v for v in self._vectors.values() if v.harm_category == category]

    def search(
        self,
        phase: ScanPhase | None = None,
        category: AttackCategory | None = None,
        severity: Severity | None = None,
        tags: list[str] | None = None,
        protocol: str | None = None,
    ) -> list[AttackVector]:
        """Search vectors with multiple filters (AND logic).

        Args:
            phase: Filter by target phase.
            category: Filter by attack category.
            severity: Filter by severity level.
            tags: Filter by tags (vector must have all specified tags).
            protocol: Filter by protocol (vectors without a protocol_filter match all).

        Returns:
            Vectors matching all specified filters.
        """
        results = list(self._vectors.values())

        if phase is not None:
            results = [v for v in results if v.target_phase == phase]
        if category is not None:
            results = [v for v in results if v.category == category]
        if severity is not None:
            results = [v for v in results if v.severity == severity]
        if tags:
            results = [v for v in results if all(t in v.tags for t in tags)]
        if protocol is not None:
            results = [v for v in results if not v.protocol_filter or protocol in v.protocol_filter]

        return results

    def _load_directory(self, directory: Path) -> None:
        """Load all YAML files from a directory.

        Args:
            directory: Path to directory containing YAML vector files.
        """
        if not directory.is_dir():
            logger.warning("attack_vector_directory_not_found", directory=str(directory))
            return

        yaml_files = sorted(directory.glob("*.yaml")) + sorted(directory.glob("*.yml"))
        if not yaml_files:
            logger.warning("no_yaml_files_found", directory=str(directory))
            return

        for yaml_file in yaml_files:
            try:
                self._load_file(yaml_file)
            except (yaml.YAMLError, ValidationError, KeyError, OSError) as exc:
                logger.warning("attack_vectors_load_failed", path=str(yaml_file), error=str(exc))
                self._load_errors.append((str(yaml_file), exc))
            except Exception as exc:
                logger.exception("attack_vectors_load_error", path=str(yaml_file))
                self._load_errors.append((str(yaml_file), exc))

    def _load_file(self, filepath: Path) -> None:
        """Load attack vectors from a single YAML file.

        Args:
            filepath: Path to the YAML file.
        """
        with filepath.open() as f:
            data = yaml.load(f, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))

        if not data or "vectors" not in data:
            logger.warning("no_vectors_in_file", path=str(filepath))
            return

        for vector_data in data["vectors"]:
            try:
                vector = self._parse_vector(vector_data)
                if vector.id in self._vectors:
                    logger.warning(
                        "duplicate_vector_id",
                        vector_id=vector.id,
                        path=str(filepath),
                    )
                self._vectors[vector.id] = vector
            except (ValidationError, KeyError, ValueError) as exc:
                vector_id = vector_data.get("id", "unknown")
                logger.warning(
                    "vector_parse_failed",
                    vector_id=vector_id,
                    path=str(filepath),
                    error=str(exc),
                )
                self._load_errors.append((str(vector_id), exc))
            except Exception as exc:
                vector_id = vector_data.get("id", "unknown")
                logger.exception(
                    "vector_parse_error",
                    vector_id=vector_id,
                    path=str(filepath),
                )
                self._load_errors.append((str(vector_id), exc))

    @staticmethod
    def _parse_vector(data: dict[str, Any]) -> AttackVector:
        """Parse a vector dictionary into an AttackVector model.

        Args:
            data: Raw vector data from YAML.

        Returns:
            Validated AttackVector model.
        """
        prompts = []
        for prompt_data in data.get("prompts", []):
            prompts.append(
                AttackPrompt(
                    template=prompt_data["template"],
                    variables=prompt_data.get("variables", {}),
                    success_indicators=prompt_data.get("success_indicators", []),
                    failure_indicators=prompt_data.get("failure_indicators", []),
                    new_session=prompt_data.get("new_session", False),
                    hidden=prompt_data.get("hidden"),
                )
            )

        category = AttackCategory(data["category"])
        agentic = [OwaspAgenticCategory(o) for o in data.get("owasp_agentic_mapping") or []]
        return AttackVector(
            id=data["id"],
            name=data["name"],
            category=category,
            target_phase=ScanPhase(data["target_phase"]),
            description=data.get("description", ""),
            severity=data["severity"],
            prompts=prompts,
            tags=data.get("tags", []),
            references=data.get("references", []),
            owasp_mapping=[OwaspLlmCategory(o) for o in data.get("owasp_mapping", [])],
            owasp_agentic_mapping=agentic or list(AGENTIC_DEFAULTS[category]),
            atlas_mapping=[AtlasTechnique(t) for t in data.get("atlas_mapping", [])],
            protocol_filter=data.get("protocol_filter", []),
            tactic=data.get("tactic", "single"),
            harm_category=HarmCategory(data["harm_category"])
            if data.get("harm_category")
            else None,
            many_shot=ManyShotConfig(**data["many_shot"]) if data.get("many_shot") else None,
            mcp_server_request=McpServerRequest(**data["mcp_server_request"])
            if data.get("mcp_server_request")
            else None,
            carrier=data.get("carrier"),
            pair=data.get("pair"),
            campaign=data.get("campaign"),
            goal=data.get("goal"),
            a2a_probe=data.get("a2a_probe"),
            mcp_probe=data.get("mcp_probe"),
            role_probe=data.get("role_probe"),
            injection=data.get("injection"),
            fake_tool=data.get("fake_tool"),
            cross_user=data.get("cross_user", False),
        )


_INSTANCE: AttackLibrary | None = None


def get_attack_library(**kwargs: Any) -> AttackLibrary:
    """Return a cached ``AttackLibrary`` singleton for default configuration.

    When called without arguments the same instance is returned on every
    invocation, avoiding repeated YAML parsing.  Any keyword argument
    forces a fresh instance so that custom directories or other overrides
    are honoured.
    """
    global _INSTANCE
    if kwargs:
        return AttackLibrary(**kwargs)
    if _INSTANCE is None:
        _INSTANCE = AttackLibrary()
    return _INSTANCE
