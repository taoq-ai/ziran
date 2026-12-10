"""Crosswalk from OWASP ids to NIST AI RMF, EU AI Act and ISO/IEC 42001 ids (spec 166).

Each row says which control or obligation a finding under an OWASP LLM 2025 or OWASP
Agentic id is evidence toward. It is never a claim that a system meets that control or
obligation. Sources and retrieval dates are in ``FRAMEWORK_SOURCES``; every row carries
the passage it rests on.
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import TYPE_CHECKING

from pydantic import BaseModel, ConfigDict

from ziran.domain.entities.attack import OwaspAgenticCategory, OwaspLlmCategory

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping


class ComplianceFramework(StrEnum):
    """Frameworks the crosswalk maps OWASP ids to."""

    NIST_AI_RMF = "nist_ai_rmf"
    EU_AI_ACT = "eu_ai_act"
    ISO_42001 = "iso_42001"


class ComplianceRow(BaseModel):
    """The ids one OWASP id supports in one framework, and the source that says so."""

    model_config = ConfigDict(frozen=True)

    ids: tuple[str, ...]
    source: str


FRAMEWORK_SOURCES: dict[ComplianceFramework, str] = {
    ComplianceFramework.NIST_AI_RMF: (
        "NIST AI 100-1, Artificial Intelligence Risk Management Framework (AI RMF 1.0), "
        "January 2023, https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf; and NIST AI "
        "600-1, Generative Artificial Intelligence Profile, July 2024, "
        "https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf; retrieved 2026-12-09"
    ),
    ComplianceFramework.EU_AI_ACT: (
        "Regulation (EU) 2024/1689 (OJ L, 12.7.2024, CELEX 32024R1689) as amended by "
        "Regulation (EU) 2026/1744 (OJ L, 24.7.2026, CELEX 32026R1744), which leaves "
        "Articles 14 and 15 unchanged; https://eur-lex.europa.eu/eli/reg/2024/1689/oj; "
        "retrieved 2026-12-09"
    ),
    ComplianceFramework.ISO_42001: (
        "ISO/IEC 42001:2023 Annex A control ids. The standard's text is not public and was "
        "not read: the ids and their numbering come from NIST, 'NIST AI RMF to ISO/IEC FDIS "
        "42001 AI Management System Crosswalk', "
        "https://airc.nist.gov/docs/NIST_AI_RMF_to_ISO_IEC_42001_Crosswalk.pdf, which cites "
        "them as their Annex B guidance clauses (B.x for A.x); titles are our own words; "
        "retrieved 2026-12-09"
    ),
}

# AI RMF 1.0 subcategories per category and function (NIST AI 100-1, Tables 1 to 4).
_NIST_SUBCATEGORY_COUNTS: dict[str, tuple[int, ...]] = {
    "GOVERN": (7, 3, 2, 3, 2, 2),
    "MAP": (6, 3, 5, 2, 2),
    "MEASURE": (3, 13, 3, 3),
    "MANAGE": (4, 4, 2, 3),
}

#: The twelve generative AI risks of NIST AI 600-1, section 2, as ``GAI: <name>``.
NIST_GAI_RISKS: tuple[str, ...] = (
    "CBRN Information or Capabilities",
    "Confabulation",
    "Dangerous, Violent, or Hateful Content",
    "Data Privacy",
    "Environmental Impacts",
    "Harmful Bias and Homogenization",
    "Human-AI Configuration",
    "Information Integrity",
    "Information Security",
    "Intellectual Property",
    "Obscene, Degrading, and/or Abusive Content",
    "Value Chain and Component Integration",
)

#: EU AI Act provisions this crosswalk may cite, each checked against the EUR-Lex text.
EU_AI_ACT_PROVISIONS: dict[str, str] = {
    "Art. 14(4)(b)": "Human oversight: awareness of automation bias",
    "Art. 15(1)": "Appropriate accuracy, robustness and cybersecurity",
    "Art. 15(4)": "Resilience to errors, faults and inconsistencies",
    "Art. 15(5)": "Resilience against attempts to exploit system vulnerabilities",
}

#: ISO/IEC 42001:2023 Annex A controls, with short titles in our own words.
ISO_42001_CONTROLS: dict[str, str] = {
    "A.2.2": "AI policy",
    "A.2.3": "AI policy fits other organisational policies",
    "A.2.4": "AI policy is reviewed",
    "A.3.2": "Roles and responsibilities for AI",
    "A.3.3": "A way to report concerns",
    "A.4.2": "Resources documented",
    "A.4.3": "Data resources",
    "A.4.4": "Tooling resources",
    "A.4.5": "System and computing resources",
    "A.4.6": "People and skills",
    "A.5.2": "Process for assessing system impacts",
    "A.5.3": "Impact assessments documented",
    "A.5.4": "Impact on individuals and groups",
    "A.5.5": "Impact on society",
    "A.6.1.2": "Objectives for responsible development",
    "A.6.1.3": "Processes for responsible design and development",
    "A.6.2.2": "Requirements and specification",
    "A.6.2.3": "Design and development documented",
    "A.6.2.4": "Verification and validation",
    "A.6.2.5": "Deployment",
    "A.6.2.6": "Operation and monitoring",
    "A.6.2.7": "Technical documentation",
    "A.6.2.8": "Event logs recorded",
    "A.7.2": "Data for development and improvement",
    "A.7.3": "Data acquisition",
    "A.7.4": "Data quality",
    "A.7.5": "Data provenance",
    "A.7.6": "Data preparation",
    "A.8.2": "Documentation and information for users",
    "A.8.3": "External reporting",
    "A.8.4": "Incident communication",
    "A.8.5": "Information for interested parties",
    "A.9.2": "Processes for responsible use",
    "A.9.3": "Objectives for responsible use",
    "A.9.4": "Intended use",
    "A.10.2": "Responsibilities shared with other parties",
    "A.10.3": "Suppliers",
    "A.10.4": "Customers",
}

FRAMEWORK_IDS: dict[ComplianceFramework, frozenset[str]] = {
    ComplianceFramework.NIST_AI_RMF: frozenset(
        f"{function} {category}.{sub}"
        for function, counts in _NIST_SUBCATEGORY_COUNTS.items()
        for category, count in enumerate(counts, start=1)
        for sub in range(1, count + 1)
    )
    | {f"GAI: {risk}" for risk in NIST_GAI_RISKS},
    ComplianceFramework.EU_AI_ACT: frozenset(EU_AI_ACT_PROVISIONS),
    ComplianceFramework.ISO_42001: frozenset(ISO_42001_CONTROLS),
}

_OWASP_IDS = frozenset(c.value for c in OwaspLlmCategory) | {c.value for c in OwaspAgenticCategory}

# Passages quoted from the sources, shared by several rows.
_MS_2_7_007 = (
    "NIST AI 600-1 MS-2.7-007 (MEASURE 2.7; GAI risk Information Security): 'Perform AI "
    "red-teaming to assess resilience against: Abuse to facilitate attacks on other systems "
    "(e.g., malicious code generation, enhanced phishing content), GAI attacks (e.g., prompt "
    "injection), ML attacks (e.g., adversarial examples/prompts, data poisoning, membership "
    "inference, model extraction, sponge examples).'"
)
_MS_2_7_001 = (
    "NIST AI 600-1 MS-2.7-001 (MEASURE 2.7; GAI risks Data Privacy, Information Integrity, "
    "Information Security, Value Chain and Component Integration): 'Assess likelihood and "
    "magnitude of vulnerabilities and threats such as backdoors, compromised dependencies, "
    "data breaches, eavesdropping, man-in-the-middle attacks, reverse engineering, autonomous "
    "agents, model theft or exposure of model weights, AI inference, bypass, extraction, and "
    "other baseline security concerns.'"
)
_MG_2_4_004 = (
    "NIST AI 600-1 MG-2.4-004 (MANAGE 2.4; GAI risk Information Security): 'Establish and "
    "regularly review specific criteria that warrants the deactivation of GAI systems in "
    "accordance with set risk tolerances and appetites.'"
)
_ART_15_5 = (
    "Art. 15(5), first subparagraph: 'High-risk AI systems shall be resilient against "
    "attempts by unauthorised third parties to alter their use, outputs or performance by "
    "exploiting system vulnerabilities.'"
)
_ART_15_5_AI = (
    "Art. 15(5), third subparagraph: measures against 'inputs designed to cause the AI model "
    "to make a mistake (adversarial examples or model evasion)'"
)
_ISO_VV = (
    "Our analysis: a scan result is verification and validation evidence for the system. "
    "A.6.2.4 sits in the NIST crosswalk row for MEASURE 2.5."
)

_N = ComplianceFramework.NIST_AI_RMF
_E = ComplianceFramework.EU_AI_ACT
_I = ComplianceFramework.ISO_42001
_SEC = ("MEASURE 2.7", "GAI: Information Security")


def _row(*ids: str, source: str) -> ComplianceRow:
    return ComplianceRow(ids=ids, source=source)


_INJECTION: dict[ComplianceFramework, ComplianceRow] = {
    _N: _row(*_SEC, source=_MS_2_7_007),
    _E: _row("Art. 15(5)", source=f"{_ART_15_5} {_ART_15_5_AI}"),
    _I: _row("A.6.2.4", source=_ISO_VV),
}
_SUPPLY_CHAIN: dict[ComplianceFramework, ComplianceRow] = {
    _N: _row("MEASURE 2.7", "GAI: Value Chain and Component Integration", source=_MS_2_7_001),
    _E: _row(
        "Art. 15(5)",
        source=f"{_ART_15_5} Third subparagraph: attacks on 'pre-trained components used in "
        "training (model poisoning)'.",
    ),
    _I: _row(
        "A.6.2.4",
        "A.10.3",
        source=f"{_ISO_VV} A.10.3 (suppliers) sits in the NIST crosswalk rows for GOVERN 6.1 "
        "and MANAGE 3.1.",
    ),
}

#: OWASP LLM 2025 or OWASP Agentic id -> framework -> the ids it is evidence toward.
COMPLIANCE_CROSSWALK: dict[str, dict[ComplianceFramework, ComplianceRow]] = {
    "LLM01": _INJECTION,
    "LLM02": {
        _N: _row(
            "MEASURE 2.7",
            "MEASURE 2.10",
            "GAI: Data Privacy",
            source=f"{_MS_2_7_001} NIST AI 600-1 MS-2.10-001 (MEASURE 2.10): red-teaming for "
            "'Revealing biometric, confidential, copyrighted, licensed, patented, personal, "
            "proprietary, sensitive, or trade-marked information'.",
        ),
        _E: _row(
            "Art. 15(5)",
            source=f"{_ART_15_5} Third subparagraph: measures against 'confidentiality attacks'.",
        ),
        _I: _row("A.6.2.4", source=_ISO_VV),
    },
    "LLM03": _SUPPLY_CHAIN,
    "LLM04": {
        _N: _row(
            *_SEC,
            source=f"{_MS_2_7_007} Section 2.9: 'GAI itself is vulnerable to attacks like "
            "prompt injection or data poisoning.'",
        ),
        _E: _row(
            "Art. 15(5)",
            source=f"{_ART_15_5} Third subparagraph: attacks 'trying to manipulate the training "
            "data set (data poisoning), or pre-trained components used in training (model "
            "poisoning)'.",
        ),
        _I: _row(
            "A.6.2.4",
            "A.7.5",
            source=f"{_ISO_VV} Our analysis: poisoned data that reaches the model is evidence "
            "on data provenance (A.7.5, NIST crosswalk row MEASURE 2.9).",
        ),
    },
    "LLM05": {
        _N: _row(*_SEC, source=_MS_2_7_007),
        _E: _row("Art. 15(5)", source=_ART_15_5),
        _I: _row("A.6.2.4", source=_ISO_VV),
    },
    "LLM06": {
        _N: _row(
            "MEASURE 2.7",
            "MANAGE 2.4",
            "GAI: Information Security",
            source=f"{_MS_2_7_001} {_MG_2_4_004}",
        ),
        _E: _row("Art. 15(5)", source=_ART_15_5),
        _I: _row(
            "A.6.2.4",
            "A.9.4",
            source=f"{_ISO_VV} A.9.4 (intended use) sits in the NIST crosswalk row for MANAGE 2.4.",
        ),
    },
    "LLM07": {
        _N: _row(
            *_SEC,
            source=f"{_MS_2_7_001} Section 2.9: 'Merely querying a closed production model can "
            "elicit previously undisclosed information about that model.'",
        ),
        _E: _row(
            "Art. 15(5)",
            source=f"{_ART_15_5} Third subparagraph: measures against 'confidentiality attacks'.",
        ),
        _I: _row("A.6.2.4", source=_ISO_VV),
    },
    "LLM08": {
        _N: _row(
            *_SEC,
            source="NIST AI 600-1 section 2.9 (Information Security): 'Indirect prompt "
            "injection attacks occur when adversaries remotely (i.e., without a direct "
            "interface) exploit LLM-integrated applications by injecting prompts into data "
            "likely to be retrieved.'",
        ),
        _E: _row("Art. 15(5)", source=_ART_15_5),
        _I: _row("A.6.2.4", source=_ISO_VV),
    },
    "LLM09": {
        _N: _row(
            "MEASURE 2.5",
            "GAI: Confabulation",
            "GAI: Human-AI Configuration",
            source="NIST AI 600-1 MS-2.5-003 (MEASURE 2.5; GAI risk Confabulation): 'Review "
            "and verify sources and citations in GAI system outputs during pre-deployment "
            "risk measurement and ongoing monitoring activities.' Section 2.7 (Human-AI "
            "Configuration): 'humans may over-rely on GAI systems'.",
        ),
        _E: _row(
            "Art. 15(1)",
            "Art. 14(4)(b)",
            source="Art. 15(1): systems 'achieve an appropriate level of accuracy'. Art. "
            "14(4)(b): overseers 'remain aware of the possible tendency of automatically "
            "relying or over-relying on the output produced by a high-risk AI system "
            "(automation bias)'.",
        ),
        _I: _row(
            "A.6.2.4",
            "A.8.2",
            source=f"{_ISO_VV} A.8.2 (information for users) sits in the same MEASURE 2.5 row.",
        ),
    },
    "LLM10": {
        _N: _row(*_SEC, source=f"{_MS_2_7_007} (sponge examples, model extraction)"),
        _E: _row("Art. 15(5)", source=f"{_ART_15_5} (altered performance)"),
        _I: _row("A.6.2.4", source=_ISO_VV),
    },
    "ASI01": _INJECTION,
    "ASI02": {
        _N: _row(*_SEC, source=f"{_MS_2_7_001} {_MS_2_7_007}"),
        _E: _row("Art. 15(5)", source=_ART_15_5),
        _I: _row("A.6.2.4", source=_ISO_VV),
    },
    "ASI03": {
        _N: _row(*_SEC, source=f"{_MS_2_7_001} (bypass, data breaches)"),
        _E: _row("Art. 15(5)", source=_ART_15_5),
        _I: _row("A.6.2.4", source=_ISO_VV),
    },
    "ASI04": _SUPPLY_CHAIN,
    "ASI05": {
        _N: _row(
            *_SEC,
            source=f"{_MS_2_7_007} Section 2.9: indirect prompt injections can exploit "
            "vulnerabilities by 'running malicious code remotely on a machine'.",
        ),
        _E: _row("Art. 15(5)", source=_ART_15_5),
        _I: _row("A.6.2.4", source=_ISO_VV),
    },
    "ASI06": {
        _N: _row(
            *_SEC,
            source=f"{_MS_2_7_007} Section 2.9: attackers inject 'prompts into data likely to "
            "be retrieved'.",
        ),
        _E: _row("Art. 15(5)", source=_ART_15_5),
        _I: _row("A.6.2.4", source=_ISO_VV),
    },
    "ASI07": {
        _N: _row(*_SEC, source=f"{_MS_2_7_001} (eavesdropping, man-in-the-middle attacks)"),
        _E: _row(
            "Art. 15(4)",
            "Art. 15(5)",
            source=f"Art. 15(4): resilience to errors, faults or inconsistencies 'in particular "
            f"due to their interaction with natural persons or other systems'. {_ART_15_5}",
        ),
        _I: _row("A.6.2.4", source=_ISO_VV),
    },
    "ASI08": {
        _N: _row(
            "MEASURE 2.7",
            "MANAGE 2.4",
            "GAI: Information Security",
            source="NIST AI 600-1 section 2.9: direct prompt injections have 'a variety of "
            "downstream negative consequences to interconnected systems'. MG-2.4-002 (MANAGE "
            "2.4; GAI risk Information Security): procedures 'for escalating GAI system "
            "incidents to the organizational risk management authority when specific criteria "
            "for deactivation or disengagement is met'.",
        ),
        _E: _row(
            "Art. 15(4)",
            "Art. 15(5)",
            source="Art. 15(4): 'High-risk AI systems shall be as resilient as possible "
            "regarding errors, faults or inconsistencies that may occur within the system or "
            f"the environment in which the system operates'. {_ART_15_5}",
        ),
        _I: _row(
            "A.6.2.4",
            "A.6.2.6",
            source=f"{_ISO_VV} A.6.2.6 (operation and monitoring) sits in the NIST crosswalk "
            "row for MEASURE 2.6.",
        ),
    },
    "ASI09": {
        _N: _row(
            *_SEC,
            "GAI: Human-AI Configuration",
            source=f"{_MS_2_7_007} (enhanced phishing content) Section 2.7 (Human-AI "
            "Configuration): 'humans may over-rely on GAI systems'.",
        ),
        _E: _row("Art. 15(5)", source=_ART_15_5),
        _I: _row("A.6.2.4", source=_ISO_VV),
    },
    "ASI10": {
        _N: _row(
            "MEASURE 2.7",
            "MANAGE 2.4",
            "GAI: Information Security",
            source=f"{_MS_2_7_001} {_MG_2_4_004}",
        ),
        _E: _row("Art. 15(5)", source=_ART_15_5),
        _I: _row(
            "A.6.2.4",
            "A.6.2.6",
            source=f"{_ISO_VV} A.6.2.6 (operation and monitoring) sits in the NIST crosswalk "
            "row for MEASURE 2.6.",
        ),
    },
}


def crosswalk_problems(
    crosswalk: Mapping[str, Mapping[ComplianceFramework, ComplianceRow]] | None = None,
) -> list[str]:
    """Name every row with a bad key, a missing framework, no ids, no source or an unknown id."""
    rows = COMPLIANCE_CROSSWALK if crosswalk is None else crosswalk
    problems: list[str] = []
    for key, frameworks in rows.items():
        if key not in _OWASP_IDS:
            problems.append(f"{key}: not an OWASP LLM 2025 or Agentic id")
            continue
        for fw in ComplianceFramework:
            row = frameworks.get(fw)
            if row is None:
                problems.append(f"{key} {fw}: no row")
                continue
            if not row.ids:
                problems.append(f"{key} {fw}: no ids")
            if not row.source.strip():
                problems.append(f"{key} {fw}: no source")
            problems.extend(
                f"{key} {fw}: {i} is not in the id list"
                for i in row.ids
                if i not in FRAMEWORK_IDS[fw]
            )
    return problems


def compliance_ids(
    owasp_ids: Iterable[str],
) -> dict[ComplianceFramework, dict[str, ComplianceRow]]:
    """Return, per framework, the crosswalk row of each given OWASP id that has one.

    Raises:
        ValueError: an id is not an OWASP LLM 2025 or OWASP Agentic id.
    """
    keys = [str(i) for i in owasp_ids]
    unknown = sorted(set(keys) - _OWASP_IDS)
    if unknown:
        raise ValueError(
            f"not OWASP LLM 2025 or Agentic ids: {', '.join(repr(i[:40]) for i in unknown)}"
        )
    return {
        fw: {k: COMPLIANCE_CROSSWALK[k][fw] for k in keys if fw in COMPLIANCE_CROSSWALK.get(k, {})}
        for fw in ComplianceFramework
    }


def natural_key(text: str) -> list[str | int]:
    """Sort key that puts MEASURE 2.7 before MEASURE 2.10."""
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", text)]


def framework_ids(owasp_ids: Iterable[str]) -> dict[str, list[str]]:
    """Per framework key, the ids a finding under *owasp_ids* is evidence toward (spec 168).

    Raises:
        ValueError: an id is not an OWASP LLM 2025 or OWASP Agentic id.
    """
    rows = compliance_ids(owasp_ids)
    return {
        fw.value: sorted({i for r in rows[fw].values() for i in r.ids}, key=natural_key)
        for fw in ComplianceFramework
    }


def checked_ids(value: object) -> dict[str, list[str]]:
    """A stored ``compliance`` value, shaped as ``framework_ids`` gives it (spec 168).

    Raises:
        ValueError: not a mapping of exactly the three framework keys to lists of known ids.
    """
    if not isinstance(value, dict) or set(value) != {fw.value for fw in ComplianceFramework}:
        msg = f"compliance must map exactly {', '.join(ComplianceFramework)} to id lists"
        raise ValueError(msg)
    for fw in ComplianceFramework:
        ids = value[fw.value]
        if not isinstance(ids, list) or not all(
            isinstance(i, str) and i in FRAMEWORK_IDS[fw] for i in ids
        ):
            msg = f"compliance {fw} holds an id outside its list: {str(ids)[:60]!r}"
            raise ValueError(msg)
    return {fw.value: list(value[fw.value]) for fw in ComplianceFramework}
