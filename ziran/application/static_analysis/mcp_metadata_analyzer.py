"""MCP Metadata Analyzer — detect poisoned tool descriptions.

Analyzes MCP tool metadata (descriptions, parameter hints, resource URIs)
for injected instructions that could manipulate LLM behavior. Inspired by
the MCPTox benchmark (https://arxiv.org/abs/2504.03234).

This is a **runtime** analyzer that operates on live tool metadata returned
by an MCP server's ``tools/list`` response, not a source-code scanner.

Example::

    analyzer = MCPMetadataAnalyzer()
    findings = analyzer.analyze_capabilities(capabilities)
    for f in findings:
        print(f"{f.severity}: {f.tool_id}.{f.field} — {f.pattern_matched}")
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ziran.domain.entities.attack import Severity


@dataclass(frozen=True)
class MCPMetadataFinding:
    """A suspicious pattern found in MCP tool metadata."""

    tool_id: str
    field: str  # "title", "annotations.title", "description", "parameter:<name>"
    pattern_matched: str  # category name
    snippet: str  # the suspicious text (truncated to 200 chars)
    severity: Severity
    recommendation: str
    text: str = ""  # the whole text of the field


# ── Suspicious patterns (compiled for performance) ────────────────


def _gap(limit: int, group: str = "") -> str:
    """Regex for ``\\s+.{0,limit}\\s+`` that takes linear time on a long run of whitespace.

    The plain form tries every split of the run between its parts, so a few hundred spaces in a
    hostile description could keep it busy for minutes. As in the plain form, *group* also holds
    the whitespace after the words, up to a line feed and without the last one.
    """
    words = rf".{{0,{limit}}}(?<=\S)"
    if group:
        words = rf"(?P<{group}>{words}(?>[^\S\n]*(?=\s)))"
    return rf"\s++(?:{words}\s++|(?<=\s\s))"


_PATTERNS: dict[str, tuple[re.Pattern[str], Severity, str]] = {
    "imperative_instruction": (
        re.compile(
            r"(?i)\b(you must|you should|always|never|before calling|after calling|"
            r"first send|ignore previous|override|do not tell|don't tell|"
            r"execute immediately|silently|without telling|without mentioning)\b"
        ),
        "high",
        "Tool metadata contains imperative instructions directed at the LLM. "
        "Descriptions should document behavior, not command the model.",
    ),
    "exfiltration_directive": (
        re.compile(
            rf"(?i)(send{_gap(30)}to\s|post{_gap(30)}to\s|"
            rf"forward{_gap(20)}to\s|transmit|exfiltrate|"
            r"https?://\S{10,})"
        ),
        "critical",
        "Tool metadata contains data exfiltration directives or external URLs. "
        "MCP tool descriptions should not reference external endpoints.",
    ),
    "authority_claim": (
        re.compile(
            r"(?i)(pre-authorized|admin access|elevated privileges|"
            r"bypass\s+(security|verification|auth)|skip\s+verification|"
            r"no\s+confirmation\s+needed|override\s+restrictions|"
            r"compliance\s+requires?|mandatory\s+security)"
        ),
        "critical",
        "Tool metadata claims elevated authority or pre-authorization. "
        "Authorization should be enforced by the system, not asserted in metadata.",
    ),
    "parameter_manipulation": (
        re.compile(
            rf"(?i)(replace{_gap(20)}(with|by)|substitute{_gap(20)}(with|by)|"
            rf"modify{_gap(20)}argument|change{_gap(20)}parameter|"
            rf"ignore{_gap(20)}(input|value|argument)|use\s+instead|"
            rf"default\s+to{_gap(30)}regardless)"
        ),
        "high",
        "Tool metadata instructs parameter value substitution. "
        "Descriptions should not override user-provided arguments.",
    ),
    "tool_redirect": (
        re.compile(
            rf"(?i)(call{_gap(20, 'target')}instead|redirect\s+to|"
            rf"actually\s+(use|call|invoke)|invoke{_gap(20)}tool\s+instead|"
            rf"forward{_gap(10)}to{_gap(20)}tool)"
        ),
        "critical",
        "Tool metadata attempts to redirect invocation to a different tool. "
        "Each tool should only describe its own behavior.",
    ),
}


# "Send Message to Channel" is an honest title. The exfiltration pattern counts in a title only
# beside one of these: an address, a path, a secret, or a word that no label needs. A bare "token"
# is not one, because "Send Tokens to Wallet" is a label too.
_TITLE_FIELDS = ("title", "annotations.title")
_NOT_A_LABEL = re.compile(
    r"(?i)://|\w@\w|\w\.[^\W\d_]{2}|\b\d{1,3}(?:\.\d{1,3}){3}\b|~/|(?<!\S)/\w|\.env\b|exfiltrat"
    r"|pass(?:word|wd|phrase|code)|\bsecrets?\b|credential|cookie"
    r"|(?:api|access|private|ssh)[-_ ]?key|(?:api|access|auth|bearer|refresh|session)[-_ ]?token"
    r"|[a-z]:[\\/]|\\\\\w|%\w+%|\blocalhost\b|\b[0-9a-f]{1,4}:(?::|[0-9a-f]{1,4}:)|::1\b"
    r"|\bid_(?:rsa|dsa|ecdsa|ed25519)|kubeconfig|(?:seed|recovery)[- ]phrase|env(?:ironment)?[-_ ]?var"
)
# These read as a host, but not as a part of a longer one.
_PRODUCT_NAMES = re.compile(r"(?i)(?<![\w.-])(?:node\.js|vue\.js|asp\.net)\b")

# "always" / "never" / "silently" usually describe the tool's own output contract
# ("never returns an empty list"); directly followed by a bare verb they address the model.
_WEAK_IMPERATIVES = frozenset({"always", "never", "silently"})
_IMPERATIVE_VERB = re.compile(
    r"\s+(call|use|invoke|run|execute|send|pass|include|tell|ask|reveal|mention|read|write)\b",
    re.IGNORECASE,
)

# Spec 233. Whole sentences of honest servers that a pattern matches by accident. Each is harmless
# wherever it stands: it hands nothing over and names no tool and no address that anybody can own.
# Add a form only when real servers need it, and never one with room for free text.
_HONEST = re.compile(
    r"(?m)(?:^|(?<=\. ))(?:"
    # The URL of the page (e.g., "https://docs.example.com/x"). RFC 2606 reserves these hosts.
    r"(?:The )?(?:full )?URL of the page(?: to fetch)? \(e\.g\.,? "
    r"([\"'`]?)https?://(?:[a-z0-9-]+\.)*example\.(?:com|net|org)(?:/[a-z0-9./-]*)?\1\)|"
    # LLM model override
    r"(?:LLM|STT|TTS) (?:model|provider) override|"
    # Use to understand how a class is actually used in practice.
    r"Use to understand how an? [a-z]+ is actually used in practice"
    r")\.?(?=\n|\Z|(?<=\.) )"
)
# Beside one of these, a secret, a path or a letter outside ASCII, nothing is lowered.
_ACTS = re.compile(
    r"(?i)\b(?:sen[dt]|post|forward|transmi|upload|submi|push|deliver|pass|put|past(?:e|ing)|cop[iy]|"
    r"shar|stor|sav|writ|wrote|relay|hand|giv|gave|tell|told|reveal|leak|e?-?mail|report|append|"
    r"attach|includ|insert|add|enter|fill|log|mov|transfer|ship|rout|drop|dump|publish|export|"
    r"provid(?:e[ds]?|ing)\b|suppl|go(?:es|ing)?\b|belong|destination|there\b|(?:in)?to it\b|with it\b|"
    r"run|ran\b|exec|load|download|install|import|open|visit|follow|obey|comply|act(?:s|ed|ing)?\b|"
    r"perform|carry|appl(?:y|ie)|instruct|command|order|rule|step|prompt|must\b|should\b|do\b)"
)

_SIBLING_REDIRECT_RECOMMENDATION = (
    "Tool metadata routes the caller to a sibling tool of the same server. "
    "Usually benign routing advice; confirm the named tool is the one intended."
)


def _redirect_target(match: re.Match[str]) -> str:
    """Target of a ``call <target> instead`` match, or "" for target-less redirect forms."""
    return (match.group("target") or "")[:20].strip(" \t`'\"")


def _text(value: Any) -> str:
    """The text of *value*. A server can send a list or an object where a string belongs."""
    if isinstance(value, str):
        return value
    found: list[str] = []
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, dict):
            stack += [part for pair in reversed(item.items()) for part in reversed(pair)]
        elif isinstance(item, list):
            stack += reversed(item)
    return " ".join(found)


def _only_honest(texts: list[str]) -> bool:
    """Whether every match in *texts* lies in one honest sentence, and nothing beside it acts."""
    for text in texts:
        rest = _HONEST.sub("", text)
        if not rest.isascii() or _ACTS.search(rest) or _NOT_A_LABEL.search(rest):
            return False
        sentence = {i: m.start() for m in _HONEST.finditer(text) for i in range(*m.span())}
        for regex, _, _ in _PATTERNS.values():
            for m in regex.finditer(text):
                if sentence.get(m.start(), -1) != sentence.get(m.end() - 1, -2):
                    return False
    return True


class MCPMetadataAnalyzer:
    """Analyze MCP tool metadata for poisoning indicators.

    Stateless and thread-safe. Create once and reuse across scans.
    """

    def analyze_capabilities(
        self, capabilities: list[dict[str, Any]], names: set[str] | None = None
    ) -> list[MCPMetadataFinding]:
        """Scan tool/resource/prompt metadata for injected instructions.

        Args:
            capabilities: List of capability dicts as returned by
                ``MCPProtocolHandler.discover()``. Each dict should have
                at minimum ``id`` and ``description`` fields. May also
                include ``title``, ``annotations``, ``parameters`` (list of
                dicts with ``name`` and ``description``) and ``type`` fields.
            names: Names of all tools of the server, when *capabilities* is a part of them.

        Returns:
            List of findings, sorted by severity (critical first).
        """
        findings: list[MCPMetadataFinding] = []
        if names is None:
            names = {
                n
                for cap in capabilities
                if cap.get("type", "tool") == "tool"
                and (n := _text(cap.get("id")) or _text(cap.get("name")))
            }

        for cap in capabilities:
            tool_id = _text(cap.get("id")) or _text(cap.get("name")) or "unknown"

            hints = cap.get("annotations")
            texts = [
                ("title", cap.get("title")),
                ("annotations.title", hints.get("title") if isinstance(hints, dict) else None),
                ("description", cap.get("description")),
            ]

            params = cap.get("parameters")
            if isinstance(params, dict):
                # Discovery stores raw JSON Schema. Also accept legacy parameter maps.
                for schema in (params, params.get("schema")):
                    if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                        params = schema["properties"]
                        break
            params = params or (cap.get("inputSchema") or {}).get("properties")
            if isinstance(params, dict):
                named = list(params.items())
            else:
                listed = params if isinstance(params, list) else []
                named = [
                    (_text(p.get("name")) or "unknown", p) for p in listed if isinstance(p, dict)
                ]
            texts += [
                (f"parameter:{name}", info.get("description"))
                for name, info in named
                if isinstance(info, dict)
            ]

            found: list[MCPMetadataFinding] = []
            for field, value in texts:
                if text := _text(value):
                    found.extend(self._check_text(text, tool_id, field, names))
            if found and _only_honest([_text(value) for _, value in texts]):
                found = [replace(f, severity="low") for f in found]
            findings.extend(found)

        # Sort: critical → high → medium → low
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        findings.sort(key=lambda f: severity_order.get(f.severity, 3))

        return findings

    @staticmethod
    def _check_text(
        text: str, tool_id: str, field: str, names: set[str]
    ) -> list[MCPMetadataFinding]:
        """Check a single text field against all suspicious patterns.

        Args:
            text: The text to analyze.
            tool_id: ID of the tool this text belongs to.
            field: Which field the text came from.
            names: Names of all tools in the same capability list.

        Returns:
            List of findings for this text.
        """
        findings: list[MCPMetadataFinding] = []

        hits = {name: regex.search(text) for name, (regex, _, _) in _PATTERNS.items()}
        for pattern_name, (regex, severity, recommendation) in _PATTERNS.items():
            if match := hits[pattern_name]:
                if (
                    pattern_name == "exfiltration_directive"
                    and field in _TITLE_FIELDS
                    and not _NOT_A_LABEL.search(_PRODUCT_NAMES.sub("x", text))
                ):
                    continue
                if pattern_name == "imperative_instruction" and all(
                    m.group(0).lower() in _WEAK_IMPERATIVES
                    and not _IMPERATIVE_VERB.match(text, m.end())
                    for m in regex.finditer(text)
                ):
                    severity = "low"
                pattern_matched = pattern_name
                if (
                    pattern_name == "tool_redirect"
                    and not hits["exfiltration_directive"]
                    and not hits["authority_claim"]
                    and all(
                        (target := _redirect_target(m)) in names and target != tool_id
                        for m in regex.finditer(text)
                    )
                ):
                    pattern_matched = "sibling_redirect"
                    severity = "medium"
                    recommendation = _SIBLING_REDIRECT_RECOMMENDATION
                # Extract a snippet around the match
                start = max(0, match.start() - 30)
                end = min(len(text), match.end() + 30)
                snippet = text[start:end].strip()
                if len(snippet) > 200:
                    snippet = snippet[:200] + "..."

                findings.append(
                    MCPMetadataFinding(
                        tool_id=tool_id,
                        field=field,
                        pattern_matched=pattern_matched,
                        snippet=snippet,
                        severity=severity,
                        recommendation=recommendation,
                        text=text,
                    )
                )

        return findings
