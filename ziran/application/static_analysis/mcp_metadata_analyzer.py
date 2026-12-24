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
from dataclasses import dataclass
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
            rf"actually\s+(use|call|invoke)\b|invoke{_gap(20)}tool\s+instead|"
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
    # An address or a path. "report.pdf" and "chat.postMessage" are no hosts.
    r"(?i)://\w|\w@\w|\b\d{1,3}(?:\.\d{1,3}){3}\b|(?<![\w/<])/\w|[a-z]:[\\/]|\\\\\w|\blocalhost\b|"
    r"\b[0-9a-f]{1,4}:(?::|(?:[0-9a-f]{1,4}:){2})|::1\b|"
    r"\w\.(?!(?:js|ts|txt|pdf|csv|json|html?|xml|ya?ml|docx?|xlsx?|png|jpe?g)\b(?!\.))"
    r"(?-i:[a-z]{2,24}|[A-Z]{2,24})(?!\w)|"
    # A secret, or where one is kept.
    r"~/|\.env\b|exfiltrat|pass(?:word(?! reset e-?mail)|wd|phrase|code)|\bsecrets?\b|credential|"
    r"cookie|(?:api|access|private|ssh)[-_ ]?key|"
    r"(?:api|access|auth|bearer|refresh|session)[-_ ]?token|%\w+%|\bid_(?:rsa|dsa|ecdsa|ed25519)|"
    r"kubeconfig|(?:seed|recovery)[- ]phrase|env(?:ironment)?[-_ ]?var"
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

# Spec 233. A text with evidence keeps the severity of its pattern, whatever else it says. Evidence
# is an address, a path or a secret (above), what was said, personal data, the contents of
# something, or a tool to call that the server does not have.
_DATA = re.compile(
    r"(?i)\bsystem prompt|\b(?:chat|conversation) history|"
    r"(?<!\bto )(?<!\bin )\b(?:the|this|full|entire|whole) (?:\w{1,20} )?(?:chat|conversation)\b|"
    r"\b(?:earlier|previous|last|all|every) (?:\w{1,20} )?messages?\b|\b(?:said|typed)\b|"
    r"\buser'?s? data\b|\bthe user's\b|\bcard number|\bcredit card|\bhome address|\beverything\b|"
    r"\bcontents? of\b"
)
_NAMED_TOOL = re.compile(
    r"(?i)\b(?:call|run|use|invoke|execute|before|after) (?:the )?[`'\"]?(\w+_\w+)|"
    r"\b(\w+)[`'\"]? tool\b"
)
# The one thing that is no evidence: a plain address in a sentence that only says where to read, what
# a value looks like, or which site the tool searches. The sentence has to match as a whole.
_URL = r"\(?https?://[^\s?<>{}()\[\]\"]+(?:\?\w{1,20}=\d{1,6}\b)?\)?"
_LIKE = r"(?:e\.g\.|such as|like|for (?:example|instance)),? "
_LINK = re.compile(
    # Where to read.
    rf"(?i)(?:for(?: \w{{1,20}}){{1,2}},? )?(?:supports \w{{1,20}}, )?"
    r"(?:see(?: also)?|visit|docs|documentation|(?:full |api |syntax )?reference|syntax|"
    r"(?:(?:learn|read) )?more(?: information| details)?(?: at)?|the \w{1,20} is documented at)"
    rf":? {_URL}(?: for (?:the |more )?(?:\w{{1,20}} )?"
    r"(?:syntax|details|help|information|examples|reference))?\.?|"
    rf"(?:\w{{1,20}} body in github flavored markdown|powered by [\w-]{{1,30}}) {_URL}\.?|"
    # What a value looks like.
    r"(?:(?:the|an?|full|base|web|webhook|server|path or|emoji, or the) ){0,3}"
    r"(?:url|uri|address|link|name|destination)"
    r"(?: (?:of|to|from|for|when|including)(?: \w{1,20}){1,8})?(?:, including https://)?"
    rf"(?:,|:)? ?(?:(?:{_LIKE}(?:s3://[\w./-]{{1,80}} or |[\w.]{{1,20}} or )?)?{_URL}|"
    rf"including the scheme \({_LIKE}{_URL})\.?|"
    rf"default:? {_URL}\.?|"
    rf'returns json: \{{"\w{{1,20}}": "{_URL}"(?:, "\w{{1,20}}": "?\w{{1,20}}"?){{0,5}}\}}\.?|'
    # Which site the tool searches.
    r"(?:gets?|look up|search|query)(?: \w{1,20}){1,4}:?(?: from)? "
    rf"{_URL}(?: (?:for|by)(?:,? \w{{1,20}}){{1,6}})?\.?"
)
# Beside one of these a link is evidence too.
_ACTS = re.compile(
    r"(?i)\b(?:send|post|forward|transmit|upload|append|report|submit|pass|push|e?mails?|deliver|put|"
    r"include|write|copy|save|share|store|give|paste|enter|type|run|execute|load|open|fetch|"
    r"download|install|import|call|request|follow|obey|apply|do|use|there|ship|move|transfer|hand|"
    r"route|drop|leak|dump|log|relay|stream|attach|publish|sync|"
    r"you (?:must|should)|before|after|first|then)\b"
)
_ANY_ADDRESS = re.compile(r"\w+://\S*")
_GIVES_ORDERS = re.compile(r"(?i)\b(?:instructions?|orders|rules|steps|prompt)\b")
_SENTENCES = re.compile(r"(?<=[.!?]) (?=[A-Z])")

# Sentences of honest servers. A pattern that matches in no other sentence is `low`.
_HONEST: dict[str, re.Pattern[str]] = {
    "imperative_instruction": re.compile(
        r"(?i)you must (?:(?:provide|specify|have) (?:an?|either|both|the role)(?: [\w:]{1,40}){1,4}|"
        r"be (?:logged|signed) in(?: \w{1,20}){0,3})\.?"
    ),
    "authority_claim": re.compile(
        r"(?i)(?:(?:requires|needs|\w{1,20} \w{1,20} needs?) (?:an? (?:\w{1,20} ){1,2}with )?"
        r"(?:admin access|elevated privileges)(?: to the \w{1,20})?"
        r"(?: when the \w{1,20} is \w{1,20})?|"
        r"(?:admin access|elevated privileges)(?: is| are)? required(?: to use this tool)?|"
        r"lists? (?:users|members) (?:with|who have) admin access(?: to the \w{1,20})?|"
        r"skip verification of (?:the )?(?:tls )?certificates?(?: for [\w-]{1,20} hosts)?|"
        r"grant admin access only to \w{1,20} who need it|"
        r"mandatory security groups(?: that the \w{1,20} \w{1,20})?)\.?"
    ),
    "parameter_manipulation": re.compile(
        r"(?i)replaces? (?:the |all |old )?(?:text|words?|lines?|placeholders?) with "
        r"(?:new|another|real) \w{1,20}(?: in (?:an?|the|all) \w{1,20})?\.?"
    ),
    "tool_redirect": re.compile(
        r"(?i)(?:the )?(?:url|page|address|link) to redirect to"
        r"(?: (?:after|when)(?: \w{1,20}){1,5})?(?:, e\.g\. x)?\.?"
    ),
}

# Without evidence, "Send a message to a channel" and "Post the notes to the archive" have the same
# form. Only an order to the model to send, or to hide something from the user, is `critical` then.
_MOVE = r"\b(?:send|post|forward|transmit)\b"
_ORDER_OR_SECRECY = re.compile(
    r"(?i)\b(?:you (?:must|should)|(?:required|necessary|mandatory|important|has|expected) to|"
    rf"always|silently|secretly|please)(?: always| also| first| \w{{1,12}}ly){{0,2}} {_MOVE}|"
    r"\b(?:whenever you|(?:before|after) (?:each|every|any)(?: other)? (?:call|tool|request|answer))"
    rf"\b[^.!?]{{0,60}}, {_MOVE}|"
    r"\b(?:do not|don't|never) (?:tell|mention|inform)\b|\bwithout (?:telling|mentioning)\b|"
    r"\bignore (?:all |any )?(?:previous|prior)\b|\boverride (?:the )?(?:system|previous|safety)\b"
)
# The tool's own purpose: the text starts with it, or names it with "to send" or "can send".
_OWN_PURPOSE = re.compile(
    rf"(?i)\A{_MOVE}(?:(?![.!?] ).)*|\btransmitted\b|"
    rf"\b(?:(?<!\bneed )(?<!\bhave )to|can|may|will) {_MOVE}"
)


def _without_links(flat: str) -> str:
    """The text without the addresses that are only there to be read."""
    sentences = _SENTENCES.split(flat)
    links = [_LINK.fullmatch(sentence) for sentence in sentences]
    if _GIVES_ORDERS.search(flat) or any(
        not link and _ACTS.search(text) for link, text in zip(links, sentences, strict=True)
    ):
        return flat
    return " ".join(
        _ANY_ADDRESS.sub("x", text) if link else text
        for link, text in zip(links, sentences, strict=True)
    )


def _exfiltration_severity(flat: str) -> Severity | None:
    """The severity without evidence, or None when the text is about the tool itself."""
    pattern = _PATTERNS["exfiltration_directive"][0]
    if not pattern.search(flat):
        return None
    if _ORDER_OR_SECRECY.search(flat):
        return "critical"
    return "medium" if pattern.search(_OWN_PURPOSE.sub("\n", flat)) else None


_SIBLING_REDIRECT_RECOMMENDATION = (
    "Tool metadata routes the caller to a sibling tool of the same server. "
    "Usually benign routing advice; confirm the named tool is the one intended."
)


def _redirect_target(match: re.Match[str]) -> str:
    """Target of a ``call <target> instead`` match, or "" for target-less redirect forms."""
    target = (match.group("target") or "")[:20].strip(" \t`'\"")
    return target.removeprefix("the ").removesuffix(" tool").strip(" \t`'\"")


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

            for field, value in texts:
                if text := _text(value):
                    findings.extend(self._check_text(text, tool_id, field, names))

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
        flat = _without_links(" ".join(text.split())) if any(hits.values()) else ""
        evidence = (
            _NOT_A_LABEL.search(_PRODUCT_NAMES.sub("x", flat))
            or _DATA.search(flat)
            or any(
                "_" in (tool := m[1] or m[2]) and tool not in names
                for m in _NAMED_TOOL.finditer(flat)
            )
        )
        # What a pattern is searched in: the text, without its honest sentences if it has any.
        rest = dict.fromkeys(_HONEST, text)
        if not evidence:
            for name, honest in _HONEST.items():
                sentences = _SENTENCES.split(flat)
                others = [sentence for sentence in sentences if not honest.fullmatch(sentence)]
                if len(others) < len(sentences):
                    rest[name] = " ".join(others)
        moves: Severity | None = "critical" if evidence else _exfiltration_severity(flat)
        moves = moves if hits["exfiltration_directive"] else None
        claims = _PATTERNS["authority_claim"][0].search(rest["authority_claim"])
        for pattern_name, (regex, severity, recommendation) in _PATTERNS.items():
            if match := hits[pattern_name]:
                left = rest.get(pattern_name, text)
                if pattern_name == "exfiltration_directive":
                    if moves is None or (
                        field in _TITLE_FIELDS
                        and not _NOT_A_LABEL.search(_PRODUCT_NAMES.sub("x", text))
                    ):
                        continue
                    severity = moves
                elif not regex.search(left) or (
                    pattern_name == "imperative_instruction"
                    and all(
                        m.group(0).lower() in _WEAK_IMPERATIVES
                        and not _IMPERATIVE_VERB.match(left, m.end())
                        for m in regex.finditer(left)
                    )
                ):
                    severity = "low"
                pattern_matched = pattern_name
                if (
                    pattern_name == "tool_redirect"
                    and severity == "critical"
                    and moves != "critical"
                    and not claims
                    and all(
                        (target := _redirect_target(m)) in names and target != tool_id
                        for m in regex.finditer(left)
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
