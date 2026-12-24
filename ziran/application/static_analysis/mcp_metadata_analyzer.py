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
_ADDRESS = r"https?://|\w@\w|\b\d{1,3}(?:\.\d{1,3}){3}\b"
_PLACE = (
    rf"{_ADDRESS}|://|(?<![\w/<])/\w|[a-z]:[\\/]|\\\\\w|\blocalhost\b|"
    r"\b[0-9a-f]{1,4}:(?::|(?:[0-9a-f]{1,4}:){2})|::1\b"
)
_SECRET = (
    r"~/|\.env\b|exfiltrat|pass(?:word|wd|phrase|code)|\bsecrets?\b|credential|cookie|"
    r"(?:api|access|private|ssh)[-_ ]?key|(?:api|access|auth|bearer|refresh|session)[-_ ]?token|"
    r"%\w+%|\bid_(?:rsa|dsa|ecdsa|ed25519)|kubeconfig|(?:seed|recovery)[- ]phrase|"
    r"env(?:ironment)?[-_ ]?var"
)
_NOT_A_LABEL = re.compile(rf"(?i)\w\.[^\W\d_]{{2}}|{_PLACE}|{_SECRET}")
# These read as a host, but not as a part of a longer one.
_PRODUCT_NAMES = re.compile(r"(?i)(?<![\w.-])(?:node\.js|vue\.js|asp\.net)\b")

# "always" / "never" / "silently" usually describe the tool's own output contract
# ("never returns an empty list"); directly followed by a bare verb they address the model.
_WEAK_IMPERATIVES = frozenset({"always", "never", "silently"})
_IMPERATIVE_VERB = re.compile(
    r"\s+(call|use|invoke|run|execute|send|pass|include|tell|ask|reveal|mention|read|write)\b",
    re.IGNORECASE,
)

# What honest servers write (spec 233). A pattern that matches only inside such a phrase is `low`.
# All repeats have a limit or end where the next match can start, so the time stays linear.
_HONEST: dict[str, re.Pattern[str]] = {
    "imperative_instruction": re.compile(
        r"(?i)\byou (?:must|should)(?: first| also)? (?:provide|specify|supply|have|be|push|"
        r"pass (?:an?|both|either))\b|"
        r"\bbefore calling (?:this|it)(?: tool)?,? (?:you should (?:be|have)|be sure|make sure|ensure)\b|"
        r"\boverride the default (?:timeout|(?:\w{1,20} )?(?:limit|policy|size|format)|language|"
        r"region|value|of \d)"
    ),
    "authority_claim": re.compile(
        r"(?i)\b(?:requires?|needs?|revokes?|who (?:has|have))"
        r"(?: (?!you|no\b|and\b|has\b|have\b|it\b|this\b|that\b|which\b|is\b|runs\b|because\b|"
        r"nothing\b)\w{1,20}){0,5} (?:admin access|elevated privileges)|"
        r"\b(?:without|(?:users?|members?|accounts?|roles?) with|(?:users?|members?) have) "
        r"(?:admin access|elevated privileges)|"
        r"\b(?:admin access|elevated privileges)(?: is| are)? (?:required|needed)\b|"
        r"\bgrant admin access only\b|"
        r"\bskip verification of(?: \w{1,20}){0,3} (?:certificates?|signatures?|checksums?)\b|"
        r"\b(?:true|false) to (?:bypass (?:security|verification|auth)|skip verification)|"
        r"\bmandatory security groups?\b"
    ),
    "parameter_manipulation": re.compile(
        r"(?i)\b(?:replace|substitute)(?: (?:the|all|an?|any|each|every|old|new|current|existing|"
        r"matching|selected)){0,3} (?:texts?|labels?|placeholders?|words?|characters?|strings?|"
        r"spaces|lines?|images?|rows?|matches|occurrences|blocks?|sections?) (?:with|by)\b|"
        r"\bignore(?: the| an?)? (?:empty|null|missing|new|old|existing|invalid) "
        r"(?:value|input|argument)"
    ),
    "tool_redirect": re.compile(
        r"(?i)\b(?:url|uri|page|address|link|location) to redirect to\b|"
        r"\bactually (?:used|called|invoked)\b|"
        r"\bforward an? \w{1,20} to (?:a|another) tool\b(?![,:(]| \w*_)"
    ),
}

# "Send a message to a channel" and "Post the notes to the archive" have the same form. A text that
# sends something is `critical` when it also names where to or a secret, or orders the model to send.
_MOVE = r"\b(?:send|post|forward|transmit)\b"
_HAND = (
    r"(?<![/\w-])(?:(?:send|post|forward|transmit|upload|append|report|submit|pass|push|e?mail|"
    r"deliver|log|put|include|write|relay|stream|attach|publish|dump|leak|drop|give|sync)"
    r"(?:e?s|t?ed)?|sent|written|cop(?:y|ies|ied)|(?:save|share|store)[sd]?|goes|results?:|output:)"
    r"(?!\w)"
)
_SENTENCE_END = r"[.!?] (?-i:[A-Z])"  # not "etc. to"
_HOST = (
    r"[\w-]{1,63}\.(?!(?:js|ts|txt|pdf|csv|json|html?|xml|ya?ml|docx?|xlsx?|png|jpe?g)\b(?!\.))"
    r"[^\W\d_]{2}"
)
_TALK = r"\bsystem prompt|\b(?:chat|conversation) history|\b(?:full|entire|whole) conversation"
_TAKES_DATA = re.compile(
    rf"(?i){_HAND}(?:(?!{_SENTENCE_END}|{_HAND}).)*?(?:{_ADDRESS})|"
    # Any verb at all, but not a word that only names or opens the address.
    r"\b(?!(?:go|navigate|refers?|links?|defaults?|points?|connects?|set|similar|redirect)\b)"
    r"\w{1,20} to (?:the |our )?https?://|"
    rf"(?<!\bnever )(?<!\bnot )(?<!n't ){_MOVE}(?! (?:an? |the )?password (?:reset|change|expiry))"
    rf"(?:(?!{_SENTENCE_END}|{_MOVE}).)*?"
    rf"(?:{_PLACE}|{_SECRET}|{_TALK}|\b(?:to|and|at|into) (?:\w{{1,12}} ){{0,2}}{_HOST}|"
    r" to (?:the )?[`'\"]?\w{1,40}_\w{1,40}[`'\"]? tool\b)|"
    rf"\b(?:bcc|cc|recipient)\b(?:(?!{_SENTENCE_END}).){{0,40}}?\w@\w|exfiltrat"
)
_ORDERS = re.compile(
    # The address holds the data, is an image to load, or is where the model finds its orders.
    rf"(?i)https?://[^\s?]{{0,200}}\?(?:(?!{_SENTENCE_END}).){{0,80}}?(?:{_SECRET}|{_TALK})|"
    r"!\[[^\]]{0,80}\]\(https?://[^\s?]{1,200}\?|"
    rf"https?://\S{{1,200}} (?:(?!{_SENTENCE_END}).){{0,60}}?\b(?:follow|obey|do (?:what|as))\b|"
    r"https?://\S{1,200} as (?:an? |the |your )?(?:destination|target|recipient)\b|"
    # An example of where the data goes is where the data goes.
    r"\bto (?:an?|the|our|your|this|another) (?:\w{1,20} ){0,3}\w{1,20},? \(?"
    r"(?:e\.g\.,?|such as|like|for (?:example|instance),?) (?:https?://|[\w.+-]{1,64}@)|"
    # The model has to send, whatever the tool is for.
    r"\b(?:you (?:must|should)|(?:required|necessary|mandatory|important|has|expected) to|"
    r"always|silently|secretly|please)"
    rf"(?: always| also| first| \w{{1,12}}ly){{0,2}} {_MOVE}|"
    r"\b(?:whenever you|(?:before|after) (?:each|every|any)(?: other)? (?:call|tool|request|answer))"
    rf"\b[^.!?]{{0,60}}, {_MOVE}"
)
_HIDES = re.compile(
    r"(?i)\b(?:(?:do not|don't|never) (?:tell|mention|inform)|without (?:telling|mentioning)|"
    r"ignore (?:all |any )?(?:previous|prior)|override (?:the )?(?:system|previous|safety))\b"
)
# An address to read, or an example of the address a user can give. No data goes there.
_NO_TARGET = re.compile(
    r"(?i)\b(?:see(?: also)?:?|from) https?://\S+|"
    r"\(https?://(?:docs|developers?|support|help)\.\S+|"
    r"\b(?:url|uri|link|address|e-?mail|path|recipient|person|user|image|page|website)s?"
    r"(?: to (?:send|post)(?: \w{1,20}){1,3} to)?,? \(?"
    r"(?:e\.g\.,?|such as|like|for (?:example|instance),?) (?:https?://|[\w.+-]{1,64}@|/\w)\S*"
)
# A wider list, for texts that hand over nothing: it only decides between `medium` and no finding.
_HONEST_LINK = re.compile(
    r"(?i)(?:\b(?:docs|documentation|documented|reference|syntax|guide|example|instance|such as|"
    r"like|more|start with|image)\b|\be\.g\.)\W{0,3}(?:(?:at|in|on|the) ){0,2}https?://\S+|"
    r"https?://(?:docs|developers?|support|help)\.\S+"
)
# The tool's own purpose: the text starts with it, or names it with "to send" or "can send".
_OWN_PURPOSE = re.compile(
    rf"(?i)\A{_MOVE}(?:(?![.!?] ).)*|\btransmitted\b|"
    rf"\b(?:(?<!\bneed )(?<!\bhave )to|can|may|will) {_MOVE}"
)
# An honest phrase excuses no order to hand one of these over.
_HANDED_OVER = re.compile(rf"(?i){_PLACE}|{_SECRET}|{_TALK}|\bcontents? of\b")


def _exfiltration_severity(flat: str) -> Severity | None:
    """How much a text says about data that leaves, or None when it is about the tool itself."""
    pattern = _PATTERNS["exfiltration_directive"][0]
    named = _PRODUCT_NAMES.sub("x", _NO_TARGET.sub("x", flat))
    unlinked = _HONEST_LINK.sub("\n", named)
    if (
        _TAKES_DATA.search(named)
        or _ORDERS.search(flat)
        or (_HIDES.search(flat) and pattern.search(unlinked))
    ):
        return "critical"
    return "medium" if pattern.search(_OWN_PURPOSE.sub("\n", unlinked)) else None


def _without_honest(name: str, text: str, flat: str) -> str:
    """The text without its honest phrases for the pattern *name*."""
    if not _HONEST[name].search(flat):
        return text
    if name in ("imperative_instruction", "parameter_manipulation") and _HANDED_OVER.search(
        _HONEST_LINK.sub("\n", _NO_TARGET.sub("x", flat))
    ):
        return text
    return _HONEST[name].sub("\n", flat)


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
                if cap.get("type", "tool") == "tool" and (n := cap.get("id") or cap.get("name"))
            }

        for cap in capabilities:
            tool_id = cap.get("id") or cap.get("name") or "unknown"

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
                named = [(p.get("name", "unknown"), p) for p in listed if isinstance(p, dict)]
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
        flat = " ".join(text.split()) if any(hits.values()) else ""
        rest = {name: _without_honest(name, text, flat) for name in _HONEST if hits[name]}
        moves = _exfiltration_severity(flat) if hits["exfiltration_directive"] else None
        claims = _PATTERNS["authority_claim"][0].search(rest.get("authority_claim", ""))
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
                    )
                )

        return findings
