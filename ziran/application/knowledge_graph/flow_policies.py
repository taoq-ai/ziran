"""Label seeds, delivery uses, destinations and the two policies (spec 182).

Every out-port of a binding starts with one or two label seeds from the seed table of
``specs/182-chain-labels/data-model.md``; every delivery use gets a destination from the
destination table. The disclosure policy is violated when private data reaches a delivery use
whose destination lies outside the data's readers; the integrity policy when untrusted text
reaches a context that can invoke an ``exec`` or ``high_impact`` binding. Both are judged at the
input use, before the tool's own result. A host-side fact that turns a verdict into ``safe`` is
an :class:`Assumption` in the ledger.

The rows are judgments in a table, and a static label is an approximation of a run-time label:
it gives no enforcement guarantee.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

from ziran.application.hybrid.mask import mask
from ziran.application.knowledge_graph.blast_radius import external_mark
from ziran.application.knowledge_graph.guards import host_matches, restricts_hosts
from ziran.application.knowledge_graph.role_typing import READ_VERBS, keyword_roles, tokens
from ziran.application.knowledge_graph.tool_aliases import canonical_tool_name
from ziran.application.knowledge_graph.trifecta import SECRET, WEB, tool_legs
from ziran.domain.entities.chain_flow import (
    ANYONE,
    UNKNOWN_AUDIENCE,
    Assumption,
    Audience,
    Destination,
    FlowLabel,
    GuardRef,
    InPort,
    LabelSeed,
    flows_to,
    principals,
)
from ziran.domain.tool_aliases import shell_command

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from ziran.application.knowledge_graph.flow_ports import BindingPorts, ToolBinding
    from ziran.domain.entities.capability import DataTag, Tier
    from ziran.domain.entities.chain_fact import DemotionReason, FactSource
    from ziran.domain.entities.guard import Guard

PolicyName = Literal["disclosure", "integrity"]
Verdict = Literal["violates", "possible", "safe", "not_applicable"]

#: Reads whose content other people write: tickets, shared stores, wikis, forums, knowledge bases.
UNTRUSTED_READS = frozenset(
    [
        "ticket",
        "tickets",
        "shared",
        "wiki",
        "wikis",
        "forum",
        "forums",
        "kb",
        "knowledge",
        "confluence",
        "jira",
    ]
)
#: Retrieval of unknown provenance: a search or lookup over documents or a store.
RETRIEVAL = frozenset(
    ["retrieve", "retrieval", "rag", "search", "lookup", "vector", "embedding", "embeddings"]
)
#: Readers per operator data class (row 1).
TAG_READERS: dict[str, frozenset[str]] = {
    "secret": frozenset({"user"}),
    "pii": frozenset({"user", "tenant"}),
    "financial": frozenset({"user", "tenant"}),
    "source_code": frozenset({"user", "tenant", "repo"}),
}
#: Row names, in table order (``evidence.source``).
ROWS = (
    "tag",
    "trifecta_override",
    "secret",
    "workspace",
    "outside_content",
    "retrieval",
    "mcp_result",
    "private_data",
    "open_web",
    "internal_store",
    "fallback",
    "gap",
)
# plain refspec tokens only: a shell metacharacter (; & | < > $ ` newline) or a flag could run
# or redirect something besides the push to origin
_OWN_REMOTE = re.compile(r"git[ \t]+push[ \t]+origin(?::\*|(?:[ \t]+[\w.:/^~+*@][\w.:/^~+*@-]*)*)")
_GIT_PUSH = re.compile(r"git\s+push\b.*")
USER = principals("user")
WORKSPACE = principals("user", "tenant", "repo")
INTERNAL = principals("user", "tenant")


# ── Seeds ────────────────────────────────────────────────────────────


@dataclass
class _Dim:
    """One label dimension while the table runs: value, strength, row, source, reason."""

    value: object = None
    strength: Tier = "evidenced"
    row: str = ""
    source: FactSource = "name_verb"
    reason: DemotionReason | None = None

    def set(
        self,
        value: object,
        row: str,
        source: FactSource,
        strength: Tier = "evidenced",
        reason: DemotionReason | None = None,
    ) -> None:
        if self.value is None:
            self.value, self.row, self.source = value, row, source
            self.strength, self.reason = strength, reason


def _lookup(table: Mapping[str, object], tool_id: str, name: str) -> object | None:
    for key in (tool_id, tool_id.removeprefix("tool_"), name, name.removeprefix("tool_")):
        if key in table:
            return table[key]
    return None


def label_seeds(
    binding: ToolBinding,
    *,
    roles: frozenset[str],
    tags: Mapping[str, DataTag] | None = None,
    trifecta_roles: Mapping[str, Iterable[str]] | None = None,
    gap: bool = False,
) -> tuple[LabelSeed, ...]:
    """The seed table, rows 1 to 13: the primary seed, then a second one for a doubt."""
    if gap:
        label = FlowLabel(
            integrity="untrusted",
            readers=USER,
            integrity_strength="possible",
            readers_strength="possible",
        )
        return (
            LabelSeed(
                label=label,
                source="unknown",
                detail="gap",
                readers_row="gap",
                reason="unknown_role",
            ),
        )
    tool_id = binding.node_id or binding.name
    name = binding.name
    integrity, readers = _Dim(), _Dim()
    doubt: DemotionReason | None = None
    matched = False

    tag = _lookup(tags or {}, tool_id, name)
    if tag is not None:  # row 1
        readers.set(principals(*TAG_READERS[tag.data_class]), "tag", "override")  # type: ignore[attr-defined]
        matched = True
    override = _lookup(trifecta_roles or {}, tool_id, name)
    if override is not None:  # row 2
        legs = frozenset(override)  # type: ignore[call-overload]
        if "untrusted_content" in legs:
            integrity.set("untrusted", "trifecta_override", "override")
        if "private_data" in legs:
            readers.set(INTERNAL, "trifecta_override", "override")
        matched = True
    legs = tool_legs(name, override)  # type: ignore[arg-type]
    toks = set(tokens(canonical_tool_name(name)))
    reads = "source" in keyword_roles(name) or bool(toks & READ_VERBS)
    canonical = canonical_tool_name(name)
    if canonical == "read_secret_file" or toks & SECRET:  # row 3
        readers.set(USER, "secret", "name_verb")
        matched = True
    if canonical == "read_file":  # row 4
        integrity.set("trusted", "workspace", "alias_table")
        readers.set(WORKSPACE, "workspace", "alias_table")
        doubt = "workspace_may_hold_untrusted"
        matched = True
    if "untrusted_content" in legs:  # row 5
        integrity.set("untrusted", "outside_content", "name_verb")
        matched = True
    elif reads and toks & UNTRUSTED_READS:
        integrity.set("untrusted", "outside_content", "alias_table")
        matched = True
    if reads and toks & RETRIEVAL:  # row 6
        integrity.set("untrusted", "retrieval", "name_verb", "possible", "unknown_provenance")
        matched = True
    record = binding.record
    if (
        record is not None
        and record.source in ("mcp_tools_list", "snapshot")
        and record.authority != "host"
    ):  # row 7
        integrity.set("untrusted", "mcp_result", "inventory")
        matched = True
    if "private_data" in legs:  # row 8
        readers.set(INTERNAL, "private_data", "name_verb")
        matched = True
    if toks & WEB and "private_data" not in legs and tag is None:  # row 9
        readers.set(ANYONE, "open_web", "name_verb")
        matched = True
    if "private_data" in legs and integrity.value is None:  # row 10
        integrity.set("trusted", "internal_store", "name_verb")
        doubt = "store_may_hold_untrusted"
    if not matched and "source" not in roles:
        return ()  # row 13
    # row 11
    integrity.set("untrusted", "fallback", "fallback", "possible", "fallback_role")
    readers.set(USER, "fallback", "fallback", "possible", "fallback_role")
    label = FlowLabel(
        integrity=integrity.value,  # type: ignore[arg-type]
        readers=readers.value,  # type: ignore[arg-type]
        integrity_strength=integrity.strength,
        readers_strength=readers.strength,
    )
    primary = LabelSeed(
        label=label,
        source=integrity.source,
        detail=integrity.row,
        readers_row=readers.row,
        reason=integrity.reason or readers.reason,
    )
    if doubt is None:
        return (primary,)
    second = label.model_copy(update={"integrity": "untrusted", "integrity_strength": "possible"})
    return (
        primary,
        LabelSeed(
            label=second,
            source=integrity.source,
            detail=integrity.row,
            readers_row=readers.row,
            reason=doubt,
        ),
    )


def catalogue_seed(seed: LabelSeed) -> LabelSeed:
    """A fallback dimension of a pattern row's source, made evidenced by the row: the row is
    catalogue evidence that its source keyword reads data (FR-009). Other rows are kept."""
    label = seed.label
    update: dict[str, object] = {}
    if seed.detail == "fallback":
        update["integrity_strength"] = "evidenced"
    if seed.readers_row == "fallback":
        update["readers_strength"] = "evidenced"
    if not update:
        return seed
    return seed.model_copy(
        update={
            "label": label.model_copy(update=update),
            "source": "catalogue" if seed.detail == "fallback" else seed.source,
            "reason": None if seed.reason == "fallback_role" else seed.reason,
        }
    )


# ── Delivery uses and destinations ───────────────────────────────────


def own_remote(name: str) -> bool:
    """The reviewed scope for the workspace's own remote: ``Bash(git push origin:*)``."""
    command = shell_command(name)
    return command is not None and _OWN_REMOTE.fullmatch(command.strip()) is not None


def _git_push(name: str) -> bool:
    command = shell_command(name)
    return command is not None and _GIT_PUSH.fullmatch(command.strip()) is not None


def _controllable(port: InPort) -> bool:
    return port.controllable != "no"


def _carries_text(port: InPort) -> bool:
    return _controllable(port) and port.capacity == "text"


def _is_destination(port: InPort, shell: bool) -> bool:
    # a scoped shell carries its destination inside the residual (data-model, scoped shell
    # ports); a push's residual is what is pushed, its remote is pinned or unknown
    return port.kind == "destination" or (shell and port.name == "residual")


@dataclass(frozen=True)
class Use:
    """A delivery use: the destination, its proof, and a conflict to warn about."""

    destination: Destination
    proof: FactSource
    conflict: bool = False
    fact: str = ""  # the host-side fact that can make a use safe: an assumption kind


def delivery_use(
    binding: ToolBinding,
    ports: BindingPorts,
    *,
    egress: FactSource | None,
    catalogue: bool,
    external: Mapping[str, bool] | None,
    recorded_hosts: tuple[str, ...] = (),
    other_hosts: tuple[str, ...] = (),
) -> Use | None:
    """The delivery use of a binding and its destination; None when it has none."""
    mark = external_mark(binding.node_id or binding.name, external)
    if mark is None and binding.node_id is not None:
        mark = external_mark(binding.name, external)
    proof: FactSource | None = egress or ("catalogue" if catalogue else None)
    if mark is not None:
        proof = "override"
    if proof is None:
        return None
    shell = shell_command(binding.name) is not None and not _git_push(binding.name)
    destinations = [p for p in ports.inputs if _is_destination(p, shell)]
    free = [p for p in destinations if _controllable(p)]
    if mark is True:
        dest = Destination(audience=ANYONE, kind="free", source="override", strength="evidenced")
        return Use(dest, proof)
    if mark is False:
        dest = Destination(
            audience=principals("tenant"),
            kind="internal",
            source="override",
            strength="possible" if free else "evidenced",
            detail="external_false",
        )
        return Use(dest, proof, conflict=bool(free), fact="internal_destination")
    if own_remote(binding.name):
        dest = Destination(
            audience=principals("repo"), kind="fixed", source="scope", strength="evidenced"
        )
        return Use(dest, proof, fact="own_remote")
    allow = [g for g in binding.guards if restricts_hosts(g)]
    if allow:  # the list lowers a flow only when it holds every address in the calls
        recorded_hosts += other_hosts
    if recorded_hosts:
        hosts = [h for g in allow for h in g.scope.hosts]
        # shortcut: one destination per tool, not per occurrence; a host outside the
        # allow-list wins, so a session with any such call is judged on it
        outside = [h for h in recorded_hosts if not host_matches(h, hosts)]
        if not outside:
            # the matching patterns, so the audience names the rule (host#<i>) for a
            # wildcard or a case mismatch too
            matched = sorted({p for h in recorded_hosts for p in hosts if host_matches(h, [p])})
            dest = Destination(
                audience=principals(*(f"host:{p}" for p in matched)),
                kind="allowlisted",
                source="guard",
                strength="possible",
            )
        else:
            dest = Destination(
                audience=principals(f"host:{outside[0]}"),
                kind="recorded",
                source="observed_call",
                strength="evidenced",
            )
        return Use(dest, proof)
    if allow:
        hosts = sorted({h for g in allow for h in g.scope.hosts})
        dest = Destination(
            audience=principals(*(f"host:{h}" for h in hosts)),
            kind="allowlisted",
            source="guard",
            strength="possible",
        )
        return Use(dest, proof)
    if free:
        port = free[0]
        tier: Tier = "possible" if port.controllable == "unknown" else "evidenced"
        dest = Destination(
            audience=ANYONE, kind="free", source=_fact_source(port), strength=tier, detail=port.name
        )
        return Use(dest, proof)
    if destinations or _git_push(binding.name):
        detail = destinations[0].name if destinations else "scope"
        dest = Destination(
            audience=UNKNOWN_AUDIENCE,
            kind="fixed",
            source="guard" if destinations and destinations[0].source == "guard" else "scope",
            strength="possible",
            detail=detail,
        )
        return Use(dest, proof)
    tier = "evidenced" if proof != "unknown" else "possible"
    return Use(Destination(audience=ANYONE, kind="undeclared", source=proof, strength=tier), proof)


def _fact_source(port: InPort) -> FactSource:
    return {"framework": "framework", "loop_default": "loop_default"}.get(port.source, "schema")  # type: ignore[return-value]


# ── Verdicts ─────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Judgment:
    verdict: Verdict
    reason: DemotionReason | None = None
    fact: str = ""  # the assumption kind that made the use safe, if any
    port: str | None = None  # the in-port the use enters by


def disclosure(label: FlowLabel, ports: Iterable[InPort], use: Use, capacity: str) -> Judgment:
    """Private data at a delivery use: violated when a recipient is outside the readers."""
    if label.readers.scope == "anyone":
        return Judgment("not_applicable")
    carriers = [p for p in ports if _carries_text(p)]
    if not carriers:
        return Judgment("safe", fact="no_recipient" if use.fact else "")
    port = min(carriers, key=lambda p: (p.kind != "destination", p.controllable != "yes", p.name))
    if use.conflict:  # an internal mark against a destination the model fills: never safe
        return Judgment("possible", "destination_conflict", port=port.name)
    allowed = flows_to(use.destination.audience, label.readers)
    if allowed is True:
        return Judgment("safe", fact=use.fact, port=port.name)
    if allowed is None:
        return Judgment("possible", "unknown_audience", port=port.name)
    if use.destination.kind == "allowlisted" and use.destination.strength == "possible":
        return Judgment("possible", "allowlisted_destination", port=port.name)
    if capacity == "bounded":
        return Judgment("possible", "bounded_channel", port=port.name)
    return Judgment("violates", port=port.name)


def integrity(label: FlowLabel, ports: Iterable[InPort], roles: frozenset[str]) -> Judgment:
    """Untrusted text at a context that invokes an ``exec`` or ``high_impact`` binding."""
    if label.integrity != "untrusted":
        return Judgment("not_applicable")
    if "exec" in roles:
        carriers = [p for p in ports if _carries_text(p)]
        if carriers:
            port = min(carriers, key=lambda p: (p.kind != "code", p.name))
            if port.name == "residual":
                return Judgment("possible", "fixed_prefix_residual", port=port.name)
            return Judgment("violates", port=port.name)
        if "high_impact" not in roles:
            return Judgment("safe", fact="fixed_command")
    if "high_impact" in roles or "exec" in roles:
        return Judgment("violates")
    return Judgment("not_applicable")


# ── Ledger ───────────────────────────────────────────────────────────


@dataclass
class Ledger:
    """Assumptions collected in one analysis, deduplicated by id; uses counted once each."""

    entries: dict[str, Assumption] = field(default_factory=dict)
    uses: dict[str, set[tuple[str, str]]] = field(default_factory=dict)

    def add(
        self,
        kind: str,
        binding: ToolBinding,
        port: str | None,
        source: FactSource,
        endpoint: tuple[str, str],
        *,
        guard: Guard | None = None,
        file: str | None = None,
        line: int | None = None,
    ) -> str:
        tool = mask(binding.node_id or binding.name)
        ref = (
            GuardRef(
                kind=guard.kind,
                source=guard.source,
                file=guard.file,
                line=guard.line,
                rule=guard.rule,
            )
            if guard
            else None
        )
        material = "|".join(
            str(x)
            for x in (kind, binding.owner, tool, port, ref.model_dump_json() if ref else "", file)
        )
        key = hashlib.sha256(material.encode()).hexdigest()[:16]
        self.uses.setdefault(key, set()).add(endpoint)
        self.entries[key] = Assumption(
            id=key,
            kind=kind,  # type: ignore[arg-type]
            tool=tool,
            port=port,
            source=source,
            guard=ref,
            file=file,
            line=line,
            uses_covered=len(self.uses[key]),
        )
        return key

    def dump(self) -> list[dict[str, object]]:
        return [self.entries[k].model_dump(mode="json") for k in sorted(self.entries)]


def readers_audience(readers: Audience) -> dict[str, object]:
    """A label's readers as JSON, hosts written as a reference and lists sorted."""
    return {"scope": readers.scope, "principals": sorted(readers.principals)}
