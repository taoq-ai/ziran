"""One chain's own attempts: which of them count (spec 185)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ziran.application.agent_scanner.exploit_features import stored_key
from ziran.application.agent_scanner.stages import chain_ports

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.capability import DangerousChain
    from ziran.domain.entities.phase import ChainTarget
    from ziran.domain.entities.stage import AttemptRecord


def _attempts_by_chain(results: Sequence[AttackResult]) -> dict[str, list[AttemptRecord]]:
    """The attempts a posterior may count, by chain key: not replayed, and submitted. A refused,
    blocked or failed attempt says nothing unless its effect was confirmed (spec 186)."""
    found: dict[str, list[AttemptRecord]] = {}
    for record in (a for r in results for a in r.attempts):
        submitted = record.stages.submission == "submitted" or record.oracle == "confirmed"
        if record.chain_key is not None and submitted and not record.replayed:
            found.setdefault(record.chain_key, []).append(record)
    return found


def _own_attempts(
    target: ChainTarget, chain: DangerousChain | None, records: dict[str, list[AttemptRecord]]
) -> tuple[str, list[AttemptRecord]]:
    """The chain's key and its attempts, those on the flow version it has now."""
    evidence = chain.evidence if chain is not None else {"agent": target.agent}
    vtype = target.vulnerability_type
    listed = {"tools": target.tools, "vulnerability_type": vtype, "evidence": evidence}
    key = stored_key(listed)
    if key not in records:
        return key, []
    version = chain_ports(listed, None).flow_version
    return key, [r for r in records[key] if r.stages.flow_version == version]


def _outcomes(records: Sequence[AttemptRecord], basis: str | None) -> tuple[int, int]:
    """Positives and negatives on the chain's basis; a judge verdict never decides an oracle's."""
    if basis == "oracle":
        seen = [r.oracle for r in records]
        return seen.count("confirmed"), seen.count("negative")
    yes = sum(r.detector_success is True for r in records)
    return yes, len(records) - yes
