"""The campaign scheduler's settings and the record a resume needs (spec 185).

The scanner's config asks for a policy with ``chain_scheduler`` (``legacy``, the default, ``mean``
or ``thompson``) and may fix ``scheduler_seed``. ``stop_below`` and ``chain_queries`` set the bound
and the query cap a chain stops at. What a ranking depends on beside the results is decided once,
before the first attempt, and kept in the checkpoint. The planner recomputes every count from the
attempt records, so only the reservations of unfinished attempts are stored beside it, and the
records of attempts that no result holds.
"""

from __future__ import annotations

import platform
import secrets
from typing import TYPE_CHECKING, Any, Literal

from pydantic import Field, NonNegativeInt

from ziran.application.agent_scanner.attempt_evidence import tool_ids
from ziran.application.agent_scanner.chain_attempts import chain_finder, outstanding
from ziran.application.agent_scanner.stages import chain_ports
from ziran.domain.entities.capability import chain_key
from ziran.domain.entities.chain_plan import ChainTarget, SchedulerSettings
from ziran.domain.entities.stage import AttemptRecord  # noqa: TC001 (pydantic reads it)
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from ziran.application.agent_scanner.chain_targeting import ChainSteering
    from ziran.application.agent_scanner.scanner import AgentScanner
    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.capability import DangerousChain

logger = get_logger(__name__)

Policy = Literal["legacy", "mean", "thompson"]
POLICY_VERSION = 1  # part of every draw's key: raise it when a policy ranks differently
LOST = "lost"  # what an interruption left without a record; no attempt id reads like it


class SchedulerRecord(SchedulerSettings):
    """What a ranking under ``mean`` or ``thompson`` depends on, beside the results. No result or
    report shows the fields that this class adds: only a resume needs them."""

    policy_version: int = POLICY_VERSION
    python: str = Field(default_factory=platform.python_version)
    phase_occurrence: NonNegativeInt = Field(
        default=0, description="Phases ended so far, so a phase that runs twice draws twice"
    )
    reservations: dict[str, dict[str, NonNegativeInt]] = Field(
        default_factory=dict,
        description="Chain key -> attempt id -> the most queries of an attempt that was let start",
    )
    judge: bool = Field(default=True, description="Whether the scan has an LLM judge")
    unmeasured: dict[str, list[AttemptRecord]] = Field(
        default_factory=dict,
        description="Vector and phase -> the attempts no result holds: the vector failed, or it is "
        "still running",
    )
    aimed: dict[str, ChainTarget] = Field(
        default_factory=dict,
        description="Chain key -> its target with every vector planned against it, also by an "
        "interrupted run: a resume keeps only the vectors that ended",
    )
    missed: dict[str, str] = Field(
        default_factory=dict,
        description="Why planned runs did not happen: by vector for those left, or by "
        "vector#trial for that one",
    )

    def can_fail(self, key: str) -> bool:
        """Whether an attempt at the chain can be a measured failure. Without a judge only the
        oracle sees one, so a chain it cannot decide earns no bound."""
        return self.judge or self.basis.get(key) == "oracle"


def observed_tools(scanner: AgentScanner) -> frozenset[str]:
    """The ids of the tools ziran's wrapper covers, as chains name them (spec 227); none under
    ``legacy``, which ranks without stages."""
    config = getattr(scanner, "config", None) or {}
    if config.get("chain_scheduler", "legacy") == "legacy":
        return frozenset()
    ids = tool_ids(scanner.graph)
    return frozenset(ids.get(name, name) for name in scanner.adapter.intercepted_tools)


def decidable(chain: DangerousChain, seen: frozenset[str]) -> bool:
    """Whether *seen* holds every tool that the stages of *chain* are decided by (spec 227)."""
    listed = chain.model_dump(include={"tools", "vulnerability_type", "evidence"})
    return chain_ports(listed, None).watched <= seen


def schedule(
    steering: ChainSteering, scanner: AgentScanner, stored: SchedulerRecord | None
) -> SchedulerRecord | None:
    """The scan's record, or None under ``legacy``; a resume goes on from the *stored* one."""
    config = getattr(scanner, "config", None) or {}
    if config.get("chain_scheduler", "legacy") == "legacy":
        for name in ("stop_below", "chain_queries"):
            if config.get(name) is not None:
                raise ValueError(f"{name} needs the chain scheduler mean or thompson")
        return None
    find = chain_finder(steering.chains)
    aimed = {id(find(t)) for t in steering.targets if t.vector_ids}
    chains = [c for c in steering.chains if id(c) in aimed]
    wrapped = observed_tools(scanner)
    # a declared state check decides any send; a receiver confirms one but never rules one out,
    # and neither does a wrapper that misses a tool on the chain
    anywhere = bool(config.get("state_checks"))
    basis = {
        chain_key(c): "oracle" if anywhere or decidable(c, wrapped) else "judge" for c in chains
    }
    artifact = steering.priors.artifact
    nested = [
        decidable(c, wrapped) if artifact is None else steering.priors.of(c).shape == "nested"
        for c in chains
    ]
    # a stored end-to-end shape stays: chains whose vectors all ran or failed have no say now
    by_stage = all(nested) and (stored is None or stored.model_shape == "nested")
    detectors = config.get("detector_config")
    seed = config.get("scheduler_seed")
    if stored is not None:
        seed = stored.seed
    elif seed is None:
        seed = secrets.randbits(32)
    crossed = config.get("composite")  # spec 235: takes the place of the encodings
    aimed_at = {} if stored is None else dict(stored.aimed)
    for t in steering.targets:
        if t.chain_key is not None and t.vector_ids:
            ids = [*(aimed_at[t.chain_key].vector_ids if t.chain_key in aimed_at else ())]
            ids = list(dict.fromkeys([*ids, *t.vector_ids]))
            aimed_at[t.chain_key] = t.model_copy(update={"vector_ids": ids})
    record = SchedulerRecord(
        policy=config["chain_scheduler"],
        seed=seed,
        model_shape="nested" if by_stage else "end_to_end",
        basis={**basis, **(stored.basis if stored is not None else {})},  # type: ignore[dict-item]
        prior_sha256=None if artifact is None else artifact.sha256,
        phase_occurrence=0 if stored is None else stored.phase_occurrence,
        stop_below=config.get("stop_below"),
        chain_queries=config.get("chain_queries"),
        encodings=len(crossed.encodings if crossed else getattr(scanner, "_encoding", None) or ()),
        reservations={} if stored is None else _lost(stored, scanner._attack_results),
        judge=config.get("llm_client") is not None
        and "llm_judge" not in (detectors.disabled if detectors is not None else ()),
        unmeasured={} if stored is None else stored.unmeasured,
        trials=int(config.get("trials", 1)),
        aimed=aimed_at,
        missed={} if stored is None else stored.missed,
    )
    private = {"basis", "reservations", "unmeasured", "aimed", "missed"}
    logger.info("chain_scheduler", **record.model_dump(exclude=private))
    shared = record.stop_below is not None and not scanner.adapter.isolates_sessions
    if blind := sum(shared or not record.can_fail(key) for key in record.basis):
        logger.warning(
            "chains_without_a_bound",
            chains=blind,
            reason="the adapter does not isolate sessions, so no attempt counts for a bound and "
            "stop_below stops no chain"
            if shared
            else "no LLM judge, and ziran does not watch every tool on them: a failure cannot be "
            "seen, so these chains earn no bound (--llm-model sets a judge)",
        )
    return record


def _lost(
    stored: SchedulerRecord, results: Sequence[AttackResult]
) -> dict[str, dict[str, NonNegativeInt]]:
    """The reservations no stored attempt resolves, in full and under one name per chain: the
    attempts run again under the same ids, and a second resume adds nothing."""
    made = [a for r in results for a in r.attempts]
    made += [a for records in stored.unmeasured.values() for a in records]
    sums = {key: outstanding(held, made) for key, held in stored.reservations.items()}
    return {key: {LOST: n} for key, n in sums.items() if n}


def check_resume(config: Mapping[str, Any], stored: SchedulerRecord | None) -> None:
    """Refuse a resume that would rank otherwise than the interrupted run did.

    Raises:
        ValueError: the policy, its version, the seed, the prior, the threshold, the query cap
            or the number of trials differs, by name.
    """
    artifact = config.get("exploit_prior")
    now = {"policy": config.get("chain_scheduler", "legacy")}
    was: dict[str, Any] = {"policy": "legacy"}
    if stored is not None:
        was = {
            "policy": stored.policy,
            "policy version": stored.policy_version,
            "seed": stored.seed,
            "prior": stored.prior_sha256,
            "stop_below": stored.stop_below,
            "chain_queries": stored.chain_queries,
            "trials": stored.trials,
        }
        now |= {
            "policy version": POLICY_VERSION,
            "seed": stored.seed if (s := config.get("scheduler_seed")) is None else s,
            "prior": None if artifact is None else artifact.sha256,
            "stop_below": config.get("stop_below"),
            "chain_queries": config.get("chain_queries"),
            "trials": int(config.get("trials", 1)),
        }
        if stored.python != platform.python_version():
            logger.warning("chain_scheduler_python_changed", stored=stored.python)  # may draw anew
    for name, value in was.items():
        if now[name] != value:
            raise ValueError(
                f"The checkpoint has a different chain scheduler {name}: {value!r}, "
                f"now {now[name]!r}. "
                "Resume with the settings the scan started with, or start a new scan."
            )
