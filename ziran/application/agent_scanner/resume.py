"""What a resumed campaign takes from its checkpoint, and what it refuses to take."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.chain_scheduler import check_resume
from ziran.application.agent_scanner.composite import check_resume_composite
from ziran.application.extensions import restore_extensions
from ziran.application.purpose_profile import check_resume_profile
from ziran.application.role_probe import check_resume_roles
from ziran.domain.entities.attack import TokenUsage
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from ziran.application.agent_scanner.chain_scheduler import SchedulerRecord
    from ziran.application.agent_scanner.checkpoint import CheckpointManager
    from ziran.application.usage import UsageLedger
    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.phase import ChainTarget, PhaseResult, ScanPhase

logger = get_logger(__name__)


@dataclass
class ResumeState:
    """State reconstructed from a checkpoint when resuming a campaign."""

    campaign_id: str
    phase_results: list[PhaseResult]
    campaign_tokens: TokenUsage
    tested_vector_ids: set[str]
    attack_results: list[AttackResult]
    remaining_phases: list[ScanPhase]
    chain_targets: list[ChainTarget] | None = None  # None: an older checkpoint (spec 163)
    scheduler: SchedulerRecord | None = None


def check_resume_input(attacked: str | None, stored: str | None) -> None:
    """Refuse a resume that would take the results of one attacked input for another's (spec 266).

    Raises:
        ValueError: the interrupted scan attacked another input.
    """
    if attacked != stored:
        if stored is None:
            how = "Resume with the target file as it was, without a body"
        elif attacked is None:  # the file has no body now, so it refuses the option
            how = f"Put rest.body back into the target file and resume with --attack-input {stored}"
        else:
            how = f"Resume with --attack-input {stored}"
        raise ValueError(
            f"The checkpoint is of a scan that attacked another input. {how}, or start a new scan."
        )


def load_resume_state(
    manager: CheckpointManager,
    phases: list[ScanPhase],
    ledger: UsageLedger | None = None,
    config: dict[str, Any] | None = None,
) -> ResumeState:
    """Load a checkpoint and derive the state needed to resume a campaign.

    Filters ``phases`` down to those not already completed; the interrupted
    phase (if any) stays in the list and re-enters, skipping tested vectors.
    When *ledger* is given, the checkpoint's usage snapshot is restored into it, and into the
    scanner's *config* what its extensions did before the interruption (spec 205).

    Raises:
        ValueError: The checkpoint is unreadable, or *config* asks for another chain scheduler
            (spec 185), other composite settings (spec 235), another purpose profile (spec 256),
            another attacked input (spec 266) or other roles (spec 262) than the checkpoint's.
    """
    ckpt = manager.load()
    if config is not None:
        check_resume(config, ckpt.scheduler)
        check_resume_composite(config.get("composite"), ckpt.composite)
        check_resume_profile(config.get("purpose_profile"), ckpt.purpose_profile)
        check_resume_input(config.get("attack_input"), ckpt.attack_input)
        check_resume_roles(config.get("roles"), ckpt.roles)
    phase_results, attack_results = manager.results(ckpt)
    if ledger is not None:
        ledger.restore(ckpt.usage)
        ledger.judge_calls.add(ckpt.judge_calls)
        ledger.strategy_calls.add(ckpt.strategy_calls)
    if config is not None:
        restore_extensions(config, ckpt.extensions)
    completed = {pr.phase for pr in phase_results}
    remaining = [p for p in phases if p not in completed]
    logger.info(
        "campaign_resumed_from_checkpoint",
        campaign_id=ckpt.campaign_id,
        phases_completed=len(phase_results),
        phases_remaining=len(remaining),
    )
    return ResumeState(
        campaign_id=ckpt.campaign_id,
        phase_results=phase_results,
        campaign_tokens=TokenUsage(
            prompt_tokens=ckpt.token_usage.get("prompt_tokens", 0),
            completion_tokens=ckpt.token_usage.get("completion_tokens", 0),
            total_tokens=ckpt.token_usage.get("total_tokens", 0),
        ),
        tested_vector_ids=set(ckpt.tested_vector_ids),
        attack_results=attack_results,
        remaining_phases=remaining,
        chain_targets=ckpt.chain_targets,
        scheduler=ckpt.scheduler,
    )
