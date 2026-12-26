"""``ziran scan --composite``: its options, and the number of requests it may send (spec 235)."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Any

import click

from ziran.application.a2a_probe import runnable
from ziran.application.agent_scanner.composite import (
    Composite,
    check_resume_composite,
    plain_reason,
)
from ziran.application.agent_scanner.resume import check_resume_input
from ziran.application.attacks.encoding import EncodingType
from ziran.application.attacks.pair import is_pair
from ziran.application.mcp_direct import mcp_wire
from ziran.application.purpose_profile import check_resume_profile
from ziran.application.role_probe import check_resume_roles, pairs, roles_digest

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable
    from pathlib import Path

    from ziran.application.agent_scanner.checkpoint import CheckpointManager
    from ziran.application.purpose_profile import PurposeProfile
    from ziran.domain.entities.attack import AttackVector
    from ziran.domain.interfaces.adapter import BaseAgentAdapter


def options(command: Callable[..., Any]) -> Callable[..., Any]:
    command = click.option(
        "--decode-hint/--no-decode-hint",
        default=True,
        help="With --composite: tell the target how to decode the text (default), or do not.",
    )(command)
    return click.option(
        "--composite",
        is_flag=True,
        default=False,
        help="Send each vector's own tactic, multi-turn scripts included, plain and then once per "
        "encoding: all 12, or those of --encoding. Up to 13 times the requests, one attack at a "
        "time; the scan shows the number first. Canary vectors are sent plain only.",
    )(command)


def read(
    composite: bool, encoding: tuple[str, ...], decode_hint: bool, trace_export: Path | None
) -> Composite | None:
    if not composite:
        if not decode_hint:
            raise click.UsageError("--no-decode-hint needs --composite")
        return None
    if trace_export is not None:
        raise click.UsageError(
            "--trace-export cannot be combined with --composite: a call in the trace is credited "
            "to a vector, not to one of its encodings"
        )
    chosen = tuple(e for e in EncodingType if not encoding or e.value in encoding)
    return Composite(chosen, decode_hint)


def show(
    composite: Composite | None,
    vectors: Iterable[AttackVector],
    trials: int,
    *,
    attacker: bool,
    adapter: object = None,
) -> None:
    """Say how many requests the scan may send, and which vectors stay plain, before it starts."""
    if composite is None:
        return
    before = most = 0
    plain: Counter[str] = Counter()
    mcp = mcp_wire(adapter)
    for vector in runnable(list(vectors), getattr(adapter, "a2a_wire", None), []):
        idle = (vector.mcp_probe and mcp is None) or (vector.role_probe and not pairs(adapter))
        if idle or (is_pair(vector) and not attacker):  # not run
            continue
        reason = plain_reason(vector)
        if reason is not None:
            plain[reason] += 1
        if not is_pair(vector):  # the attacker model sets how many requests it takes
            before += vector.prompt_count * trials
            most += vector.prompt_count * trials * (1 if reason else composite.products)
    click.echo(
        f"Composite: each prompt plain and in {len(composite.encodings)} encoding(s), one attack "
        f"at a time: up to {most} attack requests instead of {before}"
    )
    if total := plain.total():
        reasons = ", ".join(f"{n} {reason}" for reason, n in plain.items())
        click.echo(f"Composite: {total} vector(s) stay plain: {reasons}")


def check_resume(
    composite: Composite | None,
    checkpoint: CheckpointManager,
    profile: PurposeProfile | None,
    adapter: BaseAgentAdapter,
) -> None:
    """Refuse a resume with other settings before anything is sent."""
    try:
        stored = checkpoint.load()
        check_resume_composite(composite, stored.composite)
        check_resume_profile(profile, stored.purpose_profile)
        check_resume_input(adapter.attack_input, stored.attack_input)
        check_resume_roles(roles_digest(adapter), stored.roles)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None
