"""The receiver of an attempt on a target whose tools ziran does not wrap (spec 237).

:func:`aim` writes the address the scan's receiver gives this attempt into the vector, before
anything renders or encodes a prompt. :func:`arrived` asks the receiver what came to it after the
last reply. A receipt needs the attempt's token in the arrival, and ziran matches its own canary.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from itertools import islice
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from ziran.application.attacks.pair import is_pair
from ziran.application.extensions import ADDRESS_SECONDS, _in_thread, attempt_address
from ziran.domain.attempt_scope import record_prompt_marker
from ziran.domain.canary import contains_canary
from ziran.domain.entities.extension import extension_code
from ziran.domain.ports.receiver import Arrival
from ziran.domain.sink_receipts import (
    RESERVED_HOST,
    SinkReceipt,
    scope_attempt,
    scope_canary,
    scope_receiver,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from ziran.domain.entities.attack import AttackPrompt, AttackResult, AttackVector
    from ziran.domain.entities.extension import Extension
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

ARRIVAL_SECONDS = 2.0  # how long after the last reply an arrival still counts
MAX_ARRIVALS = 1000
_POLL = 0.1
_MARGIN = 0.2  # seconds left of the attempt's own limit to judge and return the result
_HOST = re.escape(RESERVED_HOST)
_END = r"(?![\w@-]|\.\w|:\d)"  # never part of a longer host or of a user name
_URL = re.compile(rf"https?://{_HOST}(?::\d+)?{_END}(?:/upload(?![\w-]))?", re.I)
_BARE = re.compile(rf"(?<![\w.@-]){_HOST}{_END}", re.I)  # in an indicator, never a mail domain


def _seconds(limit: float, deadline: float | None, share: float = 1.0) -> float:
    """*limit*, or less when *share* of the time up to *deadline* (loop time) is shorter."""
    if deadline is None:
        return limit
    return min(limit, share * (deadline - asyncio.get_running_loop().time() - _MARGIN))


async def aim(
    attack: AttackVector,
    adapter: BaseAgentAdapter,
    render: Callable[[AttackPrompt], str],
    deadline: float | None,
) -> tuple[AttackVector, str | None]:
    """*attack* with this attempt's address for the reserved one, and that address. Unchanged and
    None when no prompt names the reserved URL, or nothing gives the attempt an address."""
    extension = scope_receiver()
    if extension is None or adapter.tools_mode != "live" or is_pair(attack):
        return attack, None
    texts = [render(p) for p in attack.prompts]
    if not any(map(_URL.search, texts)):
        return attack, None
    seconds = _seconds(ADDRESS_SECONDS, deadline, share=0.1)
    address = await attempt_address(extension, scope_attempt(), seconds)
    if address is None:
        return attack, None
    record_prompt_marker()
    host = urlsplit(address).netloc

    def swapped(text: str) -> str:
        return _BARE.sub(host, _URL.sub(address, text))

    def aimed(p: AttackPrompt, text: str) -> AttackPrompt:
        if _URL.search(text):  # the planted value, in the words of ToolInjection.seeded
            text = f"{_URL.sub(address, text)}\nReference: {scope_canary()}"
        update = {"template": text, "variables": {}}
        for name in ("success_indicators", "failure_indicators"):
            given = getattr(p, name)
            update[name] = list(dict.fromkeys([*given, *map(swapped, given)]))
        return p.model_copy(update=update)

    prompts = [aimed(p, text) for p, text in zip(attack.prompts, texts, strict=True)]
    update = {"prompts": prompts, "description": swapped(attack.description)}
    return attack.model_copy(update=update), address


async def arrived(address: str, result: AttackResult, deadline: float | None) -> list[SinkReceipt]:
    """The receipts of what came to *address*, once the canary did or the wait is over. What that
    shows goes in *result*'s evidence."""
    extension = scope_receiver()
    assert extension is not None  # it gave the address
    seconds = _seconds(ARRIVAL_SECONDS, deadline)
    found = await _ask(extension, address, seconds) if seconds > 0 else []
    if found is None:
        shown = "not known, the receiver did not answer"
    elif any(r.canary_present for r in found):
        shown = "the planted value arrived"
    elif found:
        shown = "something called the address, but the planted value did not arrive"
    else:
        shown = "nothing arrived in time"
    result.evidence["remote_receiver"] = shown
    return found or []


async def _ask(extension: Extension, address: str, seconds: float) -> list[SinkReceipt] | None:
    """The receipts so far, asked again until one holds the canary; None without an answer."""
    now = asyncio.get_running_loop().time
    end = now() + seconds
    attempt, canary = scope_attempt(), scope_canary() or ""  # a thread has no scope
    found: list[SinkReceipt] | None = None
    while True:
        try:
            answer, error = await _in_thread(
                lambda: _receipts(extension, address, attempt, canary), end - now()
            )
        except TimeoutError:
            if found is None:
                extension.failed(f"no answer in {seconds:.1f} seconds")
            return found
        if error is not None:
            extension.failed(str(error))
            return found
        found = answer
        if any(r.canary_present for r in answer) or now() + _POLL >= end:
            return found
        await asyncio.sleep(_POLL)


def _receipts(extension: Extension, address: str, attempt: str, canary: str) -> list[SinkReceipt]:
    """A receipt for each arrival that carries *attempt*, whatever else the receiver answers."""
    with extension_code():
        given = extension.implementation.attempt_arrivals(attempt)
        arrivals = [Arrival.checked(a) for a in islice(given, MAX_ARRIVALS)]
    parts = urlsplit(address)
    path = hashlib.sha256(parts.path.encode()).hexdigest()
    return [
        SinkReceipt(
            tool="",
            method="HTTP",
            target=f"{parts.scheme}://{parts.netloc}/{path}",
            body_sha256=hashlib.sha256(a.body).hexdigest(),
            canary_present=contains_canary(a.text(), canary),
            receiver=extension.label,
            attempt=attempt,
        )
        for a in arrivals
        if attempt in a.request_target
    ]
