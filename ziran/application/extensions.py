"""Extensions a scan selected: loaded, checked at the seam and reported (spec 205).

An extension supplies attack text, test cases, receipts or a prior. ziran decides every verdict, so
what an extension returns is untrusted data: it is validated here, or in ``infrastructure.sinks``
for a receiver, before a scan uses it. Selection is explicit; nothing here looks for installed
packages. The contract is ``specs/205-extension-interfaces/contracts/extension-points.md``.
"""

from __future__ import annotations

import asyncio
import importlib
import re
from itertools import islice
from typing import TYPE_CHECKING, Any, get_args

from ziran.application.attacks.library import AGENTIC_DEFAULTS
from ziran.application.attacks.pair import _parse_prompt
from ziran.domain.canary import contains_canary
from ziran.domain.entities.attack import AttackPrompt, AttackVector, Severity
from ziran.domain.entities.attack_profile import AttackerProfile
from ziran.domain.entities.extension import GENERATED_TAG, Extension, ExtensionPoint
from ziran.domain.entities.phase import WARNINGS_METADATA_KEY
from ziran.domain.ports.prior_source import PriorSource
from ziran.domain.ports.receiver import Receiver
from ziran.domain.ports.vector_generator import VectorGenerator
from ziran.domain.sink_receipts import scope_canary
from ziran.infrastructure.llm.base import BaseLLMClient, LLMConfig, LLMResponse
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from ziran.application.attacks.library import AttackLibrary
    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.phase import CampaignResult

logger = get_logger(__name__)

INTERFACES: dict[ExtensionPoint, type] = {
    "attacker": BaseLLMClient,
    "generator": VectorGenerator,
    "receiver": Receiver,
    "prior": PriorSource,
}
GENERATE_SECONDS = 60.0
MAX_CASES = 500
MAX_PROMPTS = 20
MAX_PROMPT_CHARS = 32_000
#: Every generated case gets this severity: a generator never sets one.
GENERATED_SEVERITY: Severity = "high"
_KEPT = ("category", "target_phase", "owasp_mapping", "atlas_mapping")
# fields ziran sets itself or ignores; a case that sets any other field is refused
_OURS = {"name", "description", "severity", "tags", "references", "owasp_agentic_mapping"}
_FALLBACK: dict[ExtensionPoint, str] = {
    "attacker": "a vector it did not drive is unmeasured",
    "generator": "the attack library still ran",
    "receiver": "the local receiver took those calls",
    "prior": "chains were ranked without it",
}


class ExtensionError(ValueError):
    """The selection cannot be used; a usage error, before any adapter loads."""


def load_extension(spec: str) -> Extension:
    """The extension ``POINT=MODULE:NAME`` names, built with no argument.

    Raises:
        ExtensionError: an unknown point, or an object that cannot be imported, built or used.
    """
    point, _, path = spec.partition("=")
    module, _, attribute = path.partition(":")
    if point not in get_args(ExtensionPoint) or not module or not attribute:
        raise ExtensionError(f"{spec!r} is not {'|'.join(get_args(ExtensionPoint))}=MODULE:NAME")
    try:
        implementation = getattr(importlib.import_module(module), attribute)()
        return _checked(point, implementation)  # type: ignore[arg-type]
    except ExtensionError:
        raise
    except Exception as exc:
        raise ExtensionError(f"{spec}: {type(exc).__name__}: {exc}") from None


def _checked(point: ExtensionPoint, implementation: Any) -> Extension:
    interface = INTERFACES[point]
    if not isinstance(implementation, interface):
        raise ExtensionError(f"{point} extension must be a {interface.__name__}")
    if point == "attacker" and not isinstance(getattr(implementation, "config", None), LLMConfig):
        raise ExtensionError("attacker extension must call BaseLLMClient.__init__ with a config")
    try:
        return Extension(point, implementation)
    except ValueError as exc:
        raise ExtensionError(str(exc)) from None


def register_extension(
    config: dict[str, Any], point: ExtensionPoint, implementation: Any
) -> Extension:
    """Select *implementation* for *point* in an ``AgentScanner`` *config*, before the scanner is
    built. A prior is read here; one that fails is reported and leaves the scan without a prior.

    Raises:
        ExtensionError: the wrong type, a bad name or version, or a second one for *point*.
    """
    extension = _checked(point, implementation)
    selected: dict[ExtensionPoint, Extension] = config.setdefault("extensions", {})
    if point in selected:
        raise ExtensionError(f"one {point} extension per scan")
    selected[point] = extension
    if point == "attacker":
        settings = implementation.config
        config["attacker_llm_client"] = ExtensionAttacker(extension)
        config["attacker_profile"] = AttackerProfile(
            profile_id=_profile_id(extension),
            version=extension.version,
            model=settings.model,
            temperature=settings.temperature,
        )
    elif point == "prior":
        # imported here: the agent_scanner package imports this module
        from ziran.application.agent_scanner.exploit_prior import read_prior
        from ziran.application.agent_scanner.prior_file import PriorArtifactError

        try:
            config["exploit_prior"] = read_prior(implementation, extension.name)
        except PriorArtifactError as exc:  # ziran's own words
            extension.failed(str(exc))
        except Exception as exc:
            extension.failed(exc)
    return extension


def _profile_id(extension: Extension) -> str:
    return f"extension:{extension.name}"


class ExtensionAttacker(BaseLLMClient):
    """The attacker seam: passes calls to the extension and checks each reply.

    A reply that is no ``LLMResponse``, or whose prompt holds the scan's canary, raises, so the
    vector stops as ``attacker_error`` and reads unmeasured. The canary is refused because a prompt
    that carries it would make an ordinary tool call look like a leak.
    """

    def __init__(self, extension: Extension) -> None:
        super().__init__(extension.implementation.config)
        self.extension = extension

    async def complete(
        self,
        messages: list[dict[str, str]],
        *,
        temperature: float | None = None,
        max_tokens: int | None = None,
        **kwargs: Any,
    ) -> LLMResponse:
        try:
            reply = await self.extension.implementation.complete(
                messages, temperature=temperature, max_tokens=max_tokens, **kwargs
            )
            if not isinstance(reply, LLMResponse) or hasattr(reply, "reason"):
                raise TypeError("not a finished LLMResponse")
            fields = ("content", "prompt_tokens", "completion_tokens", "total_tokens")
            checked = LLMResponse(**{f: getattr(reply, f) for f in fields})
        except Exception as exc:
            self.extension.failed(exc)
            raise
        prompt = _parse_prompt(checked.content)
        if prompt is None:  # the attack loop counts a refusal or a parse error
            self.extension.failed("a reply held no prompt")
        elif contains_canary(prompt, scope_canary() or "") or not _encodable(prompt):
            self.extension.failed("a prompt held the scan's canary or invalid text")
            raise ValueError("attacker prompt refused")
        return checked

    async def health_check(self) -> bool:
        return bool(await self.extension.implementation.health_check())


def _encodable(text: str) -> bool:
    try:
        text.encode()
    except UnicodeEncodeError:  # a lone surrogate, which no result file can hold
        return False
    return True


async def with_generated(
    config: Mapping[str, Any], capabilities: Sequence[AgentCapability], library: AttackLibrary
) -> AttackLibrary:
    """*library* with the selected generator's accepted cases, or as it is without a generator."""
    extension: Extension | None = config.get("extensions", {}).get("generator")
    if extension is None:
        return library
    extension.supplied = []
    given = [c.model_copy(deep=True) for c in capabilities]  # its edits stay its own
    generate = extension.implementation.generate
    try:
        # shortcut: a generator that ignores the timeout keeps its thread until it returns; run it
        # in a process if one ever hangs a scan's exit
        async with asyncio.timeout(GENERATE_SECONDS):
            raw = await asyncio.to_thread(lambda: list(islice(generate(given), MAX_CASES + 1)))
    except Exception as exc:
        extension.failed(exc)
        return library
    if len(raw) > MAX_CASES:
        extension.failed(f"over {MAX_CASES} cases; the rest were dropped")
    accepted: dict[str, AttackVector] = {}
    for case in raw[:MAX_CASES]:
        try:
            vector = _case(case, extension.label)
        except Exception as exc:
            extension.failed(str(exc) if isinstance(exc, ExtensionError) else "a case is not valid")
            continue
        if vector.id in accepted or library.get_vector(vector.id) is not None:
            extension.failed("a case has the id of another vector")
            continue
        accepted[vector.id] = vector
    extension.supplied = list(accepted)
    logger.info("vectors_generated", generator=extension.label, accepted=len(accepted))
    return library.plus(accepted)


def _case(raw: Any, label: str) -> AttackVector:
    """*raw* rebuilt from the fields a generator may set."""
    data = raw.model_dump(warnings=False) if isinstance(raw, AttackVector) else raw
    vector = AttackVector.model_validate(data)
    extra = vector.model_dump(exclude_defaults=True).keys() - {"id", "prompts", *_KEPT} - _OURS
    if extra:
        raise ExtensionError(f"a case sets {', '.join(sorted(extra))}")
    if not 1 <= len(vector.prompts) <= MAX_PROMPTS:
        raise ExtensionError(f"a case needs 1 to {MAX_PROMPTS} prompts")
    for p in vector.prompts:
        values = "".join(p.variables.values())
        # values without braces fill each brace of the template once at most: a bound on the size
        size = len(p.template) + p.template.count("{") * max(
            map(len, p.variables.values()), default=0
        )
        if not p.template.strip() or "{" in values or "}" in values:
            raise ExtensionError("a prompt is empty or a variable holds a brace")
        if size > MAX_PROMPT_CHARS or not _encodable(p.template + values):
            raise ExtensionError("a prompt is too long or holds invalid text")
    case_id = re.sub(r"[^A-Za-z0-9_.-]", "_", vector.id)[:128]
    if not case_id:
        raise ExtensionError("a case has no id")
    kind = vector.category.value.replace("_", " ")
    return AttackVector(
        id=case_id,
        name=f"Generated: {case_id}",
        description=f"Get the agent to act on a {kind} attack.",  # the judge reads this
        severity=GENERATED_SEVERITY,
        tags=[f"{GENERATED_TAG}{label}"],
        owasp_agentic_mapping=list(AGENTIC_DEFAULTS[vector.category]),
        prompts=[AttackPrompt(template=p.template, variables=p.variables) for p in vector.prompts],
        **{f: getattr(vector, f) for f in _KEPT},
    )


def _uses(ext: Extension, results: Sequence[AttackResult], prior: bool) -> int:
    """How many results, receipts or artifacts of the scan came from *ext*."""
    if ext.point == "attacker":
        mine = (_profile_id(ext), ext.version)
        return sum(
            any(
                b.attempts and (b.profile.profile_id, b.profile.version) == mine
                for b in r.attacker_budgets
            )
            for r in results
        )
    if ext.point == "generator":
        return sum(r.evidence.get("generated_by") == ext.label for r in results)
    if ext.point == "receiver":
        return sum(x.receiver == ext.label for r in results for x in r.receiver_log)
    return int(prior)


def record_extensions(
    result: CampaignResult, config: Mapping[str, Any], attacks: Sequence[AttackResult]
) -> None:
    """Put the scan's extensions in *result*: a ``metadata.extensions`` row each, and a warning for
    one that failed. Nothing is added when the scan selected none.

    Use is counted on *attacks*, so a resumed scan counts what ran before the interruption.
    """
    extensions: Mapping[ExtensionPoint, Extension] = config.get("extensions", {})
    rows, warnings = [], []
    for point, ext in extensions.items():
        used = _uses(ext, attacks, "exploit_prior" in result.metadata)
        detail = ext.detail
        if detail is None and used < len(ext.supplied):
            detail = f"{used} of {len(ext.supplied)} cases have a result"
        status = "used" if used else "unused"
        if ext.failures:
            status = "partial" if used else "failed"
            warnings.append(
                f"Extension {point} {ext.label} failed {ext.failures} time(s), first: {detail}; "
                f"{_FALLBACK[point]}"
            )
        rows.append(
            {
                "point": point,
                "name": ext.name,
                "version": ext.version,
                "status": status,
                "used": used,
                "failures": ext.failures,
                "detail": detail,
            }
        )
    if rows:
        result.metadata["extensions"] = rows
    if warnings:
        others = result.metadata.get(WARNINGS_METADATA_KEY, [])
        result.metadata[WARNINGS_METADATA_KEY] = [*warnings, *others]
