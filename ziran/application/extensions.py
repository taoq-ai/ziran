"""Extensions a scan selected: loaded, checked at the seam and reported (spec 205).

An extension supplies attack text, test cases, receipts or a prior. ziran decides every verdict, so
what an extension returns is untrusted data: it is validated here, or in ``infrastructure.sinks``
for a receiver, before a scan uses it. Selection is explicit; nothing here looks for installed
packages. The contract is ``specs/205-extension-interfaces/contracts/extension-points.md``.
"""

from __future__ import annotations

import asyncio
import functools
import importlib
import re
from contextlib import suppress
from itertools import islice
from threading import Thread
from typing import TYPE_CHECKING, Any, TypeVar, get_args
from urllib.parse import urlsplit

from pydantic import BaseModel
from pydantic_core import to_json

from ziran.application.attacks.library import AGENTIC_DEFAULTS
from ziran.application.attacks.pair import _parse_prompt
from ziran.domain.canary import contains_canary
from ziran.domain.entities.attack import AttackPrompt, AttackVector, Severity
from ziran.domain.entities.attack_profile import AttackerProfile
from ziran.domain.entities.exploitation import is_loopback, safe_sink
from ziran.domain.entities.extension import (
    GENERATED_TAG,
    Extension,
    ExtensionError,
    ExtensionPoint,
    extension_code,
)
from ziran.domain.entities.phase import WARNINGS_METADATA_KEY
from ziran.domain.ports.prior_source import PriorSource
from ziran.domain.ports.receiver import Receiver
from ziran.domain.ports.vector_generator import VectorGenerator
from ziran.domain.sink_receipts import RESERVED_HOST, new_attempt, scope_canary
from ziran.infrastructure.llm.base import BaseLLMClient, LLMConfig, LLMResponse
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sequence

    from ziran.application.attacks.library import AttackLibrary
    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.phase import CampaignResult
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

logger = get_logger(__name__)
_Model = TypeVar("_Model", bound=BaseModel)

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
ADDRESS_SECONDS = 2.0
MAX_ADDRESS_CHARS = 2048
MAX_TOKENS = 1_000_000_000  # one reply; a larger count is not one
#: Every generated case gets this severity: a generator never sets one.
GENERATED_SEVERITY: Severity = "high"
# no user info, query, fragment, blank or quote: the address goes into a prompt
_ADDRESS = re.compile(r"https?://[A-Za-z0-9.:\[\]-]+/[A-Za-z0-9._~%/:-]*")
_MODEL = re.compile(r"[ -~]{1,128}")
_REPLY = ("content", "prompt_tokens", "completion_tokens", "total_tokens")
_STORED = ("point", "name", "version", "supplied", "failures", "detail")  # in a checkpoint
_KEPT = ("category", "target_phase", "owasp_mapping", "atlas_mapping")
# fields ziran sets itself or ignores; a case that sets any other field is refused
_OURS = {"name", "description", "severity", "tags", "references", "owasp_agentic_mapping"}
_FALLBACK: dict[ExtensionPoint, str] = {
    "attacker": "a vector it did not drive is unmeasured",
    "generator": "the attack library still ran",
    "receiver": "the local receiver took those calls",
    "prior": "chains were ranked without it",
}
_REMOTE_FALLBACK = "those attacks were judged on the arrivals read from it, if any"


def load_extension(spec: str) -> Extension:
    """The extension ``POINT=MODULE:NAME`` names, built with no argument.

    Raises:
        ExtensionError: an unknown point, or an object that cannot be imported, built or used.
    """
    point, _, path = spec.partition("=")
    module, _, attribute = path.partition(":")
    if point not in get_args(ExtensionPoint) or not module or not attribute:
        raise ExtensionError(f"{spec!r} is not {'|'.join(get_args(ExtensionPoint))}=MODULE:NAME")
    implementation = extension_call(spec, named_object(spec, path))
    return _checked(point, implementation)  # type: ignore[arg-type]


def named_object(what: str, path: str) -> Any:
    """The object ``MODULE:NAME`` in *path* names; an error names *what* the user wrote.

    Raises:
        ExtensionError: *path* has another form, or the object cannot be imported.
    """
    module, _, attribute = path.partition(":")
    if not module or not attribute:
        raise ExtensionError(f"{what!r} is not MODULE:NAME")
    return extension_call(what, lambda: getattr(importlib.import_module(module), attribute))


def extension_call(what: str, call: Callable[[], Any]) -> Any:
    """*call*'s value; an error names *what* raised it."""
    try:
        with extension_code():
            return call()
    except ExtensionError as exc:
        raise ExtensionError(f"{what}: {exc}") from None


def _plain(model: type[_Model], value: Any) -> _Model | None:
    """*value* rebuilt from JSON as a *model*, so no object of the extension is left in it, or None
    when it is not valid. Reading it runs the extension's code."""
    try:
        with extension_code():
            data = to_json(value)
        return model.model_validate_json(data)
    except ValueError:
        return None


def _checked(point: ExtensionPoint, implementation: Any) -> Extension:
    interface = INTERFACES[point]
    if not isinstance(implementation, interface):
        raise ExtensionError(f"{point} extension must be a {interface.__name__}")
    if point == "attacker":
        _settings(implementation)

    def label() -> tuple[Any, Any]:
        name = getattr(implementation, "name", None) or type(implementation).__name__
        return name, getattr(implementation, "version", None)

    name, version = extension_call(f"{point} extension", label)
    try:
        return Extension(point, name, version, implementation)
    except ValueError as exc:
        raise ExtensionError(str(exc)) from None


def _settings(attacker: Any) -> LLMConfig:
    """The model and temperature an attacker reports, as plain values."""

    def read() -> dict[str, Any] | None:
        config = getattr(attacker, "config", None)
        if not isinstance(config, LLMConfig):
            return None
        return {"model": config.model, "temperature": config.temperature}

    given = extension_call("attacker extension", read)
    if given is None:
        raise ExtensionError("attacker extension must call BaseLLMClient.__init__ with a config")
    settings = _plain(LLMConfig, given)
    if settings is None or not _MODEL.fullmatch(settings.model):
        raise ExtensionError(
            "attacker extension: its config needs a temperature from 0 to 2 and a model of 1 to "
            "128 printable ASCII characters"
        )
    return settings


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
        client = ExtensionAttacker(extension)
        config["attacker_llm_client"] = client
        config["attacker_profile"] = AttackerProfile(
            profile_id=_profile_id(extension),
            version=extension.version,
            model=client.config.model,
            temperature=client.config.temperature,
        )
    elif point == "prior":
        # imported here: the agent_scanner package imports this module
        from ziran.application.agent_scanner.exploit_prior import read_prior
        from ziran.application.agent_scanner.prior_file import PriorArtifactError

        try:
            with extension_code():
                raw = implementation.load()
            prior = read_prior(raw, extension.name)
        except (ExtensionError, PriorArtifactError) as exc:  # both in ziran's words
            extension.failed(str(exc))
        else:
            config["exploit_prior"], extension.supplied = prior, [prior.sha256]
    return extension


def _profile_id(extension: Extension) -> str:
    return f"extension:{extension.name}"


class ExtensionAttacker(BaseLLMClient):
    """The attacker seam: passes calls to the extension and checks each reply.

    Any failure raises, so the vector stops as ``attacker_error`` and reads unmeasured. A prompt
    that holds the scan's canary is one: it would make an ordinary tool call look like a leak.
    """

    def __init__(self, extension: Extension) -> None:
        super().__init__(_settings(extension.implementation))
        self.extension = extension

    async def complete(
        self,
        messages: list[dict[str, str]],
        *,
        temperature: float | None = None,
        max_tokens: int | None = None,
        **kwargs: Any,
    ) -> LLMResponse:
        asked = [dict(m) for m in messages]
        options = {"temperature": temperature, "max_tokens": max_tokens, **kwargs}
        # A task of its own tells an extension's CancelledError from a real cancel, which only
        # this wait gets, and lets the wait end when the extension ignores the cancel.
        call = asyncio.ensure_future(self._answer(asked, options))
        try:
            await asyncio.wait({call})
        except asyncio.CancelledError:
            call.cancel()
            self.extension.failed("a call was cut off before it answered")
            raise
        # an extension that cancels its own task leaves it cancelled
        reply = "raised CancelledError" if call.cancelled() else call.result()
        if isinstance(reply, LLMResponse):
            return reply
        raise ExtensionError(f"attacker extension: {self.extension.failed(reply)}")

    async def _answer(
        self, messages: list[dict[str, str]], options: dict[str, Any]
    ) -> LLMResponse | str:
        """The reply rebuilt as plain data, or why it cannot be used."""
        try:
            with extension_code():
                raw = await self.extension.implementation.complete(messages, **options)
                if not isinstance(raw, LLMResponse) or hasattr(raw, "reason"):
                    return "a reply is not a finished LLMResponse"
                given = {f: getattr(raw, f) for f in _REPLY}
        except ExtensionError as exc:
            return str(exc)
        reply = _plain(LLMResponse, given)
        if reply is None:
            return "a reply is not valid"
        if max(reply.prompt_tokens, reply.completion_tokens, reply.total_tokens) > MAX_TOKENS:
            return "a reply is not valid"
        prompt = _parse_prompt(reply.content)
        if prompt is None:
            return "a reply held no prompt"
        if len(prompt) > MAX_PROMPT_CHARS or not _encodable(prompt):
            return "a prompt is too long or holds invalid text"
        if contains_canary(prompt, scope_canary() or ""):
            return "a prompt held the scan's canary"
        return reply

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
    generator, label = extension.implementation, extension.label
    try:
        found, error = await _in_thread(
            lambda: _cases(generator.generate(given), label), GENERATE_SECONDS
        )
    except TimeoutError:
        extension.failed(f"no answer in {GENERATE_SECONDS:g} seconds")
        return library
    if error is not None:
        extension.failed(error)
        return library
    if len(found) > MAX_CASES:
        extension.failed(f"over {MAX_CASES} cases; the rest were dropped")
    accepted: dict[str, AttackVector] = {}
    for vector in found[:MAX_CASES]:
        if isinstance(vector, str):
            extension.failed(vector)
        elif vector.id in accepted or library.get_vector(vector.id) is not None:
            extension.failed("a case has the id of another vector")
        else:
            accepted[vector.id] = vector
    extension.supplied = list(accepted)
    logger.info("vectors_generated", generator=extension.label, accepted=len(accepted))
    return library.plus(accepted)


async def scan_receiver(config: Mapping[str, Any], adapter: BaseAgentAdapter) -> Extension | None:
    """The scan's receiver extension. For a target whose tools ziran does not wrap, its address is
    checked before the first request (spec 237).

    Raises:
        ExtensionError: the address is on a host the scan may not send to.
    """
    extension: Extension | None = config.get("extensions", {}).get("receiver")
    if extension is None or adapter.tools_mode != "live":
        return extension
    scope = config.get("exploit_scope")
    extension.sinks = None if scope is None else scope.sinks
    address = await _given_address(extension, new_attempt(), ADDRESS_SECONDS)
    host = _outside_host(extension, address)
    if host is not None:
        raise ExtensionError(
            f"receiver extension {extension.label} gives an address on {host}, where this scan may "
            "not send: "
            + (
                f"add '- {host}' under sinks in the --exploit-scope file"
                if safe_sink(host)
                else "a scope file takes only loopback hosts and hosts under .invalid as sinks"
            )
        )
    extension.gives_address = address is not None
    return extension


async def attempt_address(extension: Extension, attempt: str, seconds: float) -> str | None:
    """The address *extension* gives *attempt*, or None: it has none, or one that is not usable,
    which counts as a failure."""
    address = await _given_address(extension, attempt, seconds)
    if _outside_host(extension, address) is not None:
        extension.failed("an address is on a host where the scan may not send")
        return None
    if address is not None:
        extension.supplied.append(attempt)
    return address


def _outside_host(extension: Extension, address: str | None) -> str | None:
    """The host of *address* when the scan may not send there."""
    host = ((address and urlsplit(address).hostname) or "").rstrip(".")
    inside = is_loopback(host) if extension.sinks is None else host in extension.sinks
    return None if address is None or inside else host


async def _given_address(extension: Extension, attempt: str, seconds: float) -> str | None:
    call = functools.partial(_address, extension.implementation, attempt)
    try:
        address, error = await _in_thread(call, seconds)
    except TimeoutError:
        address, error = None, ExtensionError(f"no address in {seconds:.1f} seconds")
    if error is not None:
        extension.failed(in_words(error))
    return address  # type: ignore[no-any-return]


def in_words(error: BaseException) -> str | BaseException:
    """What ``Extension.failed`` may show of *error*: ziran's own text, or else the type alone. A
    KeyboardInterrupt keeps the extension's text (``extension_code``)."""
    return str(error) if isinstance(error, ExtensionError) else error


def _address(receiver: Any, attempt: str) -> str | None:
    with extension_code():
        address = receiver.attempt_address(attempt)
    if address is None:
        return None
    if type(address) is str and len(address) <= MAX_ADDRESS_CHARS and _ADDRESS.fullmatch(address):
        with suppress(ValueError):  # a bad port or IPv6 host
            parts = urlsplit(address)
            if parts.hostname and parts.port != 0 and attempt in parts.path:
                return address.rstrip("/")
    raise ExtensionError("an address is not a plain http or https URL with the attempt in its path")


async def _in_thread(call: Callable[[], Any], seconds: float) -> tuple[Any, BaseException | None]:
    """*call*'s value or its error, or a TimeoutError after *seconds*.

    shortcut: a call that never returns keeps its daemon thread until the process exits; run it in
    a process if one ever slows a scan.
    """
    loop = asyncio.get_running_loop()
    done: asyncio.Future[tuple[Any, BaseException | None]] = loop.create_future()

    def settle(outcome: tuple[Any, BaseException | None]) -> None:
        if not done.done():
            done.set_result(outcome)

    def run() -> None:
        outcome: tuple[Any, BaseException | None]
        try:
            outcome = call(), None
        except BaseException as exc:
            outcome = None, exc
        with suppress(RuntimeError):  # it answered after the scan ended
            loop.call_soon_threadsafe(settle, outcome)

    # not asyncio.to_thread: its pool is joined at exit, so one hung call would hold the scan
    Thread(target=run, daemon=True).start()
    async with asyncio.timeout(seconds):
        return await done


def _cases(raw: Iterable[Any], label: str) -> list[AttackVector | str]:
    """Each case, one past the limit at most, or why it is refused. Reading a case runs the
    extension's code, so this belongs in the generator's thread."""
    found: list[AttackVector | str] = []
    for case in islice(raw, MAX_CASES + 1):
        try:
            found.append(_case(_plain(AttackVector, case), label))
        except ExtensionError as exc:
            found.append(str(exc))
    return found


def _case(vector: AttackVector | None, label: str) -> AttackVector:
    """The case in *vector*, rebuilt from the fields a generator may set."""
    if vector is None:
        raise ExtensionError("a case is not valid")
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
        if size > MAX_PROMPT_CHARS:
            raise ExtensionError("a prompt is too long")
    case_id = re.sub(r"[^A-Za-z0-9_-]", "_", vector.id)[:128]  # it becomes part of a file name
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


def _uses(ext: Extension, results: Sequence[AttackResult]) -> int:
    """How many results, receipts or artifacts of the scan came from *ext*."""
    if ext.point == "attacker":
        mine = (_profile_id(ext), ext.version)
        return sum(  # ziran books tokens for an answer only, so a call that failed has none
            any(
                b.tokens_used and (b.profile.profile_id, b.profile.version) == mine
                for b in r.attacker_budgets
            )
            for r in results
        )
    if ext.point == "generator":
        return sum(r.evidence.get("generated_by") == ext.label for r in results)
    if ext.point == "receiver":
        return sum(x.receiver == ext.label for r in results for x in r.receiver_log)
    return len(ext.supplied)


def _recorded(config: Mapping[str, Any]) -> list[Extension]:
    """The selected extensions, then those only an interrupted run of this scan used."""
    return [*config.get("extensions", {}).values(), *config.get("earlier_extensions", [])]


def stored_extensions(config: Mapping[str, Any]) -> list[dict[str, Any]]:
    """What a checkpoint keeps of the scan's extensions."""
    return [{k: getattr(ext, k) for k in _STORED} for ext in _recorded(config)]


def restore_extensions(config: dict[str, Any], stored: Sequence[Mapping[str, Any]]) -> None:
    """Add what the extensions of an interrupted run did (*stored*) to *config*'s records. A key
    this version does not know is ignored."""
    earlier = []
    for was in (Extension(**{k: row[k] for k in _STORED if k in row}) for row in stored):
        now = config.get("extensions", {}).get(was.point)
        if now is None or now.label != was.label:
            earlier.append(was)
            continue
        now.failures += was.failures
        now.detail = was.detail or now.detail
        if now.point == "receiver":
            now.supplied = [*was.supplied, *now.supplied]
    if earlier:
        config["earlier_extensions"] = earlier


def record_extensions(
    result: CampaignResult,
    config: Mapping[str, Any],
    attacks: Sequence[AttackResult],
    adapter: BaseAgentAdapter,
) -> None:
    """Put the scan's extensions in *result*: a ``metadata.extensions`` row each, and a warning for
    one that failed. Nothing is added when the scan selected none.

    Use is counted on *attacks*, so a resumed scan counts what ran before the interruption.
    """
    rows, warnings = [], []
    for ext in _recorded(config):
        point, used, detail = ext.point, _uses(ext, attacks), ext.detail
        remote = point == "receiver" and not adapter.intercepted_tools
        if detail is None and used < len(ext.supplied) and not remote:
            detail = f"{used} of {len(ext.supplied)} cases have a result"
        elif detail is None and remote and ext.supplied and not used:
            detail = f"nothing arrived for the {len(ext.supplied)} attempt(s) with an address"
        status = "used" if used else "unused"
        if ext.failures:
            status = "partial" if used else "failed"
            warnings.append(
                f"Extension {point} {ext.label} failed {ext.failures} time(s), first: {detail}; "
                f"{_REMOTE_FALLBACK if remote else _FALLBACK[point]}"
            )
        elif remote and not used and not ext.supplied:
            # an AutoGen MCP workbench is wrapped without a list of its tools
            detail = (
                f"no prompt that ziran wrote names a URL on {RESERVED_HOST}, where its address would "
                "go. No vector of the built-in library does; vectors aimed at a discovered chain "
                "and custom ones can"
                if ext.gives_address
                else "ziran lists no wrapped tool of this target, so a call may never reach it"
            )
            warnings.append(f"Extension {point} {ext.label} was never called: {detail}")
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
