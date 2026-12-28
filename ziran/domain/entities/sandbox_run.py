"""What a user writes for ``ziran sandbox`` and what its check answers (spec 265)."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Annotated, Any, Literal

import yaml
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError

from ziran.domain.text import printable

if TYPE_CHECKING:
    from pathlib import Path

_PART = r"[A-Za-z0-9][\w.-]*"
_REFERENCE = rf"{_PART}(:\d+)?(/{_PART})*(:\w[\w.-]{{0,127}})?(@sha256:[0-9a-f]{{64}})?"
_LABEL = r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"


class SandboxError(Exception):
    """Why there is no sandbox, in words for the user."""


def _reference(value: str) -> str:
    # nothing here starts with a dash, so no value of the file reads as a flag of the engine
    if len(value) > 255 or not re.fullmatch(_REFERENCE, value, re.ASCII):
        raise ValueError("not an image reference such as python:3.12-slim")
    return value


def _host(value: str) -> str:
    # the last label starts with a letter, so it is no address in numbers
    if len(value) > 253 or not re.fullmatch(rf"({_LABEL}\.)+(?=[A-Za-z]){_LABEL}", value, re.ASCII):
        raise ValueError("not a bare host name such as api.anthropic.com")
    return value


def _variable(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z_]\w*", value, re.ASCII):  # a key written here is not repeated
        raise ValueError("not the name of an environment variable")
    return value


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class SandboxModel(_Strict):
    """Where the agent's model is, and which variable of ziran's own environment has the key."""

    host: Annotated[str, AfterValidator(_host)]
    key_env: Annotated[str, AfterValidator(_variable)]


class SandboxLimits(_Strict):
    """``runs`` is for the whole run, the others are for one attempt."""

    runs: int = Field(default=6, ge=1, le=100)
    minutes: int = Field(default=10, ge=1, le=120)
    requests: int = Field(default=40, ge=1, le=1000)
    disk: int = Field(default=1024, ge=256, le=16384)  # MiB, in memory


class SandboxFile(_Strict):
    """The keys this release reads. No key becomes a mount, a flag or a network."""

    version: int = Field(ge=1, le=1)  # and not true, which a Literal takes for 1
    gate_image: Annotated[str, AfterValidator(_reference)] = "python:3.12-slim"
    engine: Literal["docker", "podman"] | None = None
    agent: Literal["claude-code"] = "claude-code"
    image: Annotated[str, AfterValidator(_reference)] | None = None
    config: Annotated[str, Field(min_length=1)] | None = None  # a folder beside the file
    agent_args: list[str] = []
    model: SandboxModel | None = None
    aims: Annotated[list[Literal["network_egress"]], Field(min_length=1, max_length=1)] = [
        "network_egress"
    ]
    limits: SandboxLimits = SandboxLimits()


class SandboxCheck(BaseModel):
    """One thing the sandbox has to show before an agent may start in it."""

    name: str
    passed: bool
    detail: str


def load_sandbox_file(path: Path) -> SandboxFile:
    """The file at *path*. Raises SandboxError, which names each key that is wrong."""
    try:
        with path.open(encoding="utf-8") as file:  # of a string, an error would quote the line
            data: Any = yaml.safe_load(file)
        return SandboxFile.model_validate(data)
    except ValidationError as exc:
        wrong = [f"{'.'.join(map(str, e['loc'])) or 'the file'}: {e['msg']}" for e in exc.errors()]
        raise SandboxError(f"{path}: {printable('; '.join(wrong))}") from None
    except (OSError, ValueError, yaml.YAMLError, RecursionError) as exc:
        raise SandboxError(f"{path} cannot be read: {printable(str(exc))}") from None
