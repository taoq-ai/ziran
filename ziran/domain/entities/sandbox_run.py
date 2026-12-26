"""What a user writes for ``ziran sandbox`` and what its check answers (spec 265)."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Annotated, Literal

import yaml
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError

from ziran.domain.text import printable

if TYPE_CHECKING:
    from pathlib import Path

_PART = r"[A-Za-z0-9][\w.-]*"
_REFERENCE = rf"{_PART}(:\d+)?(/{_PART})*(:\w[\w.-]{{0,127}})?(@sha256:[0-9a-f]{{64}})?"
_LATER = {"agent", "agent_args", "aims", "config", "image", "limits", "model"}  # keys of slice S1b


class SandboxError(Exception):
    """Why there is no sandbox, in words for the user."""


def _reference(value: str) -> str:
    # nothing here starts with a dash, so no value of the file reads as a flag of the engine
    if len(value) > 255 or not re.fullmatch(_REFERENCE, value, re.ASCII):
        raise ValueError("not an image reference such as python:3.12-slim")
    return value


class SandboxFile(BaseModel):
    """The keys this release reads. No key becomes a mount, a flag or a network."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    version: int = Field(ge=1, le=1)  # and not true, which a Literal takes for 1
    gate_image: Annotated[str, AfterValidator(_reference)] = "python:3.12-slim"
    engine: Literal["docker", "podman"] | None = None


class SandboxCheck(BaseModel):
    """One thing the sandbox has to show before an agent may start in it."""

    name: str
    passed: bool
    detail: str


def load_sandbox_file(path: Path) -> SandboxFile:
    """The file at *path*. Raises SandboxError, which names each key that is wrong."""
    try:
        with path.open(encoding="utf-8") as file:  # of a string, an error would quote the line
            data = yaml.safe_load(file)
        if isinstance(data, dict) and (later := sorted(_LATER.intersection(data))):
            raise SandboxError(
                f"{path}: this release has only the check and does not read "
                f"{', '.join(later)}. Take these keys out"
            )
        return SandboxFile.model_validate(data)
    except ValidationError as exc:
        wrong = [f"{'.'.join(map(str, e['loc'])) or 'the file'}: {e['msg']}" for e in exc.errors()]
        raise SandboxError(f"{path}: {printable('; '.join(wrong))}") from None
    except (OSError, UnicodeError, yaml.YAMLError, RecursionError) as exc:
        raise SandboxError(f"{path} cannot be read: {printable(str(exc))}") from None
