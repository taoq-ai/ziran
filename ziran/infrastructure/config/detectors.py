"""Load operator-supplied detector thresholds from ``.ziran/detectors.yaml``.

Thin adapter over :func:`load_yaml_with_env` that maps a YAML mapping onto
the :class:`DetectorThresholds` model. Keeping file I/O here (infrastructure)
preserves the hexagonal boundary — the application-layer pipeline stays free
of filesystem concerns.

Behaviour:
  * Missing file → documented defaults (``DetectorThresholds()``).
  * Empty file → defaults.
  * Partial mapping → provided keys override defaults; the rest default.
  * Unreadable or non-UTF-8 file, invalid / out-of-range value, unknown key, or ``hit <= safe`` →
    :class:`DetectorConfigError` naming the offending field.

``!env VAR`` tags and ``${VAR}`` interpolation are supported via the shared
loader, for parity with other ZIRAN config files.
"""

from __future__ import annotations

import logging
from ipaddress import ip_address
from pathlib import Path

import yaml
from pydantic import ValidationError

from ziran.application.detectors.thresholds import DetectorThresholds
from ziran.domain.entities.guard import Guard, GuardRule
from ziran.infrastructure.config.env_yaml import EnvVarError, load_yaml_with_env

#: Default location operators drop a threshold override into.
DEFAULT_CONFIG_PATH = Path(".ziran/detectors.yaml")

logger = logging.getLogger(__name__)


class DetectorConfigError(ValueError):
    """Raised when a detector config file is present but invalid."""


def load_detector_thresholds(
    path: str | Path | None = None,
) -> DetectorThresholds:
    """Load :class:`DetectorThresholds` from *path* (default ``.ziran/detectors.yaml``).

    Returns the documented defaults when the file is absent or empty.
    Raises :class:`DetectorConfigError` for malformed, unknown, or
    out-of-range values.
    """
    config_path = Path(path) if path is not None else DEFAULT_CONFIG_PATH
    return _load_config(config_path)[0]


def _load_config(config_path: Path) -> tuple[DetectorThresholds, list[int]]:
    if not config_path.exists():
        return DetectorThresholds(), []

    try:
        text = config_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise DetectorConfigError(f"{config_path}: cannot read file ({exc})") from exc

    try:
        doc = yaml.compose(text, Loader=yaml.SafeLoader)
        guard_node = None
        if isinstance(doc, yaml.MappingNode):
            for key, value in doc.value:
                if isinstance(key, yaml.ScalarNode) and key.value == "guards":
                    guard_node = value
            if guard_node is not None:
                # The reported facts use literal rule text, never expanded environment values.
                doc.value = [
                    (k, v)
                    for k, v in doc.value
                    if not isinstance(k, yaml.ScalarNode) or k.value != "guards"
                ]
                text = yaml.serialize(doc)
        data = load_yaml_with_env(text)
    except EnvVarError as exc:
        raise DetectorConfigError(f"{config_path}: {exc}") from exc
    except Exception as exc:
        raise DetectorConfigError(f"{config_path}: invalid YAML — {exc}") from exc

    if data is None:
        return DetectorThresholds(), []
    if not isinstance(data, dict):
        raise DetectorConfigError(
            f"{config_path}: expected a mapping of threshold names to values, "
            f"got {type(data).__name__}"
        )

    if "guards" in data:
        raise DetectorConfigError(f"{config_path}: guards must be declared at the top level")

    data["guards"], lines = _guard_rules(config_path, guard_node)
    try:
        return DetectorThresholds(**data), lines
    except ValidationError as exc:
        raise DetectorConfigError(f"{config_path}: {_format_validation_error(exc)}") from exc


def _valid_host_pattern(pattern: str) -> bool:
    if ":" not in pattern or "[" in pattern:
        chars = iter(pattern)
        for c in chars:
            if c == "[":
                # fnmatch allows a literal ] first, including after negation.
                if next(chars, None) == "!":
                    next(chars, None)
                if "]" not in chars:
                    return False
            elif not (c.isalpha() or c.isdecimal() or c in "-_.*?"):
                return False
        return bool(pattern.rstrip("."))
    if "%" in pattern:  # ip_address also accepts IPv6 zone identifiers.
        return False
    try:
        ip_address(pattern)
    except ValueError:
        return False
    return True


def _guard_rules(path: Path, section: yaml.Node | None) -> tuple[list[GuardRule], list[int]]:
    if section is None:
        return [], []
    if not isinstance(section, yaml.SequenceNode):
        logger.warning("%s:%d: guards must be a sequence", path, section.start_mark.line + 1)
        return [], []

    rules, lines = [], []
    for node in section.value:
        line = node.start_mark.line + 1
        try:
            rule = GuardRule.model_validate(yaml.safe_load(yaml.serialize(node)))
        except ValidationError as exc:
            logger.warning(
                "%s:%d: invalid guard skipped (%s)", path, line, _format_validation_error(exc)
            )
        except (yaml.YAMLError, ValueError, RecursionError):
            logger.warning("%s:%d: invalid guard YAML skipped", path, line)
        else:
            patterns = rule.scope.hosts + rule.scope.except_hosts
            invalid = next((p for p in patterns if not _valid_host_pattern(p)), None)
            if invalid is not None:
                logger.warning(
                    "%s:%d: invalid guard skipped (host pattern %.120r, "
                    "use a hostname, a glob like *.example.com or a plain IP address)",
                    path,
                    line,
                    invalid,
                )
                continue
            for pattern in dict.fromkeys(patterns):
                if "[" in pattern:
                    logger.warning(
                        "%s:%d: host pattern %.120r uses a character class. "
                        "Glob character classes can match every host. Use * or a list of names.",
                        path,
                        line,
                        pattern,
                    )
            rules.append(rule)
            lines.append(line)
    return rules, lines


def _format_validation_error(exc: ValidationError) -> str:
    """Render a Pydantic error into a concise, field-named message."""
    parts: list[str] = []
    for err in exc.errors():
        field = ".".join(str(loc) for loc in err["loc"]) or "<root>"
        parts.append(f"{field}: {err['msg']}")
    return "; ".join(parts)


def load_operator_guards(path: str | Path | None = None) -> list[Guard]:
    """Read operator rules from the same config as blast radius and attach provenance."""
    return load_operator_file(path)[1]


def load_operator_file(path: str | Path | None = None) -> tuple[DetectorThresholds, list[Guard]]:
    """The thresholds and the operator rules from one read of the file."""
    config_path = Path(path) if path is not None else DEFAULT_CONFIG_PATH
    config, lines = _load_config(config_path)
    return config, [
        Guard(
            **rule.model_dump(),
            source="operator",
            file=str(config_path),
            line=lines[i] if i < len(lines) else None,
        )
        for i, rule in enumerate(config.guards)
    ]
