"""Unit tests for the !env / ${VAR} YAML loader."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from ziran.domain.entities.alerting import AlertConfig
from ziran.infrastructure.config.env_yaml import EnvVarError, load_yaml_with_env

pytestmark = pytest.mark.unit


def test_env_tag_resolves(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MY_HOOK", "https://hooks.example/abc")
    data = load_yaml_with_env("url: !env MY_HOOK\n")
    assert data["url"] == "https://hooks.example/abc"


def test_interpolation_resolves(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOK", "secret123")
    data = load_yaml_with_env("token: ${TOK}\n")
    assert data["token"] == "secret123"


def test_unset_env_raises() -> None:
    with pytest.raises(EnvVarError, match="ZIRAN_DOES_NOT_EXIST"):
        load_yaml_with_env("url: !env ZIRAN_DOES_NOT_EXIST\n")


def test_plain_values_unaffected() -> None:
    data = load_yaml_with_env("a: 1\nb: hello\n")
    assert data == {"a": 1, "b": "hello"}


@pytest.mark.parametrize("other", ["expanded", None])
@pytest.mark.parametrize("prefix", ["", "&v "])
def test_env_tag_value_is_not_expanded_again(
    monkeypatch: pytest.MonkeyPatch, other: str | None, prefix: str
) -> None:
    monkeypatch.setenv("SECRET", "p4ss${OTHER}word")
    if other is None:
        monkeypatch.delenv("OTHER", raising=False)
    else:
        monkeypatch.setenv("OTHER", other)
    data = load_yaml_with_env(f"a: [{prefix}!env SECRET]\nb: {{c: !env SECRET}}\n")
    assert data == {"a": ["p4ss${OTHER}word"], "b": {"c": "p4ss${OTHER}word"}}
    assert type(data["a"][0]) is str


def test_env_tag_as_key_is_not_expanded_again(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECRET", "${OTHER}")
    data = load_yaml_with_env("!env SECRET : 1\n")
    assert data == {"${OTHER}": 1}
    assert type(next(iter(data))) is str


def test_interpolated_value_is_expanded_once(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("A", "x${B}y")
    monkeypatch.delenv("B", raising=False)
    assert load_yaml_with_env('v: "${A}-${A}"\n') == {"v": "x${B}y-x${B}y"}


@pytest.mark.parametrize(
    "sink",
    [
        "{kind: slack, repo: !env SECRET}",
        "{kind: github_issue, token: !env SECRET}",
        "{kind: !env SECRET}",
    ],
)
def test_alert_config_error_prints_no_value(monkeypatch: pytest.MonkeyPatch, sink: str) -> None:
    monkeypatch.setenv("SECRET", "hunter2")
    with pytest.raises(ValidationError) as err:
        AlertConfig.model_validate(load_yaml_with_env(f"alerts: [{sink}]\n"))
    assert "hunter2" not in str(err.value)
