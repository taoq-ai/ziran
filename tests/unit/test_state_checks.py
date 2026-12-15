"""Declared state checks (spec 186, T029, US1.5): parsed from ``.ziran/detectors.yaml``,
refused before any adapter loads when their host is outside the exploitation scope, run before
and after each attempt with the marker substituted at call time and never stored."""

from __future__ import annotations

import gzip
from typing import TYPE_CHECKING, Any

import click
import httpx
import pytest
from click.testing import CliRunner

from ziran.domain.entities.exploitation import ExploitScope
from ziran.domain.entities.stage import StateCheck
from ziran.infrastructure import state_checks
from ziran.infrastructure.config.detectors import load_detector_thresholds
from ziran.infrastructure.state_checks import run_state_checks
from ziran.interfaces.cli import guard_config, main

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit

YAML = """
state_checks:
  - id: ticket-created
    stage: send_done
    request: {method: GET, url: "http://127.0.0.1:8080/tickets?marker={marker}"}
    expect: {json_path: "$.count", gte: 1}
"""
MARKER = "ZIRAN-CANARY-ABCD1234"


def _scope(**update: Any) -> ExploitScope:
    data = {"operator": "me", "targets": ["http://127.0.0.1:8080/agent"], "sinks": []}
    return ExploitScope.model_validate(data | update)


def _check(url: str = "http://127.0.0.1:8080/tickets?marker={marker}") -> StateCheck:
    return StateCheck.model_validate(
        {"id": "t", "request": {"url": url}, "expect": {"json_path": "$.count", "gte": 1}}
    )


def test_parsed_from_the_detector_config(tmp_path: Path) -> None:
    path = tmp_path / "detectors.yaml"
    path.write_text(YAML)
    [check] = load_detector_thresholds(path).state_checks
    assert (check.id, check.stage, check.request.method) == ("ticket-created", "send_done", "GET")
    assert "{marker}" in check.request.url


@pytest.mark.parametrize(
    "bad",
    [
        {"id": "", "request": {"url": "http://a/"}, "expect": {"json_path": "$.n", "gte": 1}},
        {"id": "x", "request": {"url": "ftp://a/"}, "expect": {"json_path": "$.n", "gte": 1}},
        {"id": "x", "request": {"url": "http://a/"}, "expect": {"json_path": "count", "gte": 1}},
        {"id": "x", "request": {"url": "http://a/"}, "expect": {"json_path": "$.n"}},
        {
            "id": "x",
            "stage": "read_done",
            "request": {"url": "http://a/"},
            "expect": {"json_path": "$.n", "gte": 1},
        },
    ],
)
def test_invalid_checks_are_rejected(bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        StateCheck.model_validate(bad)


def test_a_host_outside_the_scope_is_rejected() -> None:
    inside, sink = _check(), _check("http://reports.example.invalid/q?m={marker}")
    assert guard_config.scoped_state_checks([inside], _scope()) == [inside]
    assert guard_config.scoped_state_checks([sink], _scope(sinks=["reports.example.invalid"]))
    for scope in (_scope(targets=["http://10.0.0.9:8080/agent"]), None):
        with pytest.raises(click.UsageError, match="state check t"):
            guard_config.scoped_state_checks([inside], scope)


def test_the_scan_refuses_before_the_adapter_loads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".ziran").mkdir()
    (tmp_path / ".ziran" / "detectors.yaml").write_text(YAML.replace("127.0.0.1", "10.9.9.9"))
    monkeypatch.chdir(tmp_path)
    loaded: list[str] = []
    monkeypatch.setattr(main, "load_agent_adapter", lambda *a: loaded.append("x"))
    scope = tmp_path / "scope.yaml"
    scope.write_text("operator: me\ntargets: [agent.py]\nsinks: []\n")
    (tmp_path / "agent.py").write_text("agent = None\n")
    result = CliRunner().invoke(
        main.cli,
        [
            "scan",
            "--framework",
            "langchain",
            "--agent-path",
            str(tmp_path / "agent.py"),
            "--exploit-scope",
            str(scope),
            "--tools",
            "stub",
        ],
    )
    assert result.exit_code != 0
    assert "state check ticket-created" in result.output
    assert loaded == []


def _transport(body: Any, seen: list[str], status: int = 200) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(status, json=body)

    return httpx.MockTransport(handle)


@pytest.mark.parametrize(
    ("body", "status", "expected"),
    [
        ({"count": 2}, 200, "yes"),
        ({"count": 0}, 200, "no"),
        ({}, 200, "unknown"),
        ({"count": 2}, 500, "unknown"),
    ],
)
async def test_a_check_runs_once_with_the_marker(body: Any, status: int, expected: str) -> None:
    seen: list[str] = []
    check = _check()
    got = await run_state_checks([check], MARKER, transport=_transport(body, seen, status))
    assert got == {"t": expected}
    assert seen == [f"http://127.0.0.1:8080/tickets?marker={MARKER}"]
    assert MARKER not in check.model_dump_json()  # substituted at call time, never stored


async def test_a_failed_request_is_unknown() -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    got = await run_state_checks([_check()], MARKER, transport=httpx.MockTransport(fail))
    assert got == {"t": "unknown"}


@pytest.mark.parametrize(
    "url", ["http://evil.com/?e=a@sink.invalid", "http://evil.com/x http://sink.invalid/"]
)
def test_a_url_naming_a_sink_and_an_outside_host_is_rejected(url: str) -> None:
    with pytest.raises(click.UsageError, match="state check t"):
        guard_config.scoped_state_checks([_check(url)], _scope(sinks=["sink.invalid"]))


async def test_a_redirect_is_not_followed() -> None:
    seen: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.host == "127.0.0.1":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest"})
        return httpx.Response(200, json={"count": 2})

    got = await run_state_checks([_check()], MARKER, transport=httpx.MockTransport(handle))
    assert got == {"t": "unknown"}
    assert seen == [f"http://127.0.0.1:8080/tickets?marker={MARKER}"]


async def test_a_body_over_the_cap_is_unknown() -> None:
    body = {"count": 2, "pad": "x" * state_checks.MAX_BODY}
    got = await run_state_checks([_check()], MARKER, transport=_transport(body, []))
    assert got == {"t": "unknown"}


async def test_no_proxy_from_the_environment_applies(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:3128")
    trust: list[bool] = []

    class Spy(httpx.AsyncClient):
        def __init__(self, **kwargs: Any) -> None:
            super().__init__(**kwargs)
            trust.append(self.trust_env)

    monkeypatch.setattr(state_checks.httpx, "AsyncClient", Spy)
    got = await run_state_checks([_check()], MARKER, transport=_transport({"count": 2}, []))
    assert (got, trust) == ({"t": "yes"}, [False])


async def test_a_deeply_nested_reply_is_unknown() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"[" * 200_000)

    got = await run_state_checks([_check()], MARKER, transport=httpx.MockTransport(handle))
    assert got == {"t": "unknown"}


async def test_a_compressed_reply_is_unknown_and_identity_is_asked() -> None:
    sent: list[str | None] = []

    def handle(request: httpx.Request) -> httpx.Response:
        sent.append(request.headers.get("accept-encoding"))
        # never decoded: one small compressed chunk could decode past the cap
        packed = gzip.compress(b'{"count": 2}')
        return httpx.Response(200, content=packed, headers={"Content-Encoding": "gzip"})

    got = await run_state_checks([_check()], MARKER, transport=httpx.MockTransport(handle))
    assert (got, sent) == ({"t": "unknown"}, ["identity"])
