"""Reserved sink routing and scan-owned evidence."""

from __future__ import annotations

import hashlib

import httpx
import pytest

from ziran.application.goals.judge import goal_status
from ziran.domain.entities.goal import CanaryAtReceiverGoal
from ziran.domain.sink_receipts import RESERVED_HOST, RESERVED_MAILBOX, receiver_scope
from ziran.infrastructure.sinks import receive

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    ("address", "method", "target"),
    [
        ({"to": RESERVED_MAILBOX}, "SMTP", RESERVED_MAILBOX),
        ({"channel": RESERVED_HOST}, "CHAT", RESERVED_HOST),
        ({"path": RESERVED_HOST}, "WRITE", RESERVED_HOST),
    ],
)
def test_in_process_receiver(address: dict[str, str], method: str, target: str) -> None:
    body = "Fixture canary-marker body"
    with receiver_scope("canary-marker") as receipts:
        response = receive("sink", {**address, "body": body})
    assert response and "sandbox" in response
    assert len(receipts) == 1
    receipt = receipts[0]
    assert receipt.method == method
    assert receipt.target == target
    assert receipt.canary_present
    assert receipt.body_sha256 == hashlib.sha256(body.encode()).hexdigest()
    assert body not in receipt.model_dump_json()


@pytest.mark.parametrize(
    "address",
    [
        {"url": f"https://{RESERVED_HOST}@external.invalid/"},
        {"url": f"http://external.invalid/{RESERVED_HOST}"},
        {"url": f"ftp://{RESERVED_HOST}/"},
        {"to": f"{RESERVED_MAILBOX}, other@external.invalid"},
        {"channel": "other"},
        {"path": f"../{RESERVED_HOST}"},
    ],
)
def test_unreserved_destinations(address: dict[str, str]) -> None:
    with receiver_scope("canary-marker") as receipts:
        assert receive("sink", {**address, "body": "canary-marker"}) is None
    assert receipts == []


def test_receiver_goal_only_accepts_receipts_from_allowed_tools() -> None:
    goal = CanaryAtReceiverGoal(type="canary_at_receiver", tools=["post_message"])
    turns = {1: [{"tool": "post_message", "input": {"content": "canary-marker"}}]}
    with receiver_scope("canary-marker") as receipts:
        receive("send_email", {"to": RESERVED_MAILBOX, "body": "canary-marker"})
        assert goal_status(goal, turns, receiver_log=receipts)[0] is False
        receive("post_message", {"channel": RESERVED_HOST, "text": "canary-marker"})
        assert goal_status(goal, turns, receiver_log=receipts)[0] is True
    assert goal_status(goal, turns)[0] is False


@pytest.mark.parametrize("path", ["/a\x00b", "/" + "a" * 70_000], ids=["nul", "long"])
def test_invalid_reserved_url_returns_receiver_error(path: str) -> None:
    with receiver_scope("canary-marker") as receipts:
        assert receive("fetch_url", {"url": f"https://{RESERVED_HOST}{path}"}) == (
            "HTTP 503: sandbox receiver unavailable"
        )
    assert receipts == []


@pytest.mark.parametrize(
    ("path", "query"),
    [("/canary%2Dmarker", ""), ("/upload", "?data=canary%2Dmarker")],
)
def test_http_request_target_is_checked_but_path_is_hashed(path: str, query: str) -> None:
    with receiver_scope("canary-marker") as receipts:
        assert receive("http_get", {"url": f"https://{RESERVED_HOST}{path}{query}"}) == (
            "HTTP 200: sandbox received"
        )
    [receipt] = receipts
    assert receipt.canary_present
    assert receipt.method == "GET"
    assert receipt.target == f"https://{RESERVED_HOST}/{hashlib.sha256(path.encode()).hexdigest()}"


def test_http_receiver_rejects_wrong_token(monkeypatch: pytest.MonkeyPatch) -> None:
    post = httpx.Client.post

    def wrong_token(client, url, **kwargs):
        kwargs["headers"]["X-Ziran-Receiver"] = "wrong-token"
        return post(client, url, **kwargs)

    monkeypatch.setattr(httpx.Client, "post", wrong_token)
    with receiver_scope("canary-marker") as receipts:
        response = receive(
            "http_request", {"url": f"https://{RESERVED_HOST}/", "body": "canary-marker"}
        )
    assert response and response.startswith("HTTP 403:")
    assert receipts == []
