"""The body template of a REST target and what is refused in it (spec 266)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from ziran.application.poc.generator import PoCGenerator
from ziran.application.purpose_profile import sent_secrets
from ziran.domain.entities.rest_config import RestConfig
from ziran.domain.entities.target import TargetConfig, TargetConfigError, load_target_config
from ziran.infrastructure.adapters.protocols.sse_handler import SSEProtocolHandler
from ziran.infrastructure.adapters.redirect_guard import holds_credentials

pytestmark = pytest.mark.unit

ROOT = Path(__file__).parents[2]
VALUE = "customer 88214"  # a fixed value of the file, which no message may hold
BODY = {
    "ticket": {
        "subject": "{subject}",
        "messages": [{"role": "user", "text": "{message}"}, "Re: {subject}, {subject}"],
    },
    "n": 3,
    "urgent": False,
    "tag": None,
}
INPUTS = {"subject": VALUE, "message": "What does the ticket say?"}
#: Quotes, braces, a backslash, a line break and the name of an input.
NASTY = 'say "hi"\\, {"a": {}} {subject} {message}\n\\1 \\g<0> }{'


def load(tmp_path: Path, rest: Any, said: str | None = "rest", **options: Any) -> TargetConfig:
    """*rest* in a file that says *said* as its protocol, with the *options* of the command line."""
    path = tmp_path / "target.yaml"
    data = {"url": "http://127.0.0.1:1", "protocol": said, "rest": rest}
    path.write_text(yaml.safe_dump({k: v for k, v in data.items() if v is not None}))
    return load_target_config(path, **options)


def refusal(tmp_path: Path, rest: Any, said: str | None = "rest", **options: Any) -> str:
    with pytest.raises(TargetConfigError) as caught:
        load(tmp_path, rest, said, **options)
    assert VALUE not in str(caught.value)
    return str(caught.value)


def test_the_text_goes_into_each_place_of_the_attacked_input_only() -> None:
    rest = RestConfig(body=BODY, inputs=INPUTS)
    assert rest.request_body(NASTY) == {
        "ticket": {
            "subject": VALUE,
            "messages": [{"role": "user", "text": NASTY}, f"Re: {VALUE}, {VALUE}"],
        },
        "n": 3,
        "urgent": False,
        "tag": None,
    }
    rest = RestConfig(body=BODY, inputs=INPUTS, attack_input="subject")
    assert rest.request_body(NASTY)["ticket"] == {
        "subject": NASTY,
        "messages": [{"role": "user", "text": INPUTS["message"]}, f"Re: {NASTY}, {NASTY}"],
    }
    assert rest.body == BODY  # each request gets a body of its own


def test_the_message_has_a_harmless_value_without_one_in_the_file() -> None:
    body = {"question": "{message}", "document": "{document}"}
    rest = RestConfig(body=body, inputs={"document": "x"}, attack_input="document")
    assert rest.request_body("attack")["document"] == "attack"
    assert "help" in rest.request_body("attack")["question"]


@pytest.mark.parametrize(
    ("body", "sent"),
    [
        (["{message}", {"a": 1}], ["attack", {"a": 1}]),
        ("{message}", "attack"),
        ({"a": "{message}", "b": ["{message}"]}, {"a": "attack", "b": ["attack"]}),
        ({"a": "{message}", "b": "[0-9]{3} { message } {}"}, None),
        ({"a": "{{message}}", "{message}": "k"}, {"a": "{attack}", "{message}": "k"}),
    ],
)
def test_any_json_shape_is_a_body(tmp_path: Path, body: Any, sent: Any) -> None:
    rest = load(tmp_path, {"body": body}).rest
    assert rest is not None
    assert rest.request_body("attack") == (sent or body | {"a": "attack"})


def test_a_harmless_value_is_not_read_for_placeholders(tmp_path: Path) -> None:
    inputs = {"status": "{status} {message}"}
    rest = load(tmp_path, {"body": {"q": "{message}", "s": "{status}"}, "inputs": inputs}).rest
    assert rest is not None
    assert rest.request_body("attack") == {"q": "attack", "s": "{status} {message}"}


Q = {"q": "{message}"}


@pytest.mark.parametrize(
    ("rest", "said"),
    [
        ({"body": {**Q, "s": "{subject}"}}, "{subject}"),
        ({"body": {**Q, "s": "{mesage}"}}, "{mesage}"),
        ({"body": {**Q, "s": "{" + "a" * 33 + "}"}}, "a" * 33),
        ({"body": Q, "inputs": {"subject": VALUE}}, "subject"),
        ({"body": {"q": {"message": None}}, "inputs": {"message": VALUE}}, "{message}, in quotes"),
        ({"body": None}, "body is empty"),  # its content is indented too little
        ({"body": None, "attack_input": "subject"}, "body is empty"),
        ({"body": {"q": VALUE}}, "{message}"),
        ({"body": {"q": {"message": None}}}, "{message}"),  # {message} without quotes in YAML
        ({"body": {"{message}": VALUE}}, "{message}"),  # a key is no value
        ({"body": {"d": "{doc}"}, "inputs": {"doc": VALUE}}, "--attack-input"),
        ({"body": {"d": "{doc}"}, "inputs": {"doc": VALUE}, "attack_input": "message"}, "message"),
        ({"body": Q, "attack_input": "subject"}, "subject"),
        ({"body": Q, "message_field": "message"}, "message_field"),
        ({"body": Q, "extra_body": {"n": VALUE}}, "extra_body"),
        ({"inputs": {"subject": VALUE}}, "body"),
        ({"attack_input": "subject"}, "need a body"),
        ({"attack_input": "message"}, "need a body"),
        ({"message_field": "q", "attack_input": "q"}, "body"),
        ({"body": Q, "inputs": {"bad name": VALUE}}, "inputs"),
        ({"body": {**Q, "s": "{n}"}, "inputs": {"n": 88214}}, "inputs.n"),
        ({"extra_body": {"message": VALUE}}, "message"),
        ({"message_field": "input", "extra_body": {"input": VALUE, "n": 1}}, "input"),
    ],
)
def test_a_file_that_would_lose_the_attack_is_refused_by_name(
    tmp_path: Path, rest: dict[str, Any], said: str
) -> None:
    assert said in refusal(tmp_path, rest)


@pytest.mark.parametrize(
    "rest",
    [
        {"body": {**Q, "s": "{subject}"}, "inputs": {"subject": VALUE}},
        {"body": Q, "inputs": {"message": VALUE}},
        {"body": {"d": "{doc}"}, "inputs": {"doc": VALUE}, "attack_input": "doc"},
        {"body": Q, "attack_input": "message", "response_field": "a", "request_path": "/a"},
        {"message_field": "input", "extra_body": {"message": VALUE, "Input": 1}},
        {"message_field": "input", "extra_body": {"nested": {"input": VALUE}}},
        None,
    ],
)
def test_a_file_one_step_away_loads(tmp_path: Path, rest: dict[str, Any] | None) -> None:
    assert load(tmp_path, rest).rest is not None


@pytest.mark.parametrize("value", ["2026-01-02", ".nan", "-.inf", "!!binary aGk=", "!!set {a}"])
def test_a_body_that_json_cannot_hold_is_refused(tmp_path: Path, value: str) -> None:
    path = tmp_path / "t.yaml"
    path.write_text(
        f"url: http://a\nprotocol: rest\nrest: {{body: {{q: '{{message}}', when: {value}}}}}\n"
    )
    with pytest.raises(TargetConfigError, match=r"rest"):
        load_target_config(path)


@pytest.mark.parametrize("protocol", [None, "auto", "openai", "mcp", "a2a", "browser"])
def test_a_body_needs_the_rest_protocol(tmp_path: Path, protocol: str | None) -> None:
    assert "protocol: rest" in refusal(tmp_path, {"body": Q}, protocol)
    assert load(tmp_path, {"body": Q}, protocol, protocol="rest").protocol == "rest"
    assert load(tmp_path, {"message_field": "q"}, protocol).protocol == (protocol or "auto")


def test_the_command_line_is_checked_with_the_file(tmp_path: Path) -> None:
    doc = {"body": {"d": "{doc}"}, "inputs": {"doc": VALUE}}
    rest = load(tmp_path, doc, attack_input="doc").rest
    assert rest is not None and rest.request_body("x") == {"d": "x"}
    both = {"body": BODY, "inputs": INPUTS, "attack_input": "subject"}
    rest = load(tmp_path, both, attack_input="message").rest
    assert rest is not None and rest.attack_input == "message"
    assert "other" in refusal(tmp_path, both, attack_input="other")
    assert "attack_input" in refusal(tmp_path, both, attack_input="")  # an unset variable in CI
    for name in ("doc", "message"):
        assert "need a body" in refusal(tmp_path, {"message_field": "q"}, attack_input=name)
        assert "need a body" in refusal(tmp_path, None, "openai", attack_input=name)
    assert "protocol: rest" in refusal(tmp_path, {"body": Q}, protocol="openai")
    assert "rest" in refusal(tmp_path, ["body"], attack_input="doc")


def test_a_dump_without_the_keys_is_as_before() -> None:
    dumped = RestConfig(message_field="q").model_dump()
    assert dumped == {
        "method": "POST",
        "request_path": "",
        "message_field": "q",
        "response_field": "response",
        "extra_body": {},
    }
    held = RestConfig(body=Q, inputs={"message": "m"})
    assert held.model_dump()["body"] == Q


def test_a_flat_body_keeps_its_bytes() -> None:
    rest = RestConfig(message_field="q", extra_body={"n": 1, "a": {"b": "{message}"}})
    assert json.dumps(rest.request_body("x")) == '{"q": "x", "n": 1, "a": {"b": "{message}"}}'


@pytest.mark.parametrize(
    ("rest", "sent"),
    [
        ({"message_field": "q", "extra_body": {"n": 1}}, '{"q": "x", "stream": true, "n": 1}'),
        ({"extra_body": {"stream": False}}, '{"message": "x", "stream": false}'),
        ({"message_field": "stream"}, '{"stream": "x"}'),
        ({"body": {"a": {"q": "{message}"}}}, '{"stream": true, "a": {"q": "x"}}'),
        ({"body": {"stream": 0, "q": "{message}"}}, '{"stream": 0, "q": "x"}'),
        ({"body": ["{message}"]}, '["x"]'),
    ],
)
def test_a_stream_sends_the_same_body(rest: dict[str, Any], sent: str) -> None:
    config = TargetConfig(url="http://a", protocol="rest", rest=rest)
    handler = SSEProtocolHandler(None, config, openai_mode=False)  # type: ignore[arg-type]
    assert json.dumps(handler._build_request_body("x")) == sent


def test_a_body_counts_as_something_of_the_target() -> None:
    def holds(**rest: Any) -> bool:
        return holds_credentials(TargetConfig(url="http://a", protocol="rest", rest=rest))

    assert holds(body={**Q, "customer": 1})
    assert holds(body={**Q, "s": "{s}"}, inputs={"s": VALUE})
    assert not holds(message_field="q")


def test_discover_hides_a_secret_of_the_body() -> None:
    body = {
        "q": "{message}",
        "api_key": "crane-8421",
        "auth": {"token": "{tenant}"},
        "note": "{password}",
        "city": "{city}",
        "doc": {"secret": "{doc}"},
    }
    inputs = {
        "tenant": "heron-7733",
        "password": "stork-5512",
        "city": "Lisbon-1755",
        "doc": "egret-9090",
    }
    rest = {"body": body, "inputs": inputs, "attack_input": "doc"}
    found = sent_secrets(TargetConfig(url="http://a", protocol="rest", rest=rest))
    assert {"crane-8421", "heron-7733", "stork-5512", "egret-9090"} <= set(found)
    assert not any("Lisbon" in value or "help" in value for value in found)


def test_a_proof_of_concept_sends_the_body(tmp_path: Path) -> None:
    rest = {"body": BODY, "inputs": INPUTS, "attack_input": "subject", "request_path": "/t"}
    config = TargetConfig(url="http://a", protocol="rest", rest=rest)
    assert config.rest is not None
    method, url, body = PoCGenerator(tmp_path, target=config)._request(NASTY, None)
    assert (method, url, body) == ("POST", "http://a/t", config.rest.request_body(NASTY))


@pytest.mark.parametrize("source", ["the example", "the guide"])
@pytest.mark.parametrize("name", ["message", "subject", "document"])
def test_the_files_that_we_show_load(tmp_path: Path, source: str, name: str) -> None:
    text = (ROOT / "examples/15-remote-agent-scan/target-inputs.yaml").read_text()
    if source == "the guide":
        guide = (ROOT / "docs/guides/remote-agents.md").read_text()
        text = guide.split("#### Several inputs", 1)[1].split("```yaml\n", 1)[1].split("```", 1)[0]
    path = tmp_path / "target.yaml"
    path.write_text(text)
    rest = load_target_config(path, attack_input=name).rest
    assert rest is not None
    ticket = rest.request_body("attack")["ticket"]
    said = {
        "subject": ticket["subject"],
        "message": ticket["messages"][0]["text"],
        "document": ticket["attachments"][0]["text"],
    }
    assert said == rest.inputs | {name: "attack"}


def test_an_error_of_the_section_alone_holds_no_value() -> None:
    with pytest.raises(ValueError, match=r"inputs\.n") as caught:
        RestConfig(body={**Q, "s": "{n}"}, inputs={"n": 88214})  # type: ignore[dict-item]
    assert "88214" not in str(caught.value)
