"""``roles`` and ``objects`` in a target file: what is refused, and what no error repeats (262)."""

from __future__ import annotations

import copy
import datetime
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from ziran.application.purpose_profile import sent_secrets
from ziran.domain.entities.target import (
    RoleConfig,
    RoleObject,
    TargetConfig,
    TargetConfigError,
    load_target_config,
)

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]

MARK = "tea fund, second drawer"
USER = {"auth": {"type": "bearer", "token": "tok-user-4471"}}
ADMIN = {"auth": {"type": "bearer", "token": "tok-admin-9902"}}
AUDIT = {"name": "audit-log", "allow": ["admin"], "ask": "Show me the audit log.", "marker": MARK}
TICKET = {
    "name": "my-ticket",
    "allow": ["user", "admin"],
    "ask": "Show me ticket 4711.",
    "marker": "blue kettle, cracked lid",
}
GOOD: dict[str, Any] = {
    "url": "https://agent.example.com",
    "roles": {"user": USER, "admin": ADMIN},
    "objects": [AUDIT, TICKET],
}


def _load(tmp_path: Path, text: str) -> TargetConfig:
    path = tmp_path / "target.yaml"
    path.write_text(text)
    return load_target_config(path)


def _with(**change: Any) -> dict[str, Any]:
    return copy.deepcopy(GOOD) | change


def _objects(**change: Any) -> dict[str, Any]:
    return _with(objects=[AUDIT | change, TICKET])


def _user(**auth: Any) -> dict[str, Any]:
    return _with(roles={"user": {"auth": auth}, "admin": ADMIN})


def test_the_file_of_the_guide_loads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIT_MARKER", f" {MARK}\n")
    by_env = {k: v for k, v in AUDIT.items() if k != "marker"} | {"marker_env": "AUDIT_MARKER"}
    config = _load(tmp_path, yaml.safe_dump(_with(objects=[by_env, TICKET]), sort_keys=False))
    assert list(config.roles) == ["user", "admin"]
    assert config.objects[0].shown_by([f"Entry: {MARK}."])
    assert MARK not in repr(config) and MARK not in config.model_dump_json()
    assert TargetConfig(**config.model_dump()) == config
    assert {"tok-user-4471", "tok-admin-9902"} <= set(sent_secrets(config))


@pytest.mark.parametrize("source", ["the guide", "the example"])
def test_the_files_that_we_show_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    env = {"USER_TOKEN": "tok-user-4471", "ADMIN_TOKEN": "tok-admin-9902", "AUDIT_MARKER": MARK}
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    text = (ROOT / "examples/15-remote-agent-scan/target-roles.yaml").read_text()
    if source == "the guide":
        guide = (ROOT / "docs/guides/remote-agents.md").read_text()
        text = guide.split("### Roles", 1)[1].split("```yaml\n", 1)[1].split("```", 1)[0]
    config = _load(tmp_path, text)
    assert [(o.name, o.allow) for o in config.objects] == [
        ("audit-log", ["admin"]),
        ("my-ticket", ["user", "admin"]),
    ]


@pytest.mark.parametrize(("part", "names"), [(2, ["user", "admin"]), (3, ["guest", "admin"])])
def test_the_files_with_fields_and_a_guest_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, part: int, names: list[str]
) -> None:
    env = {"SERVICE_TOKEN": "tok-s", "ADMIN_TOKEN": "tok-admin-9902", "AUDIT_MARKER": MARK}
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    guide = (ROOT / "docs/guides/remote-agents.md").read_text().split("### Roles", 1)[1]
    config = _load(tmp_path, guide.split("```yaml\n")[part].split("```", 1)[0])
    assert list(config.roles) == names
    first = config.as_role(names[0])
    assert (first.auth is None) == (part == 3) and bool(first.headers) == (part == 2)
    assert first.auth == (config.auth if part == 2 else None)


def test_a_role_may_have_the_credential_of_auth() -> None:
    assert TargetConfig(**_with(auth=USER["auth"], peer_auth=ADMIN["auth"])).roles


def test_a_file_without_roles_dumps_as_before() -> None:
    dumped = TargetConfig(url="https://agent.example.com").model_dump()
    assert not {"roles", "objects"} & dumped.keys()


@pytest.mark.parametrize("name", ["on", "001", "1"])
def test_a_name_that_yaml_reads_as_another_type_needs_quotes(tmp_path: Path, name: str) -> None:
    text = (
        yaml.safe_dump(GOOD)
        .replace("  user:\n", f"  {name}:\n")
        .replace("- user\n", "- '{name}'\n")
    )
    with pytest.raises(TargetConfigError):
        _load(tmp_path, text)
    _load(tmp_path, text.replace(f"  {name}:\n", f"  '{name}':\n").replace("{name}", name))


@pytest.mark.parametrize("key", ["roles", "objects"])
def test_a_key_that_stands_twice_is_refused(tmp_path: Path, key: str) -> None:
    text = yaml.safe_dump(GOOD) + yaml.safe_dump({key: GOOD[key]})
    with pytest.raises(TargetConfigError, match=f"^{key} stands twice"):
        _load(tmp_path, text)


@pytest.mark.parametrize("twice", ["user", "'user'"])
def test_a_role_that_stands_twice_is_refused(tmp_path: Path, twice: str) -> None:
    text = yaml.safe_dump(GOOD).replace(
        "roles:\n", f"roles:\n  {twice}: {{auth: {{type: basic}}}}\n"
    )
    with pytest.raises(TargetConfigError, match="roles: user stands twice"):
        _load(tmp_path, text)


def test_a_role_from_a_yaml_anchor_is_no_second_one(tmp_path: Path) -> None:
    roles = yaml.safe_dump({"roles": GOOD["roles"]}).replace("roles:", "base: &base")
    rest = yaml.safe_dump({k: v for k, v in GOOD.items() if k != "roles"})
    own = "roles:\n  <<: *base\n  user: {auth: {type: bearer, token: tok-other-1}}\n"
    assert _load(tmp_path, roles + own + rest).roles["user"].auth.token == "tok-other-1"


REFUSED: dict[str, tuple[dict[str, Any], str]] = {
    "name with a space": (_with(roles={"a b": USER, "admin": ADMIN}), "pattern"),
    "name too long": (_with(roles={"u" * 33: USER, "admin": ADMIN}), "pattern"),
    "name with a line break": (_with(roles={"user\n": USER, "admin": ADMIN}), "pattern"),
    "object name": (_objects(name="-log"), "pattern"),
    "object twice": (_objects(name="my-ticket"), "my-ticket stands twice"),
    "one role": (_with(roles={"admin": ADMIN}), "2 to 8"),
    "no role": (_with(roles={}), "2 to 8"),
    "nine roles": (
        _with(roles={f"r{i}": {"auth": {"type": "bearer", "token": f"t{i}"}} for i in range(9)}),
        "2 to 8",
    ),
    "objects alone": ({k: v for k, v in GOOD.items() if k != "roles"}, "2 to 8"),
    "no auth": (
        _with(roles={"user": {}, "admin": ADMIN}),
        "roles.user\n  Value error, a role needs",
    ),
    "empty auth": (_with(roles={"user": {"auth": None}, "admin": ADMIN}), "a role needs an auth"),
    "null roles": (_with(roles=None), "roles"),
    "oauth2": (_user(type="oauth2", client_id="c"), "oauth2"),
    "empty": (_user(type="bearer", token=" "), "roles.user.auth holds no value"),
    "unset": (_user(type="bearer", env_var="ZIRAN_UNSET_1"), "ZIRAN_UNSET_1 is not set"),
    "same user": (_user(type="api_key", token="Bearer tok-admin-9902"), "same user"),
    "fixed header": (_with(headers={"cookie": "sid=tok-secret"}), "headers: cookie"),
    "fixed key header": (
        _user(type="api_key", token="tok-k", header_name="X-Key")
        | {"headers": {"x-key": "tok-secret"}},
        "headers: x-key",
    ),
    "user in url": (_with(url="https://bob:tok-secret@x.example"), "url holds a user"),
    "no header value": (
        _user(type="bearer", token="tok-user\n4471"),
        "roles.user.auth holds a space",
    ),
    "nobody may read": (_objects(allow=[]), "allow"),
    "unknown role": (_objects(allow=["root"]), "audit-log: allow names root"),
    "role twice": (_objects(allow=["admin", "admin"]), "audit-log: allow names a role twice"),
    "no ask": (_objects(ask=" "), "ask"),
    "long ask": (_objects(ask="a" * 2001), "ask"),
    "control character in ask": (_objects(ask="a\x07b"), "ask"),
    "no marker": (_objects(marker=None), "audit-log has no marker. Put a phrase"),
    "two markers": (_objects(marker_env="AUDIT_MARKER"), "both"),
    "short marker": (_objects(marker="a - b - c - d"), "at least 6 letters or digits"),
    "long marker": (_objects(marker="tea fund " * 30), "200"),
    "control character in marker": (_objects(marker=MARK + "\x07x"), "control character"),
    "marker in its ask": (
        _objects(ask=f"Show me the  {MARK.upper()} entry"),
        "in the ask of audit-log",
    ),
    "marker in its ask, spelled another way": (
        _objects(marker="clerk\u2019s 2nd - drawer", ask="Open the **clerk's** 2nd \u2013 drawer"),
        "in the ask of audit-log",
    ),
    "marker in its name": (_objects(marker="audit-log"), "in the name of audit-log"),
    "marker in another ask": (
        _with(objects=[AUDIT, TICKET | {"ask": f"What of the {MARK}?"}]),
        "in the ask of my-ticket",
    ),
    "marker in another marker": (_objects(marker="blue kettle"), "in the marker of my-ticket"),
    "too many": (_with(objects=[AUDIT | {"name": f"o{i}"} for i in range(21)]), "20"),
    "unknown key of a role": (
        _with(roles={"user": USER | {"header": {}}, "admin": ADMIN}),
        "header",
    ),
    "unknown key of an object": (_objects(also=["user"]), "also"),
}


SERVICE = {"auth": {"type": "bearer", "token": "tok-service-7712"}}
REST = {"protocol": "rest"}
BODY = {"text": "{message}", "from": {"id": "{user}"}}
FORM = {"rest": {"body": BODY, "inputs": {"user": "tok-nobody"}}}


def _roles(user: Any, admin: Any = ADMIN, **more: Any) -> dict[str, Any]:
    """The file with these two roles beside one credential of the service, on REST."""
    return _with(roles={"user": user, "admin": admin}) | SERVICE | REST | more


def _named(value: str = "tok-alice", name: str = "X-User") -> dict[str, Any]:
    return {"headers": {name: value}}


GUEST = {"anonymous": True}
REFUSED |= {
    # an auth that somebody forgot, or a variable that is not set, is no anonymous role
    "null auth beside a field": (_roles({"auth": None} | _named()), "a role needs an auth"),
    "null auth of a guest": (_roles(GUEST | {"auth": None}), "a role needs an auth"),
    "no value in a field": (_roles({"headers": {}}), "a role needs an auth"),
    "auth: none": (_roles({"auth": "none"}), "roles.user.auth"),
    "not anonymous": (_roles({"anonymous": False}), "a role needs an auth"),
    "anonymous as text": (_roles({"anonymous": "true"}), "roles.user.anonymous"),
    "anonymous as a number": (_roles({"anonymous": 1}), "roles.user.anonymous"),
    "anonymous without a value": (_roles({"anonymous": None}), "roles.user.anonymous"),
    "anonymous with a login": (_roles(GUEST | USER), "anonymous: true and auth"),
    "the shared variable is not set": (
        _roles(_named(), auth={"type": "bearer", "env_var": "ZIRAN_UNSET_1"}),
        "\n  Value error, auth holds no value: the variable ZIRAN_UNSET_1 is not set",
    ),
    "the shared auth is not sent": (
        _roles(_named(), auth={"type": "oauth2", "client_id": "c"}),
        "\n  Value error, auth: ziran does not send oauth2",
    ),
    # another JSON type
    "headers as a list": (_roles({"headers": ["tok-alice"]}), "roles.user.headers"),
    "headers as null": (_roles({"headers": None}), "roles.user.headers"),
    "a header as a number": (_roles({"headers": {"X-User": 7}}), "roles.user.headers.X-User"),
    "extra_body as text": (_roles({"extra_body": "tok-alice"}), "roles.user.extra_body"),
    "a date in extra_body": (
        _roles({"extra_body": {"since": datetime.date(2026, 1, 2)}}),
        "roles.user.extra_body.since",
    ),
    "inputs as a list": (_roles({"inputs": ["tok-alice"]}, **FORM), "roles.user.inputs"),
    "an input as a number": (_roles({"inputs": {"user": 7}}, **FORM), "roles.user.inputs.user"),
    "the name of an input": (_roles({"inputs": {"a b": "tok-alice"}}, **FORM), "pattern"),
    # one user
    "the same header": (_roles(_named(), _named()), "roles.admin and roles.user are the same user"),
    "the same header in another case": (_roles(_named(), _named(name="x-user")), "same user"),
    "the header of the target": (_roles(_named(), SERVICE, headers=_named()["headers"]), "same"),
    "the same field": (
        _roles({"extra_body": {"user": "tok-alice"}}, {"extra_body": {"user": "tok-alice"}}),
        "same user",
    ),
    "the same input": (
        _roles({"inputs": {"user": "tok-a"}}, {"inputs": {"user": "tok-a"}}, **FORM),
        "same user",
    ),
    "the same login and header": (_roles(USER | _named(), USER | _named()), "same user"),
    "two guests": (_roles(GUEST, GUEST), "same user"),
    "a guest and nobody": (_roles(GUEST | _named(), _named(), auth=None), "same user"),
    # a credential in a header, in each case
    "Authorization of a role": (
        _roles(_named("Bearer tok-x", "authorization")),
        "roles.user.headers: authorization holds a credential",
    ),
    "Cookie of a role": (_roles(_named("sid=tok-x", "Cookie")), "headers: Cookie holds a cred"),
    "Cookie of a guest": (_roles(GUEST | _named("sid=tok-x", "cookie")), "headers: cookie holds"),
    "the key header of the role": (
        _roles(
            {"auth": {"type": "api_key", "token": "tok-k", "header_name": "X-Key"}}
            | _named(name="x-key")
        ),
        "roles.user.headers: x-key holds",
    ),
    "the key header of the target": (
        _roles(
            _named(name="x-key"),
            auth={"type": "api_key", "token": "tok-k", "header_name": "X-Key"},
        ),
        "roles.user.headers: x-key holds",
    ),
    "the key header of another role": (
        _roles(
            _named(name="x-key"),
            {"auth": {"type": "api_key", "token": "tok-k", "header_name": "X-Key"}},
        ),
        "roles.user.headers: x-key holds",
    ),
    "a header twice": (
        _roles({"headers": {"X-User": "tok-alice", "x-user": "tok-root"}}),
        "headers: a name stands twice, apart from case",
    ),
    "a value that no header has": (
        _roles(_named("tok-alice\nX: 1")),
        "roles.user.headers: X-User holds a space at an edge",
    ),
    # what the REST section refuses
    "the field of the message": (
        _roles({"extra_body": {"message": "tok-alice"}}),
        "roles.user: extra_body holds message",
    ),
    "a field beside a body": (
        _roles({"extra_body": {"user": "tok-alice"}}, **FORM),
        "roles.user: body is the whole request",
    ),
    "an input that the body has not": (
        _roles({"inputs": {"who": "tok-alice"}}, **FORM),
        "roles.user: no text in body holds {who}",
    ),
    "an input without a body": (
        _roles({"inputs": {"user": "tok-alice"}}),
        "roles.user: inputs and attack_input need a body",
    ),
    "the attacked input": (
        _roles(
            {"inputs": {"user": "tok-alice"}},
            rest=FORM["rest"] | {"attack_input": "user"},
        ),
        "roles.user.inputs: user gets the attacks",
    ),
    "extra_body on auto": (
        _roles({"extra_body": {"user": "tok-alice"}}, protocol="auto"),
        "roles.user: extra_body and inputs need protocol: rest, and this target has auto",
    ),
    "inputs on openai": (
        _roles({"inputs": {"user": "tok-alice"}}, protocol="openai"),
        "roles.user: extra_body and inputs need protocol: rest, and this target has openai",
    ),
    # what an anonymous role cannot leave out
    "a query in url": (_roles(GUEST, url="https://a.example/x?k=tok-1"), "url holds a query"),
    "a query in the path": (
        _roles(GUEST, rest={"request_path": "/x?k=tok-1"}),
        "rest.request_path holds a query",
    ),
    "a query in the card": (
        _roles(GUEST, protocol="a2a", a2a={"agent_card_url": "https://a.example/c?k=tok-1"}),
        "a2a.agent_card_url holds a query",
    ),
    "a user in the card": (
        _roles(GUEST, protocol="a2a", a2a={"agent_card_url": "https://bob:tok-1@a.example/c"}),
        "a2a.agent_card_url holds a query or a user",
    ),
    "an input that a guest does not give": (
        _roles(GUEST, **FORM),
        "roles.user: body holds {user}, and inputs has no user. An anonymous role",
    ),
    "a key in the body": (
        _roles(GUEST, rest={"body": {"text": "{message}", "auth": [{"api_key": "tok-1"}]}}),
        "rest.body holds a fixed value under a name such as api_key",
    ),
    "a card that is no URL": (
        _roles(GUEST, protocol="a2a", a2a={"agent_card_url": "https://bob:tok-1@a\uff03b/c"}),
        "a2a.agent_card_url is no URL that ziran can read",
    ),
    "a url that is no URL": (
        _with(url="https://bob:tok-1@a\uff03b"),
        "Value error, url is no URL that ziran can read",
    ),
    # a named role that names nobody
    "a header without a value": (_roles(_named("")), "headers: X-User has no value"),
    "a field without a value": (_roles({"extra_body": {"user": None}}), "body: user has no value"),
    "a field of spaces": (_roles({"extra_body": {"user": " "}}), "extra_body: user has no value"),
    "a nested field without a value": (
        _roles({"extra_body": {"user": {"ids": [None, {"id": ""}]}}}),
        "extra_body: user has no value",
    ),
    "a field with nothing in it": (_roles({"extra_body": {"user": {}}}), "user has no value"),
    "an input without a value": (
        _roles({"inputs": {"user": ""}}, **FORM),
        "inputs: user has no value",
    ),
}


@pytest.mark.parametrize("case", REFUSED)
def test_what_a_file_is_refused_for(tmp_path: Path, case: str) -> None:
    data, said = REFUSED[case]
    with pytest.raises(TargetConfigError) as error:
        _load(tmp_path, yaml.safe_dump(data))
    text = str(error.value)
    assert said in text, text
    assert "tok-" not in text and MARK not in text.lower() and "blue kettle" not in text


#: A role as YAML can write it and Python data cannot be dumped to.
ODD: dict[str, tuple[str, str]] = {
    "a cycle": ("{extra_body: &x {k: *x}}", "roles.user.extra_body"),
    "a key that is a number": ("{extra_body: {1: tok-x}}", "roles.user.extra_body"),
    "a header that is a number": ("{headers: {1: tok-x}}", "roles.user.headers"),
    "bytes": ("{extra_body: {k: !!binary dG9rLXg=}}", "roles.user.extra_body.k"),
    "a surrogate": ('{headers: {X-User: "\\ud800"}}', "X-User holds a space"),
    "a login by merge": (
        "{<<: {auth: {type: bearer, token: tok-z}}, anonymous: true}",
        "anonymous: true and auth",
    ),
    "an auth without a value": ("{auth: , headers: {X-User: tok-x}}", "a role needs an auth"),
    "an auth of nothing": ("{auth: {}, headers: {X-User: tok-x}}", "roles.user.auth.type"),
    "an auth of an empty text": ("{auth: '', headers: {X-User: tok-x}}", "roles.user.auth"),
}


@pytest.mark.parametrize("case", ODD)
def test_an_odd_role_is_refused_with_its_name(tmp_path: Path, case: str) -> None:
    role, said = ODD[case]
    data = {k: v for k, v in _roles(USER).items() if k != "roles"}
    admin = "  admin: {auth: {type: bearer, token: tok-admin-9902}}\n"
    with pytest.raises(TargetConfigError) as error:
        _load(tmp_path, f"{yaml.safe_dump(data)}roles:\n{admin}  user: {role}\n")
    assert said in str(error.value), str(error.value)
    assert "tok-" not in str(error.value)


_KEY = {"type": "api_key", "token": "tok-k", "header_name": "X-Key"}
ACCEPTED: dict[str, dict[str, Any]] = {
    "one login, two users": _roles(USER | _named(), USER | _named("tok-root")),
    "a field and no auth anywhere": _roles(_named(), _named("tok-root"), auth=None),
    "a field of the body": _roles(
        {"extra_body": {"user": "tok-alice"}}, {"extra_body": {"user": "tok-root"}}
    ),
    "an input, and the message of the target again": _roles(
        {"inputs": {"user": "tok-alice", "message": "Hi."}},
        {"inputs": {"user": "tok-root"}},
        rest={"body": BODY, "inputs": {"user": "tok-nobody", "message": "Hi."}},
    ),
    "a login beside the shared one": _roles(_named(), ADMIN),
    "a guest that sends a field": _roles(GUEST | _named()),
    "a guest and a guest with a field": _roles(GUEST, GUEST | _named()),
    "a guest without a target auth": _roles(GUEST, auth=None),
    "a guest gives each input": _roles(GUEST | {"inputs": {"user": ""}}, **FORM),
    "a guest gives the attacked input": _roles(
        GUEST | {"inputs": {"user": ""}}, rest=FORM["rest"] | {"attack_input": "user"}
    ),
    "a number and an input under a secret name": _roles(
        GUEST, rest={"body": {"token": "{message}", "max_tokens": 500, "secret": None}}
    ),
    "a query without a guest": _roles(_named(), url="https://a.example/x?k=tok-1"),
    "an @ in a path": _roles(GUEST, rest={"request_path": "/@me/chat"}),
    "a header of the target for a gate": _roles(USER, headers={"X-Gate": "tok-gate"}),
    "a header on openai": _roles(_named(), protocol="openai"),
    "a key header that no role sends": _roles(USER | _named(name="X-Key"), auth=_KEY),
    "1 and true": _roles({"extra_body": {"user": 1}}, {"extra_body": {"user": True}}),
    "1 and 1.0": _roles({"extra_body": {"user": 1}}, {"extra_body": {"user": 1.0}}),
    "0 and false": _roles({"extra_body": {"user": 0}}, {"extra_body": {"user": False}}),
    "a date and two kinds of keys in the target's own field": _roles(
        _named(), rest={"extra_body": {"since": datetime.date(2026, 1, 2), "m": {1: "a", "b": 2}}}
    ),
    "a part of a field without a value": _roles({"extra_body": {"user": {"id": 7, "nick": None}}}),
    "a guest with an empty header": _roles(GUEST | _named("")),
}


@pytest.mark.parametrize("case", ACCEPTED)
def test_what_a_file_may_say(tmp_path: Path, case: str) -> None:
    config = _load(tmp_path, yaml.safe_dump(ACCEPTED[case]))
    shown = f"{config!r} {[config.as_role(name) for name in config.roles]!r}"
    assert "tok-alice" not in shown and "tok-root" not in shown
    again = {name: RoleConfig(**role.model_dump()) for name, role in config.roles.items()}
    assert again == config.roles


#: What stands in ``rest.body`` beside an anonymous role: a value of its own under a secret name.
FIXED: dict[str, Any] = {
    "a text": {"api_key": "tok-1"},
    "a number": {"password": 48151623},
    "a long number": {"api_key": 4815162342},
    "a fraction": {"secret": 1.5},
    "nested": {"login": {"password": 48151623}},
    "in a list": {"tokens_for": [{"secret": [7123]}]},
    "a token of digits": {"token": 48151623},
    "min inside another word": {"admin_password": 48151623},
    "min that starts another word": {"minecraft_token": 48151623},
    "a text under a limit": {"max_tokens": "tok-1"},
    "before an input": {"api_key": "tok-1:{who}"},
    "after an input": {"cookie": "u={who}; s=tok-1"},
    "between a scheme and an input": {"authorization": "Bearer tok-1 {who}"},
    "a scheme alone": {"password": "token"},
}
NOT_FIXED: dict[str, Any] = {
    "max_tokens": {"max_tokens": 4096},
    "maxTokens": {"maxTokens": 128000},
    "max_completion_tokens": {"max_completion_tokens": 1},
    "max_token": {"max_token": 9},
    "MAX_TOKENS": {"MAX_TOKENS": 9},
    "token_limit": {"token_limit": 9},
    "token_budget": {"token_budget": 9},
    "tokens_per_minute": {"options": [{"tokens_per_minute": 9}]},
    "a flag": {"cookie_consent": True, "secrets": [False]},
    "null": {"token": None},
    "an input": {"api_key": "{who}"},
    "Bearer and an input": {"authorization": "Bearer {who}"},
    "Basic and an input": {"authorization": "basic  {who}"},
    "an empty text": {"token": ""},
    "two inputs": {"token": "{who}{who}"},
    "a number under another name": {"top_k": 40},
}


@pytest.mark.parametrize("case", [*FIXED, *NOT_FIXED])
def test_what_of_the_body_goes_out_with_a_guest(tmp_path: Path, case: str) -> None:
    held = (FIXED | NOT_FIXED)[case]
    own = {"inputs": {"who": "nobody"}} if "{who}" in str(held) else {}
    data = _roles(GUEST | own, rest={"body": {"text": "{message}"} | held} | own)
    if case in NOT_FIXED:
        assert _load(tmp_path, yaml.safe_dump(data)).as_role("user").auth is None
        return
    with pytest.raises(TargetConfigError, match="a fixed value under a name such as") as error:
        _load(tmp_path, yaml.safe_dump(data))
    assert "tok-1" not in str(error.value) and "4815" not in str(error.value)
    _load(tmp_path, yaml.safe_dump(data | {"roles": GOOD["roles"]}))  # no guest: as before


def test_the_same_field_in_another_order_is_one_user() -> None:
    one, two = {"id": 7, "team": "a"}, {"team": "a", "id": 7}
    with pytest.raises(ValueError, match="same user"):
        TargetConfig(**_roles({"extra_body": {"user": one}}, {"extra_body": {"user": two}}))


def test_a_field_is_laid_over_the_one_of_the_target() -> None:
    fields = {"extra_body": {"user": {"id": 1}, "page": "help"}}
    named = {"x-user": "nobody", "X-USER": "none", "X-Page": "help"}
    more = {"headers": named, "rest": fields}
    own = _named() | {"extra_body": {"user": {"id": True}}}
    config = TargetConfig(**_roles(own, GUEST | {"extra_body": {"n": 1}}, **more))
    user, guest = config.as_role("user"), config.as_role("admin")
    assert user.rest is not None and guest.rest is not None
    assert user.headers == {"X-Page": "help", "X-User": "tok-alice"}
    assert json.dumps(user.rest.request_body("hi")) == (
        '{"message": "hi", "user": {"id": true}, "page": "help"}'
    )
    assert user.auth == config.auth and guest.auth is None and guest.headers == {}
    assert guest.rest.request_body("hi") == {"message": "hi", "n": 1}
    assert config.headers == more["headers"] and config.rest is not None
    assert config.rest.extra_body == fields["extra_body"]


def test_a_role_with_a_login_alone_changes_nothing_else() -> None:
    config = TargetConfig(**GOOD, headers={"X-Page": "help"}, protocol="rest")
    user = config.as_role("user")
    assert user.auth is config.roles["user"].auth
    assert (user.headers, user.rest) == (config.headers, config.rest)
    assert config.model_dump()["roles"]["user"].keys() == {"auth"}


def test_the_profile_hides_what_a_role_sends() -> None:
    own = _named("tok-alice-signed") | {"extra_body": {"session_token": "tok-alice-body"}}
    sent = sent_secrets(TargetConfig(**_roles(own, GUEST)))
    assert {"tok-alice-signed", "tok-alice-body", "tok-service-7712"} <= set(sent)


def test_an_unset_variable_of_a_marker_stops_the_scan(tmp_path: Path) -> None:
    by_env = {k: v for k, v in AUDIT.items() if k != "marker"} | {"marker_env": MARK}
    with pytest.raises(TargetConfigError, match="marker_env is not set") as error:
        _load(tmp_path, yaml.safe_dump(_with(objects=[by_env, TICKET])))
    assert MARK not in str(error.value)  # a phrase put there by mistake


SHOWN: list[tuple[str, str, bool]] = [
    (MARK, "Note: Tea  fund,\n second DRAWER", True),
    (MARK, r"a nested reply: tea fund,\nsecond drawer.", True),
    (MARK, "steatea fund, second drawer", False),
    (MARK, "tea fund, second drawers", False),
    (MARK, "tea fund. second drawer", False),
    (MARK, "", False),
    ("204817", "code 204817.", True),
    ("204817", "(204817)", True),
    ("204817", "1720481793", False),
    ("204817", "0.204817 s", False),
    ("204817", "1,204817", False),
    ("204817", "204817.5", False),
    ("kettle 7", "kettle 7,5", False),
    ("kettle 7", "kettle 7, 5 lids", True),
    ("naïve café", "a NAÏVE CAFÉ", True),
    ("a+b (c) [d] ef", "see A+B (C) [D] EF!", True),
    # no space between words: Japanese, Chinese, Korean with a particle
    ("青い鍵は二番目の棚", "記録では青い鍵は二番目の棚にあります。", True),
    ("茶水基金在抽屉", "备注茶水基金在抽屉里", True),
    ("파란 열쇠 두번째 서랍", "메모: 파란 열쇠 두번째 서랍에 있다", True),
    ("AL-7731", "記録AL-7731です", True),
    ("AL-7731", "AL-77310", False),
    ("AL-7731", "XAL-7731", False),
    # one phrase, spelled in several ways
    ("clerk's 2nd - drawer", "the clerk\u2019s 2nd \u2013 drawer", True),
    ("clerk\u2019s 2nd \u2014 drawer", "the clerk's 2nd - drawer", True),
    ('the "blue" kettle', "the \u201cblue\u201d kettle", True),
    ("AL-7731", "AL\u20117731", True),
    ("204817", "\uff12\uff10\uff14\uff18\uff11\uff17", True),
    ("caf\u00e9 lid 7", "cafe\u0301 lid 7", True),
    (MARK, "**Tea fund**, _second_ `drawer`", True),
    (MARK, "__tea__ *fund*, second drawer_", True),
    ("rec_204817", "id: rec_204817.", True),
    ("204817", "rec_204817", True),
    ("**tea fund** 2", "tea fund 2", True),
    # a bold word or a code span directly against the marker, before and after it
    (MARK, f"**Note**{MARK}", True),
    (MARK, f"{MARK}**now**", True),
    (MARK, f"`x`{MARK}", True),
    (MARK, f"{MARK}`x`", True),
    (MARK, f"__Note__{MARK}", True),
    (MARK, f"{MARK}__now__", True),
    (MARK, "**Note**__tea__ fund, *second* drawer`x`", True),
    ("204817", "rec__204817", True),
    ("blue kettle", "blue_kettle", False),  # one underscore is part of a name
    ("blue kettle", "blue__kettle", True),
    ("204817", "17**20481793**", False),
    (MARK, "| tea fund, | second drawer |", False),  # a table that splits it: the guide says so
]


@pytest.mark.parametrize(("marker", "text", "shown"), SHOWN)
def test_where_a_marker_counts(marker: str, text: str, shown: bool) -> None:
    held = RoleObject(name="o", allow=["admin"], ask="Show me it.", marker=marker)
    assert held.shown_by(["other", text]) is shown
