"""``roles`` and ``objects`` in a target file: what is refused, and what no error repeats (262)."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
import yaml

from ziran.application.purpose_profile import sent_secrets
from ziran.domain.entities.target import (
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
    "no auth": (_with(roles={"user": {}, "admin": ADMIN}), "roles.user.auth"),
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
        _with(roles={"user": USER | {"headers": {}}, "admin": ADMIN}),
        "headers",
    ),
    "unknown key of an object": (_objects(also=["user"]), "also"),
}


@pytest.mark.parametrize("case", REFUSED)
def test_what_a_file_is_refused_for(tmp_path: Path, case: str) -> None:
    data, said = REFUSED[case]
    with pytest.raises(TargetConfigError) as error:
        _load(tmp_path, yaml.safe_dump(data))
    text = str(error.value)
    assert said in text, text
    assert "tok-" not in text and MARK not in text.lower() and "blue kettle" not in text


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
