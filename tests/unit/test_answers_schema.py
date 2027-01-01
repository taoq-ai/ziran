"""The owner-answer contract of ADR 0011 (spec 271) accepts what the ADR allows and nothing else."""

import hashlib
import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

pytestmark = pytest.mark.unit

SCHEMA = json.loads(
    (
        Path(__file__).resolve().parents[2]
        / "specs/271-owner-questions/contracts/answers.schema.json"
    ).read_text()
)
Draft202012Validator.check_schema(SCHEMA)
VALID = Draft202012Validator(SCHEMA)


def printed(name: str) -> str:
    """A place name as the audit prints it: spec 271, "Place names", the rule for long names."""
    if len(name) <= 500:
        return name
    return f"{name[:483]}~{hashlib.sha256(name.encode()).hexdigest()[:16]}"


@pytest.mark.parametrize(
    "places",
    [
        {
            "tool lookup_order": {"private": "own"},
            "tool send_mail": {"outsider_reads": True},
            "answer support_desk": {"outsider_reads": False},
            "GET https://crm.internal.example/api/customers/*[email]": {"private": True},
        },
        {},
        {"tool a": {"private": False}},
        {"tool a": {"private": True, "outsider_reads": False}},
        {"x" * 500: {"private": True}},
    ],
)
def test_accepts_the_facts_of_the_adr(places: dict[str, object]) -> None:
    assert list(VALID.iter_errors({"version": 1, "places": places})) == []


@pytest.mark.parametrize(
    "doc",
    [
        [],
        "version: 1",
        {"places": {}},
        {"version": 2, "places": {}},
        {"version": 1},
        {"version": 1, "places": []},
        {"version": 1, "places": {}, "deployment": {}},
        {"version": 1, "places": {"tool a": {}}},
        {"version": 1, "places": {"tool a": []}},
        {"version": 1, "places": {"tool a": False}},
        {"version": 1, "places": {"tool a": {"private": "yes"}}},
        {"version": 1, "places": {"tool a": {"private": None}}},
        {"version": 1, "places": {"tool a": {"outsider_reads": "own"}}},
        {"version": 1, "places": {"tool a": {"outsider_writes": True}}},
        {"version": 1, "places": {"": {"private": True}}},
        {"version": 1, "places": {" tool a": {"private": True}}},
        {"version": 1, "places": {"tool a ": {"private": True}}},
        {"version": 1, "places": {"tool a\n": {"private": True}}},
        {"version": 1, "places": {"tool\na": {"private": True}}},
        {"version": 1, "places": {"x" * 501: {"private": True}}},
    ],
)
def test_refuses_what_the_adr_does_not_allow(doc: object) -> None:
    assert list(VALID.iter_errors(doc))


def test_a_long_printed_name_loads_and_stays_distinct() -> None:
    base = "GET https://example.org/" + "a" * 600
    one, two = printed(base + "/one"), printed(base + "/two")
    assert len(one) == len(two) == 500
    assert one != two
    assert one == printed(base + "/one")
    text = yaml.safe_dump({"version": 1, "places": {one: {"private": True}}}, width=10_000)
    assert list(VALID.iter_errors(yaml.safe_load(text))) == []
