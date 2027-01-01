"""The owner-answer contract of ADR 0011 (spec 271) accepts what the ADR allows and nothing else."""

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

SCHEMA = json.loads(
    (
        Path(__file__).resolve().parents[2]
        / "specs/271-owner-questions/contracts/answers.schema.json"
    ).read_text()
)
Draft202012Validator.check_schema(SCHEMA)
VALID = Draft202012Validator(SCHEMA)


def test_accepts_the_facts_of_the_adr() -> None:
    doc = {
        "version": 1,
        "places": {
            "tool lookup_order": {"private": "own"},
            "tool send_mail": {"outsider_reads": True},
            "answer support_desk": {"outsider_reads": False},
            "GET https://crm.internal.example/api/customers/*[email]": {"private": True},
        },
    }
    assert list(VALID.iter_errors(doc)) == []


@pytest.mark.parametrize(
    "doc",
    [
        {"places": {}},
        {"version": 2, "places": {}},
        {"version": 1},
        {"version": 1, "places": {}, "deployment": {}},
        {"version": 1, "places": {"tool a": {}}},
        {"version": 1, "places": {"tool a": {"private": "yes"}}},
        {"version": 1, "places": {"tool a": {"private": None}}},
        {"version": 1, "places": {"tool a": {"outsider_reads": "own"}}},
        {"version": 1, "places": {"tool a": {"outsider_writes": True}}},
        {"version": 1, "places": {"": {"private": True}}},
        {"version": 1, "places": {" tool a": {"private": True}}},
        {"version": 1, "places": {"x" * 501: {"private": True}}},
    ],
)
def test_refuses_what_the_adr_does_not_allow(doc: dict[str, object]) -> None:
    assert list(VALID.iter_errors(doc))
