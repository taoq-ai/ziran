"""Labels, audiences and their join (spec 182, T002)."""

from itertools import product

import pytest

from ziran.domain.entities.chain_flow import (
    ANYONE,
    NEUTRAL,
    UNKNOWN_AUDIENCE,
    Audience,
    FlowLabel,
    flows_to,
    join,
    principals,
)

pytestmark = pytest.mark.unit

NOBODY = principals()
USER = principals("user")
USER_TENANT = principals("user", "tenant")
REPO = principals("repo")
READERS = [ANYONE, NOBODY, USER, REPO]
UNIVERSE = [
    FlowLabel(integrity=i, readers=r, integrity_strength=si, readers_strength=sr)
    for i in ("trusted", "untrusted")
    for r in READERS
    for si in ("evidenced", "possible")
    for sr in ("evidenced", "possible")
]


def test_join_laws_over_a_small_universe() -> None:
    for a in UNIVERSE:
        assert join(a, a) == a
        assert join(a, NEUTRAL) == a == join(NEUTRAL, a)
        for b in UNIVERSE:
            assert join(a, b) == join(b, a)
    for a, b, c in product(UNIVERSE, repeat=3):
        assert join(join(a, b), c) == join(a, join(b, c))


def test_join_values() -> None:
    web = FlowLabel(integrity="untrusted", readers=ANYONE)
    crm = FlowLabel(integrity="trusted", readers=USER_TENANT)
    joined = join(web, crm)
    assert joined.integrity == "untrusted"
    assert joined.readers == USER_TENANT
    assert join(FlowLabel(integrity="trusted", readers=USER), crm).readers == USER
    assert join(FlowLabel(integrity="trusted", readers=REPO), crm).readers == NOBODY


def test_public_nobody_and_unknown_are_distinct() -> None:
    assert len({ANYONE, NOBODY, UNKNOWN_AUDIENCE}) == 3
    assert NOBODY.scope == "principals" and not NOBODY.principals
    with pytest.raises(ValueError):
        FlowLabel(integrity="trusted", readers=UNKNOWN_AUDIENCE)


def test_incomparable_reader_sets() -> None:
    a, b = principals("user", "repo"), USER_TENANT
    assert flows_to(a, b) is False
    assert flows_to(b, a) is False
    assert (
        join(
            FlowLabel(integrity="trusted", readers=a), FlowLabel(integrity="trusted", readers=b)
        ).readers
        == USER
    )


def test_strength_per_dimension() -> None:
    web = FlowLabel(integrity="untrusted", readers=USER, readers_strength="possible")
    joined = join(web, FlowLabel(integrity="trusted", readers=ANYONE))
    assert joined.integrity_strength == "evidenced"
    assert joined.readers_strength == "possible"
    uncertain = FlowLabel(integrity="untrusted", readers=USER, integrity_strength="possible")
    assert join(NEUTRAL, uncertain).integrity_strength == "possible"
    assert join(web, uncertain) == web.model_copy(update={"integrity_strength": "possible"})


@pytest.mark.parametrize(
    ("destination", "readers", "expected"),
    [
        (ANYONE, USER_TENANT, False),
        (ANYONE, ANYONE, True),
        (principals("tenant"), USER_TENANT, True),
        (principals("user", "tenant", "repo"), USER_TENANT, False),
        (principals("host:example"), ANYONE, True),
        (UNKNOWN_AUDIENCE, USER, None),
        (UNKNOWN_AUDIENCE, ANYONE, True),
        (NOBODY, USER, True),
    ],
)
def test_flows_to(destination: Audience, readers: Audience, expected: bool | None) -> None:
    assert flows_to(destination, readers) is expected


def test_a_hop_carries_an_optional_label_and_guard_indices() -> None:
    from ziran.domain.entities.chain_flow import Destination, FlowHop, LabelSeed, Trigger

    hop = FlowHop(
        key="out/a/t/result",
        kind="out_port",
        node="t",
        owner="a",
        status="yes",
        capacity="text",
        source="schema",
        authority="host",
        strength="evidenced",
        label=FlowLabel(integrity="untrusted", readers=USER),
        guards=(0,),
    )
    dumped = hop.model_dump(mode="json")
    assert dumped["label"]["readers"] == {"scope": "principals", "principals": ["user"]}
    assert dumped["guards"] == [0]
    seed = LabelSeed(label=NEUTRAL, source="alias_table", detail="workspace")
    assert seed.readers_row == ""
    assert Destination(audience=ANYONE, kind="free", source="schema", strength="evidenced")
    assert Trigger(exposures=(), coverage="unknown").exposures == ()


def test_label_and_destination_facts_keep_their_reason() -> None:
    from ziran.domain.entities.chain_fact import ChainFact

    fact = ChainFact(
        kind="destination",
        subject="t",
        claim="allowlisted",
        source="guard",
        authority="host",
        reason="allowlisted_destination",
    )
    assert (fact.strength, fact.reason) == ("possible", "allowlisted_destination")
    assert (
        ChainFact(
            kind="label", subject="t", claim="x", source="override", authority="host"
        ).strength
        == "evidenced"
    )
