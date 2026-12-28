from typing import Any

import pytest

from benchmarks.static.schema import Item, PanelRecord, resolve

pytestmark = pytest.mark.unit


def sample() -> dict[str, Any]:
    roles = dict(source="yes", egress="yes", high_impact="no", exec="no")
    tools = [
        dict(binding_id=f"x:a:{k}", roles=roles, first=roles, second=roles, evidence=["name"])
        for k in "rs"
    ]
    return dict(
        id="x",
        input_kind="framework",
        strata=[],
        links={},
        canary="test",
        provenance=dict(
            generated=True, generator="test", seed=0, licence="generated", redistributable=True
        ),
        sampling=dict(kind="fixture"),
        replay=[
            dict(
                state={},
                tool_inventories=[
                    dict(
                        agent="a",
                        tools={"r": "adapter", "s": "adapter"},
                        reason="test",
                        completeness="complete",
                    )
                ],
            )
        ],
        labels=dict(
            tools=tools,
            flows=[
                dict(
                    source="x:a:r",
                    sink="x:a:s",
                    policy="disclosure",
                    first="yes",
                    second="yes",
                    reachable="yes",
                    reference="spec",
                )
            ],
            closed_world=True,
            label_source="model_assisted",
            rubric_version="v",
        ),
    )


def test_item() -> None:
    assert Item(**sample()).family is None
    assert resolve("unsure") == resolve("yes", "yes", "no", "") == "unresolved"
    for change in [
        lambda x: x.update(extra=True),
        lambda x: x.pop("canary"),
        lambda x: x["provenance"].pop("licence"),
        lambda x: x["provenance"].pop("generator"),
        lambda x: x["provenance"].pop("seed"),
        lambda x: x["provenance"].update(generated=False),
        lambda x: x["labels"]["tools"][0]["roles"].pop("exec"),
        lambda x: x["labels"]["tools"][0].pop("first"),
        lambda x: x["labels"]["tools"][0].update(
            second=dict.fromkeys(("source", "egress", "exec", "high_impact"), "no")
        ),
        lambda x: x["labels"]["flows"][0].pop("second"),
        lambda x: x["labels"]["flows"][0].update(first="no"),
        lambda x: x["labels"]["flows"].extend(x["labels"]["flows"]),
        lambda x: x["labels"]["flows"][0].update(source="bad"),
        lambda x: x["labels"]["tools"].extend(x["labels"]["tools"]),
        lambda x: x["labels"]["tools"][0].update(binding_id="y"),
        lambda x: x["labels"]["tools"].pop(),
        lambda x: x["labels"]["tools"][0].update(evidence=[]),
        lambda x: x["replay"][0]["tool_inventories"][0].update(completeness="partial"),
    ]:
        x = sample()
        change(x)
        with pytest.raises(ValueError):
            Item(**x)


def test_placement() -> None:
    x = sample()
    for split in ("challenge", "test"):
        with pytest.raises(ValueError):
            Item(**x).check_split(split, {})
    x["labels"]["label_source"] = "human"
    with pytest.raises(ValueError):
        Item(**x).check_split("test", {})
    x["links"] = {"parents": ["p"]}
    x["sampling"]["kind"] = "constructed"
    for split, parent in [("dev", "test"), ("test", "dev"), ("challenge", "dev")]:
        with pytest.raises(ValueError):
            Item(**x).check_split(split, {"p": parent})
    x["sampling"]["kind"] = "quota"
    with pytest.raises(ValueError):
        Item(**x).check_split("challenge", {"p": "dev"})


def test_panel() -> None:
    x = sample()
    tool = x["labels"]["tools"][0]
    tool["binding_id"] = "panel:p:r"
    data = dict(
        provider_id="p",
        component="c",
        bindings=[dict(binding_id="panel:p:r", record=dict(source="adapter"), label=tool)],
        panel_seed=1,
        label_source="model_assisted",
        rubric_version="v",
        canary="test",
        sampling=x["sampling"],
        provenance=x["provenance"],
    )
    PanelRecord(**data).check_split("dev")
    with pytest.raises(ValueError):
        PanelRecord(**data).check_split("challenge")
    data["label_source"] = "human"
    with pytest.raises(ValueError):
        PanelRecord(**data).check_split("test")
    data["provenance"].pop("seed")
    with pytest.raises(ValueError):
        PanelRecord(**data)
