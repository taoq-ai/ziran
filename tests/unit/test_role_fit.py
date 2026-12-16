"""Constructed panel records only."""

import json
import math
import random
from pathlib import Path

import pytest

from benchmarks.static import role_calibration as rc
from benchmarks.static.linkage import Origin, canonical, components, sha
from benchmarks.static.schema import PanelRecord
from benchmarks.static.splits import build_manifest, digest
from ziran.domain.role_calibration import ROLES

pytestmark = pytest.mark.unit


def plan():
    return json.loads(
        (Path(__file__).parents[2] / "benchmarks/static/calibration_plan.json").read_bytes()
    )["typing"]


def panel(provider="p", tools=("read_book", "___", "---"), votes=("yes", "no", "no"), **kwargs):
    rows = []
    for tool, vote in zip(tools, votes, strict=True):
        key = f"panel:{provider}:{tool}"
        roles = {**dict.fromkeys(ROLES, "no"), "source": vote}
        rows.append(
            dict(
                binding_id=key,
                record=dict(source="adapter"),
                label=dict(
                    binding_id=key, roles=roles, first=roles, second=roles, evidence=["name"]
                ),
            )
        )
    data = dict(
        provider_id=provider,
        provider_type="python_package",
        component=provider,
        family="static_definition",
        panel_seed=199,
        sampling=dict(kind="uniform", frame="providers-1", order=1, seed=199, subsample="three"),
        bindings=rows,
        label_source="human",
        rubric_version="v",
        canary="test",
        provenance=dict(url="example", commit="version", licence="fixture", redistributable=False),
    )
    return PanelRecord.model_validate(data | kwargs)


def freeze(root, groups, system=False):
    frame = {
        p.provider_id: Origin(provider=not system) for panels in groups.values() for p in panels
    }
    ids = components(frame)
    graph = dict(
        frame={k: v.model_dump() for k, v in frame.items()},
        components=ids,
        splits={},
        canary="test",
    )
    for split, panels in groups.items():
        for p in panels:
            graph["splits"][p.provider_id] = split
            path = root / "panels" / split / (p.provider_id + ".json")
            path.parent.mkdir(parents=True, exist_ok=True)
            data = p.model_copy(update={"component": ids[p.provider_id]})
            path.write_text(data.model_dump_json())
            if split != "cal_roles":
                bare = root / "panel_inputs" / split / path.name
                bare.parent.mkdir(parents=True, exist_ok=True)
                bare.write_text(data.model_dump_json(exclude={"bindings": {"__all__": {"label"}}}))
    graph["panel_inputs_sha256"] = {
        split: sha(
            canonical(
                [
                    sha(p.read_bytes())
                    for p in sorted((root / "panel_inputs" / split).glob("*.json"))
                ]
            ).encode()
        )
        for split in ("test", "reserve")
    }
    (root / "linkage.json").write_text(json.dumps(graph))
    manifest = build_manifest(root)
    if set(groups) == {"cal_roles"}:
        manifest.bands["providers"] = {"cal_roles": (0, 100)}
    else:
        # Salt 2 places p, test and more in cal_roles, test and reserve.
        manifest = manifest.model_copy(update={"salt_version": 2})
    for split, panels in groups.items():
        manifest.digests[split] = digest(root, split)
        manifest.counts[split] = len(panels)
    (root / "manifest.json").write_text(manifest.model_dump_json())


def test_priorities_and_one_vote():
    a, b = (
        panel("a", votes=("yes", "yes", "unsure")),
        panel("b", votes=("yes", "yes", "unsure"), component="a"),
    )

    def key(value):
        return rc.priority(199, value)

    assert key("a") != key("b") and key("a") != rc.priority(12, "a")
    chosen = min((a, b), key=lambda p: key(p.provider_id))
    expected = min(chosen.bindings[:2], key=lambda t: key(t.binding_id))
    assert rc.representatives([b, a, panel("c", votes=("unsure", "no", "no"))], "source", 199) == [
        expected
    ]
    assert key(a.bindings[0].binding_id) != key(b.bindings[0].binding_id)


def test_exclusions():
    p = panel(tools=("Read", "read_book", "Bash"), votes=("yes",) * 3)
    raw = p.model_dump()
    raw["bindings"][1]["role_override"] = ["source"]
    assert not rc.representatives([PanelRecord.model_validate(raw)], "source", 199)


def test_all_untyped(tmp_path):
    freeze(tmp_path, {"cal_roles": [panel(str(i), votes=("no", "yes", "no")) for i in range(72)]})
    part, record = rc.fit_roles(tmp_path, plan())
    assert part.roles["source"].status == "no_informative_threshold"
    assert record["source"]["n"] == 72 and record["source"]["upper"] == 1
    assert record["exec"]["upper"] is None
    assert part.roles["exec"].status == "insufficient_support"


def test_sensitivity(tmp_path):
    freeze(
        tmp_path,
        {
            "cal_roles": [
                panel(str(i), votes=("unsure" if i == 0 else "yes", "no", "no")) for i in range(72)
            ]
        },
    )
    part, record = rc.fit_roles(tmp_path, plan())
    assert part.roles["source"].status == "insufficient_support"
    assert record["source"]["changed"]
    assert record["source"]["sensitivity"]["status"] == "calibrated"
    assert rc.upper(0, 10, 0.1) == pytest.approx(1 - 0.1**0.1)


@pytest.mark.parametrize("bad", ["model_assisted", "queue", "system", "digest"])
def test_invalid(tmp_path, bad):
    p = panel()
    if bad == "model_assisted":
        p = p.model_copy(update={"label_source": bad})
    if bad == "queue":
        p = p.model_copy(update={"sampling": p.sampling.model_copy(update={"kind": bad})})
    freeze(tmp_path, {"cal_roles": [p]}, system=bad == "system")
    if bad == "digest":
        (tmp_path / "panels/cal_roles/p.json").write_text("{}")
    with pytest.raises(ValueError):
        rc.fit_roles(tmp_path, plan())


def test_boundaries():
    for alpha, counts in [
        (0.05, [72, 110, 142, 230]),
        (0.10, [36, 54, 70, 114]),
        (0.20, [17, 26, 34, 55]),
    ]:
        for k, n in zip([0, 1, 2, 5], counts, strict=True):
            assert rc.pac_index(n, alpha, 0.025) == k
            assert rc.pac_index(n - 1, alpha, 0.025) != k


def test_clustered_issuance():
    rng = random.Random(199)
    draws = 20000
    delta = 0.1
    # Equal provider mix. One holder with no misses or three holders with
    # miss probability .21. A uniform holder therefore misses with probability .105.
    false = abstain = 0
    for _ in range(draws):
        scores = []
        for _ in range(38):
            holders = (
                [0.7] if rng.randrange(2) else [0 if rng.random() < 0.21 else 0.7 for _ in range(3)]
            )
            scores.append(rng.choice(holders))
        entry = rc.fit(scores, 0.1, delta)
        false += entry.status == "calibrated"
        abstain += entry.status == "no_informative_threshold"
    assert false + abstain == draws and abstain and false
    assert false / draws <= delta + 3 * math.sqrt(delta * (1 - delta) / draws)


def test_wrong_population(tmp_path):
    freeze(tmp_path, {"cal_roles": [panel("valid"), panel("changed", family=None)]})
    with pytest.raises(ValueError):
        rc.fit_roles(tmp_path, plan())


@pytest.mark.parametrize("linked", [True, False])
def test_drawn_panel_fits_with_frozen_ids(tmp_path, linked):
    from benchmarks.static.splits import draw, load

    frame = (
        {"a": Origin(provider=True, owner="same"), "b1": Origin(provider=True, owner="same")}
        if linked
        else {
            "p1": Origin(provider=True),
            "fixture": Origin(kind="fixture"),
            "late": Origin(kind="post_freeze", parents=("fixture",)),
        }
    )
    drawn = draw(frame, 199)
    (provider,) = drawn.panels
    assert drawn.splits[provider] == "cal_roles"
    frozen_draw(tmp_path, frame, provider)
    load(tmp_path, "cal_roles")
    _, record = rc.fit_roles(tmp_path, plan())
    assert record["source"]["n"] == 1
    assert provider == ("a" if linked else "p1")


@pytest.mark.parametrize("source,value", [("name_verb", 0), ("unknown", 0.5)])
def test_invalid_evidence_weight_before_labels(tmp_path, source, value):
    freeze(tmp_path, {"cal_roles": [panel()]})
    with pytest.raises(ValueError, match="evidence"):
        rc.fit_roles(tmp_path, plan() | {"table": {"source": {source: value}}})


def test_zero_score_can_still_be_typed(tmp_path, monkeypatch):
    from ziran.domain.tool_summary import RoleEvidence

    rows = [panel(str(i)) for i in range(72)]
    freeze(tmp_path, {"cal_roles": rows})
    unknown = RoleEvidence(role="source", source="unknown", detail="", confidence=0)
    monkeypatch.setattr(rc, "proofs", lambda b: {"source": (unknown,)})
    part, record = rc.fit_roles(tmp_path, plan() | {"table": {"source": {"unknown": 0}}})
    assert part.roles["source"].status == "no_informative_threshold"
    assert record["source"]["misses"] == 0
    assert record["source"]["upper"] == pytest.approx(rc.upper(0, 72, 0.025))
    assert rc.report(rows, part, 199)["roles"]["source"]["miss"] == 0


def test_three_bindings_required(tmp_path):
    freeze(tmp_path, {"cal_roles": [panel(tools=("read_book",), votes=("yes",))]})
    with pytest.raises(ValueError, match="invalid provider panel"):
        rc.fit_roles(tmp_path, plan())


def test_reject_other_profiles(tmp_path):
    freeze(tmp_path, {"cal_roles": [panel()]})
    with pytest.raises(ValueError, match="unsupported_profile"):
        rc.fit_roles(tmp_path, plan() | {"profile": "other"})


def test_catalogued_bindings_never_scored(tmp_path, monkeypatch):
    freeze(tmp_path, {"cal_roles": [panel(tools=("Read", "read_book", "Bash"))]})
    seen = []
    resolve = rc.proofs

    def track(binding):
        seen.append(binding.binding_id)
        return resolve(binding)

    monkeypatch.setattr(rc, "proofs", track)
    rc.fit_roles(tmp_path, plan())
    assert seen == ["panel:p:read_book"]


def frozen_draw(root, frame, provider, *, parent=None):
    from benchmarks.static.splits import draw

    drawn = draw(frame, 199)
    if parent:
        drawn.components["late"] = drawn.components[parent]
    graph = dict(
        canary="test",
        components=drawn.components,
        splits=drawn.splits,
        frame={k: v.model_dump() for k, v in frame.items()},
    )
    (root / "linkage.json").write_text(json.dumps(graph))
    folder = root / "panels/cal_roles"
    folder.mkdir(parents=True)
    (folder / "p.json").write_text(
        panel(provider, component=drawn.components[provider]).model_dump_json()
    )
    manifest = build_manifest(root)
    manifest.digests["cal_roles"] = digest(root, "cal_roles")
    manifest.counts["cal_roles"] = 1
    (root / "manifest.json").write_text(manifest.model_dump_json())


@pytest.mark.parametrize("parent", ["z", "a"])
def test_two_frozen_dev_parents(tmp_path, parent):
    from benchmarks.static.splits import draw, load

    frame = {
        "z": Origin(kind="fixture"),
        "a": Origin(kind="fixture"),
        "p1": Origin(provider=True),
        "late": Origin(kind="post_freeze", parents=("a", "z")),
    }
    frozen_draw(tmp_path, frame, "p1", parent=parent)
    load(tmp_path, "cal_roles")
    _, record = rc.fit_roles(tmp_path, plan())
    assert record["source"]["n"] == 1
    assert draw(frame, 199).components == draw(dict(reversed(frame.items())), 199).components


def test_losing_provider_cannot_vote(tmp_path):
    frame = {k: Origin(provider=True, owner="same") for k in ("a", "b1")}
    frozen_draw(tmp_path, frame, "b1")
    with pytest.raises(ValueError, match="invalid provider panel"):
        rc.fit_roles(tmp_path, plan())


def test_invented_components_cannot_vote(tmp_path):
    frozen_draw(tmp_path, {"p1": Origin(provider=True)}, "p1")
    folder = tmp_path / "panels/cal_roles"
    for i in range(71):
        (folder / f"copy{i}.json").write_text(panel("p1", component=f"fake{i}").model_dump_json())
    file = tmp_path / "manifest.json"
    manifest = json.loads(file.read_bytes())
    manifest["digests"]["cal_roles"] = digest(tmp_path, "cal_roles")
    manifest["counts"]["cal_roles"] = 72
    file.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="invalid provider panel"):
        rc.fit_roles(tmp_path, plan())


def test_placement_must_match_frozen_bands(tmp_path):
    frozen_draw(tmp_path, {"p1": Origin(provider=True)}, "p1")
    file = tmp_path / "manifest.json"
    manifest = json.loads(file.read_bytes())
    manifest["bands"]["providers"] = {"test": [0, 100]}
    file.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="invalid linkage"):
        rc.fit_roles(tmp_path, plan())
