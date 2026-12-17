"""Constructed endpoint rows and independent components only."""

import math
import random

import pytest

from benchmarks.static import learn_then_test as ltt
from benchmarks.static import ledger
from benchmarks.static.ledger import Outcome
from benchmarks.static.linkage import priority
from benchmarks.static.schema import Item, Row
from tests.unit.test_calibration_entities import example, flags
from tests.unit.test_static_bench_rows import chain
from tests.unit.test_static_bench_schema import sample
from ziran.application.knowledge_graph.chain_analyzer import ChainAnalysis
from ziran.application.stats import binom_cdf, binom_sf
from ziran.domain.entities.calibration import CalibrationArtifact, FlagCalibration

pytestmark = pytest.mark.unit


def plan():
    part = flags()
    del part["plan_sha256"]
    for field in ("status", "level", "confirmation"):
        del part["cells"][0][field]
    return part


def row(i, key, truth="positive", **kwargs):
    return Row(
        item=str(i),
        component=str(i),
        source="r",
        sink=key,
        policy="disclosure",
        mode="default",
        tier="evidenced",
        truth=truth,
        facts=(),
        chain_keys=(key,),
        **kwargs,
    )


def test_one_priority_per_component():
    rows = [row(i, k, "positive" if k == "s" else "negative") for i in range(22) for k in "st"]
    chosen = ltt.sample(rows, 200)
    assert len(chosen) == 22 and {r.sink for r in chosen} == {"s", "t"}
    assert sorted(r.id for r in chosen) == sorted(
        min(rows[i : i + 2], key=lambda r: priority(200, r.id)).id for i in range(0, 44, 2)
    )
    clean = sum(ltt.errors(ltt.sample(rows, seed)) == 0 for seed in range(2000))
    assert abs(clean / 2000 - 2**-22) < 0.002
    bad = [row(0, "s", "unresolved"), row(1, "s", ambiguous=True)]
    assert ltt.errors(bad) == 2


@pytest.mark.parametrize(
    "counts,status,level",
    [
        ([(0, 0), (50, 0)], "insufficient_support", None),
        ([(21, 0), (38, 0)], "insufficient_support", None),
        ([(22, 0)], "certified", 1),
        ([(37, 1), (38, 1)], "no_threshold_passed", None),
        ([(38, 1)], "certified", 1),
        ([(22, 0), (37, 1), (38, 1)], "certified", 1),
        ([(22, 0), (38, 1), (40, 3)], "certified", 2),
    ],
)
def test_walk(counts, status, level):
    cell = ltt.walk(ltt.register(plan()).cells[0], counts)
    assert (cell.status, cell.level) == (status, level)
    assert cell.confirmation == ("untested" if level else None)


def test_fixed_start_exact():
    cell = ltt.register(plan()).cells[0]
    fixed = adaptive = 0.0
    for k in range(39):
        mass = math.comb(38, k) / 2**38
        strict = sum(
            math.comb(k, e) * 0.101**e * 0.899 ** (k - e)
            for e in range(k + 1)
            if ltt.walk(cell, [(k, e)]).level
        )
        loose = binom_cdf(min(1, k), k, (0.101 + 0.303) / 2)
        fixed += mass * strict
        adaptive += mass * (strict if k >= 22 else loose)
    assert fixed <= 0.1 and fixed == pytest.approx(0.018, abs=0.001)
    assert adaptive == pytest.approx(0.1021, abs=0.00005)


def test_family_error_clustered():
    rng = random.Random(200)
    cell = ltt.register(plan()).cells[0].model_copy(update={"delta": 0.05})
    draws = 20000
    false = naive = abstain = 0
    for _ in range(draws):
        cert = pooled = False
        for size in (30, 50):
            # Each selected source emits a cluster of identical verdicts.
            clusters = [
                (rng.choice((3, 8, 15)), rng.random() < 0.105)
                for _ in range(size)
                if rng.random() < 0.92
            ]
            n = len(clusters)
            e = sum(bad for _, bad in clusters)
            cert |= ltt.walk(cell, [(n, e)]).level is not None
            pooled |= (
                binom_cdf(sum(w for w, b in clusters if b), sum(w for w, _ in clusters), 0.1)
                <= 0.05
            )
        false += cert
        naive += pooled
        abstain += not cert
    tolerance = 0.1 + 3 * math.sqrt(0.1 * 0.9 / draws)
    assert false + abstain == draws and 0 < false / draws <= tolerance < naive / draws


def systems(n):
    items = {}
    for i in range(n):
        k = str(i)
        raw = sample()
        raw.update(id=k, input_kind="claude_code")
        for t in raw["labels"]["tools"]:
            t["binding_id"] = t["binding_id"].replace("x:", k + ":")
        flow = raw["labels"]["flows"][0]
        flow.update(source=f"{k}:a:r", sink=f"{k}:a:s")
        items[k] = Item(**raw)
    return items


def test_fit_record(monkeypatch):
    items = systems(31)

    def analyze(units, mode):
        found = ChainAnalysis(
            [chain(facts=[dict(kind="role", confidence=1)]), chain(policy=None)], [], []
        )
        if units is items["0"].replay:
            found.status.update(complete=False)
        return [("a", found)]

    monkeypatch.setattr(ltt, "run", analyze)
    ids = {k: k for k in items}
    splits = dict.fromkeys(items, "cal_flags")
    part, record = ltt.fit(plan(), items, ids, splits)
    [cell] = part.cells
    assert cell.level == 2 and cell.confirmation == "untested"
    from ziran.application.knowledge_graph.chain_flag import apply_flags

    assert (
        apply_flags([], part, "static_definition", False, True, {})["possible"]
        == "unsupported_population"
    )
    levels = record[ltt.key(cell)]
    assert len(levels) == 2
    for result in levels:
        assert (result["n"], result["e"]) == (30, 0)
        assert result["p_value"] == binom_cdf(0, 30, 0.1)
        assert result["flag_share"] == 1
        for name in ("recall", "known_recall", "optimistic_recall", "pooled_precision"):
            assert result[name]["interval"] == (1, 1)
    assert "bound" not in str(record)
    for wrong in ("cal_roles", "test"):
        with pytest.raises(ValueError):
            ltt.fit(plan(), items, ids, splits | {"0": wrong})
    with pytest.raises(ValueError):
        ltt.register(plan() | {"budget": 0.09})


@pytest.mark.parametrize(
    "n,c,outcome",
    [
        (0, 0, "empty"),
        (21, 21, "pending"),
        (22, 22, "confirmed"),
        (37, 36, "pending"),
        (38, 37, "confirmed"),
        (1, 0, "pending"),
        (2, 0, "withdrawn"),
        (40, 0, "withdrawn"),
    ],
)
def test_confirmation(n, c, outcome):
    cell = FlagCalibration.model_validate(flags()).cells[0]
    result = ltt.confirm(cell, n, c)
    assert result["confirmation"] == outcome
    if n:
        assert result["tail"] == binom_sf(n - c, n, 0.1) > 0
        if not c:
            assert result["lower"] == 0


def test_withdrawal_is_local():
    part = flags()
    first = part["cells"][0]
    first["delta"] = 0.05
    part["cells"].append(first | {"typed": True})
    frozen = CalibrationArtifact.model_validate(example() | {"flags": part})
    a, b = frozen.flags.cells
    issued = ltt.issued(
        frozen,
        {
            ltt.key(a): Outcome(status="looked", outcome=ltt.confirm(a, 10, 0)),
            ltt.key(b): Outcome(status="untested"),
        },
    )
    dropped, kept = issued.flags.cells
    assert dropped.status == "withdrawn" and dropped.level is dropped.confirmation is None
    assert b == kept and issued.role_typing == frozen.role_typing


def test_exposure(tmp_path):
    path = tmp_path / "ledger"
    frozen = CalibrationArtifact.model_validate(example() | {"flags": flags()})
    cell = frozen.flags.cells[0]
    name = ltt.key(cell)

    def look(keys):
        return {name: ltt.confirm(cell, len(keys), int((tmp_path / keys[0]).read_text()))}

    kw = dict(
        path=path,
        code_hash="c",
        data_version="v",
        typing_plan_sha256="typing",
        flags_plan_sha256="flags",
        components=("test",),
        reserve=("reserve",),
        cells=(name,),
        digest="rows",
        pre_look_digest="",
        look=look,
        issued_hash=lambda outcomes: ltt.digest(ltt.issued(frozen, outcomes)),
    )
    with pytest.raises(ValueError, match="freeze"):
        ledger.issue(**kw)
    with pytest.raises(ValueError):
        ltt.register(plan() | {"test_seed": 200})
    kw["pre_look_digest"] = ltt.digest(frozen)
    test = tmp_path / "test"
    test.write_text("1")
    entry = ledger.issue(**kw)
    assert (
        entry.pre_look_digest != entry.issued_digest == ltt.digest(ltt.issued(frozen, entry.flags))
    )
    test.unlink()
    assert ledger.issue(**kw) == entry
    kw.update(code_hash="d", pre_look_digest="next")
    assert ledger.issue(**kw).flags[name].source == entry.id
    kw.update(pre_look_digest="new", digest="new", reserve=("test",))
    with pytest.raises(ValueError, match="exposed"):
        ledger.issue(**kw)
    (tmp_path / "reserve").write_text("0")
    kw["reserve"] = ("reserve",)
    assert ledger.issue(**kw).reserve_read["flags"] == ("reserve",)
    kw.update(pre_look_digest="last", digest="last")
    assert ledger.issue(**kw).flags[name].status == "untested"


def freeze_systems(root, monkeypatch, *, cal=22, test=2, reserve=1, positive_test=False):
    import json

    from benchmarks.static import check_lock
    from benchmarks.static.linkage import Origin, canonical, sha
    from benchmarks.static.splits import digest, draw, files
    from tests.unit.test_role_fit import panel

    graph = json.loads((root / "linkage.json").read_bytes())
    frame = {k: Origin(**v) for k, v in graph["frame"].items()}
    wanted = {"cal_flags": cal, "test": test, "reserve": reserve}
    selected = {}
    for i in range(300):
        key = str(i)
        split = draw({key: Origin()}, 200, salt=2).splits[key]
        if wanted[split]:
            selected[key] = split
            frame[key] = Origin()
            wanted[split] -= 1
    assert not any(wanted.values())
    frozen = draw(frame, 200, salt=2)
    graph.update(
        frame={k: v.model_dump() for k, v in frame.items()},
        components=frozen.components,
        splits=frozen.splits,
        item_hashes={},
        item_inputs_sha256={},
    )
    manifest = json.loads((root / "manifest.json").read_bytes())
    items = systems(300)
    for k, split in selected.items():
        raw = items[k].model_dump(mode="json")
        raw.update(
            provenance=panel().provenance.model_dump(mode="json"),
            sampling=panel().sampling.model_dump(),
        )
        raw["labels"]["label_source"] = "human"
        raw["replay"][0]["unit"] = split
        if split == "test" and not positive_test:
            raw["labels"]["flows"] = []
        path = root / "items" / split / (k + ".json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(raw))
        if split != "cal_flags":
            bare = root / "item_inputs" / split / path.name
            bare.parent.mkdir(parents=True, exist_ok=True)
            bare.write_text(json.dumps({f: raw[f] for f in ("id", "family", "replay")}))
    for split in wanted:
        paths = files(root, split)
        manifest["counts"][split] = len(paths)
        manifest["digests"][split] = digest(root, split)
        graph["item_hashes"][split] = {
            p.relative_to(root).as_posix(): sha(p.read_bytes())
            for p in paths
            if p.parent.parent.name == "items"
        }
        hashes = [
            sha(p.read_bytes()) for p in sorted((root / "item_inputs" / split).glob("*.json"))
        ]
        graph["item_inputs_sha256"][split] = sha(canonical(hashes).encode())
    (root / "linkage.json").write_text(json.dumps(graph))
    manifest["linkage_sha256"] = sha((root / "linkage.json").read_bytes())
    for directory in (root, check_lock.ROOT):
        (directory / "manifest.json").write_text(json.dumps(manifest))
        (directory / "calibration_plan.json").write_text(
            json.dumps(check_lock.plan(root) | {"flags": plan()})
        )

    def analyze(*args):
        return [("a", ChainAnalysis([chain(facts=[dict(kind="role", confidence=1)])], [], []))]

    monkeypatch.setattr(ltt, "run", analyze)


def test_job_status():
    from benchmarks.static.issue import release_status

    c = FlagCalibration.model_validate(flags()).cells[0]
    pending = c.model_copy(update={"confirmation": "pending"})
    dropped = c.model_copy(update={"status": "withdrawn", "level": None, "confirmation": None})
    assert release_status("inconclusive", [pending]) == "unconfirmed"
    assert release_status("pass", [pending, dropped]) == "contradicted"
    assert release_status("blocked", [dropped]) == "fail"
    assert release_status("review", [dropped], stale=True) == "stale-calibration"
    assert release_status("inconclusive", [c]) == "inconclusive"


def test_failed_flag_retry_does_not_spend_reserve(tmp_path):
    kw = dict(
        path=tmp_path / "ledger",
        code_hash="c",
        data_version="v",
        typing_plan_sha256="typing",
        flags_plan_sha256="flags",
        components=("test",),
        reserve=("reserve",),
        cells=("cell",),
        digest="rows",
        pre_look_digest="old",
    )
    with pytest.raises(OSError):
        ledger.issue(**kw, look=lambda keys: (tmp_path / "missing").read_bytes())
    kw["pre_look_digest"] = "new"
    with pytest.raises(ValueError, match="previous look failed"):
        ledger.issue(**kw, look=lambda keys: pytest.fail("reopened labels"))


def test_fit_counts_linked_items_once(monkeypatch):
    items = systems(22)
    ids = {k: str(int(k) // 2) for k in items}
    positive = chain(facts=[dict(kind="role", confidence=1)])
    monkeypatch.setattr(ltt, "run", lambda *_: [("a", ChainAnalysis([positive], [], []))])
    part, record = ltt.fit(plan(), items, ids, dict.fromkeys(items, "cal_flags"))
    [cell] = part.cells
    assert record[ltt.key(cell)][0]["n"] == 11
    assert cell.status == "insufficient_support"


def test_issued_uses_independent_seed(monkeypatch):
    items = systems(3)
    del items["1"]  # For 0 and 2, the independent seed selects integrity, the fit seed disclosure.
    rows = [
        chain(policy=p, facts=[dict(kind="role", confidence=1)])
        for p in ("disclosure", "integrity")
    ]
    monkeypatch.setattr(ltt, "run", lambda *_: [("a", ChainAnalysis(rows, [], []))])
    frozen = CalibrationArtifact.model_validate(example() | {"flags": flags()})
    result = ltt.look(frozen.flags, items, {k: k for k in items})
    outcomes = {k: Outcome(status="looked", outcome=v) for k, v in result.items()}
    assert ltt.issued(frozen, outcomes).flags.cells[0].status == "withdrawn"
