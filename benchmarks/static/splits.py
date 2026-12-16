import json
import random
from collections import Counter, defaultdict
from pathlib import Path

from .linkage import Origin, components, sha
from .schema import Item, Manifest, Model, PanelRecord, Split

BANDS = {
    "systems": {"cal_flags": (0, 34), "test": (34, 67), "reserve": (67, 100)},
    "providers": {"cal_roles": (0, 50), "test": (50, 75), "reserve": (75, 100)},
}


class Draw(Model):
    splits: dict[str, Split]
    components: dict[str, str]
    hubs: tuple[str, ...]
    items: tuple[str, ...]
    panels: tuple[str, ...]
    exclusions: tuple[str, ...]
    quarantined: tuple[str, ...]


def draw(frame: dict[str, Origin], seed: int, common: tuple[str, ...] = (), salt: int = 1) -> Draw:
    initial = {k: v for k, v in frame.items() if v.kind not in ("quota", "post_freeze")}
    counts = Counter(p for v in initial.values() for p in set(v.providers))
    hubs = tuple(
        sorted(
            k for k, n in counts.items() if n > 0.05 * sum(not v.provider for v in initial.values())
        )
    )
    ids = components(initial, common)
    groups = defaultdict(list)
    for k in sorted(initial):
        groups[ids[k]].append(k)
    splits = {}
    items = []
    panels = []
    excluded = [*common, *hubs]
    quarantine = []
    for cid, members in sorted(groups.items()):
        systems = [k for k in members if not frame[k].provider]
        band = "systems" if systems else "providers"
        value = int(sha(f"{salt}:{cid}".encode()), 16) % 100
        split = next(k for k, (lo, hi) in BANDS[band].items() if lo <= value < hi)
        if any(
            frame[k].kind != "uniform"
            or frame[k].assisted
            or k in hubs
            or set(frame[k].providers).intersection(hubs)
            for k in members
        ):
            split = "dev"
        splits.update(dict.fromkeys(members, split))
        eligible = [k for k in (systems or members) if frame[k].eligible]
        random.Random(f"{seed}:{cid}").shuffle(eligible)
        picked = eligible[: 3 if systems else 1]
        (items if systems else panels).extend(picked)
        excluded.extend(k for k in (systems or members) if k not in picked)
    late = {k: v for k, v in frame.items() if k not in initial}
    joined = components(frame, common)
    for k, o in sorted(late.items()):
        touched = [i for i in initial if joined[i] == joined[k]]
        if touched and any(splits[i] != "dev" for i in touched):
            quarantine.append(k)
            continue
        ids[k] = ids[touched[0]] if touched else joined[k]
        splits[k] = (
            "dev"
            if touched
            or any(v.assisted or v.generated for i, v in late.items() if joined[k] == joined[i])
            else "challenge"
        )
        if sum(ids[i] == ids[k] for i in items) < 3:
            items.append(k)
        else:
            excluded.append(k)
    return Draw(
        splits=splits,
        components=ids,
        hubs=hubs,
        items=items,
        panels=panels,
        exclusions=excluded,
        quarantined=quarantine,
    )


def files(root: Path, split: Split) -> list[Path]:
    return [p for d in ("items", "panels") for p in sorted((root / d / split).glob("*.json"))]


def digest(root: Path, split: Split) -> str:
    return sha(
        json.dumps(
            [(p.relative_to(root).as_posix(), sha(p.read_bytes())) for p in files(root, split)]
        ).encode()
    )


def build_manifest(root: Path) -> Manifest:
    return Manifest(
        data_version="static-dev",
        salt_version=1,
        bands=BANDS,
        linkage_sha256=sha((root / "linkage.json").read_bytes()),
        hubs=(),
        common_tools=(),
        exclusions=(),
        quarantined=(),
        digests={"dev": digest(root, "dev")},
        counts={"dev": len(files(root, "dev"))},
        rubric_version="v",
        canary="static-dev",
    )


def verify(root: Path, split: Split) -> Manifest:
    m = Manifest.model_validate_json((root / "manifest.json").read_bytes())
    if (
        sha((root / "linkage.json").read_bytes()) != m.linkage_sha256
        or digest(root, split) != m.digests.get(split)
        or len(files(root, split)) != m.counts.get(split)
    ):
        raise ValueError("manifest mismatch")
    return m


def load(root: Path, split: Split) -> tuple[dict[str, Item], dict[str, str]]:
    verify(root, split)
    graph = json.loads((root / "linkage.json").read_bytes())
    ids = graph["components"]
    placements = graph["splits"]
    if not graph["canary"] or len({(ids[k], v) for k, v in placements.items()}) != len(
        set(ids.values())
    ):
        raise ValueError("split overlap")
    items = {}
    seen = set()
    for path in files(root, split):
        if path.parent.parent.name == "panels":
            panel = PanelRecord.model_validate_json(path.read_bytes())
            panel.check_split(split)
            key = panel.provider_id
            if panel.component != ids[key] or any(b.label is None for b in panel.bindings):
                raise ValueError("invalid panel")
        else:
            item = Item.model_validate_json(path.read_bytes())
            item.check_split(split, placements)
            key = item.id
            items[key] = item
        if key in seen or placements[key] != split:
            raise ValueError("invalid split")
        seen.add(key)
    return items, ids
