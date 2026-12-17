import json
import random
from collections import Counter, defaultdict
from pathlib import Path

from ziran.application.calibration.inputs import decode, read_bytes

from .linkage import Origin, components, priority, sha
from .schema import BandKind, Bands, Item, Links, Manifest, Model, PanelRecord, Split

BANDS: Bands = {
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


def panel_bindings(provider: str, bindings: list[str], seed: int) -> tuple[str, ...]:
    return tuple(random.Random(f"{seed}:{provider}").sample(sorted(set(bindings)), 3))


def draw(
    frame: dict[str, Origin],
    seed: int,
    common: tuple[str, ...] = (),
    salt: int = 1,
    *,
    bands: Bands | None = None,
    frozen_components: dict[str, str] | None = None,
) -> Draw:
    if bands is None:
        bands = BANDS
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
    splits: dict[str, Split] = {}
    items: list[str] = []
    panels: list[str] = []
    excluded = [*common, *hubs]
    quarantine = []
    for cid, members in sorted(groups.items()):
        systems = [k for k in members if not frame[k].provider]
        band: BandKind = "systems" if systems else "providers"
        value = int(sha(f"{salt}:{cid}".encode()), 16) % 100
        split = next(k for k, (lo, hi) in bands[band].items() if lo <= value < hi)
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
        if systems:
            random.Random(f"{seed}:{cid}").shuffle(eligible)
        else:
            eligible.sort(key=lambda provider: priority(seed, provider))
        picked = eligible[: 3 if systems else 1]
        (items if systems else panels).extend(picked)
        excluded.extend(k for k in (systems or members) if k not in picked)
    late = {k: v for k, v in frame.items() if k not in initial}
    joined = components(frame, common)
    additions = sorted(late)
    random.Random(seed).shuffle(additions)
    for k in additions:
        touched = [i for i in initial if joined[i] == joined[k]]
        if touched and any(splits[i] != "dev" for i in touched):
            quarantine.append(k)
            continue
        # Legacy draws chose the first touched dev parent in frame order.
        parents = {ids[i] for i in touched}
        frozen = (frozen_components or {}).get(k)
        ids[k] = (
            frozen if frozen is not None and frozen in parents else min(parents, default=joined[k])
        )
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
    rng = random.Random(seed)
    rng.shuffle(items)
    rng.shuffle(panels)
    return Draw(
        splits=splits,
        components=ids,
        hubs=hubs,
        items=tuple(items),
        panels=tuple(panels),
        exclusions=tuple(excluded),
        quarantined=tuple(quarantine),
    )


def files(root: Path, split: Split) -> list[Path]:
    return [p for d in ("items", "panels") for p in sorted((root / d / split).glob("*.json"))]


def _hashes(root: Path, split: Split, items: dict[str, str] | None = None) -> list[tuple[str, str]]:
    if items is None:
        paths = files(root, split)
    else:
        # A role-only look uses the frozen item hashes without opening system labels.
        paths = sorted((root / "panels" / split).glob("*.json"))
    return sorted((items or {}).items()) + [
        (p.relative_to(root).as_posix(), sha(p.read_bytes())) for p in paths
    ]


def digest(root: Path, split: Split) -> str:
    return sha(json.dumps(_hashes(root, split)).encode())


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


def read_manifest(root: Path) -> tuple[Manifest, bytes]:
    data = read_bytes(root / "manifest.json")
    return decode(data, Manifest), data


def verify(root: Path, split: Split, *, panels_only: bool = False) -> Manifest:
    m, _ = read_manifest(root)
    linkage = (root / "linkage.json").read_bytes()
    if sha(linkage) != m.linkage_sha256:
        raise ValueError("manifest mismatch")
    items = None
    if panels_only:
        items = json.loads(linkage).get("item_hashes", {}).get(split, {})
        if not isinstance(items, dict) or any(not k.startswith(f"items/{split}/") for k in items):
            raise ValueError("invalid item hashes")
    hashes = _hashes(root, split, items)
    if sha(json.dumps(hashes).encode()) != m.digests.get(split) or len(hashes) != m.counts.get(
        split
    ):
        raise ValueError("manifest mismatch")
    return m


def load(
    root: Path, split: Split, *, items_only: bool = False
) -> tuple[dict[str, Item], dict[str, str]]:
    paths = files(root, split)
    linkage = (root / "linkage.json").read_bytes()
    graph = json.loads(linkage)
    if items_only:
        # The role look may have been carried. Never reopen those panel files.
        manifest, _ = read_manifest(root)
        paths = [p for p in paths if p.parent.parent.name == "items"]
        hashes = {p.relative_to(root).as_posix(): sha(p.read_bytes()) for p in paths}
        if sha(linkage) != manifest.linkage_sha256 or hashes != graph["item_hashes"][split]:
            raise ValueError("Frozen system inputs differ")
    else:
        manifest = verify(root, split)
    ids = graph["components"]
    placements = graph["splits"]
    frame = {k: Origin.model_validate(v) for k, v in graph["frame"].items()}
    computed = components(
        {k: v for k, v in frame.items() if k in placements}, manifest.common_tools
    )
    if (
        set(placements) != set(ids)
        or set(computed) != set(ids)
        or any(
            len({placements[k] for k in computed if computed[k] == cid}) > 1
            for cid in set(computed.values())
        )
    ):
        raise ValueError("linked origins span splits")
    if not graph["canary"] or len({(ids[k], v) for k, v in placements.items()}) != len(
        set(ids.values())
    ):
        raise ValueError("split overlap")
    items = {}
    seen = set()
    system_components = {ids[k] for k in ids if not frame[k].provider}
    panels: set[str] = set()
    for path in paths:
        if path.parent.parent.name == "panels":
            panel = PanelRecord.model_validate_json(path.read_bytes())
            panel.check_split(split)
            key = panel.provider_id
            if (
                panel.component != ids[key]
                or any(b.label is None for b in panel.bindings)
                or panel.component in system_components | panels
                or panel.rubric_version != manifest.rubric_version
                or (split not in ("dev", "challenge") and len(panel.bindings) != 3)
            ):
                raise ValueError("invalid panel")
            panels.add(panel.component)
        else:
            item = Item.model_validate_json(path.read_bytes())
            item.check_split(split, placements)
            key = item.id
            origin = frame[key]
            if (
                origin.provider
                or origin.kind != item.sampling.kind
                or item.links.model_dump() != origin.model_dump(include=set(Links.model_fields))
                or item.labels.rubric_version != manifest.rubric_version
                or any(
                    t.provider_id and t.provider_id not in item.links.providers
                    for t in item.labels.tools
                )
            ):
                raise ValueError("item differs from frozen frame")
            items[key] = item
        if key in seen or placements[key] != split:
            raise ValueError("invalid split")
        seen.add(key)
    return items, ids
