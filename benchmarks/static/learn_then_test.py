"""Fixed-sequence component tests and the independent release check."""

from collections.abc import Iterable, Mapping
from typing import Any

from benchmarks.intervals import summary
from ziran.application.knowledge_graph.chain_flag import flag_key, flag_level
from ziran.application.stats import beta_ppf, binom_cdf, binom_sf
from ziran.domain.entities.calibration import CalibrationArtifact, Family, FlagCalibration, FlagCell

from .evaluate import grouped, ratios
from .ledger import Outcome, rows_digest
from .linkage import canonical, priority, sha
from .replay import run
from .rows import scoring_rows
from .schema import Inputs, Item, Mode, Projection, Row, Split


def key(cell: FlagCell) -> str:
    return canonical([cell.tier, cell.family, cell.typed])


def register(plan: dict[str, Any]) -> FlagCalibration:
    cells = [FlagCell(**c, status="insufficient_support") for c in plan["cells"]]
    return FlagCalibration.model_validate(
        plan | {"cells": cells, "plan_sha256": sha(canonical(plan).encode())}
    )


def sample(rows: Iterable[Row], seed: int) -> list[Row]:
    chosen = {}
    for row in rows:
        rank = priority(seed, row.id)
        if row.component not in chosen or rank < chosen[row.component][0]:
            chosen[row.component] = (rank, row)
    return [r for _, r in chosen.values()]


def errors(rows: Iterable[Row]) -> int:
    return sum(r.ambiguous or r.truth != "positive" for r in rows)


def walk(cell: FlagCell, counts: Iterable[tuple[int, int]]) -> FlagCell:
    """A zero-error test is the support check. Never choose a starting level from n."""
    level = 0
    for j, (n, e) in enumerate(counts, 1):
        if j == 1 and binom_cdf(0, n, cell.alpha) > cell.delta:
            return cell.model_copy(
                update=dict(status="insufficient_support", level=None, confirmation=None)
            )
        if binom_cdf(e, n, cell.alpha) > cell.delta:
            break
        level = j
    if not level:
        return cell.model_copy(
            update=dict(status="no_threshold_passed", level=None, confirmation=None)
        )
    return cell.model_copy(update=dict(status="certified", level=level, confirmation="untested"))


class System(Inputs):
    """The frozen inputs needed to route and replay a system without any labels."""

    family: Family | None


def project(
    items: Mapping[str, Item | System], ids: dict[str, str], cell: FlagCell
) -> dict[str, Projection]:
    result = {}
    mode: Mode = "typed" if cell.typed else "default"
    for k, item in items.items():
        if item.family != cell.family:
            continue
        found = scoring_rows(run(item.replay, mode), item, mode, ids[k])
        if found.complete:
            result[k] = found.model_copy(
                update={"rows": tuple(r for r in found.rows if r.tier == cell.tier)}
            )
    return result


def level_of(part: FlagCalibration, r: Row) -> int:
    return flag_level(flag_key(r.facts), part.ladders[r.tier])


def at_level(
    found: dict[str, Projection], part: FlagCalibration, level: int
) -> dict[str, Projection]:
    return {
        k: p.model_copy(update={"rows": tuple(r for r in p.rows if level_of(part, r) <= level)})
        for k, p in found.items()
    }


def votes(found: dict[str, Projection], seed: int) -> tuple[int, int]:
    chosen = sample((r for p in found.values() for r in p.rows), seed)
    return len(chosen), errors(chosen)


def fit(
    plan: dict[str, Any], items: dict[str, Item], ids: dict[str, str], splits: dict[str, Split]
) -> tuple[FlagCalibration, dict[str, Any]]:
    part = register(plan)
    if any(splits[k] != "cal_flags" or not ids[k] for k in items):
        raise ValueError("Expected calibration systems only")
    fitted = []
    record = {}
    for cell in part.cells:
        found = project(items, ids, cell)
        total = sum(len(p.rows) for p in found.values())
        levels = []
        for j in range(1, len(part.ladders[cell.tier]) + 1):
            selected = at_level(found, part, j)
            n, e = votes(selected, part.seed)
            groups = grouped(items, selected, ids, list(selected), cell.tier)
            metrics = [ratios(c) for c in groups.values()]
            descriptions = {
                "pooled_precision" if name == "precision" else name: summary(
                    [m[name] for m in metrics], seed=part.seed
                )
                for name in ("precision", "recall", "known_recall", "optimistic_recall")
            }
            levels.append(
                dict(
                    n=n,
                    e=e,
                    p_value=binom_cdf(e, n, cell.alpha),
                    flag_share=sum(len(p.rows) for p in selected.values()) / total
                    if total
                    else None,
                    **descriptions,
                )
            )
        record[key(cell)] = levels
        fitted.append(walk(cell, ((v["n"], v["e"]) for v in levels)))
    return part.model_copy(update={"cells": tuple(fitted)}), record


def confirm(cell: FlagCell, n: int, c: int) -> dict[str, Any]:
    if not n:
        return dict(n=0, c=0, confirmation="empty", lower=None, tail=None)
    lower = beta_ppf(cell.delta, c, n - c + 1) if c else 0.0
    tail = binom_sf(n - c, n, cell.alpha)
    state = "confirmed" if lower >= 1 - cell.alpha else "withdrawn" if tail < 0.05 else "pending"
    return dict(n=n, c=c, confirmation=state, lower=lower, tail=tail)


def look(part: FlagCalibration, items: dict[str, Item], ids: dict[str, str]) -> dict[str, Any]:
    results = {}
    for cell in part.cells:
        if cell.level is not None:
            selected = at_level(project(items, ids, cell), part, cell.level)
            n, e = votes(selected, part.test_seed)
            results[key(cell)] = confirm(cell, n, n - e)
    return results


def test_digest(part: FlagCalibration, items: dict[str, System], ids: dict[str, str]) -> str:
    # Certification can change even for a cell with no test rows.
    cutoffs = sorted((key(c), c.level) for c in part.cells if c.level is not None)
    rows = rows_digest(
        r.model_dump() | {"level": level_of(part, r)}
        for cell in part.cells
        for p in project(items, ids, cell).values()
        for r in p.rows
    )
    return sha(canonical([cutoffs, rows]).encode())


def digest(artifact: CalibrationArtifact) -> str:
    return sha((canonical(artifact.model_dump(mode="json", exclude_none=True)) + "\n").encode())


def issued(artifact: CalibrationArtifact, outcomes: dict[str, Outcome]) -> CalibrationArtifact:
    part = artifact.flags
    if not part:
        return artifact
    cells = []
    for cell in part.cells:
        if cell.level is not None:
            outcome = outcomes[key(cell)]
            if outcome.status != "untested":
                state = outcome.outcome["confirmation"]
                if state == "withdrawn":
                    cell = cell.model_copy(
                        update=dict(status="withdrawn", confirmation=None, level=None)
                    )
                else:
                    cell = cell.model_copy(update={"confirmation": state})
        cells.append(cell)
    return artifact.model_copy(update={"flags": part.model_copy(update={"cells": tuple(cells)})})
