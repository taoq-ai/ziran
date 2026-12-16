# Data model: spec 200

Extends `ziran/domain/entities/calibration.py` of spec 199. Frozen Pydantic models,
`extra="forbid"`; optional fields are excluded from dumps when absent (`exclude_if`).

```python
Tier = Literal["evidenced", "possible"]
FlagStatus = Literal[
    "certified", "insufficient_support", "no_threshold_passed", "withdrawn",
    "stale_calibration", "unsupported_population", "incomplete_analysis",
]
Confirmation = Literal["untested", "empty", "pending", "confirmed"]

class Level(BaseModel):
    max_demoted: int             # >= 0
    min_confidence: float        # in [0, 1]

class FlagCell(BaseModel):
    tier: Tier
    family: Family
    typed: bool = False
    alpha: float                 # in (0, 1)
    delta: float                 # in (0, 1); this cell's share
    status: FlagStatus
    level: int | None = None                 # 1-based; required iff certified
    confirmation: Confirmation | None = None # required iff certified

class FlagCalibration(BaseModel):
    population: str              # the flag population sentence
    plan_sha256: str             # hash of the plan's flags section
    budget: float                # registered flag budget
    seed: int                    # calibration priorities
    test_seed: int               # confirmation priorities; registered before the look
    ladders: dict[Tier, tuple[Level, ...]]   # 1 to 8 per tier, strictly nested
    cells: tuple[FlagCell, ...]  # registered cells only

# CalibrationArtifact gains:   flags: FlagCalibration | None = None
class FlagTierBlock(BaseModel):  # per tier; no count, rate or bound
    status: FlagStatus
    alpha: float | None = None
    delta: float | None = None
    level: int | None = None
    confirmation: Confirmation | None = None

class FlagBlock(BaseModel):
    status: PartStatus           # of the flag part, independent of the role part
    population: str
    plan_sha256: str
    tiers: dict[Tier, FlagTierBlock]

# CalibrationBlock gains:      flags: FlagBlock | None = None
#                              scope: Literal["before_filters"] | None = None
```

Validators: cell shares sum to at most `budget`; one cell per (tier, family, typed); `level` and
`confirmation` are present exactly when the status is `certified`, and the level indexes the
tier's ladder; each ladder is strictly nested, meaning every level's pair is strictly below the
previous one in the order of the next section; all numbers are finite and in range; `test_seed`
differs from `seed`.

## Identity, key and level (`ziran/application/knowledge_graph/chain_flag.py`)

| Function | Rule |
|---|---|
| `row_identity(chain, inventories, owner=None)` | `(source owner, sink owner, tools[0], tools[-1], policy)` for a chain or its JSON; owners from `evidence.scope` decoded as `chain_key` decodes it, else `evidence.agent` twice, else `owner` twice (the audit passes the finding's agent), else the one owner among `inventories` that holds both end tools; `AMBIGUOUS` when none of these gives one answer; `None` when the chain has no `evidence.policy`, has fewer than two tools, is a cycle, or its type is `incomplete_inventory`, a trifecta type or a single-tool finding |
| row, tier and representative | chains with one identity are one row; its tier is the strongest among them; the representative is the first chain of that tier |
| priority (benchmarks) | `sha256(seed, row id)` with spec 198's item-qualified row id; `seed` for calibration, `test_seed` for the look |
| `flag_key(facts)` | `(-d, c)`: d counts facts with `strength == "possible"`; c is the smallest `confidence` over facts with `kind == "role"`, a missing value read as 0.0; 0.0 when there is no role fact; `leg` facts are ignored |
| order | tuple order on `(-d, c)`; larger is stronger |
| meets | `flag_key >= (-level.max_demoted, level.min_confidence)`; equality meets |
| `flag_level(key, ladder)` | the smallest 1-based level the key meets; `len(ladder) + 1` when it meets none |
| flagged | `flag_level <= cell.level` |
| `apply_flags(chains, part, family, typed, complete, inventories, owners)` | works on chain evidence dicts of the whole run (for an audit, all agents after the merge, each with its finding's agent); groups by `row_identity`; writes `flag` on the copies in the row's winning tier when that tier's cell is certified, all with the representative's level; writes nothing on weaker-tier copies or ambiguous chains; returns the per-tier statuses, all `incomplete_analysis` when `complete` is false |

`benchmarks/static/rows.py` (spec 198) calls `row_identity` with the item's inventories and the
replay unit's agent, then maps tools to binding ids and prefixes the item id. `evidence.flag` is not part of `chain_key`, of a baseline fingerprint or of the
gate's inputs.

## Private record (the record file beside the artifact; never loaded by a run, never in a report)

Per cell and level: `n`, `e`, `p_value`, the recall figures of spec 198 with a component
bootstrap interval, `flag_share`, `pooled_precision` with a component bootstrap interval. Per
cell: the look's `n`, `c`, the lower bound, the contradiction tail, and the ledger entry id.

## Plan, `flags` section (`benchmarks/static/calibration_plan.json`)

```json
{"flags": {"budget": 0.10, "seed": 200, "test_seed": 201,
           "population": "endpoint rows of Claude Code definitions in frame systems-1",
           "cells": [{"tier": "evidenced", "family": "static_definition", "typed": false,
                      "alpha": 0.10, "delta": 0.10}],
           "ladders": {"evidenced": [{"max_demoted": 0, "min_confidence": 0.0}]}}}
```

The ladder shown is the default single level that every eligible evidenced row meets. A finer
one is frozen on dev in task T014. The section is hashed on its own, so registering it does not
change the `typing` section's hash.

## Lock additions (`benchmarks/static/calibration.lock`)

`flags_plan_sha256`, and `withdrawn`: the digests of superseded and withdrawn artifacts
(FR-020).
