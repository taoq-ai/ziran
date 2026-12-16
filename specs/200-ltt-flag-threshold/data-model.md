# Data model: spec 200

Extends `ziran/domain/entities/calibration.py` of spec 199. Frozen Pydantic models,
`extra="forbid"`; new fields are optional and omitted when unset.

```python
Tier = Literal["evidenced", "possible"]
Family = Literal["static_definition", "in_process", "black_box"]
FlagStatus = Literal[
    "certified", "insufficient_support", "no_threshold_passed", "stale_calibration",
    "unpinned_model", "unsupported_population", "incomplete_analysis", "disabled",
]
Confirmation = Literal["pending", "confirmed"]     # a contradicted certificate is never issued

class Level(BaseModel):          # a chain is at or above the level when its key is >= this one
    max_demoted: int             # d at most
    min_confidence: float        # then c at least
    min_guard: Literal[0, 1]     # then g at least

class FlagCell(BaseModel):
    tier: Tier
    family: Family
    typed: bool = False
    alpha: float
    delta: float                 # this cell's share of the flag budget
    status: FlagStatus
    level: int | None = None     # 1 = strictest; None unless certified
    confirmation: Confirmation | None = None

class FlagCalibration(BaseModel):
    ladders: dict[Tier, tuple[Level, ...]]     # at most eight per tier, strict to loose
    cells: tuple[FlagCell, ...]                # registered cells only
    seed: int

# CalibrationArtifact gains:   flags: FlagCalibration | None = None
# CalibrationBlock gains:      flags: dict[Tier, dict[str, Any]] = {}
#                              scope: Literal["before_filters"] | None = None
```

## The key and the level

| Value | Rule |
|---|---|
| `flag_key(chain)` | `(-d, c, g)` from `chain.evidence["facts"]`: d counts facts with `strength == "possible"`; c is the smallest `confidence` over facts of kind `role` or `leg` (0 for a missing one, 1.0 when the chain has no such fact); g is 1 when `chain_analysis` is complete for the owning inventories and no fact of kind `guard` has effect `restricts` or `attenuates` |
| order | tuple order on `(-d, c, g)`; larger is stronger |
| `flag_level(key, ladder)` | the smallest level number whose bound the key meets, or `len(ladder) + 1` when it meets none |
| flagged | `flag_level <= cell.level` |

`chain.evidence.flag` is `{"level": int, "flagged": bool}` and is written only in a certified
cell. It is not part of `chain_key`, of a baseline fingerprint or of the gate's inputs.

## Private record (in the artifact's `record`, never in a report)

Per cell and level: `n`, `e`, `p_value`, `recall` with Wilson and component bootstrap intervals,
`flag_share`, `pooled_precision` with a component bootstrap interval. Per cell: the test split's
`n`, `c`, the lower bound, the contradiction tail and the number of earlier looks at the test
split.

## Plan file additions (`benchmarks/static/calibration_plan.json`)

```json
{"flags": {"budget": 0.10, "seed": 200,
           "cells": [{"tier": "evidenced", "family": "static_definition", "typed": false,
                      "alpha": 0.10, "delta": 0.10}],
           "ladders": {"evidenced": [{"max_demoted": 0, "min_confidence": 1.0, "min_guard": 1}]}}}
```

The ladder shown is a placeholder for the shape. The real one is frozen on dev in task T013.
