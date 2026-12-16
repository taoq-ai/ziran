# Data model: spec 199

All models are frozen Pydantic models with `extra="forbid"`. New fields on existing models are
optional and omitted from the dump when unset.

## `ziran/domain/entities/calibration.py` (new)

```python
Role = Literal["source", "egress", "exec", "high_impact"]
Profile = Literal["rules", "hybrid"]
RoleStatus = Literal["calibrated", "insufficient_support", "vacuous"]
ArtifactStatus = Literal[
    "applied", "stale_calibration", "unpinned_model", "unsupported_population", "disabled"
]

class RoleEntry(BaseModel):
    status: RoleStatus
    alpha: float
    delta: float
    threshold: float | None = None        # lambda_r; None unless calibrated
    stratum: str = "pooled"

class Scorer(BaseModel):
    profile: Profile = "rules"
    table: dict[Role, dict[str, float]]   # (role, evidence source) -> score
    prompt_sha256: str | None = None      # hybrid only
    model: str | None = None              # a pinned id, never an alias
    samples: int = 0

class RoleCalibration(BaseModel):
    scorer: Scorer
    roles: dict[str, dict[Role, RoleEntry]]   # stratum ("pooled" or a registered name) -> role -> entry
    families: tuple[str, ...]                 # input families with calibration data

class CalibrationArtifact(BaseModel):
    schema_version: Literal[1] = 1
    data_version: str                     # "static-1.0"
    plan_sha256: str
    code_hash: str
    population: str                       # one sentence, printed in reports
    role_typing: RoleCalibration | None = None
    # spec 200 adds: flags
    record: dict[str, Any] = {}           # private measurements; never copied to a report

class CalibrationBlock(BaseModel):        # what a report carries (FR-021)
    artifact_digest: str                  # sha256 of the artifact file
    data_version: str
    plan_sha256: str
    code_hash: str
    status: ArtifactStatus
    population: str
    profile: Profile | None = None
    roles: dict[Role, dict[str, Any]] = {}    # role -> {"status", "alpha", "delta"}
```

The artifact file is limited to 1 MiB and is rejected above it.

## Changes to existing models

| Model | Change |
|---|---|
| `EvidenceSource` (`tool_summary.py`) | adds `"calibrated"` |
| `FactSource`, `DemotionReason` (`chain_fact.py`) | add `"calibrated"` and `"calibrated_role"` |
| `_reason` (`chain_fact.py`) | a role or leg fact with source `calibrated` returns `calibrated_role` |
| `AttackKnowledgeGraph` | attribute `calibration: CalibrationArtifact \| None = None`; not exported in the state |
| `CampaignResult`, `AnalysisReport` | `calibration: CalibrationBlock \| None = None` |

## Pure functions

| Function | Returns | Rule |
|---|---|---|
| `role_scores(summary, table, votes=None)` | `dict[Role, float]` | per role, the largest `table[role][e.source]` over the summary's evidence for the role, 0 with none; with `votes`, the larger of that and the vote share |
| `role_set(scores, entries, today)` | `frozenset[Role]` | `today` united with each role whose entry is `calibrated` and whose score is at least its threshold |
| `binom_cdf(k, n, p)` | `float` | P(Bin(n, p) ≤ k), exact sum; `ValueError` on bad counts or p outside [0, 1] |
| `pac_index(n, alpha, delta)` (benchmarks) | `int \| None` | the largest k with `binom_cdf(k, n, alpha) <= delta`, or None |
| `code_hash()` | `str` | FR-020; an unreadable source file gives a hash that matches nothing |

## Files outside the package

| File | Holds | Public |
|---|---|---|
| `benchmarks/static/calibration_plan.json` | targets, budgets, seed, strata, minimum counts, registered flag cells (spec 200) | yes |
| `benchmarks/static/calibration.lock` | hashes only (FR-023) | yes |
| `ziran_results/calibration/<data_version>.json` | the artifact, with its private `record` | no (git-ignored) |
| `ziran_results/label_queue/*.jsonl` | queue rows | no (git-ignored) |
