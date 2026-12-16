# Data model: spec 199

All models are frozen Pydantic models with `extra="forbid"`. New fields on existing Pydantic
models are optional and excluded from the dump when absent, with the `exclude_if` pattern
`phase.py` already uses (a bare `None` default would write `null`). `AnalysisReport` is a
dataclass: its field defaults to `None` and the audit's JSON writer omits the key.

## `ziran/domain/entities/calibration.py` (new)

```python
Role = Literal["source", "egress", "exec", "high_impact"]
Family = Literal["static_definition", "in_process", "black_box"]
Profile = Literal["rules"]                      # the only supported profile
RoleStatus = Literal["calibrated", "insufficient_support", "no_informative_threshold"]
PartStatus = Literal[
    "applied", "stale_calibration", "unsupported_profile", "unsupported_population"
]

class RoleEntry(BaseModel):
    status: RoleStatus
    alpha: float                          # in (0, 1)
    delta: float                          # in (0, 1)
    threshold: float | None = None        # in (0, 1]; required iff status == "calibrated"

class Scorer(BaseModel):
    profile: str                          # anything but "rules" gives unsupported_profile
    table: dict[Role, dict[str, float]]   # (role, evidence source) -> score in [0, 1]

class RoleCalibration(BaseModel):
    population: str                       # the typing population sentence (FR-007)
    plan_sha256: str                      # hash of the plan's typing section
    budget: float                         # the registered typing budget; role deltas sum to at most it
    scorer: Scorer
    roles: dict[Role, RoleEntry]          # one pooled entry per role
    families: tuple[Family, ...]          # families present in the calibration panel

class CalibrationArtifact(BaseModel):
    schema_version: Literal[1] = 1
    nonce: str                            # 32 fresh random bytes as 64 lowercase hex digits
    data_version: str
    manifest_sha256: str                  # spec 198 manifest at issuance
    code_hash: str
    role_typing: RoleCalibration | None = None
    # spec 200 adds: flags
    # No private measurement is in this model. The fit writes them to a separate record file
    # that no run loads, and an artifact carrying any other key is rejected (extra="forbid").

class CalibrationBlock(BaseModel):        # what a report carries; built from a whitelist
    artifact_digest: str
    data_version: str
    code_hash: str
    family: Family | None                 # FR-019
    typed: bool                           # the run's mode
    role_typing: RoleBlock | None = None

class RoleBlockEntry(BaseModel):          # per role; no threshold
    status: RoleStatus
    alpha: float
    delta: float

class RoleBlock(BaseModel):
    status: PartStatus
    profile: str
    population: str
    plan_sha256: str
    roles: dict[Role, RoleBlockEntry]
```

Validators: a `calibrated` entry has a threshold above 0 and no other entry has one; α and δ are
finite and inside (0, 1); the role deltas sum to at most `budget`; table values are inside
[0, 1]; the file is at most 1 MiB.

The issuer draws a cryptographically random nonce before freezing each artifact.
Both the pre-look and issued digests bind the nonce. The nonce stays private and
never appears in the lock, reports or plan. The typing plan hash and label-free
roles digest exclude it, so a new file can carry the same report. See rule 8
of ADR 0003.

## Changes to existing models

| Model | Change |
|---|---|
| `EvidenceSource` (`tool_summary.py`) | adds `"calibrated"` |
| `FactSource`, `DemotionReason` (`chain_fact.py`) | add `"calibrated"` and `"calibrated_role"` |
| `_reason` (`chain_fact.py`) | a role fact with source `calibrated` returns `calibrated_role` |
| `AttackKnowledgeGraph` | attributes `calibration: CalibrationArtifact \| None = None` and `added_role_scores: Mapping[str, Mapping[str, float]] \| None = None` (binding id to role to score; no producer in this release); neither is exported in the state |
| `CampaignResult`, `AnalysisReport` | `calibration: CalibrationBlock \| None`, excluded when absent |
| `campaign_from_sarif` (`sarif.py`) | keeps a `calibration` run property |

## Functions

| Function | Where | Returns | Rule |
|---|---|---|---|
| `role_scores(proofs, table)` | `ziran/domain/role_calibration.py` | `dict[Role, float]` | `proofs` is the output of `resolve_roles`; per role, the largest `table[role][p.source]` over its final proofs; 0 for a role that has no final proof, and for the `unknown` source |
| `added_roles(final, scores, entries, removed)` | same | `dict[Role, float]` | roles not in `final`, not in `removed`, whose entry is `calibrated` and whose score is at least the threshold |
| `input_family(...)` | `ziran/application/calibration/family.py` | `Family \| None` | the table of FR-019; `IN_PROCESS_FRAMEWORKS` lives here and `main.py` imports it |
| `hashed_paths(families)` | same | `tuple[str, ...]` | FR-022: the static import closure of each family's entry-point modules inside `ziran`, the `.yaml`, `.yml` and `.json` files in or beneath the directories of closure modules, and the explicit add-list for dynamic imports |
| `code_hash(families)` | `ziran/application/calibration/artifact.py` | `str` | FR-022, over `hashed_paths(families)`; an unreadable source file gives a value that matches nothing |
| `issue(...)` | `benchmarks/static/issue.py` | artifact and lock | the release job's issuance step: validate frozen inputs, fit, write the artifact, write the lock from it; the only writer of the lock |
| `load_artifact(path, scanned_root)`, `block(artifact, family, typed)` | `ziran/application/calibration/artifact.py` | | the option table of `contracts/artifact.md`; `block` copies whitelisted fields only |
| `binom_cdf(k, n, p)`, `binom_sf(k, n, p)` | `ziran/application/stats.py` | `float` | P(X ≤ k) and P(X ≥ k) for X ~ Bin(n, p), each computed directly through the regularised incomplete beta already in the module (`_ibeta`), with the endpoints handled exactly; neither is computed as one minus the other |
| `pac_index(n, alpha, delta)` | `benchmarks/static/role_calibration.py` | `int \| None` | the largest k with `binom_cdf(k, n, alpha) <= delta`, or None |

## Files outside the package

| File | Holds | Public |
|---|---|---|
| `benchmarks/static/calibration_plan.json` | sections `typing` and (spec 200) `flags`, each hashed separately | yes |
| `benchmarks/static/calibration.lock` | the bound hashes of FR-025 | yes |
| `ziran_results/calibration/<data_version>.json` | the artifact | no (git-ignored) |
| `ziran_results/calibration/<data_version>.record.json` | the private record of the fit (counts, bounds, the sensitivity fit, the test-panel report); written by `benchmarks/`, never loaded by a run | no (git-ignored) |
| `ziran_results/label_queue/*.jsonl` | queue rows | no (git-ignored) |

Plan, `typing` section:

```json
{"typing": {"budget": 0.10, "seed": 199, "profile": "rules",
            "roles": {"source": {"alpha": 0.05, "delta": 0.025}, "egress": {"alpha": 0.05, "delta": 0.025},
                      "exec": {"alpha": 0.05, "delta": 0.025}, "high_impact": {"alpha": 0.05, "delta": 0.025}},
            "population": "one provider per provider-only component of frame providers-1, a random panel of three of its uncatalogued tools, a uniform true holder within a panel that has one"}}
```
