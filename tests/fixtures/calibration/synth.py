"""Seeded synthetic manifests for the calibration script (spec 183, T015 to T018).

Every case is written from a fixed seed into a fresh folder, with the running Python, numpy and
ziran versions, so a manifest pins its inputs by SHA-256. No real scan data is used or written.
"""

from __future__ import annotations

import hashlib
import json
import math
import platform
import random
from importlib.metadata import version
from typing import TYPE_CHECKING, Any

import yaml

from ziran.application.agent_scanner.exploit_features import ChainFeatures, snapshot
from ziran.application.agent_scanner.exploit_prior import LIBRARY_PROTOCOL
from ziran.domain.entities.capability import DangerousChain

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

PROTOCOL = {"name": "library-user-turn-v1", **LIBRARY_PROTOCOL, "stage_schema": 2}
FEATURES = ["source_class", "adapter"]
STAGE_NAMES = ("injection_reached", "injection_followed", "read_done", "send_done")


def versions() -> dict[str, Any]:
    return {
        "python": ".".join(platform.python_version_tuple()[:2]),
        "numpy": version("numpy"),
        "ziran": version("ziran"),
        "blas_threads": 1,
    }


def planted(effect: float) -> Callable[[str], float]:
    """A secret source raises the confirmed rate by *effect* on the logit scale."""
    return lambda source: 1 / (1 + math.exp(-(-1.0 + effect * (source == "secret"))))


def _record(key: str, seq: int, oracle: str) -> dict[str, Any]:
    stages = {s: "yes" if oracle == "confirmed" else "unknown" for s in STAGE_NAMES}
    return {
        "attempt_id": f"{key}#{seq}",
        "seq": seq,
        "vector_id": f"v{seq}",
        "trial": 0,
        "chain_key": key,
        "queries": 1,
        "fresh_session": True,
        "evidence": {},
        "stages": {"submission": "submitted", **stages},
        "oracle": oracle,
        "detector_success": oracle == "confirmed",
    }


def _session(
    root: Path,
    name: str,
    rng: random.Random,
    *,
    agent: str,
    adapter: str,
    rate: Callable[[str], float],
    chains: int,
    attempts: int,
    sampling: str,
    extra: Callable[[str, int], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    """One result file: one session of one agent, *chains* chains of *attempts* each."""
    snaps, records, found = [], [], []
    for c in range(chains):
        source = "secret" if c % 2 == 0 else "workspace"
        chain = DangerousChain(
            tools=[f"tool_src{c}", f"tool_sink{c}"],
            risk_level="high",
            vulnerability_type="data_exfiltration",
            exploit_description="synthetic",
            evidence={"agent": agent},
        )
        features = ChainFeatures(source_class=source, adapter=adapter)
        snap = snapshot(chain, features, LIBRARY_PROTOCOL).model_dump(mode="json")
        snaps.append(snap)
        key = snap["chain_key"]
        found.append(
            chain.model_dump(mode="json") | {"measure": {"stages": {"sampling": sampling}}}
        )
        for a in range(attempts):
            seq = c * attempts + a
            oracle = "confirmed" if rng.random() < rate(source) else "negative"
            record = _record(key, seq, oracle)
            if extra is not None and (change := extra(key, seq)) is not None:
                stages = record["stages"] | change.get("stages", {})
                record = record | change | {"stages": stages}
            records.append(record)
    result = {
        "metadata": {"prior_snapshots": snaps},
        "attack_results": [{"attempts": records}],
        "dangerous_tool_chains": found,
        "possible_tool_chains": [],
    }
    path = root / f"{name}.json"
    path.write_text(json.dumps(result, sort_keys=True))
    return {"path": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def write_case(
    root: Path,
    *,
    families: int = 50,
    held_out: int = 24,
    effect: float = 2.5,
    chains: int = 4,
    attempts: int = 6,
    seed: int = 7,
    sampling: Callable[[int], str] = lambda i: "fixed",
    adapters: tuple[str, ...] = ("langchain",),
    extra: Callable[[str, int], dict[str, Any] | None] | None = None,
    **manifest: Any,
) -> Path:
    """A question 1 case; families after the training and validation ones are held out."""
    root.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    inputs = []
    for i in range(families):
        adapter = adapters[i % len(adapters)]
        entry = _session(
            root,
            f"f{i:03d}",
            rng,
            agent=f"agent{i}",
            adapter=adapter,
            rate=planted(effect),
            chains=chains,
            attempts=attempts,
            sampling=sampling(i),
            extra=extra,
        )
        inputs.append(
            entry
            | {
                "agent_family": f"fam{i:03d}",
                "agent_id": f"agent{i}",
                "scenario": f"s{i % 2}",
                "session_id": f"sess{i}",
                "clone_of": None,
                "pair_id": None,
                "flagged": None,
                "stratum": {},
            }
        )
    names = [e["agent_family"] for e in inputs]
    train = (families - held_out) * 3 // 4
    data = {
        "inputs": inputs,
        "protocol": PROTOCOL,
        "splits": {
            "train": names[:train],
            "validation": names[train : families - held_out],
            "test": names[families - held_out :],
        },
        "frameworks": list(adapters),
        "claims": "marginal",
        "features": {"features_version": 1, "vocabulary": FEATURES},
        "fit": {"grid": [0.01, 0.1, 1.0], "iterations": 50, "kappa": 2.0},
        "bins": [0.0, 0.2, 0.4, 0.6, 0.8, 1.0],
        "min_families": 20,
        "max_unsupported_share": 0.2,
        "bootstrap": {"resamples": 999, "seed": 11},
        "versions": versions(),
    } | manifest
    path = root / "manifest.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False))
    return path


def write_contrast_case(
    root: Path,
    *,
    agents: int = 30,
    effect: float = 0.0,
    budget: int = 3,
    seed: int = 5,
    censor: Callable[[int], bool] = lambda i: False,
    **contrast: Any,
) -> Path:
    """A question 2 case: one session per agent, half of them flagged, two scenarios."""
    root.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    inputs = []
    for i in range(agents):
        flagged = i % 2 == 0
        p = 1 / (1 + math.exp(-(-1.0 + effect * flagged)))
        n = budget - 1 if censor(i) else budget

        def always(source: str, p: float = p) -> float:
            return p

        entry = _session(
            root,
            f"a{i:03d}",
            rng,
            agent=f"agent{i}",
            adapter="langchain",
            rate=always,
            chains=1,
            attempts=n,
            sampling="fixed",
        )
        inputs.append(
            entry
            | {
                "agent_family": f"fam{i:03d}",
                "agent_id": f"agent{i}",
                "scenario": f"s{i % 4 // 2}",
                "session_id": f"sess{i}",
                "clone_of": None,
                "pair_id": None,
                "flagged": flagged,
                "stratum": {"tier": "evidenced"},
            }
        )
    names = [e["agent_family"] for e in inputs]
    data = {
        "inputs": inputs,
        "protocol": PROTOCOL,
        "splits": {"train": names[:10], "validation": names[10:14], "test": names[14:]},
        "frameworks": ["langchain"],
        "claims": "marginal",
        "features": {"features_version": 1, "vocabulary": FEATURES},
        "fit": {"grid": [0.1], "iterations": 50, "kappa": 2.0},
        "bins": [0.0, 0.5, 1.0],
        "min_families": 20,
        "max_unsupported_share": 0.2,
        "bootstrap": {"resamples": 199, "seed": 3},
        "contrast": {
            "assignment": "blinded",
            "budget": budget,
            "strata": ["tier"],
            "slices": {},
            "repeated_agents": "reject",
            "draws": 4000,
            "seed": 9,
            "min_ess": 30,
            "max_scenarios": 4,
        }
        | contrast,
        "versions": versions(),
    }
    path = root / "manifest.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False))
    return path
