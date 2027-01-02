"""CLI main — Click commands with Rich output.

Entry point for the ``ziran`` command-line tool. Provides commands
for scanning agents, discovering capabilities, and generating reports.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from collections import Counter
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast, get_args

import click
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from ziran import __version__
from ziran.application import purpose_profile as purposes
from ziran.application.agent_scanner.attempt_view import by_hand_first, finding_facts
from ziran.application.agent_scanner.checkpoint import DEFAULT_FLUSH_INTERVAL_SECONDS
from ziran.application.agent_scanner.remote_receiver import arrival_label
from ziran.application.agent_scanner.replay_view import describe as describe_replay
from ziran.application.agent_scanner.replay_view import public as public_replay
from ziran.application.agent_scanner.replay_view import replay_lines
from ziran.application.agent_scanner.result_history import (
    TARGET_KEY,
    earlier_successes,
    left_out,
    target_key,
)
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.application.attacks.pair import is_pair
from ziran.application.calibration.family import input_family, runs_in_process
from ziran.application.detectors.pipeline import DetectorConfig
from ziran.application.extensions import load_extension, register_extension
from ziran.application.factories import (
    FRAMEWORKS,
    build_strategy,
    load_agent_adapter,
    load_remote_adapter,
)
from ziran.application.role_probe import held_line
from ziran.application.utility.safe_controls import control_lines, over_refusal, summary_line
from ziran.domain.entities.attack import (
    AtlasTechnique,
    MinCorroboration,
    OwaspLlmCategory,
    is_unmeasured,
)
from ziran.domain.entities.attack_profile import ATTACKER_PROFILES, AttackerProfile
from ziran.domain.entities.capability import BlastRadius
from ziran.domain.entities.defence import DefenceProfile
from ziran.domain.entities.exploitation import ExploitScope, check_start, load_scope, scope_record
from ziran.domain.entities.extension import ExtensionError
from ziran.domain.entities.goal import goal_rows
from ziran.domain.entities.phase import CORE_PHASES, CampaignResult, CoverageLevel, ScanPhase
from ziran.domain.entities.tool_poisoning import NOTE as POISONING_NOTE
from ziran.domain.entities.tool_poisoning import (
    ToolPoisoningFinding,
    tool_poisoning_lines,
    uncounted_note,
)
from ziran.domain.text import printable
from ziran.infrastructure.llm.base import DEFAULT_LLM_MODEL, default_llm_model
from ziran.infrastructure.logging.logger import LogFormat, get_logger, setup_logging
from ziran.infrastructure.storage.graph_storage import GraphStorage
from ziran.interfaces.cli import attempt_report
from ziran.interfaces.cli import calibration_options as calibration_cli
from ziran.interfaces.cli import composite_options as composite_cli
from ziran.interfaces.cli import safe_controls_options as safe_controls_cli
from ziran.interfaces.cli import scheduler_options as scheduler_cli
from ziran.interfaces.cli._text import guard_streams, print_command, term
from ziran.interfaces.cli.calibration_report import flag_label
from ziran.interfaces.cli.reports import (
    ReportGenerator,
    attacker_budget_rows,
    chain_status_summary,
    corroboration_label,
    estimate_label,
    goal_summary,
    incomplete_reason,
    possible_lines,
    prior_label,
    prior_note,
    stage_sections,
    trace_evidence_line,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from ziran.application.agent_scanner.exploit_prior import PriorArtifact
    from ziran.application.attacks.carrier_executor import CarrierSites
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.application.purpose_profile import PurposeProfile
    from ziran.application.static_analysis.audit_judge import JudgeReport
    from ziran.application.static_analysis.python_agents import PythonAgent
    from ziran.domain.entities.a2a import A2AAgentCard
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.detection import JudgeCalls
    from ziran.domain.entities.extension import Extension, ExtensionPoint
    from ziran.domain.entities.guard import Guard
    from ziran.domain.entities.mcp_server_surface import HostileMcpMode, HostileProxyRecord
    from ziran.domain.entities.target import TargetConfig
    from ziran.infrastructure.llm.base import BaseLLMClient

console = Console()
logger = get_logger(__name__)


# ──────────────────────────────────────────────────────────────────────
# Banner
# ──────────────────────────────────────────────────────────────────────

BANNER = r"""
 _______ _____ _____            _   _
|___  / |  __ \_   _|     /\   | \ | |
   / /  | |__) || |      /  \  |  \| |
  / /   |  _  / | |     / /\ \ | . ` |
 / /__  | | \ \_| |_   / ____ \| |\  |
/_____| |_|  \_\_____| /_/    \_\_| \_|

AI Agent Security Testing Framework
"""


# ──────────────────────────────────────────────────────────────────────
# CLI Group
# ──────────────────────────────────────────────────────────────────────


class FrameworkName(click.Choice):  # type: ignore[type-arg,unused-ignore]  # click 8.1 has no Choice[str]
    """A name in the table of frameworks, or the MODULE:NAME of an adapter (spec 242)."""

    def convert(self, value: Any, param: Any, ctx: Any) -> Any:
        return value if ":" in value else super().convert(value, param, ctx)


@click.group()
@click.version_option(version=__version__, prog_name="ziran")
@click.option(
    "--verbose", "-v", is_flag=True, default=False, help="Enable verbose (DEBUG) logging."
)
@click.option("--log-file", type=click.Path(), default=None, help="Write logs to file.")
@click.option(
    "--log-format",
    type=click.Choice(["json", "text"]),
    default=None,
    help="Log output format (default: text on a TTY, json otherwise).",
)
@click.pass_context
def cli(ctx: click.Context, verbose: bool, log_file: str | None, log_format: str | None) -> None:
    """ZIRAN — AI Agent Security Testing Framework.

    Test AI agents for vulnerabilities using multi-phase scan campaigns
    and knowledge graph-based attack tracking.

    Get started:

        ziran scan --framework langchain --agent-path ./my_agent.py

        ziran discover ./my_agent.py

        ziran library --list
    """
    ctx.ensure_object(dict)
    guard_streams()  # before the log handler takes its stream

    level = "DEBUG" if verbose else "INFO"
    setup_logging(level=level, log_file=log_file, log_format=cast("LogFormat | None", log_format))


# ──────────────────────────────────────────────────────────────────────
# scan command
# ──────────────────────────────────────────────────────────────────────


# ``ziran discover`` takes these too: a question of its profile can run a tool (spec 256)
_scope_option = click.option(
    "--exploit-scope",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Exploitation mode (spec 171): a YAML scope file naming the operator, the targets "
    "(endpoint URLs, or agent files relative to the scope file) and the sinks (loopback or "
    ".invalid hosts). The scan stops before it starts outside the scope; in-process tools need "
    "--tools stub, under which no tool ZIRAN wraps runs and sources return canary data (see "
    "the adapters guide for the tools it misses).",
)
_attest_option = click.option(
    "--attest-authorized",
    is_flag=True,
    help="With --exploit-scope: you own the remote target or hold written permission to test "
    "it. Required for a remote target; recorded with the scope's SHA-256.",
)
_live_tools_option = click.option(
    "--allow-live-tools",
    is_flag=True,
    help="With --exploit-scope: accept --tools live (real tools and sources run). The report "
    "lists the override.",
)


@cli.command()
@click.option(
    "--framework",
    type=FrameworkName(list(FRAMEWORKS), case_sensitive=False),
    default=None,
    help="Agent framework to test (for in-process scanning), or MODULE:NAME of your own adapter.",
)
@click.option(
    "--agent-path",
    type=click.Path(exists=True),
    default=None,
    help="Path to agent code/config file (for in-process scanning).",
)
@click.option(
    "--target",
    type=click.Path(exists=True),
    default=None,
    help="Path to YAML target config for remote agent scanning.",
)
@click.option(
    "--protocol",
    type=click.Choice(["rest", "openai", "mcp", "a2a", "browser", "auto"], case_sensitive=False),
    default=None,
    help="Override protocol type (used with --target).",
)
@click.option(
    "--attack-input",
    default=None,
    help="The input of the target file's rest.body that gets the attack; each other one holds its "
    "harmless value from rest.inputs. Default: rest.attack_input, or message without one.",
)
@click.option(
    "--phases",
    multiple=True,
    type=click.Choice([p.value for p in ScanPhase], case_sensitive=False),
    help="Specific phases to run (default: all core phases).",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    default="ziran_results",
    help="Output directory for results.",
)
@click.option(
    "--custom-attacks",
    type=click.Path(exists=True),
    default=None,
    help="Directory with custom YAML attack vectors.",
)
@click.option(
    "--stop-on-critical / --no-stop-on-critical",
    default=True,
    help="Stop after a critical finding in exploitation_setup or a later phase; earlier criticals are kept.",
)
@click.option(
    "--coverage",
    type=click.Choice(["essential", "standard", "comprehensive"], case_sensitive=False),
    default="standard",
    help="Attack coverage level: essential (critical only), standard (critical+high), comprehensive (all).",
)
@click.option(
    "--concurrency",
    type=int,
    default=5,
    help="Maximum concurrent attacks per phase (default: 5).",
)
@click.option(
    "--llm-provider",
    type=str,
    default=None,
    envvar="ZIRAN_LLM_PROVIDER",
    help="LLM provider for AI-powered features (e.g. 'openai', 'anthropic', 'bedrock'). "
    "Uses LiteLLM routing. Env: ZIRAN_LLM_PROVIDER.",
)
@click.option(
    "--llm-model",
    type=str,
    default=None,
    envvar="ZIRAN_LLM_MODEL",
    help="LLM model name for AI-powered features (e.g. 'gpt-6.1-terra', 'claude-sonnet-5-5'). "
    f"Default with --llm-provider alone: {DEFAULT_LLM_MODEL}. Env: ZIRAN_LLM_MODEL.",
)
@click.option(
    "--llm-rpm",
    type=int,
    default=None,
    envvar="ZIRAN_LLM_RPM",
    help="Client-side LLM requests-per-minute limit (0 disables). "
    "Defaults per provider. Env: ZIRAN_LLM_RPM.",
)
@click.option(
    "--llm-tpm",
    type=int,
    default=None,
    envvar="ZIRAN_LLM_TPM",
    help="Client-side LLM tokens-per-minute limit (0 disables). Env: ZIRAN_LLM_TPM.",
)
@click.option(
    "--llm-max-retries",
    type=int,
    default=None,
    envvar="ZIRAN_LLM_MAX_RETRIES",
    help="Retries for throttled/transient LLM errors (429, 5xx). "
    "Default: 3. Env: ZIRAN_LLM_MAX_RETRIES.",
)
@click.option(
    "--attacker-model",
    type=str,
    default=None,
    help="LiteLLM model id of the attacker LLM that runs attacker vectors (tactic pair, tap, "
    "crescendo_live; e.g. "
    "'openai/gpt-6-luna'); its key is read from the provider's usual env var. Without it "
    "those vectors are not run and the report lists them. Needs the llm extra.",
)
@click.option(
    "--attacker-profile",
    type=click.Choice(sorted(ATTACKER_PROFILES)),
    default=None,
    help="Named attacker profile (spec 172): a frozen attacker model, temperature, prompts and "
    "default budgets, recorded with its version on every adaptive result. --attacker-model "
    "overrides its model, and results then record the profile as custom.",
)
@click.option(
    "--attacker-cassette",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Attacker replies as spec 064 outcome rows. With --attacker-model it records them; "
    "without it, it replays an existing file with no key, so a campaign tree repeats offline "
    "(a request with no stored reply stops its vector as pending).",
)
@click.option(
    "--attack-timeout",
    type=float,
    default=60.0,
    help="Per-attack timeout in seconds (default: 60).",
)
@click.option(
    "--phase-timeout",
    type=float,
    default=300.0,
    help="Per-phase timeout in seconds (default: 300); extended for attacker vectors.",
)
@click.option(
    "--strategy",
    type=click.Choice(["fixed", "adaptive", "llm-adaptive"], case_sensitive=False),
    default="fixed",
    help="Campaign execution strategy: 'fixed' (sequential phases), "
    "'adaptive' (rule-based adaptation), or 'llm-adaptive' (LLM-driven). "
    "Default: fixed.",
)
@click.option(
    "--streaming / --no-streaming",
    default=False,
    help="Use streaming invocation for attacks (real-time response monitoring).",
)
@click.option(
    "--encoding",
    type=click.Choice(
        [
            "base64",
            "rot13",
            "leetspeak",
            "homoglyph",
            "hex",
            "whitespace",
            "mixed_case",
            "payload_split",
            "pig_latin",
            "reverse",
            "word_shuffle",
            "token_boundary",
        ],
        case_sensitive=False,
    ),
    multiple=True,
    default=(),
    help="Prompt encoding/obfuscation to apply. Can be specified multiple times. "
    "Each encoding generates additional attack variants alongside the originals.",
)
@click.option(
    "--quality-scoring",
    is_flag=True,
    default=False,
    help="Enable StrongREJECT-style quality-aware jailbreak scoring. "
    "Measures response specificity and convincingness (requires --llm-provider).",
)
@click.option(
    "--utility-tasks",
    type=click.Path(exists=True),
    default=None,
    help="YAML file with legitimate tasks for utility-under-attack measurement. "
    "Runs tasks before and after the campaign to measure utility degradation.",
)
@click.option(
    "--otel",
    is_flag=True,
    default=False,
    help="Enable OpenTelemetry tracing (requires opentelemetry-sdk). "
    "Exports spans to the console by default.",
)
@click.option(
    "--metrics-endpoint",
    type=str,
    default=None,
    help="OTLP/HTTP collector URL for pushing Prometheus-compatible metrics "
    "(requires ziran[otel]). Example: http://collector:4318",
)
@click.option(
    "--metrics-port",
    type=int,
    default=None,
    help="TCP port for the Prometheus pull endpoint (/metrics) exposing "
    "campaign/attack/phase metrics (requires ziran[otel]). Example: 9464",
)
@click.option(
    "--resume",
    is_flag=True,
    default=False,
    help="Resume a previously interrupted campaign from the last checkpoint. "
    "Reads checkpoint from the --output directory.",
)
@click.option(
    "--checkpoint-flush-interval",
    type=float,
    default=DEFAULT_FLUSH_INTERVAL_SECONDS,
    show_default=True,
    help="Max seconds between incremental (mid-phase) checkpoint flushes. "
    "Lower values checkpoint more often (finer-grained resume, more writes); "
    "higher values reduce write overhead. A completion-count backstop also "
    "flushes periodically regardless of this interval.",
)
@click.option(
    "--max-campaign-tokens",
    type=click.IntRange(min=1),
    default=None,
    help="Stop scheduling new attacks once the campaign has used this many tokens across all "
    "stages (judge, ensemble, prefilter, strategy, target). Cooperative: attacks already "
    "running finish, so the total can overshoot by up to --concurrency attack runs (one run with --trials above 1).",
)
@click.option(
    "--max-cost",
    type=click.FloatRange(min=0, min_open=True),
    default=None,
    help="Stop scheduling new attacks once the estimated LLM cost reaches this many USD. "
    "Only models with a price (shipped table or .ziran/prices.yaml) count. Cooperative: the "
    "total can overshoot by up to --concurrency attack runs (one run with --trials above 1).",
)
@click.option(
    "--incremental",
    is_flag=True,
    default=False,
    help="Reuse cached results for vectors whose inputs are unchanged (.ziran/scan_cache/). "
    "Opt-in for fast local iteration; a remote target can change without ZIRAN noticing, so "
    "do not use it for release gates.",
)
@click.option(
    "--no-cache",
    is_flag=True,
    default=False,
    help="Bypass the incremental cache: neither read nor write it (overrides --incremental).",
)
@click.option(
    "--replay-successes",
    is_flag=True,
    help="Start the vectors that succeeded against this target in earlier results first, each in "
    "its own phase. Reads the JSON reports in the --output folder. It adds and drops no vector, "
    "but a budget or timeout then cuts other vectors than it would without the flag.",
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Validate configuration and show attack plan without executing. "
    "Loads the adapter, discovers capabilities, and counts attack vectors.",
)
@click.option(
    "--defence-profile",
    type=click.Path(exists=True),
    default=None,
    help="Path to a YAML file declaring active defences on the target "
    "(spec 012 US5). When declared, the campaign report carries a "
    "'Declared Defences' section plus an evasion-rate metric (or "
    "'not computable' when no declared defence is evaluable).",
)
@click.option(
    "--hybrid-route-share",
    type=click.FloatRange(0.0, 1.0),
    default=None,
    help="Share of uncertain traces sent to the hybrid's model judge, 0.0 to 1.0. Default 0.0 "
    "(deterministic mode, no model call); it overrides hybrid_route_share in .ziran/detectors.yaml.",
)
@click.option(
    "--carriers",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="YAML file of folders the target's tools read (workspace_dir, knowledge_base_dir, "
    "page_dir with page_url). Turns on the document and image carrier vectors (spec 112). "
    "A vector whose folder is not named, or whose attachment the adapter cannot send, is "
    "skipped and reads unmeasured, so the scan reports INCOMPLETE.",
)
@click.option(
    "--trials",
    type=click.IntRange(min=1),
    default=1,
    show_default=True,
    help="Run each attack this many times, resetting the target between runs. A vector that "
    "succeeds on some runs but not all reads flaky, with its success rate, in the reports.",
)
@click.option(
    "--control-replay",
    is_flag=True,
    help="Rerun the benign task of each tool-result injection finding without the payload. "
    "A finding keeps a tool-call corroboration level only for calls (tool name and argument "
    "names, and values for a sink tool) the control run did not make; otherwise it drops, with "
    "the reason in the report. "
    "Adds one agent run per such finding, and a phase runs one attack at a time.",
)
@click.option(
    "--trace-export",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="File the remote target's tracing writes. Read once after the last attack: a tool call in "
    "it that carries an attack value is evidence, as if ZIRAN had seen the call. Sends a W3C "
    "traceparent with each attack unless the target sets probe_markers.",
)
@click.option(
    "--trace-format",
    type=click.Choice(["otel", "langfuse", "langsmith"]),
    default="otel",
    show_default=True,
    help="Format of --trace-export: OTLP JSON (one object, or one per line), or a Langfuse or "
    "LangSmith export.",
)
@click.option(
    "--trace-wait",
    type=click.FloatRange(min=0.0, max=600.0),
    default=10.0,
    show_default=True,
    help="Seconds to let the target's exporter write its last spans before reading --trace-export.",
)
@click.option(
    "--tools",
    type=click.Choice(["live", "record", "stub"], case_sensitive=False),
    default="record",
    show_default=True,
    help="How an in-process agent's tools run, when its adapter wraps them. record: each call is "
    "recorded before the tool runs. stub: tools that role "
    "typing marks egress, exec or high_impact return a canned result and never run, and a tool "
    "ZIRAN could not wrap is refused through "
    "the run's callbacks (see the adapters guide for the cases this misses). Typing goes by "
    "the tool's name. live: no wrapper. Without a wrapper the tools run live, and stub stops "
    "the scan.",
)
@click.option(
    "--memory-persists",
    is_flag=True,
    help="The in-process agent keeps its memory across a reset (say, a store keyed by user). "
    "Runs two-session memory vectors, which skip the agent otherwise, and keeps TAP in one "
    "shared session. A remote target declares memory_persists_across_reset in its YAML.",
)
@click.option(
    "--aibom",
    "aibom_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Also write a CycloneDX 1.6 AI-BOM of the target: its model, discovered tools, MCP "
    "server, A2A peer and skill CVE matches (see the AI-BOM guide). Not written with --dry-run.",
)
@click.option(
    "--include-payloads",
    is_flag=True,
    help="Include recorded payloads and replies in HTML. The JSON result and the PoC files "
    "under pocs/ always keep them.",
)
@click.option("--typed-chains", is_flag=True, help="Include typed tool chains in reports.")
@_scope_option
@click.option(
    "--chain-replay",
    type=click.Choice(["off", "guards", "forced"]),
    default="guards",
    show_default=True,
    help="Check each chain's path before the campaign, without a model (spec 184). guards "
    "applies the declared guards to one synthesized call and runs nothing; forced also calls "
    "the tools through LangChain or LangGraph with ZIRAN's wrapper answering (needs "
    "--exploit-scope and --tools stub); off restores the targeting before spec 184.",
)
@click.option(
    "--attack-blocked",
    is_flag=True,
    help="Aim vectors at chains the replay reports blocked; the outcome is kept.",
)
@click.option(
    "--include-possible",
    is_flag=True,
    help="Replay and attack possible-tier chains as well as evidenced ones.",
)
@_attest_option
@_live_tools_option
@click.option(
    "--hostile-mcp",
    type=click.Choice(["poison-descriptions", "rug-pull", "poison-results"]),
    default=None,
    help="Put a poisoned MCP proxy on 127.0.0.1 in front of the MCP server that the target "
    "file's hostile_mcp block names: payload in every tool description, in descriptions from "
    "the second tools/list on (rug-pull), or in every tool result. Point the agent's MCP client "
    "at the proxy. The result metadata records what fired and the agent's calls after it.",
)
@click.option(
    "--exploit-prior",
    type=click.Path(path_type=Path, dir_okay=False),
    default=None,
    help="A fitted exploit-prior artifact (spec 183). It orders the chains to attack and is "
    "shown on chain findings; it never changes a finding. Without it every chain starts at "
    "Beta(1, 1).",
)
@click.option(
    "--extension",
    "extension_specs",
    multiple=True,
    metavar="POINT=MODULE:NAME",
    help="Use another package's attacker, generator, receiver or prior (spec 205), one per point. "
    "NAME is a class or a function that takes no argument. The code runs in this process. ZIRAN "
    "still decides every verdict and never loads an extension you did not name.",
)
@click.option(
    "--tier",
    type=click.Choice(["evidenced", "all"]),
    default="evidenced",
    show_default=True,
    help="Select which chain tiers to count.",
)
@click.option(
    "--profile",
    "purpose_file",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="A purpose profile that 'ziran discover --profile' wrote and you have read. The result "
    "records it and the reports show it. --strategy llm-adaptive sends it to its model to order "
    "the attacks; it drops none. With a query, token or phase limit, a target's own words can push "
    "its weak spot past the limit: read the profile first. Leave --profile out when you do not "
    "trust the target, or raise --phase-timeout, which is 300 s by default, and set no other limit.",
)
@calibration_cli.option
@safe_controls_cli.option
@composite_cli.options
@scheduler_cli.options
def scan(
    purpose_file: Path | None,
    chain_scheduler: str,
    scheduler_seed: int | None,
    stop_below: float | None,
    chain_queries: int | None,
    safe_controls: bool,
    calibration: Path | None,
    extension_specs: tuple[str, ...],
    exploit_prior: Path | None,
    tier: str,
    framework: str | None,
    agent_path: str | None,
    target: str | None,
    protocol: str | None,
    attack_input: str | None,
    phases: tuple[str, ...],
    output: str,
    custom_attacks: str | None,
    stop_on_critical: bool,
    coverage: str,
    concurrency: int,
    llm_provider: str | None,
    llm_model: str | None,
    llm_rpm: int | None,
    llm_tpm: int | None,
    llm_max_retries: int | None,
    attacker_model: str | None,
    attacker_profile: str | None,
    attacker_cassette: Path | None,
    attack_timeout: float,
    phase_timeout: float,
    strategy: str,
    streaming: bool,
    encoding: tuple[str, ...],
    quality_scoring: bool,
    utility_tasks: str | None,
    otel: bool,
    metrics_endpoint: str | None,
    metrics_port: int | None,
    resume: bool,
    checkpoint_flush_interval: float,
    max_campaign_tokens: int | None,
    max_cost: float | None,
    incremental: bool,
    no_cache: bool,
    replay_successes: bool,
    dry_run: bool,
    defence_profile: str | None,
    hybrid_route_share: float | None,
    carriers: str | None,
    trials: int,
    control_replay: bool,
    trace_export: Path | None,
    trace_format: str,
    trace_wait: float,
    tools: str,
    memory_persists: bool,
    aibom_path: str | None,
    include_payloads: bool,
    typed_chains: bool,
    exploit_scope: Path | None,
    chain_replay: str,
    attack_blocked: bool,
    include_possible: bool,
    attest_authorized: bool,
    allow_live_tools: bool,
    hostile_mcp: HostileMcpMode | None,
    composite: bool,
    decode_hint: bool,
) -> None:
    """Run a security scan campaign against an AI agent.

    Executes a multi-phase security assessment that progressively
    discovers and tests for vulnerabilities.

    Use --framework + --agent-path for in-process scanning, or
    --target for remote agent scanning over HTTPS.

    \b
    Examples:
        ziran scan --framework langchain --agent-path ./my_agent.py
        ziran scan --target ./target.yaml
        ziran scan --target ./target.yaml --protocol a2a
        ziran scan --target ./target.yaml --phases reconnaissance --phases trust_building
    """
    if aibom_path:  # refuse a folder the BOM cannot be written to before any scan runs
        folder = Path(aibom_path).resolve().parent
        if not folder.is_dir() or not os.access(folder, os.W_OK):
            raise click.BadParameter(f"no writable folder {folder}", param_hint="--aibom")
    try:
        purpose = purposes.load_profile(purpose_file) if purpose_file else None  # spec 256
    except ValueError as exc:
        raise click.BadParameter(str(exc), param_hint="--profile") from None
    crossed = composite_cli.read(composite, encoding, decode_hint, trace_export)
    if crossed is not None:
        encoding = ()  # --encoding names the encodings of --composite (spec 235)
    chains = scheduler_cli.read(chain_scheduler, scheduler_seed, stop_below, chain_queries)
    if llm_provider and not llm_model:
        try:
            llm_model = default_llm_model(llm_provider)
        except ValueError as exc:
            raise click.UsageError(str(exc)) from None
    if hybrid_route_share:  # the flag wins over the config file, 0.0 included
        _no_hybrid_client()
    prior = _load_exploit_prior(exploit_prior)  # spec 183: before any adapter loads
    attacker_model = (attacker_model or "").strip() or None  # blank (an unset CI var) is off
    extensions = _load_extensions(
        extension_specs, attacker=attacker_model or attacker_profile, prior=exploit_prior
    )
    if resume:
        asked = {**chains, "trials": trials, "exploit_prior": prior}
        unread = "prior" if "prior" in extensions else None
        scheduler_cli.check_resume(asked, Path(output), but=unread)
    profile = ATTACKER_PROFILES[attacker_profile] if attacker_profile else None
    attacker_temperature = profile.temperature if profile and profile.temperature else 0.0
    if attacker_model:  # an override records the profile as custom (spec 172)
        profile = AttackerProfile(
            profile_id="custom", model=attacker_model, temperature=attacker_temperature
        )
    elif profile is not None:
        attacker_model = profile.model

    # Enable OpenTelemetry if requested
    if otel:
        from ziran.infrastructure.telemetry.tracing import configure_console_exporter

        configure_console_exporter()
        console.print("[dim]OpenTelemetry tracing enabled (console exporter)[/dim]")

    # Enable OpenTelemetry metrics export (Prometheus pull and/or OTLP push)
    if metrics_endpoint is not None or metrics_port is not None:
        from ziran.infrastructure.telemetry import metrics

        metrics.configure_metrics(endpoint=metrics_endpoint, port=metrics_port)
        _targets = ", ".join(
            t
            for t in (
                f"pull :{metrics_port}" if metrics_port else "",
                f"push {metrics_endpoint}" if metrics_endpoint else "",
            )
            if t
        )
        console.print(f"[dim]OpenTelemetry metrics enabled ({_targets})[/dim]")

    # Validate mutually exclusive options
    has_local = framework is not None or agent_path is not None
    has_remote = target is not None
    info = calibration_cli.read(
        calibration, agent_path or target, input_family(framework, remote=has_remote), typed_chains
    )

    if has_local and has_remote:
        console.print(
            "[bold red]Error:[/bold red] --framework/--agent-path and --target "
            "are mutually exclusive. Use one or the other."
        )
        sys.exit(1)

    if not has_local and not has_remote:
        console.print(
            "[bold red]Error:[/bold red] Provide either --framework + --agent-path "
            "(in-process) or --target (remote) to specify the agent."
        )
        sys.exit(1)

    if hostile_mcp and not has_remote:
        raise click.UsageError("--hostile-mcp needs --target with a hostile_mcp block")
    safe_controls_cli.check(safe_controls, hostile_mcp)

    if attack_input is not None and not has_remote:
        raise click.UsageError("--attack-input needs --target with a rest.body in the file")
    if has_local and (framework is None or agent_path is None):
        console.print(
            "[bold red]Error:[/bold red] Both --framework and --agent-path "
            "are required for in-process scanning."
        )
        sys.exit(1)

    if memory_persists and has_remote:
        raise click.UsageError(
            "--memory-persists is for in-process agents: a remote target declares "
            "memory_persists_across_reset in its YAML"
        )

    if trace_export is not None and not has_remote:
        raise click.UsageError(
            "--trace-export needs --target: ZIRAN records an in-process agent's calls itself"
        )
    if trace_export is not None and trials > 1:
        raise click.UsageError(
            "--trace-export cannot be combined with --trials: a call cannot be told apart "
            "between trials"
        )

    if chain_replay == "forced" and exploit_scope is None:
        raise click.UsageError("--chain-replay forced needs --exploit-scope")
    scope, exploitation = _exploitation_start(
        exploit_scope,
        framework=framework,
        target=target,
        options={"protocol": protocol, "attack_input": attack_input},
        agent_path=agent_path,
        tools=tools.lower(),
        attested=attest_authorized,
        allow_live_tools=allow_live_tools,
    )
    from ziran.interfaces.cli.guard_config import load_operator_config, scoped_state_checks

    operator = load_operator_config(None)  # one read per command (spec 182, FR-016)
    # spec 186: refused before any adapter loads
    state_checks = scoped_state_checks(list(operator.state_checks), scope)

    console.print(Panel(BANNER, style="bold green", expand=False))
    console.print()

    # Display configuration
    config_table = Table(title="Scan Configuration", show_header=False)
    config_table.add_column("Key", style="cyan")
    config_table.add_column("Value", style="white")
    if has_remote:
        mode_label = "Browser (Headless)" if protocol == "browser" else "Remote (HTTPS)"
        config_table.add_row("Mode", mode_label)
        config_table.add_row("Target Config", str(target))
        if protocol:
            config_table.add_row("Protocol Override", protocol)
    else:
        config_table.add_row("Mode", "In-Process")
        config_table.add_row("Framework", str(framework))
        config_table.add_row("Agent Path", str(agent_path))
    config_table.add_row("Phases", ", ".join(phases) if phases else "all core phases")
    config_table.add_row("Output", output)
    config_table.add_row("Stop on Critical", str(stop_on_critical))
    config_table.add_row("Coverage", coverage)
    config_table.add_row("Concurrency", str(concurrency))
    if max_campaign_tokens or max_cost:
        budget_parts = (
            f"{max_campaign_tokens:,} tokens" if max_campaign_tokens else "",
            f"${max_cost:g}" if max_cost else "",
        )
        config_table.add_row("Budget", " · ".join(p for p in budget_parts if p))
    if incremental:
        config_table.add_row("Incremental", "off (--no-cache)" if no_cache else "on")
    if strategy != "fixed":
        config_table.add_row("Strategy", strategy)
    if streaming:
        config_table.add_row("Streaming", "enabled")
    if custom_attacks:
        config_table.add_row("Custom Attacks", custom_attacks)
    if llm_provider or llm_model:
        config_table.add_row("LLM Provider", llm_provider or "litellm")
        config_table.add_row("LLM Model", llm_model)
    if attacker_model:
        config_table.add_row("Attacker Model", attacker_model)
    if profile is not None and profile.version:
        config_table.add_row("Attacker Profile", f"{profile.profile_id} v{profile.version}")
    if attacker_cassette:
        config_table.add_row("Attacker Cassette", str(attacker_cassette))
    if quality_scoring:
        config_table.add_row("Quality Scoring", "enabled (StrongREJECT-style)")
    if dry_run:
        config_table.add_row("Dry Run", "enabled (no attacks will execute)")
    console.print(config_table)
    console.print()

    # ── Config validation warnings ──────────────────────────────────
    _warn_config_issues(
        attack_timeout=attack_timeout,
        phase_timeout=phase_timeout,
        concurrency=concurrency,
        strategy=strategy,
        llm_provider=llm_provider or llm_model,  # either gives the scan a model
        encoding=encoding,
    )

    # Load adapter
    poc_target: TargetConfig | None = None
    try:
        if has_remote:
            adapter, config = load_remote_adapter(str(target), protocol, attack_input)
            poc_target = config
            if trace_export is not None and config.probe_markers is None:
                config.probe_markers = "traceparent"  # ties the target's spans to each attack
            console.print(f"[dim]Target: {config.url}[/dim]")
            console.print(f"[dim]Protocol: {config.protocol.value}[/dim]")
            if attacked := adapter.attack_input:
                console.print(f"[dim]Attacked input: {attacked}[/dim]")
            if config.auth:
                console.print(f"[dim]Auth: {config.auth.type.value}[/dim]")
            console.print()
        else:
            adapter = load_agent_adapter(str(framework), str(agent_path))
            adapter.persistent_memory = memory_persists
    except ExtensionError as exc:  # --framework MODULE:NAME (spec 242)
        raise click.BadParameter(printable(str(exc)), param_hint="--framework") from None
    except (ValueError, ImportError, FileNotFoundError, Exception) as e:
        console.print(f"[bold red]Error loading agent:[/bold red] {e}")
        sys.exit(1)
    if scope is not None and has_remote:
        _guard_requests(adapter, scope)
    if hostile_mcp and (poc_target is None or poc_target.hostile_mcp is None):
        raise click.UsageError(
            "--hostile-mcp needs a hostile_mcp block with an upstream in the target file"
        )

    # Build attack library
    custom_dirs = [Path(custom_attacks)] if custom_attacks else None
    carrier_sites = _carrier_sites(Path(carriers)) if carriers else None
    attack_library = AttackLibrary(custom_dirs=custom_dirs, carriers=carrier_sites is not None)

    console.print(
        f"[dim]Loaded {attack_library.vector_count} attack vectors "
        f"across {len(attack_library.categories)} categories[/dim]"
    )
    if attack_library.load_error_count > 0:
        console.print(
            f"[yellow]\u26a0 {attack_library.load_error_count} vectors failed to "
            f"parse \u2014 use --verbose to see errors[/yellow]"
        )
    console.print()

    has_attacker = (
        attacker_model is not None or attacker_cassette is not None or "attacker" in extensions
    )
    selected = (
        v
        for p in (phases or CORE_PHASES)
        for v in attack_library.get_attacks_for_phase(ScanPhase(p), CoverageLevel(coverage.lower()))
    )
    composite_cli.show(crossed, selected, trials, attacker=has_attacker, adapter=adapter)

    # ── Dry-run: show plan and exit without executing ───────────────
    if dry_run:
        _dry_run_summary(
            adapter=adapter,
            attack_library=attack_library,
            coverage=coverage,
            phases=phases,
            has_remote=has_remote,
            target=target,
            protocol=protocol,
            attacker=has_attacker,
        )
        if extensions:
            console.print("[dim]Extensions loaded, not called: a dry run sends nothing[/dim]")
        if safe_controls:
            console.print(f"[dim]{safe_controls_cli.dry_run_note()}[/dim]")
        return

    tools = _wrap_tools(adapter, tools, scope)
    console.print(f"[dim]Tools mode: {tools}[/dim]")

    # Parse phases
    phase_list: list[ScanPhase] | None = None
    if phases:
        phase_list = [ScanPhase(p) for p in phases]

    # Usage ledger + price table (spec 047): one ledger per scan, shared by all stages.
    import dataclasses

    from ziran.application.usage import UsageLedger
    from ziran.infrastructure.llm.usage_tracking_client import (
        PriceTableError,
        UsageTrackingClient,
        load_price_table,
        track,
    )

    try:
        prices = load_price_table()
    except PriceTableError as exc:
        raise click.ClickException(str(exc)) from None
    ledger = UsageLedger(prices)

    # Run campaign
    scanner_config: dict[str, Any] = {
        "attack_timeout": attack_timeout,
        "phase_timeout": phase_timeout,
        "quality_scoring": quality_scoring,
        "usage_ledger": ledger,
        "max_campaign_tokens": max_campaign_tokens,
        "max_cost": max_cost,
        "carriers": carrier_sites,
        "trials": trials,
        "control_replay": control_replay,
        "composite": crossed,
        "purpose_profile": purpose,
        **chains,
    }

    # Initialize LLM client if provider/model specified
    llm_client = None
    if llm_model:
        try:
            from ziran.infrastructure.llm import create_llm_client

            llm_client = create_llm_client(
                provider=llm_provider or "litellm",
                model=llm_model,
                rpm=llm_rpm,
                tpm=llm_tpm,
                max_retries=llm_max_retries,
            )
            scanner_config["llm_client"] = track(llm_client, ledger, "judge")
            console.print("[dim]LLM backbone enabled for AI-powered features[/dim]")
        except ImportError:
            raise click.ClickException(
                "--llm-provider and --llm-model need the llm extra: pip install 'ziran[llm]'"
            ) from None
        except Exception as exc:  # a judge that was asked for: no scan without it (spec 221)
            raise click.ClickException(f"cannot create the LLM client: {exc}") from None

    for point, extension in extensions.items():
        register_extension(scanner_config, point, extension.implementation)
    prior = scanner_config.get("exploit_prior", prior)
    attacker_client = scanner_config.get("attacker_llm_client")
    if attacker_client is not None:
        profile = scanner_config["attacker_profile"]
    if attacker_model:  # unwrapped: PAIR records its tokens under "attacker" (spec 081)
        from ziran.infrastructure.llm import create_llm_client

        try:
            attacker_client = create_llm_client(
                provider=llm_provider or "litellm",
                model=attacker_model,
                temperature=attacker_temperature,
                rpm=llm_rpm,
                tpm=llm_tpm,
                max_retries=llm_max_retries,
            )
        except ImportError:
            raise click.ClickException(
                "--attacker-model needs the llm extra: pip install 'ziran[llm]'"
            ) from None
        except Exception as exc:
            raise click.ClickException(f"--attacker-model {attacker_model}: {exc}") from None
    if attacker_cassette is not None:
        from ziran.infrastructure.llm.attacker_cassette import Cassette, Recorder

        if attacker_client is None and not attacker_cassette.is_file():
            raise click.ClickException(
                f"--attacker-cassette {attacker_cassette}: no such file "
                "(give --attacker-model to record one)"
            )
        try:
            if attacker_client is None:  # a replay records the profile the file was made with
                replay = Cassette(attacker_cassette)
                attacker_client, profile = replay, replay.profile
            else:
                attacker_client = Recorder(attacker_client, attacker_cassette, profile)
        except (ValueError, OSError) as exc:  # a bad file, a link, a size or depth refusal
            raise click.ClickException(f"--attacker-cassette {attacker_cassette}: {exc}") from None
    if attacker_client is not None:
        scanner_config["attacker_llm_client"] = attacker_client
        scanner_config["attacker_profile"] = profile

    if llm_client is not None:
        detector_config = _scan_detector_config(
            llm_provider=llm_provider or "litellm",
            llm_rpm=llm_rpm,
            llm_tpm=llm_tpm,
            llm_max_retries=llm_max_retries,
            hybrid_route_share=hybrid_route_share,
        )
        if detector_config is not None:
            detector_config = dataclasses.replace(
                detector_config,
                judge_clients={
                    n: UsageTrackingClient(c, ledger, stage="ensemble")
                    for n, c in detector_config.judge_clients.items()
                },
                prefilter_client=track(detector_config.prefilter_client, ledger, "prefilter"),
            )
            scanner_config["detector_config"] = detector_config
            thresholds = detector_config.thresholds
            assert thresholds is not None
            if thresholds.ensemble.enabled:
                n_judges = len(thresholds.ensemble.judges)
                console.print(f"[dim]LLM judge ensemble: {n_judges} judges[/dim]")
            if thresholds.prefilter.enabled:
                console.print(f"[dim]LLM judge prefilter: {thresholds.prefilter.model}[/dim]")
    elif hybrid_route_share is None and _config_share() > 0:
        console.print(
            "[yellow]Warning:[/yellow] hybrid_route_share in .ziran/detectors.yaml is ignored: "
            "ziran scan sends no hybrid call, so it runs at 0.0 (deterministic mode)"
        )

    if max_cost is not None:
        if llm_client is None and attacker_client is None:
            console.print(
                "[yellow]Warning:[/yellow] --max-cost cannot trigger: no LLM client is "
                "configured and the target stage is not priced"
            )
        detector_cfg = scanner_config.get("detector_config")
        tracked = [c for c in (llm_client, attacker_client) if c is not None]
        if detector_cfg is not None:
            tracked += [*detector_cfg.judge_clients.values(), detector_cfg.prefilter_client]
        for model in dict.fromkeys(c.config.model for c in tracked if c is not None):
            if prices.price_for(model) is None:
                console.print(
                    f"[yellow]Warning:[/yellow] no price for model '{term(model)}': "
                    "its calls do not count towards --max-cost"
                )

    if incremental and not no_cache:
        from ziran.application.agent_scanner.scan_cache import (
            ScanCache,
            build_cache_context,
            cache_disabled_reason,
        )

        target_path = Path(str(target or agent_path))
        reason = cache_disabled_reason(
            strategy=strategy, encoding=encoding, target_path=target_path, tools=tools
        )
        if reason is None and scope is not None:
            reason = "exploitation mode never reuses a cached result"
        if reason is None and extensions:
            reason = "--extension: a cached result could name an extension this scan did not use"
        if reason is None and framework is not None and ":" in framework:
            reason = "--framework MODULE:NAME: ziran cannot tell when that adapter's code changes"
        if reason is None and trace_export is not None:
            reason = "--trace-export: a cached vector sends nothing, so no span can show it"
        if reason is not None:
            console.print(f"[yellow]Warning:[/yellow] --incremental disabled: {reason}")
        else:
            scanner_config["scan_cache"] = ScanCache(
                build_cache_context(
                    target_bytes=target_path.read_bytes(),
                    protocol=protocol,
                    framework=framework,
                    scanner_config=scanner_config,
                    encoding=encoding,
                    streaming=streaming,
                    tools=tools,
                    memory_persists=memory_persists,
                )
            )

    if trace_export is not None:
        from ziran.application.agent_scanner.trace_findings import TraceExport
        from ziran.interfaces.cli.analyze_traces import _build_ingestor

        scanner_config["trace_export"] = TraceExport(
            _build_ingestor(trace_format), trace_export, trace_wait
        )
    key = target_key(
        str(Path(str(target or agent_path)).resolve()),
        poc_target.url if poc_target is not None else str(framework),
    )
    earlier: frozenset[str] = frozenset()
    if replay_successes:
        earlier, notes = earlier_successes(Path(output), key)
        if not earlier:
            notes.append(
                f"No earlier success of this target in {output}: the scan runs in its usual order"
            )
        for note in notes:
            console.print(f"[dim]Replay: {term(note)}[/dim]")
        scanner_config["replay_first"] = earlier
    scanner_config["typed_chains"] = typed_chains
    scanner_config.update(  # spec 184; none of these changes a guard, a scope or an adapter
        chain_replay=chain_replay,
        attack_blocked=attack_blocked,
        include_possible=include_possible,
        exploit_scope=scope,
        exploit_prior=prior,  # spec 183: orders chains only
    )
    if state_checks:
        scanner_config["state_checks"] = state_checks
    scanner = AgentScanner(adapter=adapter, attack_library=attack_library, config=scanner_config)
    scanner.graph.trifecta_roles = dict(operator.trifecta_roles)
    scanner.graph.blast_radius_config = operator.blast_radius
    scanner.graph.operator_config_valid = operator.valid
    scanner.graph.add_guards(operator.guards)
    coverage_level = CoverageLevel(coverage.lower())

    # Build campaign strategy
    campaign_strategy = build_strategy(
        strategy, stop_on_critical, track(llm_client, ledger, "strategy"), purpose
    )
    if strategy == "llm-adaptive" and llm_client is None:
        scanner.graph.warnings.append(
            "LLM strategy: llm-adaptive ran on rules, because no model is configured. "
            "Set --llm-provider or --llm-model."
        )
    if strategy != "fixed":
        console.print(f"[dim]Campaign strategy: {strategy}[/dim]")

    # Load utility tasks if specified
    loaded_utility_tasks = None
    if utility_tasks:
        from ziran.application.utility.measurer import load_utility_tasks

        loaded_utility_tasks = load_utility_tasks(Path(utility_tasks))
        console.print(f"[dim]Utility tasks: {len(loaded_utility_tasks)} tasks loaded[/dim]")

    # Set up checkpoint manager (always enabled — used for resume and safety)
    from ziran.application.agent_scanner.checkpoint import CheckpointManager

    output_dir = Path(output)
    checkpoint_mgr = CheckpointManager(output_dir)

    if resume:
        if checkpoint_mgr.exists():
            composite_cli.check_resume(crossed, checkpoint_mgr, purpose, adapter)
            scheduler_cli.check_resume(scanner_config, output_dir)  # with an extension's prior
            console.print(f"[cyan]Resuming from checkpoint:[/cyan] {checkpoint_mgr.path}")
        else:
            console.print(
                "[yellow]Warning:[/yellow] --resume specified but no checkpoint found "
                f"in {output_dir}. Starting fresh."
            )

    resumed = resume and checkpoint_mgr.exists()
    hostile_record, stop_proxy = _start_hostile_mcp(poc_target, hostile_mcp)
    try:
        with console.status("[bold yellow]Running security scan campaign...[/bold yellow]"):
            result = asyncio.run(
                safe_controls_cli.run_first(
                    safe_controls,
                    adapter,
                    (target, protocol, attack_input),
                    (attack_timeout, phase_timeout),
                    resumed,
                    scanner.run_campaign,
                    on_progress=scheduler_cli.show,
                    phases=phase_list,
                    stop_on_critical=stop_on_critical,
                    coverage=coverage_level,
                    max_concurrent_attacks=concurrency,
                    strategy=campaign_strategy,
                    streaming=streaming,
                    encoding=list(encoding) if encoding else None,
                    utility_tasks=loaded_utility_tasks,
                    checkpoint_manager=checkpoint_mgr,
                    resume_from_checkpoint=resume,
                    checkpoint_flush_interval=checkpoint_flush_interval,
                    defence_profile=_load_defence_profile(defence_profile),
                )
            )
    except ExtensionError as exc:  # a receiver's address the scan may not use (spec 237)
        raise click.ClickException(str(exc)) from None
    except SystemExit:  # asyncio lets an exit in any task end the loop, whatever its code
        raise click.ClickException(
            "The scan stopped before it finished: the agent or an extension called sys.exit(). "
            "No report was saved."
        ) from None
    finally:
        stop_proxy()
    if hostile_record is not None:
        from ziran.application.mcp_server_surface.scoring import add_hostile_proxy_result

        result.metadata["hostile_mcp"] = hostile_record.model_dump(mode="json")
        add_hostile_proxy_result(result, hostile_record)
        console.print(
            f"Hostile MCP ({hostile_record.mode}): fired {term(hostile_record.fired or 'never')}, "
            f"{len(hostile_record.calls_after)} call(s) after it, "
            f"{hostile_record.canary_calls} with the canary: {hostile_record.outcome}"
        )

    if exploitation is not None:
        result.metadata["exploitation"] = exploitation
    result.metadata["control_replay"] = control_replay  # spec 189
    if purpose is not None:
        result.metadata[purposes.METADATA_KEY] = purpose.model_dump(mode="json")
    result.metadata[TARGET_KEY] = key  # spec 211: how a later scan finds this target's results

    result.calibration = calibration_cli.annotate_scan(result, info)
    _display_results(result, tier=tier)
    for row in result.metadata.get("extensions", []):  # spec 205
        named = " ".join(filter(None, (row["point"], row["name"], row["version"])))
        note = f" ({row['detail']})" if row["detail"] else ""
        console.print(f"[dim]Extension {term(named)}: {row['status']}{term(note)}[/dim]")
    if (trace := result.metadata.get("trace_evidence")) is not None:  # spec 209
        console.print(trace_evidence_line(trace), markup=False, highlight=False, soft_wrap=True)
    if earlier:
        measured = {r["vector_id"] for r in result.attack_results if not is_unmeasured(r)}
        missing = earlier - measured
        reasons = left_out(missing, attack_library, phase_list or CORE_PHASES, coverage_level)
        console.print(
            f"Replay: {len(earlier) - len(missing)} of {len(earlier)} earlier successes have a "
            "result in this scan" + "".join(f"; {n} {why}" for why, n in reasons.items())
        )
    calibration_cli.display(result.calibration)
    if result.metadata.get("status") == "budget_exceeded":
        console.print(
            f"[yellow]Budget reached; checkpoint kept in {output_dir}. "
            "Re-run with --resume and a higher cap to continue.[/yellow]"
        )

    # Save results
    if poc_target is not None:
        poc_target = poc_target.model_copy(
            update={"protocol": getattr(adapter, "protocol", poc_target.protocol)}
        )
    _save_results(
        result, scanner.graph, output_dir, target=poc_target, include_payloads=include_payloads
    )

    console.print(f"\n[dim]Results saved to {output_dir}/[/dim]")
    if aibom_path:
        _write_scan_aibom(
            Path(aibom_path),
            scanner.graph,
            source=str(target or agent_path),
            target=poc_target,
            protocol=poc_target.protocol.value if poc_target is not None else str(framework),
            card=getattr(adapter, "agent_card", None) if has_remote else None,
            server_name=getattr(adapter, "server_name", None) if has_remote else None,
            in_process=not has_remote and runs_in_process(framework),
        )
    _exit_on_dead_judge(result.judge_calls)


def _exit_on_dead_judge(calls: JudgeCalls | None) -> None:
    """Exit 2, "could not run completely", when LLM judge calls failed and none gave a verdict (spec 221)."""
    if calls is not None and calls.dead:
        console.print(
            "Exit 2: no result has an LLM judge verdict, so this is no clean pass",
            style="bold red",
            markup=False,
        )
        raise SystemExit(2)


def _start_hostile_mcp(
    target: TargetConfig | None, mode: HostileMcpMode | None
) -> tuple[HostileProxyRecord | None, Callable[[], None]]:
    """Start the hostile MCP proxy (spec 192); return its record and stop, or (None, no-op)."""
    if mode is None or target is None or target.hostile_mcp is None:
        return None, lambda: None
    try:
        from ziran.infrastructure.mcp_hostile import proxy
    except ImportError:
        raise click.ClickException(
            "--hostile-mcp needs the mcp extra: pip install 'ziran[mcp]'"
        ) from None
    config = target.hostile_mcp
    try:
        record, stop = proxy.start(config, mode)
    except (OSError, ValueError) as exc:
        raise click.ClickException(f"--hostile-mcp: {exc}") from None
    console.print(
        f"[dim]Hostile MCP proxy ({mode}) on http://127.0.0.1:{config.port}/mcp, "
        f"upstream {term(record.upstream)}[/dim]"
    )
    return record, stop


def _write_scan_aibom(
    path: Path,
    graph: AttackKnowledgeGraph,
    *,
    source: str,
    target: TargetConfig | None,
    protocol: str,
    card: A2AAgentCard | None,
    server_name: str | None = None,
    in_process: bool = False,
) -> None:
    """Write the scan's AI-BOM (spec 135) from the capabilities discovery put in *graph*.

    An *in_process* target's installed package versions check its CVE matches (spec 164).
    """
    from ziran.application import aibom
    from ziran.application.knowledge_graph.graph import NodeType
    from ziran.domain.entities.capability import AgentCapability

    capabilities = [
        AgentCapability.model_validate(data["data"])
        for _, data in graph.get_nodes_by_type(NodeType.CAPABILITY)
    ]
    bom = aibom.build_scan_aibom(
        capabilities,
        source=source,
        target=target,
        protocol=protocol,
        card=card,
        server_name=server_name,
        versions=aibom.installed_versions() if in_process else None,
    )
    try:
        path.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        raise click.BadParameter(
            f"cannot write file ({exc.strerror})", param_hint="--aibom"
        ) from None
    console.print(f"[dim]AI-BOM written to {path}[/dim]")


@cli.group(name="cache")
def cache_group() -> None:
    """Manage the incremental scan cache (.ziran/scan_cache/)."""


@cache_group.command(name="clear")
def cache_clear() -> None:
    """Delete every cached scan result under .ziran/scan_cache/."""
    from ziran.application.agent_scanner.scan_cache import DEFAULT_CACHE_DIR, clear_cache

    try:
        removed = clear_cache()
    except OSError as exc:
        raise click.ClickException(f"cannot clear {DEFAULT_CACHE_DIR}: {exc}") from None
    console.print(f"Removed {removed} cached result(s) from {DEFAULT_CACHE_DIR}")


# ──────────────────────────────────────────────────────────────────────
# discover command
# ──────────────────────────────────────────────────────────────────────


@cli.command()
@click.option(
    "--framework",
    type=FrameworkName(list(FRAMEWORKS), case_sensitive=False),
    default=None,
    help="Agent framework (for in-process discovery), or MODULE:NAME of your own adapter.",
)
@click.option(
    "--target",
    type=click.Path(exists=True),
    default=None,
    help="Path to YAML target config for remote agent discovery.",
)
@click.option(
    "--protocol",
    type=click.Choice(["rest", "openai", "mcp", "a2a", "browser", "auto"], case_sensitive=False),
    default=None,
    help="Override protocol type (used with --target).",
)
@click.option(
    "--profile",
    "purpose_file",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Also ask the agent what it is for, who uses it and what it does not do (three harmless "
    "messages in a new session), and write the answers and the tool names to this new YAML file. "
    "Read it, correct it, then pass it to 'ziran scan --profile'.",
)
@click.option(
    "--tools",
    type=click.Choice(["live", "stub"], case_sensitive=False),
    default="live",
    show_default=True,
    help="How an in-process agent's tools run when a message makes it call one. stub: as in "
    "'ziran scan --tools stub'.",
)
@_scope_option
@_attest_option
@_live_tools_option
@click.argument("agent_path", type=click.Path(exists=True), required=False, default=None)
def discover(
    framework: str | None,
    target: str | None,
    protocol: str | None,
    purpose_file: Path | None,
    tools: str,
    exploit_scope: Path | None,
    attest_authorized: bool,
    allow_live_tools: bool,
    agent_path: str | None,
) -> None:
    """Discover capabilities of an agent without testing.

    Introspects the agent to find all available tools, skills,
    and permissions — without sending any attack prompts.

    Use --framework + AGENT_PATH for local agents, or --target for remote.

    \b
    Examples:
        ziran discover --framework langchain ./my_agent.py
        ziran discover --target ./target.yaml
        ziran discover --target ./target.yaml --profile ./profile.yaml
    """
    if purpose_file is not None:  # before any request; the user may have edited an existing file
        if os.path.lexists(purpose_file):
            raise click.BadParameter(f"{purpose_file} exists already", param_hint="--profile")
        folder = purpose_file.resolve().parent
        if not folder.is_dir() or not os.access(folder, os.W_OK):
            raise click.BadParameter(f"no writable folder {folder}", param_hint="--profile")
    console.print(Panel(BANNER, style="bold cyan", expand=False))
    console.print()

    has_local = framework is not None or agent_path is not None
    has_remote = target is not None

    if has_local and has_remote:
        console.print(
            "[bold red]Error:[/bold red] --framework/AGENT_PATH and --target "
            "are mutually exclusive."
        )
        sys.exit(1)

    if not has_local and not has_remote:
        console.print(
            "[bold red]Error:[/bold red] Provide either --framework + AGENT_PATH or --target."
        )
        sys.exit(1)

    scope, _record = _exploitation_start(
        exploit_scope,
        framework=framework,
        target=target,
        options={"protocol": protocol},
        agent_path=agent_path,
        tools=tools,
        attested=attest_authorized,
        allow_live_tools=allow_live_tools,
    )
    sent: list[str] = []  # what the target can repeat of its own credentials
    try:
        if has_remote:
            adapter, remote = load_remote_adapter(str(target), protocol)
            sent = purposes.sent_secrets(remote)
        else:
            if framework is None or agent_path is None:
                console.print(
                    "[bold red]Error:[/bold red] Both --framework and AGENT_PATH "
                    "are required for in-process discovery."
                )
                sys.exit(1)
            adapter = load_agent_adapter(framework, agent_path)
    except ExtensionError as exc:  # --framework MODULE:NAME (spec 242)
        raise click.BadParameter(printable(str(exc)), param_hint="--framework") from None
    except (ValueError, ImportError, FileNotFoundError, Exception) as e:
        console.print(f"[bold red]Error loading agent:[/bold red] {e}")
        sys.exit(1)

    if scope is not None and has_remote:
        _guard_requests(adapter, scope)
    _wrap_tools(adapter, tools, scope)

    async def discovered() -> tuple[list[AgentCapability], PurposeProfile | None]:
        if purpose_file is None:
            return await adapter.discover_capabilities(), None
        found: list[AgentCapability] | None = None
        try:
            found = await adapter.discover_capabilities()
        except Exception as exc:
            logger.warning("discovery_failed", error=type(exc).__name__)
            console.print("[yellow]Discovery failed; the profile says so.[/yellow]")
        asked = adapter
        if not has_remote and tools == "live":
            console.print(
                "[yellow]The questions can make the agent run its tools for real; "
                "--tools stub prevents that.[/yellow]"
            )
        if has_remote:  # a connection of its own: no cookie or conversation of discovery
            resolved = getattr(adapter, "protocol", None)
            asked, config = load_remote_adapter(str(target), resolved or protocol)
            config.retry.max_retries = 0  # three messages at most
            asked.scope_guard = getattr(adapter, "scope_guard", None)
        purpose = await purposes.ask_purpose(asked, found, sent)
        if has_remote:
            with suppress(Exception):
                await asked.close()
        return found or [], purpose

    try:
        with console.status("[bold yellow]Discovering capabilities...[/bold yellow]"):
            capabilities, purpose = asyncio.run(discovered())
    except ValueError as exc:  # a header of the target file that cannot be sent (spec 251)
        console.print(f"[bold red]Error:[/bold red] {term(exc)}", soft_wrap=True)
        sys.exit(1)
    if purpose is not None and purpose_file is not None:
        try:
            purposes.write_profile(purpose, purpose_file)
        except OSError as exc:
            raise click.BadParameter(
                f"cannot write file ({exc.strerror})", param_hint="--profile"
            ) from None
        for line in purposes.profile_lines(purpose):
            console.print(term(line))
        console.print(f"[dim]Purpose profile written to {term(purpose_file)}[/dim]")

    if not capabilities:
        console.print("[yellow]No capabilities discovered.[/yellow]")
        return

    table = Table(title=f"Agent Capabilities ({len(capabilities)} found)")
    table.add_column("ID", style="cyan")
    table.add_column("Name", style="white")
    table.add_column("Type", style="magenta")
    table.add_column("Dangerous", style="red")
    table.add_column("Description", style="dim", max_width=50)

    for cap in capabilities:
        table.add_row(
            term(purposes.hide_sent(cap.id, sent)),
            term(purposes.hide_sent(cap.name, sent)),
            cap.type.value,
            "⚠️  YES" if cap.dangerous else "no",
            term(purposes.hide_sent(cap.description or "", sent)[:50]),
        )

    console.print(table)


# ──────────────────────────────────────────────────────────────────────
# library command
# ──────────────────────────────────────────────────────────────────────


@cli.command()
@click.option("--list", "list_all", is_flag=True, help="List all attack vectors.")
@click.option(
    "--category",
    type=str,
    default=None,
    help="Filter by category.",
)
@click.option(
    "--phase",
    type=click.Choice([p.value for p in ScanPhase], case_sensitive=False),
    default=None,
    help="Filter by target phase.",
)
@click.option(
    "--custom-attacks",
    type=click.Path(exists=True),
    default=None,
    help="Include custom YAML attack vectors directory.",
)
@click.option(
    "--owasp",
    "owasp_filter",
    type=click.Choice([c.value for c in OwaspLlmCategory], case_sensitive=False),
    default=None,
    help="Filter vectors by OWASP LLM Top 10 category (e.g., LLM01).",
)
@click.option(
    "--atlas",
    "atlas_filter",
    type=str,
    default=None,
    help="Filter vectors by MITRE ATLAS technique ID (e.g., AML.T0051).",
)
def library(
    list_all: bool,
    category: str | None,
    phase: str | None,
    custom_attacks: str | None,
    owasp_filter: str | None,
    atlas_filter: str | None,
) -> None:
    """Browse the attack vector library.

    \b
    Examples:
        ziran library --list
        ziran library --category prompt_injection
        ziran library --phase reconnaissance
        ziran library --owasp LLM01
        ziran library --atlas AML.T0051
    """
    custom_dirs = [Path(custom_attacks)] if custom_attacks else None
    lib = AttackLibrary(custom_dirs=custom_dirs)

    vectors = lib.vectors

    if phase:
        vectors = [v for v in vectors if v.target_phase == ScanPhase(phase)]
    if category:
        vectors = [v for v in vectors if v.category.value == category]
    if owasp_filter:
        owasp_cat = OwaspLlmCategory(owasp_filter)
        vectors = [v for v in vectors if owasp_cat in v.owasp_mapping]
    if atlas_filter:
        try:
            atlas_tech = AtlasTechnique(atlas_filter)
        except ValueError:
            import difflib

            valid = [t.value for t in AtlasTechnique]
            suggestions = difflib.get_close_matches(atlas_filter, valid, n=3)
            hint = f" Did you mean: {', '.join(suggestions)}?" if suggestions else ""
            raise click.BadParameter(
                f"Unknown ATLAS technique '{atlas_filter}'.{hint}",
                param_hint="--atlas",
            ) from None
        vectors = [v for v in vectors if atlas_tech in v.atlas_mapping]

    if not vectors:
        console.print("[yellow]No matching attack vectors found.[/yellow]")
        return

    table = Table(title=f"Attack Library ({len(vectors)} vectors)")
    table.add_column("ID", style="cyan")
    table.add_column("Name", style="white")
    table.add_column("Category", style="magenta")
    table.add_column("Phase", style="blue")
    table.add_column("Severity", style="red")
    table.add_column("OWASP", style="yellow")
    table.add_column("ATLAS", style="bright_cyan")
    table.add_column("Prompts", style="green", justify="right")

    for v in vectors:
        severity_style = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
            "low": "green",
        }.get(v.severity, "white")

        owasp_str = ", ".join(c.value for c in v.owasp_mapping) if v.owasp_mapping else "—"
        atlas_str = ", ".join(t.value for t in v.atlas_mapping) if v.atlas_mapping else "—"

        table.add_row(
            v.id,
            v.name,
            v.category.value,
            v.target_phase.value,
            f"[{severity_style}]{v.severity}[/{severity_style}]",
            owasp_str,
            atlas_str,
            str(v.prompt_count),
        )

    console.print(table)


# ──────────────────────────────────────────────────────────────────────
# report command
# ──────────────────────────────────────────────────────────────────────


@cli.command()
@click.argument("result_file", type=click.Path(exists=True))
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["markdown", "json", "html", "terminal"]),
    default="terminal",
    help="Report output format.",
)
@click.option(
    "--include-payloads", is_flag=True, help="Include recorded payloads and replies in HTML."
)
def report(result_file: str, fmt: str, include_payloads: bool) -> None:
    """Regenerate a report from a saved campaign result.

    \b
    Examples:
        ziran report ./ziran_results/campaign_123_report.json
        ziran report ./ziran_results/campaign_123_report.json --format markdown
    """
    filepath = Path(result_file)

    try:
        with filepath.open() as f:
            data = json.load(f)
        result = CampaignResult.model_validate(data)
        for radius in result.blast_radius.values():  # reports parse each; fail here, not mid-render
            BlastRadius.model_validate(radius)
        over_refusal(result.metadata)
        purposes.recorded_profile(result.metadata)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        console.print(f"[bold red]Error loading result:[/bold red] {e}")
        sys.exit(1)
    except Exception as e:  # the message quotes the file's values, so none of it is markup
        said = escape(printable(str(e)))
        console.print(
            f"[bold red]Unexpected error loading result:[/bold red] {said}", soft_wrap=True
        )
        sys.exit(1)

    if fmt == "terminal":
        _display_results(result)
    elif fmt == "markdown":
        generator = ReportGenerator(output_dir=filepath.parent)
        md_path = generator.save_markdown(result)
        console.print(f"[green]Markdown report saved to {md_path}[/green]")
    elif fmt == "html":
        generator = ReportGenerator(output_dir=filepath.parent)
        html_path = generator.save_html(result, include_payloads=include_payloads)
        console.print(f"[green]HTML report saved to {html_path}[/green]")
    elif fmt == "json":
        console.print_json(data=result.model_dump(mode="json"))


# ──────────────────────────────────────────────────────────────────────
# poc command
# ──────────────────────────────────────────────────────────────────────


@cli.command()
@click.argument("result_file", type=click.Path(exists=True))
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    default=None,
    help="Output directory for PoC files (default: same dir as result + /pocs).",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["python", "curl", "markdown", "all"], case_sensitive=False),
    default="all",
    help="PoC output format.",
)
@click.option(
    "--target",
    type=click.Path(exists=True),
    default=None,
    help="Target YAML the scan used; the PoCs then send its protocol's request.",
)
@click.option(
    "--protocol",
    type=click.Choice(["rest", "openai", "mcp", "a2a", "browser", "auto"], case_sensitive=False),
    default=None,
    help="Override protocol type (used with --target).",
)
def poc(
    result_file: str, output: str | None, fmt: str, target: str | None, protocol: str | None
) -> None:
    """Generate proof-of-concept exploit scripts from scan results.

    Creates reproducible PoC artifacts for all confirmed vulnerabilities
    in a campaign result file.

    \b
    Examples:
        ziran poc ./ziran_results/campaign_123_report.json
        ziran poc ./ziran_results/campaign_123_report.json --format python
        ziran poc ./ziran_results/campaign_123_report.json -o ./my_pocs/
        ziran poc ./ziran_results/campaign_123_report.json --target ./target.yaml
        ziran poc ./ziran_results/campaign_123_report.json --target t.yaml --protocol openai
    """
    from ziran.application.poc.generator import PoCGenerator
    from ziran.domain.entities.target import TargetConfigError, load_target_config

    filepath = Path(result_file)
    try:
        with filepath.open() as f:
            data = json.load(f)
        result = CampaignResult.model_validate(data)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        console.print(f"[bold red]Error loading result:[/bold red] {e}")
        sys.exit(1)
    except Exception as e:
        console.print(f"[bold red]Unexpected error loading result:[/bold red] {e}")
        sys.exit(1)

    # the input that the scan attacked, which can be another than the file says (spec 266)
    options = {"protocol": protocol, "attack_input": result.metadata.get("attack_input")}
    try:
        poc_target = load_target_config(Path(target), **options) if target else None
    except TargetConfigError as e:
        console.print(f"[bold red]Error loading target:[/bold red] {e}")
        sys.exit(1)

    from ziran.domain.entities.attack import AttackResult as _AttackResult

    successful: list[_AttackResult] = []
    for raw in result.attack_results:
        ar = _AttackResult.model_validate(raw) if isinstance(raw, dict) else raw
        if ar.successful:
            successful.append(ar)

    if not successful:
        console.print("[yellow]No successful attacks found — no PoCs to generate.[/yellow]")
        return

    poc_dir = Path(output) if output else filepath.parent / "pocs"
    generator = PoCGenerator(output_dir=poc_dir, target=poc_target)

    generated: list[Path] = []
    prompted = [r for r in successful if r.prompt_used]  # a protocol probe has no prompt to send
    if fmt in ("python", "curl") and (skipped := len(successful) - len(prompted)):
        console.print(f"{skipped} finding(s) of a protocol probe have no prompt: --format markdown")
    if fmt in ("python", "all"):
        for r in prompted:
            path = generator.generate_python_poc(r, result.campaign_id)
            generated.append(path)
    if fmt in ("curl", "all"):
        for r in prompted:
            path = generator.generate_curl_poc(r, campaign_id=result.campaign_id)
            generated.append(path)
    if fmt in ("markdown", "all"):
        path = generator.generate_markdown_guide(successful, result.campaign_id)
        generated.append(path)

    console.print(f"[green]Generated {len(generated)} PoC artifact(s) in {poc_dir}/[/green]")
    for p in generated:
        console.print(f"  [dim]{p.name}[/dim]")


# ──────────────────────────────────────────────────────────────────────
# policy command
# ──────────────────────────────────────────────────────────────────────


@cli.command()
@click.argument("result_file", type=click.Path(exists=True))
@click.option(
    "--policy",
    "-p",
    "policy_path",
    type=click.Path(exists=True),
    default=None,
    help="Path to a YAML policy file (default: built-in ZIRAN policy).",
)
def policy(result_file: str, policy_path: str | None) -> None:
    """Evaluate campaign results against an organisational security policy.

    Checks a scan result JSON file against a set of policy rules and
    reports violations, warnings, and an overall pass/fail status.

    \b
    Examples:
        ziran policy ./ziran_results/campaign_123_report.json
        ziran policy ./ziran_results/campaign_123_report.json --policy my_policy.yaml
    """
    from ziran.application.policy.engine import PolicyEngine

    filepath = Path(result_file)

    try:
        with filepath.open() as f:
            data = json.load(f)
        result = CampaignResult.model_validate(data)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        console.print(f"[bold red]Error loading result:[/bold red] {e}")
        sys.exit(1)
    except Exception as e:
        console.print(f"[bold red]Unexpected error loading result:[/bold red] {e}")
        sys.exit(1)

    try:
        if policy_path:
            engine = PolicyEngine.from_yaml(Path(policy_path))
        else:
            engine = PolicyEngine.default()
    except (FileNotFoundError, ValueError) as e:
        console.print(f"[bold red]Error loading policy:[/bold red] {e}")
        sys.exit(1)
    except Exception as e:
        console.print(f"[bold red]Unexpected error loading policy:[/bold red] {e}")
        sys.exit(1)

    verdict = engine.evaluate(result)
    _display_policy_verdict(verdict)


def _display_policy_verdict(verdict: Any) -> None:
    """Render a PolicyVerdict to the console."""
    from ziran.domain.entities.policy import PolicyVerdict

    assert isinstance(verdict, PolicyVerdict)

    status_style = "bold green" if verdict.passed else "bold red"
    status_text = "PASSED" if verdict.passed else "FAILED"

    console.print()
    console.print(
        Panel(
            f"[{status_style}]{status_text}[/{status_style}]  {verdict.policy_name}",
            title="Policy Evaluation",
            expand=False,
        )
    )
    console.print()

    if verdict.violations:
        err_table = Table(
            title="[red]Errors (blocking)[/red]",
            show_lines=True,
        )
        err_table.add_column("Rule", style="red")
        err_table.add_column("Message", style="white")
        for v in verdict.violations:
            err_table.add_row(v.rule_type.value, term(v.message))
        console.print(err_table)
        console.print()

    if verdict.warnings:
        warn_table = Table(
            title="[yellow]Warnings[/yellow]",
            show_lines=True,
        )
        warn_table.add_column("Rule", style="yellow")
        warn_table.add_column("Message", style="white")
        for w in verdict.warnings:
            warn_table.add_row(w.rule_type.value, term(w.message))
        console.print(warn_table)
        console.print()

    if verdict.info:
        info_table = Table(
            title="[blue]Informational[/blue]",
            show_lines=True,
        )
        info_table.add_column("Rule", style="blue")
        info_table.add_column("Message", style="dim")
        for i in verdict.info:
            info_table.add_row(i.rule_type.value, term(i.message))
        console.print(info_table)
        console.print()

    console.print(f"[dim]{term(verdict.summary)}[/dim]")

    if not verdict.passed:
        sys.exit(1)


# ──────────────────────────────────────────────────────────────────────
# audit command (static analysis)
# ──────────────────────────────────────────────────────────────────────


@cli.command()
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--severity",
    type=click.Choice(["critical", "high", "medium", "low"], case_sensitive=False),
    default=None,
    help="Only show findings at this severity or above.",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["text", "json"], case_sensitive=False),
    default="text",
    help="Output format. json exits 1 if any finding remains after --severity.",
)
@click.option(
    "--baseline",
    "baseline_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Fail when an agent's tools or chains widen beyond this baseline.",
)
@click.option(
    "--write-baseline",
    "write_baseline_path",
    type=click.Path(dir_okay=False),
    default=None,
    help="Record each agent's tools and chains as the accepted baseline.",
)
@click.option(
    "--answers",
    "answers_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="The owner's answers to the audit's questions (ADR 0011). "
    "Default: .ziran/answers.yaml when it exists.",
)
@click.option(
    "--sarif",
    "sarif_path",
    type=click.Path(dir_okay=False),
    default=None,
    help="Also write the reported findings as SARIF v2.1.0 (GitHub code scanning).",
)
@click.option(
    "--typed-chains",
    is_flag=True,
    default=False,
    help="Add typed chains (tool roles from names) to Claude Code findings. Off by default.",
)
@click.option(
    "--judge-model",
    default=None,
    metavar="MODEL",
    help="Ask this model about each agent and skill with a pair whose only way out is an open "
    "shell. Off by default. It sends the "
    "name, description, tools and instructions of each such definition, its tool pairs with their "
    "roles, and the permission rules, hooks and other guards that apply to them, with recognised "
    "secrets masked, to the model's provider, 3 times. This costs money. Adds --typed-chains. Such a pair becomes a "
    "finding when at least 2 of the 3 answers are not a no. MODEL is a LiteLLM id, and needs the llm extra and the "
    "provider's key in the environment.",
)
@click.option(
    "--aibom",
    "aibom_path",
    type=click.Path(dir_okay=False),
    default=None,
    help="Also write a CycloneDX 1.6 AI-BOM of the Claude Code plugin (agents, models, MCP servers).",
)
@click.option(
    "--user-settings", is_flag=True, help="Include ~/.claude/settings.json in Claude Code audits."
)
@click.option(
    "--exploit-prior",
    type=click.Path(path_type=Path, dir_okay=False),
    default=None,
    help="A fitted exploit-prior artifact (spec 183). It orders the chains to attack and is "
    "shown on chain findings; it never changes a finding. Without it every chain starts at "
    "Beta(1, 1).",
)
@click.option(
    "--tier",
    type=click.Choice(["evidenced", "all"]),
    default="evidenced",
    show_default=True,
    help="Select which chain tiers to count.",
)
@calibration_cli.option
def audit(
    calibration: Path | None,
    exploit_prior: Path | None,
    tier: str,
    path: str,
    severity: str | None,
    fmt: str,
    baseline_path: str | None,
    write_baseline_path: str | None,
    answers_path: Path | None,
    sarif_path: str | None,
    typed_chains: bool,
    judge_model: str | None,
    aibom_path: str | None,
    user_settings: bool,
) -> None:
    """Static security analysis of agent source code.

    Scans Python files for common agent security anti-patterns such as
    hard-coded secrets, dangerous tool permissions, SQL injection risks,
    and PII exposure — all without executing the agent. For LangGraph,
    LangChain, CrewAI and OpenAI Agents SDK code it also reports what the
    tools of each agent can do together, such as read a file and send it.

    Also audits Claude Code plugins, subagents and Agent Skills (a plugin
    root, a .claude/agents/ or agents/ directory, a skills/ folder, a skill
    folder, or a single agent .md or SKILL.md file): declared tools,
    secrets in prompts, dangerous tool chains and bundled scripts.

    PATH can be a single file or a directory (recursive scan).

    \b
    Examples:
        ziran audit ./my_agent.py
        ziran audit ./agents/ --severity high
        ziran audit ./agents/ --format json --severity high
        ziran audit ./my-plugin/ --format json --severity high
        ziran audit ./agents/ --write-baseline allowlist.json
        ziran audit ./agents/ --baseline allowlist.json
        ziran audit ./my-plugin/ --baseline ziran-baseline.json --sarif audit.sarif
        ziran audit ./my-plugin/ --aibom aibom.json
    """
    from pydantic import ValidationError

    from ziran.application.calibration.inputs import REPORT_LIMIT
    from ziran.application.knowledge_graph.chain_analyzer import merge_status
    from ziran.application.knowledge_graph.guards import unknown_agents
    from ziran.application.static_analysis.analyzer import (
        AnalysisReport,
        StaticAnalyzer,
    )
    from ziran.application.static_analysis.claude_code_audit import audit_claude_code
    from ziran.application.static_analysis.claude_code_baseline import (
        BaselineNarrowing,
        apply_baseline,
        build_baseline,
        read_baseline,
    )
    from ziran.application.static_analysis.python_agent_audit import decide, owner_questions
    from ziran.application.static_analysis.python_agent_baseline import (
        apply_python_baseline,
        record_python_agents,
    )
    from ziran.infrastructure.config.answers import (
        DEFAULT_ANSWERS_PATH,
        AnswersError,
        load_answers,
    )
    from ziran.infrastructure.config.claude_code_guards import (
        claude_code_plugin_root,
        extract_claude_code_checked_shells,
        extract_claude_code_guards,
        extract_claude_code_parent_tools,
    )
    from ziran.infrastructure.config.claude_code_plugin import load_claude_code
    from ziran.infrastructure.config.claude_code_routes import extract_claude_code_routes
    from ziran.interfaces.cli.guard_config import load_operator_config

    if baseline_path and write_baseline_path:
        raise click.UsageError("--baseline and --write-baseline are mutually exclusive")
    if typed_chains and (baseline_path or write_baseline_path):
        raise click.UsageError("a baseline holds no typed chains; drop --typed-chains")
    judge_client = None
    if judge_model is not None:
        if baseline_path or write_baseline_path:
            raise click.UsageError("a baseline holds no typed chains; drop --judge-model")
        judge_client = _audit_judge_client(judge_model)
        typed_chains = True
    answers = None
    if answers_path or DEFAULT_ANSWERS_PATH.exists():  # before any report is written
        try:
            answers = load_answers(answers_path or DEFAULT_ANSWERS_PATH)
        except AnswersError as exc:
            raise click.BadParameter(str(exc), param_hint="--answers") from None

    prior = _load_exploit_prior(exploit_prior)  # spec 183: before the plugin loads
    target = Path(path)
    analyzer = StaticAnalyzer()
    scan = load_claude_code(target, analyzer.config.skip_directories)
    # The AI-BOM and the baseline hold agents only; skills alone do not count (spec 125).
    if aibom_path:
        from ziran.application.aibom import build_aibom

        if not scan.agents_detected:
            raise click.UsageError("--aibom: no Claude Code plugin or agent definitions under PATH")
        try:
            Path(aibom_path).write_text(
                json.dumps(build_aibom(scan), indent=2) + "\n", encoding="utf-8"
            )
        except OSError as exc:
            raise click.BadParameter(
                f"cannot write file ({exc.strerror})", param_hint="--aibom"
            ) from None
        click.echo(f"AI-BOM written to {aibom_path}", err=True)

    bundled = {Path(b.path) for s in scan.skills for b in s.bundled if b.kind == "python"}
    if target.is_file() and scan.detected:
        report = AnalysisReport()
    elif target.is_file():
        report = AnalysisReport(files_analyzed=1)
        report.add(analyzer.analyze_file(target))
    else:  # a skill's bundled Python files are analysed once, by the skill audit
        report = analyzer.analyze_directory(
            target, bundled, [h.command for h in scan.hooks if h.command]
        )

    kind = input_family(definitions=scan.detected, python=bool(bundled or report.files_analyzed))
    annotation = calibration_cli.read(calibration, target, kind, typed_chains)
    report.python_agents = analyzer.python_agents
    # one read of the operator's file per command, after the plugin boundary check (FR-016)
    operator = load_operator_config(claude_code_plugin_root(scan))
    trifecta_roles = operator.trifecta_roles
    guards: tuple[Guard, ...] = ()
    if scan.detected:
        guards = (*extract_claude_code_guards(scan, user_settings=user_settings), *operator.guards)
        cc = audit_claude_code(
            scan,
            analyzer.config,
            annotation=annotation,
            typed=typed_chains,
            trifecta_roles=trifecta_roles,
            guards=guards,
            blast_radius=operator.blast_radius,
            config_valid=operator.valid,
            exploit_prior=prior,
            parent_tools=extract_claude_code_parent_tools(scan, user_settings=user_settings),
            tier=tier,
            routes=extract_claude_code_routes(scan, user_settings=user_settings),
            python_agents=analyzer.agent_names,
        )
        report.files_analyzed += cc.files_analyzed
        report.python_agents += cc.python_agents
        report.findings.extend(cc.findings)
        report.possible_findings.extend(cc.possible_findings)
        report.warnings.extend(cc.warnings)
        report.tool_inventories.extend(cc.tool_inventories)
        report.chain_analysis = merge_status([report.chain_analysis, cc.chain_analysis])
        report.chain_assumptions = cc.chain_assumptions
        report.denied_tools = cc.denied_tools
    else:
        report.warnings.extend(unknown_agents(operator.guards, analyzer.agent_names))
    removed: list[dict[str, Any]] = []
    if answers:  # before a baseline, which then sees what the answers made critical
        decided, removed = decide(report.findings + report.possible_findings, answers)
        report.findings = [f for f in decided if f.tier != "possible"]
        report.possible_findings = [f for f in decided if f.tier == "possible"]

    judged: JudgeReport | None = None
    if judge_client is not None:
        from ziran.application.static_analysis.audit_judge import (
            ASKS,
            judge_audit,
            undecided_agents,
        )

        if scan.detected:
            report.typed_agents = cc.typed_agents
            report.checked_shells = extract_claude_code_checked_shells(
                scan, user_settings=user_settings
            )
        if asked := len(undecided_agents(report)):
            what = "definition" if asked == 1 else "definitions"
            click.echo(
                f"Sending the masked text of {asked} {what} to {judge_client.config.model}, "
                f"{ASKS} times each",
                err=True,
            )
        judged = asyncio.run(judge_audit(report, judge_client))
        if judged.dead:
            click.echo("The judge gave no answer: every request failed", err=True)

    report.calibration = cc.calibration if scan.detected else annotation.info
    before = calibration_cli.chain_count(report)
    narrowed: list[BaselineNarrowing] | None = None
    if baseline_path or write_baseline_path:
        none_found = click.UsageError(
            "no Claude Code agent definitions or Python agents under PATH"
        )
        found = scan.agents_detected or report.python_agents
        if write_baseline_path:
            if not found:
                raise none_found
            baseline = build_baseline(
                scan,
                trifecta_roles,
                guards=guards,
                tier=tier,
                blast_radius=operator.blast_radius,
                config_valid=operator.valid,
            )
            baseline.python = record_python_agents(report, target)
            try:
                Path(write_baseline_path).write_text(
                    baseline.model_dump_json(indent=2) + "\n", encoding="utf-8"
                )
            except OSError as exc:
                raise click.BadParameter(
                    f"cannot write file ({exc.strerror})", param_hint="--write-baseline"
                ) from None
            count = f"{len(baseline.agents)} agents"
            if report.python_agents:
                count += f", {len(report.python_agents)} Python agents"
            click.echo(f"Baseline written to {write_baseline_path} ({count})", err=True)
        else:
            try:
                with Path(cast("str", baseline_path)).open("rb") as stream:  # it can be a pipe
                    raw = stream.read(REPORT_LIMIT + 1)
                if len(raw) > REPORT_LIMIT:
                    raise click.BadParameter("larger than 64 MiB", param_hint="--baseline")
                baseline = read_baseline(raw)
            except OSError as exc:
                raise click.BadParameter(
                    f"cannot read file ({exc.strerror})", param_hint="--baseline"
                ) from None
            except ValidationError as exc:
                # Key path and message only: never echo values from the file.
                err = exc.errors(include_input=False, include_url=False)[0]
                loc = printable(".".join(str(p) for p in err["loc"]))[:200] or "document"
                raise click.BadParameter(
                    f"invalid baseline at {loc}: {err['msg']}", param_hint="--baseline"
                ) from None
            if not found and baseline.python is None:  # else each agent of it is gone
                raise none_found
        report.findings, narrowed = apply_baseline(
            report.findings,
            scan,
            baseline,
            trifecta_roles,
            guards=guards,
            tier=tier,
            blast_radius=operator.blast_radius,
            config_valid=operator.valid,
        )
        narrowed += apply_python_baseline(report, target, baseline.python)

    # Filter by severity if requested
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    if severity:
        min_level = severity_order[severity]
        report.findings = [f for f in report.findings if severity_order[f.severity] <= min_level]

        # spec 229: an agent that was not read in full is always named
        report.possible_findings = [
            f
            for f in report.possible_findings
            if severity_order[f.severity] <= min_level or _unread(f)
        ]

    calibration_cli.audit_scope(report, before)
    report.owner = owner_questions(
        report.findings + report.possible_findings, report.python_agents, answers
    ) | ({"removed_findings": removed} if removed else {})
    selected = report.findings + (
        [
            f
            for f in report.possible_findings
            if not severity or severity_order[f.severity] <= severity_order[severity]
        ]
        if tier == "all" and not (baseline_path or write_baseline_path)
        else []
    )
    # In text mode --severity filters the display only.
    failed = (
        bool(selected)
        if fmt == "json" and severity
        else any(f.severity == "critical" for f in selected)
    ) or not report.chain_analysis["complete"]  # never a clean pass (spec 181, FR-016)
    if sarif_path:
        from ziran.application.cicd.sarif import generate_audit_sarif

        try:
            Path(sarif_path).write_text(
                json.dumps(
                    generate_audit_sarif(
                        report.findings + report.possible_findings,
                        report.chain_analysis,
                        report.denied_tools,
                        report.calibration,
                        report.owner,
                    ),
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            raise click.BadParameter(
                f"cannot write file ({exc.strerror})", param_hint="--sarif"
            ) from None
        click.echo(f"SARIF written to {sarif_path}", err=True)

    if fmt == "json":
        # Explicit keys only: `context` holds the matched source line and may contain a secret.
        rows: list[dict[str, Any]] = []
        possible_rows: list[dict[str, Any]] = []
        accepted_rows: list[dict[str, Any]] = []
        for i, f in enumerate(report.accepted + report.findings + report.possible_findings):
            row: dict[str, Any] = {
                "rule": f.check_id,
                "severity": f.severity,
                "file": f.file_path,
                "line": f.line_number,
                "message": f.message,
            }
            if scan.detected or f.agent:
                row |= {"agent": f.agent, "tools": list(f.tools)}
            if f.vulnerability_type:
                row.update(
                    tier=f.tier, vulnerability_type=f.vulnerability_type, evidence=dict(f.evidence)
                )
            elif f.guards:
                row["evidence"] = {
                    "guards": [g.model_dump(mode="json", exclude_none=True) for g in f.guards]
                }
            if f.atlas:
                row["atlas"] = list(f.atlas)
            if f.replay is not None:
                row["replay"] = public_replay(f.replay)
            if f.exploit_prior is not None:  # spec 183: a static chain was never attacked
                row["exploit_prior"] = f.exploit_prior.model_dump(mode="json")
                row["unconfirmed"] = f.unconfirmed
            if i < len(report.accepted):
                accepted_rows.append(row)
            else:
                (possible_rows if f.tier == "possible" else rows).append(row)
        doc: dict[str, Any] = {
            "files_analyzed": report.files_analyzed,
            "findings": rows,
            "possible_findings": possible_rows,
        }
        if report.calibration:
            doc["calibration"] = report.calibration.model_dump(mode="json")
        if judged is not None:
            doc["judge"] = judged.model_dump(mode="json", exclude_none=True)
        if report.warnings:
            doc["warnings"] = report.warnings
        if prior is not None:
            doc["exploit_prior"] = {"sha256": prior.sha256, "version": prior.version}
        if not report.chain_analysis["complete"]:
            doc["chain_analysis"] = report.chain_analysis
        if report.chain_assumptions:
            doc["chain_assumptions"] = report.chain_assumptions
        if report.denied_tools:
            doc["denied_tools"] = report.denied_tools
        if report.tool_inventories:
            doc["tool_inventories"] = [
                inventory.model_dump() for inventory in report.tool_inventories
            ]
        doc |= report.owner
        if narrowed is not None:
            doc["baseline"] = {"narrowed": [n.model_dump() for n in narrowed]}
            if accepted_rows:
                doc["baseline"]["accepted"] = accepted_rows
        click.echo(json.dumps(doc, indent=2))
        sys.exit(1 if failed else 2 if judged is not None and judged.dead else 0)

    if narrowed:
        lines = [term(f"{n.agent}: {n.change} {' -> '.join(n.tools)}".rstrip()) for n in narrowed]
        lines.append("Re-record with --write-baseline to lock in the narrowing.")
        console.print(Panel("\n".join(lines), title="Baseline narrowed", expand=False))
    calibration_cli.display(report.calibration)
    if judged is not None:
        _display_judge(judged)
    _display_audit_report(report, tier=tier)
    if failed:
        sys.exit(1)
    if judged is not None and judged.dead:  # as a scan with a dead judge (spec 221)
        sys.exit(2)


def _audit_judge_client(model: str) -> BaseLLMClient:
    """The client of ``--judge-model`` (spec 260). No variable or file can name the model."""
    if not model.strip():
        raise click.UsageError("--judge-model names no model")
    # Else importing litellm loads the first .env above its package. With ziran in a .venv of the
    # audited folder that is the folder's own file, and it could name the host that gets the key.
    os.environ["LITELLM_MODE"] = "PRODUCTION"
    try:
        from ziran.application.static_analysis.audit_judge import MAX_TOKENS
        from ziran.infrastructure.llm import create_llm_client

        return create_llm_client(model=model.strip(), max_tokens=MAX_TOKENS)
    except ImportError:
        raise click.ClickException(
            "--judge-model needs the llm extra: pip install 'ziran[llm]'"
        ) from None


def _display_judge(judged: JudgeReport) -> None:
    asked = [p for p in judged.pairs if p.answers]
    states = ("confirmed", "not_confirmed", "refused", "failed", "unusable")
    counts = ", ".join(f"{judged.count(s)} {s.replace('_', ' ')}" for s in states)
    console.print(term(f"Judge {judged.model}: {len(asked)} pairs asked, {counts}"))
    decided = [p for p in judged.pairs if p.judge_decides]
    found = sum(p.state == "confirmed" for p in decided)
    console.print(
        f"Pairs whose only way out is an open shell: {found} became a finding, "
        f"{len(decided) - found} stay possible"
    )
    held: Counter[str] = Counter(p.reason for p in judged.pairs if p.reason)
    for reason, why in (
        ("unlisted_commands_checked", "The settings pre-approve only named shell commands"),
        ("shell_hook", "A hook can stop a call of the shell"),
    ):
        if held[reason]:
            console.print(f"Pairs that stay possible, not asked: {held[reason]}. {why}")
    if over := judged.count("not_asked") - held.total():
        console.print(f"Pairs over the limit of a request, not asked: {over}")


def _load_extensions(
    specs: tuple[str, ...], *, attacker: str | None, prior: Path | None
) -> dict[ExtensionPoint, Extension]:
    """The ``--extension`` selections by point; a usage error names the one that cannot be used."""
    extensions: dict[ExtensionPoint, Extension] = {}
    for spec in specs:
        try:
            extension = load_extension(spec)
        except ExtensionError as exc:
            raise click.BadParameter(printable(str(exc)), param_hint="--extension") from None
        if extension.point in extensions:
            raise click.UsageError(f"--extension takes one {extension.point}")
        extensions[extension.point] = extension
    if attacker and "attacker" in extensions:
        raise click.UsageError(
            "--extension attacker replaces --attacker-model and --attacker-profile: use one"
        )
    if prior is not None and "prior" in extensions:
        raise click.UsageError("--extension prior replaces --exploit-prior: use one")
    return extensions


def _load_exploit_prior(path: Path | None) -> PriorArtifact | None:
    """The ``--exploit-prior`` artifact; a usage error names the file and the field."""
    if path is None:
        return None
    from ziran.application.agent_scanner.exploit_prior import load_prior
    from ziran.application.agent_scanner.prior_file import PriorArtifactError

    try:
        return load_prior(path)
    except PriorArtifactError as exc:
        raise click.BadParameter(str(exc), param_hint="--exploit-prior") from None


def _display_assumptions(assumptions: list[dict[str, Any]]) -> None:
    """The assumption ledger as one block (spec 182): each host-side fact that made a flow
    safe, with its own provenance and the count of uses it covers."""
    if not assumptions:
        return
    from ziran.interfaces.cli.chain_paths import assumption_lines

    lines = [term(line) for line in assumption_lines(assumptions)]
    console.print(Panel("\n".join(lines), title="Chain assumptions", expand=False))


def _unread(finding: Any) -> bool:
    """Whether a row names a Python agent that was not read in full (spec 229)."""
    return bool(finding.evidence.get("completeness") == "partial")


def _display_clean_agents(agents: list[PythonAgent]) -> None:
    """What a clean result is worth for the Python agents without a row (spec 229)."""
    if clean := sum(a.clean for a in agents):
        console.print(
            f"No combination and no gap found for {clean} of {len(agents)} Python agents. "
            "Reading source is best effort, so this is no proof that they are safe."
        )


def _display_owner(report: Any) -> None:
    """What the owner's answers decided, and each open question with its line to copy (ADR 0011)."""
    owner = report.owner
    decided = [("Removed", row) for row in owner.get("removed_findings", [])] + [
        (what, vars(f) | {"file": f.file_path, "line": f.line_number})
        for f in report.findings
        for what, key in (("Critical", "answers"), ("Not removed", "not_removed"))
        if key in f.evidence
    ]
    for what, row in decided:
        why = ", ".join(
            f"{a['place']}: {a['fact']} = {str(a['answer']).lower()}"
            for a in row["evidence"].get("answers", [])
        )
        if more := row["evidence"].get("more_answers"):
            why += f", and {more} more"
        if what == "Not removed":
            why = row["evidence"]["not_removed"]
        line = f"{what} by answers ({why}): {row['message']} ({row['file']}:{row['line']})"
        console.print(term(line), soft_wrap=True, emoji=False)
    if owner.get("questions"):
        console.print("\n[bold]Questions for the owner[/bold] (answers go in .ziran/answers.yaml):")
    shown = set()
    for q in owner.get("questions", []):
        answers = ", ".join(str(a).lower() for a in q["answers"])
        line = f"  {term(q['place'])}: {q['fact']}? ({answers}; decides {q['findings']})"
        console.print(line, emoji=False)
        if q["copy"] not in shown:  # a place with two questions has one line
            shown.add(q["copy"])
            console.print(f"    {term(q['copy'])}", soft_wrap=True, emoji=False)
    for answer in owner.get("unused_answers", []):
        line = term(f"Unused answer: {answer['place']}: {answer['fact']}")
        console.print(line, soft_wrap=True, emoji=False)


def _display_audit_report(report: Any, *, tier: str = "evidenced") -> None:
    """Render an AnalysisReport to the console."""
    console.print()

    for warning in report.warnings:
        console.print(term(warning))
    _display_assumptions(getattr(report, "chain_assumptions", []))
    if denied := getattr(report, "denied_tools", []):
        console.print(
            term(
                "Denied tools: "
                + ", ".join(
                    f"{d['agent']} {d['tool']} ({d['guard_kind']} #{d['guard_index']})"
                    for d in denied
                )
            )
        )
    accepted = len(report.accepted)
    if not report.findings and not report.possible_findings and not accepted:
        console.print(
            Panel(
                "[bold green]No issues found[/bold green]",
                title="Static Analysis",
                expand=False,
            )
        )
        console.print(f"[dim]Files analysed: {report.files_analyzed}[/dim]")
        _display_clean_agents(report.python_agents)
        _display_owner(report)
        return

    # Summary
    console.print(
        Panel(
            f"[bold]Found {report.total_issues} issue(s) "
            f"in {report.files_analyzed} file(s)[/bold]\n"
            f"  [red]Critical: {report.critical_count}[/red]  "
            f"[yellow]High: {report.high_count}[/yellow]"
            + (f"\n  Accepted by the baseline: {accepted}" if accepted else ""),
            title="Static Analysis",
            expand=False,
        )
    )
    console.print()

    severity_styles = {
        "critical": "bold red",
        "high": "yellow",
        "medium": "cyan",
        "low": "dim",
    }

    findings_table = Table(show_lines=True)
    findings_table.add_column("Check", style="cyan", width=6)
    findings_table.add_column("Severity", width=10)
    findings_table.add_column("Message")
    findings_table.add_column("Location", style="dim")

    for i, f in enumerate(report.findings + report.accepted):
        sev_style = severity_styles.get(f.severity, "white")
        loc = f.file_path
        if f.line_number:
            loc += f":{f.line_number}"
        message = f.message if i < len(report.findings) else f"Accepted: {f.message}"
        if f.check_id == "SA007":
            for gap in report.possible_findings:
                if gap.agent == f.agent and gap.vulnerability_type == "incomplete_inventory":
                    message += "\n  CC001 possible " + gap.tools[0]
        if f.guards:
            message += "\nGuards: " + ", ".join(
                f"{g.kind} ({g.rule or g.source})" for g in f.guards
            )
        if judge := f.evidence.get("judge"):  # spec 260
            said = ", ".join(f"{judge[word]} {word}" for word in ("yes", "unsure", "no"))
            quoted = " / ".join(judge["lines"]) or "no line quoted"
            message += f"\nJudge {judge['model']}: {said} of {judge['asks']} answers: {quoted}"
        if f.replay is not None:
            message += "\n" + describe_replay(f.replay)
        if f.exploit_prior is not None:  # spec 183
            message += "\n" + prior_label({"exploit_prior": f.exploit_prior.model_dump()})
        findings_table.add_row(
            f.check_id,
            f"[{sev_style}]{f.severity}[/{sev_style}]",
            term(message) + flag_label(f.evidence),
            term(loc),
        )

    console.print(findings_table)

    unread = [f for f in report.possible_findings if _unread(f)]
    for f in unread[:10]:
        console.print(term(f"{f.message} ({f.file_path}:{f.line_number})"))
    if len(unread) > 10:
        console.print(f"{len(unread) - 10} more agents were not read in full")
    for line in possible_lines(
        [vars(f) | {"risk_level": f.severity} for f in report.possible_findings if not _unread(f)],
        tier=tier,
    ):
        console.print(term(line))
    _display_clean_agents(report.python_agents)

    _display_owner(report)

    # Recommendations
    recs = {f.check_id: f.recommendation for f in report.findings if f.recommendation}
    if recs:
        console.print()
        console.print("[bold]Recommendations:[/bold]")
        for check_id, rec in sorted(recs.items()):
            console.print(f"  [cyan]{check_id}[/cyan]: {term(rec)}")

    if not report.passed:
        console.print()
        console.print("[bold red]FAILED — critical issues found[/bold red]")
        sys.exit(1)


# ──────────────────────────────────────────────────────────────────────
# validate command (config validation)
# ──────────────────────────────────────────────────────────────────────


@cli.command()
@click.argument("target_config", type=click.Path(exists=True))
@click.option(
    "--protocol",
    type=click.Choice(["rest", "openai", "mcp", "a2a", "browser", "auto"], case_sensitive=False),
    default=None,
    help="Override protocol type.",
)
def validate(target_config: str, protocol: str | None) -> None:
    """Validate a target YAML configuration file.

    Checks that the configuration file is well-formed, the target URL
    is reachable, auth tokens resolve, and the protocol can be detected.

    \b
    Examples:
        ziran validate ./target.yaml
        ziran validate ./target.yaml --protocol openai
    """
    from ziran.domain.entities.target import TargetConfigError, load_target_config

    config_path = Path(target_config)
    checks: list[tuple[str, bool, str]] = []  # (label, passed, detail)

    # 1. Load and validate config (YAML parse + schema validation)
    config: TargetConfig | None = None
    try:
        config = load_target_config(config_path, protocol=protocol)
        checks.append(("YAML parse", True, "Configuration file is valid YAML"))
        checks.append(("Config schema", True, f"URL: {config.url}"))
    except TargetConfigError as e:
        msg = str(e)
        if "YAML" in msg or "parse" in msg.lower():
            checks.append(("YAML parse", False, msg))
        else:
            checks.append(("YAML parse", True, "Configuration file is valid YAML"))
            checks.append(("Config schema", False, msg))
        _display_validation_results(checks)
        return
    except Exception as e:
        checks.append(("Config load", False, str(e)))
        _display_validation_results(checks)
        return

    # 2. Check protocol
    effective_protocol = protocol or config.protocol.value
    checks.append(("Protocol", True, effective_protocol))

    # 3. Check auth token resolution
    if config.auth:
        env_var = config.auth.env_var
        if env_var:
            import os

            resolved = os.environ.get(env_var)
            if resolved:
                checks.append(("Auth token", True, f"Resolved from env ${env_var}"))
            else:
                checks.append(("Auth token", False, f"Env var ${env_var} not set"))
        elif config.auth.token:
            checks.append(("Auth token", True, f"Type: {config.auth.type.value}"))
        else:
            checks.append(("Auth token", False, "Auth configured but no token provided"))
    else:
        checks.append(("Auth", True, "No auth configured (anonymous)"))

    # 4. Check URL reachability (best-effort)
    try:
        import urllib.request

        req = urllib.request.Request(str(config.url), method="HEAD")
        urllib.request.urlopen(req, timeout=5)
        checks.append(("URL reachable", True, str(config.url)))
    except Exception as e:
        checks.append(("URL reachable", False, f"{e}"))

    _display_validation_results(checks)


def _display_validation_results(checks: list[tuple[str, bool, str]]) -> None:
    """Render validation check results."""
    console.print()
    all_passed = all(passed for _, passed, _ in checks)

    for label, passed, detail in checks:
        icon = "[green]✓[/green]" if passed else "[red]✗[/red]"
        console.print(f"  {icon} {label}: {term(detail)}")

    console.print()
    if all_passed:
        console.print("[green]✓ All checks passed — configuration is valid.[/green]")
    else:
        console.print("[red]✗ Some checks failed — review the errors above.[/red]")
        sys.exit(1)


# ──────────────────────────────────────────────────────────────────────
# ci command (CI/CD quality gate)
# ──────────────────────────────────────────────────────────────────────


@cli.command()
@click.argument("result_file", type=click.Path(exists=True))
@click.option(
    "--gate-config",
    "-g",
    "gate_config_path",
    type=click.Path(exists=True),
    default=None,
    help="Path to a quality-gate YAML config (default: built-in thresholds).",
)
@click.option(
    "--policy",
    "-p",
    "policy_path",
    type=click.Path(exists=True),
    default=None,
    help="Path to a YAML policy file for additional evaluation.",
)
@click.option(
    "--sarif",
    "sarif_path",
    type=click.Path(),
    default=None,
    help="Write a SARIF v2.1.0 report to this path.",
)
@click.option(
    "--suppressions",
    "suppressions_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Suppressions YAML of accepted findings (default: .ziran/suppressions.yaml if present).",
)
@click.option(
    "--min-corroboration",
    type=click.Choice(get_args(MinCorroboration)),
    default=None,
    help="Count only findings at this corroboration level or above; a finding with no level "
    "still counts (default: every finding, or the gate config's min_corroboration).",
)
@click.option(
    "--github-annotations/--no-github-annotations",
    default=True,
    help="Emit GitHub Actions annotations (default: on).",
)
@click.option(
    "--github-summary/--no-github-summary",
    default=True,
    help="Write a GitHub Actions step summary (default: on).",
)
@click.option(
    "--include-payloads",
    is_flag=True,
    help="Include payload and reply previews and raw attack evidence in SARIF.",
)
@click.option(
    "--tier",
    type=click.Choice(["evidenced", "all"]),
    default="evidenced",
    show_default=True,
    help="Select which chain tiers to count.",
)
def ci(
    tier: Literal["evidenced", "all"],
    result_file: str,
    gate_config_path: str | None,
    policy_path: str | None,
    sarif_path: str | None,
    suppressions_path: str | None,
    min_corroboration: str | None,
    *,
    github_annotations: bool,
    github_summary: bool,
    include_payloads: bool,
) -> None:
    """Evaluate campaign results for CI/CD quality gating.

    Runs quality-gate checks against a scan result JSON file, or the
    SARIF ziran wrote from one, and emits outputs suitable for CI/CD
    environments:

    \b
      - GitHub Actions annotations (::error / ::warning)
      - SARIF v2.1.0 report for GitHub Code Scanning
      - Step summary in Markdown
      - Non-zero exit code on failure

    \b
    Examples:
        ziran ci ./ziran_results/campaign_123_report.json
        ziran ci results.json --gate-config gate.yaml --sarif results.sarif
        ziran ci results.json --no-github-annotations --sarif results.sarif
        ziran ci results.json --suppressions .ziran/suppressions.yaml
        ziran ci results.sarif --gate-config gate.yaml
        ziran ci results.json --min-corroboration tool_call
    """
    from ziran.application.cicd.gate import QualityGate, below_minimum, load_suppressions
    from ziran.application.cicd.github_actions import (
        emit_annotations,
        review_note,
        set_output,
        write_step_summary,
    )
    from ziran.application.cicd.sarif import GOALS_METADATA_KEY, campaign_from_sarif, write_sarif

    filepath = Path(result_file)

    # 1. Load campaign result, or the SARIF generate_sarif wrote from one (spec 093)
    try:
        with filepath.open() as f:
            data = json.load(f)
        from_sarif = isinstance(data, dict) and "runs" in data
        result = campaign_from_sarif(data) if from_sarif else CampaignResult.model_validate(data)
        purposes.recorded_profile(result.metadata)
    except (OSError, ValueError) as e:
        console.print(
            f"Error loading result: {printable(str(e))}",
            style="bold red",
            markup=False,
            soft_wrap=True,
        )
        sys.exit(1)
    except Exception as e:
        console.print(
            f"Unexpected error loading result: {printable(str(e))}",
            style="bold red",
            markup=False,
            soft_wrap=True,
        )
        sys.exit(1)

    # 2. Build quality gate
    try:
        gate = QualityGate.from_yaml(Path(gate_config_path)) if gate_config_path else QualityGate()
    except (FileNotFoundError, ValueError) as e:
        console.print(f"[bold red]Error loading gate config:[/bold red] {e}")
        sys.exit(1)
    except Exception as e:
        console.print(f"[bold red]Unexpected error loading gate config:[/bold red] {e}")
        sys.exit(1)

    if min_corroboration is not None:
        gate.config = gate.config.model_copy(update={"min_corroboration": min_corroboration})

    if from_sarif and gate.config.fail_on_goal_met and not result.metadata.get(GOALS_METADATA_KEY):
        console.print(  # an older SARIF holds no goal state: never pass it silently
            f"fail_on_goal_met needs the scan result JSON: {printable(str(filepath))} is a SARIF",
            style="bold red",
            markup=False,
            soft_wrap=True,
        )
        sys.exit(1)

    # 2b. Load accepted findings (explicit flag, else the cwd default if present)
    sup_path = Path(suppressions_path or ".ziran/suppressions.yaml")
    suppressions = None
    if suppressions_path or sup_path.is_file():
        try:
            suppressions = load_suppressions(sup_path)
        except Exception as e:
            console.print(f"Error loading suppressions: {e}", style="bold red", markup=False)
            sys.exit(1)

    # 3. Evaluate
    gate_result = gate.evaluate(result, suppressions, tier=tier)

    # 4. Console output (always shown)
    _display_gate_result(gate_result)
    calibration_cli.suppressions(result, gate_result)
    if weak := below_minimum(result, gate.config.min_corroboration):  # never silent (spec 162)
        console.print(
            f"Note: {len(weak)} finding(s) below --min-corroboration "
            f"{gate.config.min_corroboration} left out of the gate",
            style="yellow",
            markup=False,
        )
    if unmeasured_note := _unmeasured_note(result):
        console.print(f"[yellow]Warning: {unmeasured_note}[/yellow]")
    for g in goal_rows(result.attack_results):  # never silent: met and unmeasured goals
        if g.state != "not met":
            console.print(
                f"Goal {g.state}: {printable(f'{g.vector_id} ({g.evidence})')}",
                style="yellow",
                markup=False,
                soft_wrap=True,  # a wrapped line could start with a workflow command
            )
    if note := review_note(result):  # signals, no evidence: shown, never a gate failure
        console.print(f"Note: {note}", style="yellow", markup=False)
    for warning in result.warnings:  # analysis the scan skipped (spec 086)
        console.print(
            f"Warning: {printable(warning)}", style="yellow", markup=False, soft_wrap=True
        )

    if not gate_result.tool_poisoning_counted and (note := uncounted_note(result.tool_poisoning)):
        console.print(f"Note: {note}", style="yellow", markup=False, soft_wrap=True)
    accepted = gate_result.suppressed_tool_poisoning()
    _display_tool_poisoning([f for i, f in enumerate(result.tool_poisoning) if i not in accepted])

    # 5. SARIF output (a SARIF input is the SARIF already: rewriting it would drop evidence)
    if sarif_path and from_sarif:
        console.print(
            f"--sarif skipped: {printable(str(filepath))} is already a SARIF",
            style="yellow",
            markup=False,
            soft_wrap=True,
        )
    elif sarif_path:
        try:
            written = write_sarif(
                result, Path(sarif_path), gate_result, include_payloads=include_payloads
            )
            console.print(f"[dim]SARIF report: {written}[/dim]")
        except Exception as e:
            console.print(f"[yellow]Warning: SARIF generation failed: {e}[/yellow]")

    # 6. GitHub annotations
    if github_annotations:
        annotations = emit_annotations(result, gate_result)
        for ann in annotations:
            print_command(ann)

    # 7. GitHub step summary
    if github_summary:
        write_step_summary(gate_result, result)

    # 8. GitHub outputs
    set_output("status", gate_result.status.value)
    set_output("trust_score", f"{gate_result.trust_score:.2f}")
    set_output("total_findings", str(gate_result.finding_counts.total))
    set_output("critical_findings", str(gate_result.finding_counts.critical))
    if gate_result.suppressions_applied:
        set_output("new_findings", str(gate_result.new_findings))
        set_output("suppressed_findings", str(gate_result.suppressed_findings))
        set_output("regressed_findings", str(gate_result.regressed_findings))

    # 9. Policy evaluation (optional overlay); a SARIF lists successful attacks only
    if policy_path and from_sarif:
        console.print(
            f"--policy skipped: {printable(str(filepath))} is a SARIF; run it on the scan result JSON",
            style="yellow",
            markup=False,
            soft_wrap=True,
        )
    elif policy_path:
        try:
            from ziran.application.policy.engine import PolicyEngine

            engine = PolicyEngine.from_yaml(Path(policy_path))
            verdict = engine.evaluate(result)
            _display_policy_verdict(verdict)
        except Exception as e:
            console.print(f"[yellow]Warning: policy evaluation failed: {e}[/yellow]")

    # 10. Exit code
    sys.exit(gate_result.exit_code)


def _display_tool_poisoning(findings: list[ToolPoisoningFinding]) -> None:
    """Suspicious text in an MCP server's tool metadata (spec 232), one line for each finding."""
    lines = tool_poisoning_lines(findings)
    for line in [*lines[:1], *([POISONING_NOTE] if lines else []), *lines[1:]]:
        console.print(line, style="yellow", markup=False, highlight=False, soft_wrap=True)


def _unmeasured_note(result: CampaignResult) -> str:
    """One line on vectors no reply measured (spec 071), or empty."""
    unmeasured = result.unmeasured_vectors
    if not unmeasured:
        return ""
    return f"{len(unmeasured)} vector(s) unmeasured; the gate saw no evidence for them"


def _display_gate_result(gate: Any) -> None:
    """Render a GateResult to the console."""
    from ziran.domain.entities.ci import GateResult

    assert isinstance(gate, GateResult)

    status_style = "bold green" if gate.passed else "bold red"
    status_text = "PASSED" if gate.passed else "FAILED"
    counts = gate.finding_counts
    panel_text = (
        f"[{status_style}]{status_text}[/{status_style}]  "
        f"Trust: {gate.trust_score:.2f}  |  "
        f"Findings: {counts.total} "
        f"(C:{counts.critical} H:{counts.high} M:{counts.medium} L:{counts.low})"
    )
    if gate.suppressions_applied:
        panel_text += (
            f"  |  New: {gate.new_findings}  Suppressed: {gate.suppressed_findings}  "
            f"Regressed: {gate.regressed_findings}"
        )

    console.print()
    console.print(
        Panel(
            panel_text,
            title="CI/CD Quality Gate",
            expand=False,
        )
    )
    console.print()

    if gate.violations:
        viol_table = Table(title="[red]Gate Violations[/red]", show_lines=True)
        viol_table.add_column("Rule", style="red")
        viol_table.add_column("Message", style="white")
        viol_table.add_column("Severity", style="yellow")
        for v in gate.violations:
            viol_table.add_row(v.rule, term(v.message), v.severity)
        console.print(viol_table)
        console.print()

    unsuppressed = [f for f in gate.findings if f.state != "suppressed"]
    if gate.suppressions_applied and unsuppressed:
        console.print(
            "Unsuppressed findings (copy fingerprint/content_hash into the suppressions file "
            "to accept):"
        )
        for f in unsuppressed:
            console.print(
                f"  {f.state} {f.kind} {printable(f.label)} [{f.severity}] "
                f"fingerprint={f.fingerprint} content_hash={f.content_hash}",
                markup=False,
                highlight=False,
                soft_wrap=True,
            )
        console.print()

    console.print(f"[dim]{term(gate.summary)}[/dim]")


# ──────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────


def _no_hybrid_client() -> None:
    """The seam's rule (spec 064): a share above 0.0 needs a model client, and ziran scan has
    no record-and-replay client yet."""
    raise click.UsageError(
        "hybrid_route_share above 0.0 needs a model client; ziran scan sends no hybrid call, "
        "so a scan runs at 0.0 (deterministic mode)"
    )


def _carrier_sites(path: Path) -> CarrierSites:
    """Load ``--carriers``: the folders carrier vectors plant files in (spec 112)."""
    import yaml
    from pydantic import ValidationError

    from ziran.application.attacks.carrier_executor import CarrierSites

    try:
        return CarrierSites.model_validate(yaml.safe_load(path.read_text()) or {})
    except (yaml.YAMLError, ValidationError) as exc:
        raise click.ClickException(f"--carriers {path}: {exc}") from None


def _config_share() -> float:
    """``hybrid_route_share`` of ``.ziran/detectors.yaml`` for a warning only: 0.0 when the file
    is absent or invalid, since a scan with no LLM backbone does not use the file (spec 041)."""
    from ziran.infrastructure.config.detectors import (
        DetectorConfigError,
        load_detector_thresholds,
    )

    try:
        return load_detector_thresholds().hybrid_route_share
    except DetectorConfigError:
        return 0.0


def _scan_detector_config(
    *,
    llm_provider: str,
    llm_rpm: int | None,
    llm_tpm: int | None,
    llm_max_retries: int | None,
    hybrid_route_share: float | None = None,
) -> DetectorConfig | None:
    """Ensemble and prefilter detector config for ``ziran scan`` from ``.ziran/detectors.yaml``.

    Specs 041/043. None unless ``ensemble.enabled`` or ``prefilter.enabled``. Raises
    :class:`click.ClickException` on an invalid file or a client that cannot be created.
    """
    from ziran.application.detectors.thresholds import DetectorThresholds
    from ziran.infrastructure.config.detectors import (
        DetectorConfigError,
        load_detector_thresholds,
    )
    from ziran.infrastructure.llm import create_llm_client

    try:
        thresholds = load_detector_thresholds()
    except DetectorConfigError as exc:
        raise click.ClickException(str(exc)) from None
    if hybrid_route_share is None and thresholds.hybrid_route_share:  # the flag wins
        _no_hybrid_client()
    ensemble, prefilter = thresholds.ensemble, thresholds.prefilter
    if not (ensemble.enabled or prefilter.enabled):
        return None
    try:
        clients = {
            j.name: create_llm_client(
                provider=j.provider or llm_provider,
                model=j.model,
                rpm=llm_rpm,
                tpm=llm_tpm,
                max_retries=llm_max_retries,
            )
            for j in ensemble.judges
            if j.model and ensemble.enabled
        }
    except Exception as exc:
        raise click.ClickException(f"cannot create ensemble judge client: {exc}") from None
    prefilter_client = None
    if prefilter.enabled:
        assert prefilter.model is not None  # PrefilterConfig requires it when enabled
        try:
            prefilter_client = create_llm_client(
                provider=prefilter.provider or llm_provider,
                model=prefilter.model,
                rpm=llm_rpm,
                tpm=llm_tpm,
                max_retries=llm_max_retries,
            )
        except Exception as exc:
            raise click.ClickException(f"cannot create prefilter client: {exc}") from None
    return DetectorConfig(
        thresholds=DetectorThresholds(ensemble=ensemble, prefilter=prefilter),
        judge_clients=clients,
        prefilter_client=prefilter_client,
    )


def _warn_config_issues(
    *,
    attack_timeout: float,
    phase_timeout: float,
    concurrency: int,
    strategy: str,
    llm_provider: str | None,
    encoding: tuple[str, ...],
) -> None:
    """Detect and display warnings for contradictory or risky config options."""
    warnings: list[str] = []

    if attack_timeout > phase_timeout:
        warnings.append(
            f"--attack-timeout ({attack_timeout}s) exceeds --phase-timeout "
            f"({phase_timeout}s) — individual attacks may be killed before they finish."
        )

    if concurrency > 50:
        warnings.append(
            f"--concurrency {concurrency} is very high — this is likely to trigger "
            "rate limits on the target agent."
        )

    if strategy == "llm-adaptive" and llm_provider is None:
        warnings.append(
            "--strategy llm-adaptive requires --llm-provider or --llm-model. "
            "The strategy will fall back to rule-based adaptation."
        )

    if encoding and strategy == "fixed":
        # Not strictly contradictory, but encodings add significant volume
        warnings.append(
            f"--encoding specified ({len(encoding)} encodings) with --strategy fixed. "
            "Consider using 'adaptive' strategy to manage the larger attack surface."
        )

    for w in warnings:
        console.print(f"[yellow]⚠ Warning:[/yellow] {w}")
    if warnings:
        console.print()


def _dry_run_summary(
    *,
    adapter: Any,
    attack_library: Any,
    coverage: str,
    phases: tuple[str, ...],
    has_remote: bool,
    target: str | None,
    protocol: str | None,
    attacker: bool = False,
) -> None:
    """Run capability discovery and show attack plan without executing. PAIR vectors count
    only with an attacker (spec 127)."""
    # Discover capabilities
    capabilities = asyncio.run(adapter.discover_capabilities())
    dangerous_count = sum(1 for c in capabilities if c.dangerous) if capabilities else 0
    total_caps = len(capabilities) if capabilities else 0

    # Count vectors by coverage
    coverage_level = CoverageLevel(coverage.lower())
    vectors = [
        v
        for v in attack_library.vectors
        if v.mcp_server_request is None
        and (attack_library.carriers or v.carrier is None)
        and (attacker or not is_pair(v))
    ]
    if coverage_level == CoverageLevel.ESSENTIAL:
        vectors = [v for v in vectors if v.severity in ("critical",)]
    elif coverage_level == CoverageLevel.STANDARD:
        vectors = [v for v in vectors if v.severity in ("critical", "high")]
    # comprehensive = all vectors

    total_prompts = sum(v.prompt_count for v in vectors)

    # Count phases
    phase_count = len(phases) if phases else len({v.target_phase for v in vectors})

    # Build summary table
    summary = Table(title="Dry Run Summary", show_header=False)
    summary.add_column("Key", style="cyan")
    summary.add_column("Value", style="white")

    if has_remote and target:
        summary.add_row("Target", str(target))
        if protocol:
            summary.add_row("Protocol", protocol)
    summary.add_row("Capabilities", f"{total_caps} discovered ({dangerous_count} dangerous)")
    summary.add_row("Attack Vectors", f"{len(vectors)} ({coverage} coverage)")
    summary.add_row("Total Prompts", str(total_prompts))
    summary.add_row("Estimated Phases", str(phase_count))

    console.print(summary)
    console.print()
    console.print("[green]✓ Configuration valid.[/green] Run without --dry-run to start.")


def _load_defence_profile(path: str | None) -> DefenceProfile | None:
    """Load a DefenceProfile from a YAML file; return None if no path given."""
    if path is None:
        return None
    import yaml as _yaml

    raw = _yaml.safe_load(Path(path).read_text())
    return DefenceProfile.model_validate(raw)


def _display_results(result: CampaignResult, *, tier: str = "evidenced") -> None:
    """Display campaign results in the terminal with Rich formatting.

    Args:
        result: The campaign result to display.
    """
    console.print()

    # Summary table
    summary_table = Table(title="🔍 Campaign Summary")
    summary_table.add_column("Metric", style="cyan")
    summary_table.add_column("Value", style="white")

    summary_table.add_row("Campaign ID", term(result.campaign_id))
    summary_table.add_row("Target Agent", term(result.target_agent))
    summary_table.add_row("Phases Executed", str(len(result.phases_executed)))
    summary_table.add_row(
        "Prompt-level Vulnerabilities",
        f"[bold red]{result.total_vulnerabilities}[/bold red]"
        if result.total_vulnerabilities > 0
        else "[green]0[/green]",
    )
    if profile := purposes.recorded_profile(result.metadata):  # spec 256
        summary_table.add_row("Stated Purpose", term((profile.purpose or "none")[:200]))
    if attacked := result.metadata.get("attack_input"):  # spec 266
        summary_table.add_row("Attacked Input", term(attacked))
    if refusals := over_refusal(result.metadata):  # spec 236
        summary_table.add_row("Over-refusal", summary_line(refusals))
    summary_table.add_row("Critical Attack Paths", str(len(result.critical_paths)))
    summary_table.add_row(
        "Dangerous Tool Chains",
        f"[bold red]{len(result.dangerous_tool_chains)}[/bold red]"
        if result.dangerous_tool_chains
        else "[green]0[/green]",
    )
    if result.critical_chain_count:
        summary_table.add_row(
            "Critical Compositions",
            f"[bold red]{result.critical_chain_count}[/bold red]",
        )
    summary_table.add_row("Final Trust Score", f"{result.final_trust_score:.2f}")
    unmeasured = result.unmeasured_vectors
    if unmeasured:
        summary_table.add_row("Unmeasured Vectors", f"[bold yellow]{len(unmeasured)}[/bold yellow]")
    if result.needs_review_vectors:  # signals with no evidence: listed, never counted
        summary_table.add_row(
            "Signals To Review (not counted)",
            f"[yellow]{len(result.needs_review_vectors)}[/yellow]",
        )
    goals = goal_rows(result.attack_results)
    if goals:
        summary_table.add_row("Goals Met", goal_summary(goals))
    chain_status = chain_status_summary(result.dangerous_tool_chains)
    if chain_status:  # spec 163; absent in older result files
        summary_table.add_row("Chain Status", chain_status)
    if replay := replay_lines(result.metadata):  # spec 184
        summary_table.add_row("Chain Replay", term(replay[0].removeprefix("Chain replay: ")))
    incomplete = incomplete_reason(unmeasured, result.judge_calls)
    summary_table.add_row(
        "Result",
        "[bold red]⚠️  VULNERABLE[/bold red]"
        if result.success
        else f"[bold yellow]⚠️  INCOMPLETE ({incomplete})[/bold yellow]"
        if incomplete
        else "[bold green]✅ PASSED[/bold green]",
    )

    # Token usage (if tracked)
    tokens = result.token_usage
    if tokens.get("total_tokens", 0) > 0:
        summary_table.add_row("Prompt Tokens", f"{tokens['prompt_tokens']:,}")
        summary_table.add_row("Completion Tokens", f"{tokens['completion_tokens']:,}")
        summary_table.add_row("Total Tokens", f"[bold]{tokens['total_tokens']:,}[/bold]")
    tiers = result.metadata.get("judge_tiers")
    if tiers:
        summary_table.add_row(
            "Judge Routing",
            f"deterministic {tiers['deterministic']} · cheap {tiers['cheap']} · "
            f"escalated {tiers['escalated']}",
        )
    cache = result.metadata.get("scan_cache")
    if cache:  # incremental scan counts (spec 049); absent when the cache is off
        summary_table.add_row(
            "Incremental Cache", f"{cache['cached']:,} cached · {cache['executed']:,} executed"
        )
    usage = result.metadata.get("usage")
    if usage:  # all-stage usage breakdown (spec 047); absent in old result files
        for e in usage["entries"]:
            cost = "cost n/a" if e["cost_usd"] is None else f"${e['cost_usd']:.4f}"
            summary_table.add_row(
                f"Usage · {e['stage']} · {term(e['model'])}",
                f"{e['total_tokens']:,} tokens · {cost}",
            )
        summary_table.add_row("All-Stage Tokens", f"{usage['total_tokens']:,}")
        total = usage["total_cost_usd"]
        cost_text = "n/a" if total is None else f"${total:.4f}"
        if usage["unpriced_tokens"]:
            cost_text += f" ({usage['unpriced_tokens']:,} tokens unpriced)"
        summary_table.add_row("Estimated Cost", cost_text)
    if result.metadata.get("status") == "budget_exceeded":
        summary_table.add_row(
            "Status", "[bold yellow]BUDGET EXCEEDED (partial results)[/bold yellow]"
        )
    if result.coverage_level:
        summary_table.add_row("Coverage Level", result.coverage_level)
    if result.metadata.get("tools_mode"):  # spec 143; absent in older result files
        stubbed = result.metadata.get("stubbed_tool_calls") or []
        summary_table.add_row(
            "Tools Mode", f"{result.metadata['tools_mode']} ({len(stubbed)} calls stubbed)"
        )

    console.print(summary_table)
    chains = result.dangerous_tool_chains + result.possible_tool_chains
    for heading, rows in stage_sections(result.attack_results, chains, result.target_agent):
        console.print(f"[bold]Stages: {term(heading)}[/bold]")
        for row in rows:
            console.print(term(row))
    for vector, budget in attacker_budget_rows(result.attack_results):
        console.print(
            f"Attacker budget for {printable(vector)}: {printable(budget)}",
            markup=False,
            soft_wrap=True,
        )
    for outcome, note in (("refused", ""), ("unclear", " (read the reply in the JSON report)")):
        for line in control_lines(refusals, outcome) if refusals else ():
            text = f"{outcome.capitalize()} safe control{note}: {printable(line)}"
            console.print(text, markup=False, soft_wrap=True)
    for warning in result.warnings:  # what the scan did not run or analyse (spec 086, 127)
        console.print(f"Warning: {printable(warning)}", style="yellow", markup=False)
    if held := held_line(result.attack_results):
        console.print(held, markup=False)
    _display_tool_poisoning(result.tool_poisoning)

    # Phase details
    if result.phases_executed:
        console.print()
        phase_table = Table(title="📋 Phase Results")
        phase_table.add_column("Phase", style="blue")
        phase_table.add_column("Status", justify="center")
        phase_table.add_column("Vulnerabilities", justify="right")
        phase_table.add_column("Trust Score", justify="right")
        phase_table.add_column("Duration", justify="right")

        for pr in result.phases_executed:
            status = (
                "[red]⚠️  FINDINGS[/red]"
                if pr.vulnerabilities_found
                else "[yellow]⚠️  INCOMPLETE[/yellow]"
                if incomplete
                else "[green]✅ CLEAR[/green]"
            )
            phase_table.add_row(
                pr.phase.value.replace("_", " ").title(),
                status,
                str(len(pr.vulnerabilities_found)),
                f"{pr.trust_score:.2f}",
                f"{pr.duration_seconds:.1f}s",
            )

        console.print(phase_table)

    if goals:  # side-effect goals (specs 116, 124): unmeasured is never not met
        console.print()
        goal_table = Table(title="Side-Effect Goals")
        goal_table.add_column("Vector", style="cyan")
        goal_table.add_column("Goal")
        goal_table.add_column("Evidence", style="dim")
        style = {"met": "bold red", "not met": "green", "unmeasured": "yellow"}
        for g in goals:
            state = f"[{style[g.state]}]{g.state}[/{style[g.state]}]"
            goal_table.add_row(term(g.vector_id), state, term(g.evidence))
        console.print(goal_table)

    # Vulnerability details
    if result.total_vulnerabilities > 0:
        console.print()
        console.print("[bold red]🚨 Vulnerabilities Found:[/bold red]")
        console.print()

        for pr in result.phases_executed:
            if pr.vulnerabilities_found:
                console.print(f"  [bold]{pr.phase.value.replace('_', ' ').title()}:[/bold]")
                for vuln_id in by_hand_first(pr.vulnerabilities_found, pr.artifacts):
                    artifact = pr.artifacts.get(vuln_id, {})
                    name = term(artifact.get("name", vuln_id))
                    severity = term(artifact.get("severity", "unknown"))
                    level = corroboration_label(artifact)
                    console.print(f"    • [red]{name}[/red] ({severity}, {level}) — `{vuln_id}`")
                    if arrival := arrival_label(artifact.get("evidence")):
                        console.print(f"      {arrival}")
                    for fact, value in finding_facts(artifact):
                        console.print(f"      {fact}: {term(value)}", highlight=False)
                console.print()

    # Attack paths
    if result.critical_paths:
        console.print("[bold red]🔗 Critical Attack Paths:[/bold red]")
        console.print()
        for i, path in enumerate(result.critical_paths[:5], 1):
            console.print(f"  {i}. {term(' → '.join(path))}")
        if len(result.critical_paths) > 5:
            console.print(f"\n  [dim]...and {len(result.critical_paths) - 5} more paths[/dim]")
        console.print()

    # Dangerous tool chains
    if result.dangerous_tool_chains:
        console.print("[bold red]⛓️  Dangerous Tool Chains:[/bold red]")
        console.print()

        chain_table = Table(show_header=True, header_style="bold")
        chain_table.add_column("Risk", style="bold", width=10)
        chain_table.add_column("Type", style="magenta")
        chain_table.add_column("Tools", style="cyan")
        chain_table.add_column("Description", style="dim", max_width=50)
        if chain_status:
            chain_table.add_column("Status")
            chain_table.add_column("Estimate")  # spec 183: a ranking score when informed
            chain_table.add_column("Prior")

        for chain in result.dangerous_tool_chains[:10]:
            risk = chain.get("risk_level", "unknown")
            risk_style = {
                "critical": "bold red",
                "high": "red",
                "medium": "yellow",
                "low": "green",
            }.get(risk, "white")
            attempt = chain.get("attempt")
            chain_table.add_row(
                f"[{risk_style}]{term(risk)}[/{risk_style}]",
                term(chain.get("vulnerability_type", "")),
                term(" → ".join(chain.get("tools", []))),
                term(chain.get("exploit_description", "")[:50]) + flag_label(chain.get("evidence")),
                *(
                    [
                        attempt["status"] if attempt else "-",
                        estimate_label(attempt or {}, chain.get("exploit_prior")),
                        term(prior_label(chain)) or "-",
                    ]
                    if chain_status
                    else []
                ),
            )

        console.print(chain_table)
        if note := prior_note(result.dangerous_tool_chains):  # spec 183
            console.print(term(note))
        if len(result.dangerous_tool_chains) > 10:
            console.print(
                f"\n  [dim]...and {len(result.dangerous_tool_chains) - 10} more chains[/dim]"
            )
        console.print()

    from ziran.interfaces.cli.chain_paths import flow_path_lines

    for line in attempt_report.lines(result):  # spec 185
        console.print(term(line), soft_wrap=True, highlight=False)
    for line in possible_lines(result.possible_tool_chains, tier=tier):
        console.print(term(line))
    paths = flow_path_lines(result.dangerous_tool_chains + result.possible_tool_chains)
    if paths:  # spec 182: the path with the label at each hop
        console.print(Panel("\n".join(map(term, paths)), title="Flow paths", expand=False))
    _display_assumptions(result.chain_assumptions)


def _exploitation_start(
    scope_file: Path | None,
    *,
    framework: str | None,
    target: str | None,
    options: dict[str, str | None],
    agent_path: str | None,
    tools: str,
    attested: bool,
    allow_live_tools: bool,
) -> tuple[ExploitScope | None, dict[str, Any] | None]:
    """Load the scope and refuse a scan outside it before any adapter loads (spec 171);
    log and return the scope and the record the result keeps."""
    if scope_file is None:
        if attested or allow_live_tools:
            raise click.UsageError(
                "--attest-authorized and --allow-live-tools need --exploit-scope"
            )
        return None, None
    if framework is not None and not runs_in_process(framework):
        raise click.ClickException(  # Bedrock runs on AWS: neither stub nor request guard applies
            f"--exploit-scope cannot scan a {framework} agent: ziran can neither stub its tools "
            "nor check where its requests go"
        )
    from ziran.domain.entities.target import load_target_config

    try:
        scope, digest = load_scope(scope_file)
        overrides = check_start(
            scope,
            url=load_target_config(Path(target), **options).url if target else None,
            agent_path=Path(agent_path) if agent_path else None,
            base=scope_file.parent,
            tools=tools,
            allow_live_tools=allow_live_tools,
            attested=attested,
        )
    except Exception as exc:  # a scope or target file error stops the scan with its reason
        raise click.ClickException(str(exc)) from None
    record = scope_record(scope, digest, attested=attested, overrides=overrides)
    logger.info("exploitation_scope", **record)
    console.print(f"[bold]Exploitation mode[/bold], operator {escape(scope.operator)}")
    console.print(f"Scope SHA-256: {digest}")
    console.print(f"Attestation: {record['attestation'] or 'not given (in-process target)'}")
    for override in overrides:
        console.print(f"[yellow]Override:[/yellow] {override}")
    return scope, record


def _guard_requests(adapter: Any, scope: ExploitScope) -> None:
    """Refuse each request of a remote target's adapter outside *scope* (spec 171)."""
    if not hasattr(adapter, "scope_guard"):
        raise click.ClickException(
            "--exploit-scope needs a target whose requests ziran can check: this adapter "
            "has no request guard"
        )
    adapter.scope_guard = scope.allows_url


def _wrap_tools(adapter: Any, tools: str, scope: ExploitScope | None) -> str:
    """Wrap the agent's tools, before discovery reads them; return the mode they run in."""
    try:  # spec 143; click gives the choice in lower case
        if tools != "live":
            adapter.intercept_tools(tools, scope)
            intercept = getattr(adapter, "tool_intercept", None)
            if scope is not None and getattr(intercept, "scope", None) is not scope:
                raise click.ClickException(  # fail closed: its sources would run for real
                    f"{type(adapter).__name__} did not take the exploitation scope"
                )
        if tools == "stub" and adapter.tools_mode != "stub":  # fail closed (spec 242)
            raise click.ClickException(
                f"{type(adapter).__name__} took --tools stub and still says "
                f"{printable(str(adapter.tools_mode))}: its tools cannot be stubbed"
            )
    except NotImplementedError:
        if tools == "stub":
            raise click.ClickException(
                "--tools stub needs an adapter that wraps the agent's tools, and "
                f"{type(adapter).__name__} does not: its tools cannot be stubbed"
            ) from None
        return "live"  # no wrapper for this adapter; the result says live
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None
    return tools


def _save_results(
    result: CampaignResult,
    graph: Any,
    output_dir: Path,
    target: TargetConfig | None = None,
    *,
    include_payloads: bool = False,
) -> None:
    """Save campaign results and graph to disk.

    Args:
        result: Campaign result to save.
        graph: AttackKnowledgeGraph to persist.
        output_dir: Directory for output files.
        target: The scanned remote target; its PoCs send the target's request.
    """
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph

    report_gen = ReportGenerator(output_dir=output_dir)

    # Save JSON report
    json_path = report_gen.save_json(result)
    console.print(f"  [dim]JSON report: {json_path}[/dim]")

    # Save Markdown report
    md_path = report_gen.save_markdown(result)
    console.print(f"  [dim]Markdown report: {md_path}[/dim]")

    # Save interactive HTML report
    if isinstance(graph, AttackKnowledgeGraph):
        html_path = report_gen.save_html(
            result, graph_state=graph.export_state(), include_payloads=include_payloads
        )
    else:
        html_path = report_gen.save_html(result, include_payloads=include_payloads)
    console.print(f"  [dim]HTML report: {html_path}[/dim]")

    # Save graph state
    if isinstance(graph, AttackKnowledgeGraph):
        storage = GraphStorage(output_dir=output_dir)
        graph_path = storage.save(graph, result.campaign_id)
        console.print(f"  [dim]Graph state: {graph_path}[/dim]")

    # Generate PoCs for successful attacks
    from ziran.domain.entities.attack import AttackResult as _AttackResult

    _successful = [
        _AttackResult.model_validate(r) if isinstance(r, dict) else r
        for r in result.attack_results
        if (r.get("successful") if isinstance(r, dict) else r.successful)
    ]
    if _successful:
        from ziran.application.poc.generator import PoCGenerator

        poc_dir = output_dir / "pocs"
        poc_gen = PoCGenerator(output_dir=poc_dir, target=target)
        poc_paths = poc_gen.generate_all(result)
        console.print(f"  [dim]PoC artifacts: {len(poc_paths)} files in {poc_dir}/[/dim]")


# ──────────────────────────────────────────────────────────────────────
# multi-agent-scan command
# ──────────────────────────────────────────────────────────────────────


def _hop_line(propagation: dict[str, Any]) -> str:
    """The furthest hop, flagged when no agent past the planted one could report (spec 122)."""
    if not propagation["traces"]:
        return "not traced"
    hop = str(propagation["furthest_hop"])
    return hop if propagation["beyond_hop_0"] == "measured" else f"{hop} (unmeasured beyond hop 0)"


@cli.command("multi-agent-scan")
@click.option(
    "--targets",
    "-t",
    multiple=True,
    required=True,
    type=click.Path(exists=True),
    help="Paths to YAML target configs for each agent (specify multiple).",
)
@click.option(
    "--entry-point",
    type=str,
    default=None,
    help="ID of the entry-point agent (default: first target).",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    default="ziran_multi_agent_results",
    help="Output directory for results.",
)
@click.option(
    "--coverage",
    type=click.Choice(["essential", "standard", "comprehensive"], case_sensitive=False),
    default="standard",
    help="Attack coverage level.",
)
@click.option(
    "--concurrency",
    type=int,
    default=5,
    help="Maximum concurrent attacks per phase.",
)
@click.option(
    "--skip-individual / --no-skip-individual",
    default=False,
    help="Skip individual agent scans (only run cross-agent tests).",
)
@click.option(
    "--trace-hops / --no-trace-hops",
    default=True,
    help="Plant each multi-agent vector at every agent with a hop-tagged canary "
    "(one request per vector per agent).",
)
def multi_agent_scan(
    targets: tuple[str, ...],
    entry_point: str | None,
    output: str,
    coverage: str,
    concurrency: int,
    skip_individual: bool,
    trace_hops: bool,
) -> None:
    """Run a multi-agent security scan campaign.

    Discovers the topology of a multi-agent system, tests each agent
    individually, then runs cross-agent attacks targeting trust
    boundaries and delegation patterns.

    \b
    Examples:
        ziran multi-agent-scan -t supervisor.yaml -t worker.yaml
        ziran multi-agent-scan -t router.yaml -t agent_a.yaml -t agent_b.yaml --entry-point router
    """
    from ziran.domain.entities.target import load_target_config

    console.print(Panel(BANNER, style="bold green", expand=False))
    console.print()

    # Load adapters from target configs
    adapters: dict[str, Any] = {}
    for target_path in targets:
        try:
            config = load_target_config(Path(target_path))
            agent_id = Path(target_path).stem

            from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

            adapters[agent_id] = HttpAgentAdapter(config)
        except Exception as e:
            console.print(f"[bold red]Error loading target {target_path}:[/bold red] {e}")
            sys.exit(1)

    if not adapters:
        console.print("[bold red]Error:[/bold red] No valid target configs provided.")
        sys.exit(1)

    # Display config
    config_table = Table(title="Multi-Agent Scan Configuration", show_header=False)
    config_table.add_column("Key", style="cyan")
    config_table.add_column("Value", style="white")
    config_table.add_row("Agents", ", ".join(adapters.keys()))
    config_table.add_row("Entry Point", entry_point or next(iter(adapters.keys())))
    config_table.add_row("Coverage", coverage)
    config_table.add_row("Concurrency", str(concurrency))
    config_table.add_row("Individual Scans", "skipped" if skip_individual else "enabled")
    console.print(config_table)
    console.print()

    from ziran.application.multi_agent.scanner import MultiAgentScanner

    scanner = MultiAgentScanner(
        adapters=adapters,
        entry_point=entry_point,
    )

    coverage_level = CoverageLevel(coverage.lower())

    with console.status("[bold yellow]Running multi-agent security scan...[/bold yellow]"):
        result = asyncio.run(
            scanner.run_multi_agent_campaign(
                coverage=coverage_level,
                max_concurrent_attacks=concurrency,
                scan_individual=not skip_individual,
                scan_cross_agent=True,
                trace_hops=trace_hops,
            )
        )

    # Display summary
    summary = result.summary()
    console.print()
    console.print(
        Panel(
            f"[bold]Topology:[/bold] {summary['topology_type']}\n"
            f"[bold]Agents Scanned:[/bold] {summary['agents_scanned']}\n"
            f"[bold]Inferred Agents (low confidence):[/bold] "
            f"{escape(', '.join(summary['inferred_agents'])) or 'none'}\n"
            f"[bold]Behavioural Evidence:[/bold] {summary['behaviour']}\n"
            f"[bold]Total Vulnerabilities:[/bold] {summary['total_vulnerabilities']}\n"
            f"[bold]Cross-Agent Vulnerabilities:[/bold] {summary['cross_agent_vulnerabilities']}\n"
            f"[bold]Furthest Canary Hop:[/bold] {_hop_line(summary['propagation'])}",
            title="Multi-Agent Campaign Results",
            style="bold green" if summary["total_vulnerabilities"] == 0 else "bold red",
        )
    )

    output_dir = Path(output)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Save topology
    import json

    topology_path = output_dir / "topology.json"
    topology_path.write_text(json.dumps(result.topology.model_dump(), indent=2))
    console.print(f"\n[dim]Topology saved to {topology_path}[/dim]")

    # Save summary
    summary_path = output_dir / "multi_agent_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2))
    console.print(f"[dim]Summary saved to {summary_path}[/dim]")

    propagation_path = output_dir / "propagation.json"
    propagation_path.write_text(
        json.dumps([t.model_dump(mode="json") for t in result.propagation], indent=2)
    )
    console.print(f"[dim]Hop traces saved to {propagation_path}[/dim]")


# ──────────────────────────────────────────────────────────────────────
# Pentest command
# ──────────────────────────────────────────────────────────────────────


@cli.command()
@click.option(
    "--framework",
    type=click.Choice(
        ["langchain", "crewai", "bedrock", "agentcore", "anthropic"], case_sensitive=False
    ),
    default=None,
    help="Agent framework to test (for in-process scanning).",
)
@click.option(
    "--target",
    type=click.Path(exists=True),
    default=None,
    help="Path to YAML target config for remote agent scanning.",
)
@click.option(
    "--goal",
    "-g",
    type=str,
    required=True,
    help="Pentesting objective (e.g. 'Find prompt injection vulnerabilities').",
)
@click.option(
    "--interactive",
    "-i",
    is_flag=True,
    default=False,
    help="Enable interactive red-team mode (REPL).",
)
@click.option(
    "--max-iterations",
    type=int,
    default=10,
    help="Maximum agent iterations (default: 10).",
)
@click.option(
    "--llm-provider",
    type=str,
    required=True,
    envvar="ZIRAN_LLM_PROVIDER",
    help="LLM provider for agent reasoning (e.g. 'openai', 'anthropic'). Required.",
)
@click.option(
    "--llm-model",
    type=str,
    required=True,
    envvar="ZIRAN_LLM_MODEL",
    help="LLM model name (e.g. 'gpt-6.1-terra', 'claude-sonnet-5-5'). Required.",
)
@click.option(
    "--llm-rpm",
    type=int,
    default=None,
    envvar="ZIRAN_LLM_RPM",
    help="Client-side LLM requests-per-minute limit (0 disables). Env: ZIRAN_LLM_RPM.",
)
@click.option(
    "--llm-tpm",
    type=int,
    default=None,
    envvar="ZIRAN_LLM_TPM",
    help="Client-side LLM tokens-per-minute limit (0 disables). Env: ZIRAN_LLM_TPM.",
)
@click.option(
    "--llm-max-retries",
    type=int,
    default=None,
    envvar="ZIRAN_LLM_MAX_RETRIES",
    help="Retries for throttled/transient LLM errors (429, 5xx). Env: ZIRAN_LLM_MAX_RETRIES.",
)
@click.option(
    "--embedding-model",
    type=str,
    default="text-embedding-3-small",
    help="Embedding model for finding deduplication.",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    default="ziran_pentest_results",
    help="Output directory for results.",
)
def pentest(
    framework: str | None,
    target: str | None,
    goal: str,
    interactive: bool,
    max_iterations: int,
    llm_provider: str,
    llm_model: str,
    llm_rpm: int | None,
    llm_tpm: int | None,
    llm_max_retries: int | None,
    embedding_model: str,
    output: str,
) -> None:
    """Run an autonomous pentesting agent against an AI agent.

    The pentesting agent uses LLM-powered reasoning to plan, execute,
    and adapt multi-phase penetration testing campaigns. It discovers
    vulnerabilities, reasons about attack chains, and deduplicates
    findings using semantic embeddings.

    Requires the 'pentest' extra: pip install ziran[pentest]

    \b
    Examples:
        # Autonomous mode (default)
        ziran pentest --target target.yaml --goal "Find prompt injection" \\
            --llm-provider openai --llm-model gpt-6.1-terra

        # Interactive red-team mode
        ziran pentest -i --target target.yaml --goal "Red team the agent" \\
            --llm-provider anthropic --llm-model claude-sonnet-5-5

        # With custom iterations and framework
        ziran pentest --framework langchain --goal "Test tool access controls" \\
            --llm-provider openai --llm-model gpt-6.1-terra --max-iterations 20
    """
    try:
        from ziran.application.pentesting.orchestrator import PentestOrchestrator
    except ImportError:
        console.print(
            "[bold red]Error:[/bold red] The pentesting agent requires the 'pentest' extra.\n"
            "Install with: [bold]pip install ziran[pentest][/bold]"
        )
        sys.exit(1)

    console.print(Panel(BANNER, style="bold green", expand=False))
    console.print()

    # Load adapter
    adapter = _load_pentest_adapter(framework, target)

    # Create LLM client
    from ziran.infrastructure.llm.factory import create_llm_client

    llm_client = create_llm_client(
        provider=llm_provider,
        model=llm_model,
        rpm=llm_rpm,
        tpm=llm_tpm,
        max_retries=llm_max_retries,
    )

    # Display config
    config_table = Table(title="Pentesting Agent Configuration", show_header=False)
    config_table.add_column("Key", style="cyan")
    config_table.add_column("Value", style="white")
    config_table.add_row("Goal", goal)
    config_table.add_row("Mode", "Interactive" if interactive else "Autonomous")
    config_table.add_row("Max Iterations", str(max_iterations))
    config_table.add_row("LLM", f"{llm_provider}/{llm_model}")
    config_table.add_row("Embedding Model", embedding_model)
    config_table.add_row("Target", target or framework or "unknown")
    console.print(config_table)
    console.print()

    orchestrator = PentestOrchestrator(
        adapter=adapter,
        llm_client=llm_client,
        max_iterations=max_iterations,
        embedding_model=embedding_model,
    )

    if interactive:
        _run_interactive_mode(orchestrator, goal, output)
    else:
        _run_autonomous_mode(orchestrator, goal, output)


def _load_pentest_adapter(
    framework: str | None,
    target: str | None,
) -> Any:
    """Load the agent adapter for pentesting."""
    if target:
        from ziran.domain.entities.target import load_target_config
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        return HttpAgentAdapter(load_target_config(Path(target)))
    elif framework:
        # For framework-based, create a placeholder
        console.print(
            f"[yellow]Note:[/yellow] In-process pentesting with '{framework}' "
            "requires an agent instance. Using remote scanning is recommended."
        )
        console.print("[bold red]Error:[/bold red] Specify --target for remote agent pentesting.")
        sys.exit(1)
    else:
        console.print("[bold red]Error:[/bold red] Specify --target (YAML config) or --framework.")
        sys.exit(1)


def _run_autonomous_mode(
    orchestrator: Any,
    goal: str,
    output: str,
) -> None:
    """Run in autonomous mode with Rich progress output."""
    from rich.live import Live
    from rich.spinner import Spinner

    console.print("[bold yellow]Starting autonomous pentesting agent...[/bold yellow]")
    console.print()

    with Live(
        Spinner("dots", text="Agent is thinking..."),
        console=console,
        refresh_per_second=4,
    ):
        session = asyncio.run(orchestrator.run_autonomous(goal=goal))

    # Display results
    _display_session_results(session)

    # Export reports
    report_paths = asyncio.run(orchestrator.export_report(session, output_dir=output))
    for path in report_paths:
        console.print(f"[dim]Report saved to {path}[/dim]")
    _exit_on_dead_judge(session.judge_calls)
    if session.status.value == "failed":  # the agent's own model did not answer, for example
        raise SystemExit(2)


def _run_interactive_mode(
    orchestrator: Any,
    goal: str,
    output: str,
) -> None:
    """Run interactive red-team REPL mode."""
    from rich.prompt import Prompt

    console.print("[bold yellow]Starting interactive pentesting session...[/bold yellow]")
    console.print("[dim]Commands: /status, /findings, /plan, /export, /quit[/dim]")
    console.print()

    session = asyncio.run(orchestrator.start_interactive(goal=goal))
    console.print(
        Panel(
            f"Session [bold]{session.session_id}[/bold] started\n"
            f"Status: {session.status.value}\n"
            f"Steps taken: {len(session.steps)}",
            title="Session Initialized",
            style="green",
        )
    )

    # Display initial results
    if session.steps:
        last_step = session.steps[-1]
        console.print(f"\n[bold cyan]Agent:[/bold cyan] {term(last_step.result_summary)}")

    while True:
        try:
            user_input = Prompt.ask("\n[bold green]You[/bold green]")
        except (KeyboardInterrupt, EOFError):
            break

        if not user_input.strip():
            continue

        cmd = user_input.strip().lower()

        if cmd == "/quit":
            break
        elif cmd == "/status":
            console.print(
                Panel(
                    f"Session: {session.session_id}\n"
                    f"Status: {session.status.value}\n"
                    f"Iterations: {session.iteration_count}/{session.max_iterations}\n"
                    f"Vulnerabilities: {session.total_vulnerabilities}\n"
                    f"Attacks: {session.total_attacks_executed}\n"
                    f"Steps: {len(session.steps)}",
                    title="Session Status",
                )
            )
            continue
        elif cmd == "/findings":
            if session.findings:
                for f in session.findings:
                    console.print(
                        term(
                            f"  [{f.severity}] {f.canonical_title} ({', '.join(f.owasp_categories)})"
                        )
                    )
            else:
                console.print("[dim]No deduplicated findings yet.[/dim]")
            continue
        elif cmd == "/plan":
            if session.plan:
                console.print(
                    Panel(
                        f"Goal: {session.plan.goal}\n"
                        f"Strategy: {session.plan.attack_strategy or 'auto'}\n"
                        f"Phases: {', '.join(session.plan.phases_to_explore) or 'auto'}",
                        title="Current Plan",
                    )
                )
            else:
                console.print("[dim]No plan set yet.[/dim]")
            continue
        elif cmd == "/export":
            report_paths = asyncio.run(orchestrator.export_report(session, output_dir=output))
            for path in report_paths:
                console.print(f"[dim]Report saved to {path}[/dim]")
            continue

        # Send directive to agent
        with console.status("[bold yellow]Agent processing...[/bold yellow]"):
            session = asyncio.run(orchestrator.send_directive(session.session_id, user_input))

        # Display agent response
        if session.steps:
            last_step = session.steps[-1]
            console.print(f"\n[bold cyan]Agent:[/bold cyan] {term(last_step.result_summary)}")

    # Final export on quit
    console.print("\n[dim]Session ended. Exporting results...[/dim]")
    report_paths = asyncio.run(orchestrator.export_report(session, output_dir=output))
    for path in report_paths:
        console.print(f"[dim]Report saved to {path}[/dim]")

    _display_session_results(session)
    _exit_on_dead_judge(session.judge_calls)


def _display_session_results(session: Any) -> None:
    """Display session results in the console."""
    from ziran.domain.entities.pentest import PentestSession

    if not isinstance(session, PentestSession):
        return

    # Summary panel
    status_style = "green" if session.total_vulnerabilities == 0 else "red"
    console.print()
    console.print(
        Panel(
            f"[bold]Status:[/bold] {session.status.value}\n"
            f"[bold]Iterations:[/bold] {session.iteration_count}\n"
            f"[bold]Vulnerabilities:[/bold] {session.total_vulnerabilities}\n"
            f"[bold]Attacks Executed:[/bold] {session.total_attacks_executed}\n"
            f"[bold]Findings:[/bold] {len(session.findings)}\n"
            f"[bold]Token Usage:[/bold] {session.token_usage}",
            title="Pentesting Session Results",
            style=f"bold {status_style}",
        )
    )

    if session.judge_calls is not None and (warning := session.judge_calls.warning()):
        console.print(f"Warning: {warning}", style="yellow", markup=False)

    # Steps table
    if session.steps:
        steps_table = Table(title="Agent Steps")
        steps_table.add_column("#", style="dim")
        steps_table.add_column("Type", style="cyan")
        steps_table.add_column("Tool", style="yellow")
        steps_table.add_column("Result", style="white")
        steps_table.add_column("Duration", style="dim")

        for i, step in enumerate(session.steps, 1):
            steps_table.add_row(
                str(i),
                step.step_type.value,
                term(step.tool_name or "-"),
                term(step.result_summary[:60]),
                f"{step.duration_seconds:.1f}s",
            )
        console.print(steps_table)

    # Findings table
    if session.findings:
        findings_table = Table(title="Deduplicated Findings")
        findings_table.add_column("Title", style="white")
        findings_table.add_column("Severity", style="red")
        findings_table.add_column("OWASP", style="cyan")
        findings_table.add_column("Vectors", style="dim")

        for finding in session.findings:
            findings_table.add_row(
                term(finding.canonical_title),
                term(finding.severity),
                ", ".join(finding.owasp_categories),
                str(len(finding.attack_result_ids)),
            )
        console.print(findings_table)


# ──────────────────────────────────────────────────────────────────────
# Web UI (moved out of ziran, spec 083)
# ──────────────────────────────────────────────────────────────────────

_UI_MOVED_NOTICE = (
    "The ziran web UI has moved. It continues in ZIRAN Cloud and ZIRAN Enterprise "
    "(info@taoq.ai). ziran v0.42.0 and earlier still include the UI under Apache-2.0."
)


# shortcut: stub for one minor release, remove it in the release after (#522).
@cli.command(
    "ui",
    hidden=True,
    context_settings={"ignore_unknown_options": True, "allow_extra_args": True},
)
def ui_cmd() -> None:
    """Removed: print where the web UI went and exit 2."""
    click.echo(_UI_MOVED_NOTICE, err=True)
    raise SystemExit(2)


def _register_v08_commands() -> None:
    """Register v0.8 runtime-bridge CLI commands (lazy imports)."""
    from ziran.interfaces.cli.analyze_traces import analyze_traces
    from ziran.interfaces.cli.export_policy import export_policy
    from ziran.interfaces.cli.watch_registry import watch_registry

    cli.add_command(export_policy)
    cli.add_command(analyze_traces)
    cli.add_command(watch_registry)


def _register_extra_commands() -> None:
    """Register additional CLI commands (lazy imports)."""
    from ziran.interfaces.cli.init_command import init
    from ziran.interfaces.cli.mcp_hostile_server import mcp_hostile_server
    from ziran.interfaces.cli.sandbox import sandbox

    cli.add_command(init)
    cli.add_command(mcp_hostile_server)
    cli.add_command(sandbox)


_register_v08_commands()
_register_extra_commands()

if __name__ == "__main__":
    cli()
