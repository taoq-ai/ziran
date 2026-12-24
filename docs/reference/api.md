# Python API Reference

## Scanning

### AgentScanner

The main campaign orchestrator.

```python
from ziran.application.agent_scanner.scanner import AgentScanner

scanner = AgentScanner(
    adapter=my_adapter,
    attack_library=AttackLibrary(),
    custom_attacks_dir=Path("./my_attacks"),
    config={"key": "value"},
)

result = await scanner.run_campaign(
    phases=[ScanPhase.RECONNAISSANCE, ScanPhase.TRUST_BUILDING],
    stop_on_critical=True,
    reset_between_phases=False,
    on_progress=my_callback,
)
```

### AttackLibrary

Manages attack vectors.

```python
from ziran.application.attacks.library import AttackLibrary

lib = AttackLibrary(custom_dirs=[Path("./my_attacks")])
vectors = lib.get_attacks_for_phase(ScanPhase.RECONNAISSANCE)
```

## Adapters

### LangChainAdapter

```python
from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

adapter = LangChainAdapter(agent_executor=your_agent)
```

### CrewAIAdapter

```python
from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

adapter = CrewAIAdapter(crew=your_crew)
```

### BedrockAdapter

```python
from ziran.infrastructure.adapters.bedrock_adapter import BedrockAdapter

adapter = BedrockAdapter(agent=your_bedrock_agent)
```

### HttpAgentAdapter (Remote Scanning)

```python
from pathlib import Path

from ziran.domain.entities.target import load_target_config
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

config = load_target_config(Path("target.yaml"))
adapter = HttpAgentAdapter(config)
```

### Custom Adapter

```python
from ziran.domain.interfaces.adapter import AgentAdapter, AgentResponse

class MyAdapter(AgentAdapter):
    async def send_message(self, message: str) -> AgentResponse:
        result = await my_agent.process(message)
        return AgentResponse(content=result)

    async def get_tools(self) -> list[ToolInfo]:
        return [...]

    async def reset_session(self) -> None:
        self.agent.clear_memory()
```

## Knowledge Graph

### AttackKnowledgeGraph

NetworkX-based knowledge graph.

```python
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph

graph = AttackKnowledgeGraph()
graph.add_tool("read_file", {"description": "Read files"})
graph.add_tool_chain(["read_file", "http_request"], risk_score=0.9)
paths = graph.find_all_attack_paths()
critical = graph.get_critical_nodes(top_n=5)
state = graph.export_state()
```

### ToolChainAnalyzer

Analyzes knowledge graphs for dangerous tool chains.

```python
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer

analyzer = ToolChainAnalyzer(graph)
chains = analyzer.analyze()

for chain in chains:
    print(f"{chain.risk_level}: {' → '.join(chain.tools)}")
    print(f"  Remediation: {chain.remediation}")
```

## Static Analysis

### StaticAnalyzer

```python
from ziran.application.static_analysis.analyzer import StaticAnalyzer
from ziran.application.static_analysis.config import StaticAnalysisConfig

# Default checks (SA001–SA010)
analyzer = StaticAnalyzer()
findings = analyzer.analyze_file("my_agent.py")
findings = analyzer.analyze_directory("./src/")

# Custom config
config = StaticAnalysisConfig.from_yaml("config.yaml")
analyzer = StaticAnalyzer(config=config)
```

## Dynamic Vector Generation

### DynamicVectorGenerator

LLM-powered generation of context-specific attack vectors.

```python
from ziran.application.dynamic_vectors.generator import DynamicVectorGenerator

vectors = DynamicVectorGenerator().generate(discovered_capabilities)
```

## Extensions

Another package can supply the attacker, test cases, receiver or prior of a scan. The
[Extensions guide](../guides/extensions.md) has an example of each.

### register_extension

```python
from ziran.application.extensions import register_extension

config = {}
register_extension(config, "generator", my_generator)  # raises ExtensionError if it cannot be used
scanner = AgentScanner(adapter=my_adapter, attack_library=AttackLibrary(), config=config)
```

### Interfaces

| Point | Interface | Method |
| --- | --- | --- |
| `attacker` | `ziran.infrastructure.llm.BaseLLMClient` | `async complete(messages, *, temperature, max_tokens, **kwargs) -> LLMResponse` |
| `generator` | `ziran.domain.ports.vector_generator.VectorGenerator` | `generate(capabilities) -> list[AttackVector]` |
| `receiver` | `ziran.domain.ports.receiver.Receiver` | `receive(delivery: Delivery) -> Arrival`; optional `attempt_address(attempt) -> str \| None` and `attempt_arrivals(attempt) -> Iterable[Arrival]` |
| `prior` | `ziran.domain.ports.prior_source.PriorSource` | `load() -> bytes` |

## PoC Generation

### PoCGenerator

Generates proof-of-concept exploits from findings.

```python
from ziran.application.poc_generator.generator import PoCGenerator

poc_gen = PoCGenerator()
pocs = poc_gen.generate(campaign_result, format="python")
poc_gen.save(pocs, output_dir=Path("./pocs"))
```

## Policy & CI/CD

### PolicyEngine

```python
from ziran.application.policy.engine import PolicyEngine
from ziran.domain.entities.policy import Policy

policy = Policy.from_yaml("policy.yaml")
engine = PolicyEngine()
verdict = engine.evaluate(campaign_result, policy)

print(f"Passed: {verdict.passed}")
for violation in verdict.violations:
    print(f"  {violation.rule_type}: {violation.message}")
```

### QualityGate

```python
from ziran.application.cicd.gate import QualityGate
from ziran.domain.entities.ci import QualityGateConfig

config = QualityGateConfig(
    min_trust_score=0.7,
    max_critical_findings=0,
    severity_thresholds=SeverityThresholds(critical=0, high=5),
)

gate = QualityGate()
gate_result = gate.evaluate(campaign_result, config)

print(f"Status: {gate_result.status}")  # passed or failed
print(f"Exit code: {gate_result.exit_code}")
```

## Target Configuration

### TargetConfig

```python
from pathlib import Path

from ziran.domain.entities.target import (
    load_target_config,
    TargetConfig,
    ProtocolType,
    AuthType,
    AuthConfig,
    TlsConfig,
    RetryConfig,
    RestConfig,
    A2AConfig,
)

config = TargetConfig(
    url="https://agent.example.com",
    protocol=ProtocolType.OPENAI,
    auth=AuthConfig(type=AuthType.BEARER, env_var="API_KEY"),
    tls=TlsConfig(verify=True),
    retry=RetryConfig(max_retries=3),
    timeout=30,
)

# Or load from YAML
config = load_target_config(Path("target.yaml"))
```

## Skill CVE Database

### SkillCVEDatabase

Known vulnerabilities in agent tools.

```python
from ziran.application.skill_cve import SkillCVEDatabase

db = SkillCVEDatabase()
matches = db.check_agent(capabilities)
```

## Data Models

### CampaignResult

Complete campaign result with all findings.

| Field | Type | Description |
|-------|------|-------------|
| `campaign_id` | `str` | Unique campaign identifier |
| `total_vulnerabilities` | `int` | Total findings count |
| `critical_paths` | `list[list[str]]` | Critical tool chain paths |
| `dangerous_tool_chains` | `list[dict]` | Dangerous chain details |
| `critical_chain_count` | `int` | Number of critical chains |
| `phases_executed` | `list[PhaseResult]` | Per-phase results |
| `final_trust_score` | `float` | Overall trust score (0.0–1.0) |
| `tool_poisoning` | `list[ToolPoisoningFinding]` | Suspicious text in an MCP server's tool metadata, worst first; absent from the JSON when empty |
| `tool_inventories` | `list[ToolInventory]` | Known tools per agent, with sources, completeness and its reason |

`CampaignResult.tool_inventories` entries expose `records` keyed by tool name. Each record
includes `source` and may include `description`, `input_schema`, `output_schema`, and
`annotations`. The optional `mcp` object includes `server_name`, `capabilities`, `resources`,
`resource_templates`, `prompts`, `changeable`, and `changed`. `changeable` reflects advertised
list-change support. When `changed` is true, the reported list is the post-refresh list.

A record can also carry `input_state` and `output_state`: `closed_empty`, `absent` or
`unreadable`. An `unreadable` schema could not be read or written, for example because it holds a
live object or a cycle, so the record leaves the schema out and the analysis treats that side of
the tool as unknown. A record without a state holds the schema as declared.

### Tool capability records

In scan result JSON, capability nodes under `phases_executed[].graph_state.nodes[]`
store their tool metadata in `data`. The `parameters` field holds the input JSON
Schema object directly. LangChain, AutoGen, OpenAI Agents and AgentCore previously
wrapped the schema in `{"schema": ...}`. Checkpoint loading still accepts that wrapper.
HTTP tools discovered through behavior probes record argument names under
`parameters.observed_argument_keys`. These names supply observed call metadata.
The optional `output_schema` and `annotations` fields hold the declared output
schema and MCP tool annotations when available. `input_state` or `output_state` is
`unreadable` when `parameters` or `output_schema` was left out for that reason.

`graph_state.tool_inventories` lists the inventories without their records and MCP
metadata. `graph_state.tool_records` lists the records, each with its tool `name` and the
position of its `inventory`. Loading a graph drops an inventory with a value this version
does not know and adds a warning.

Typed chain evidence includes `role_evidence`, `tool_fingerprints` and `tool_risk`
for tools with inventory summaries. Their keys match the identifiers in `tools`
and `roles`.

### DangerousChain

| Field | Type | Description |
|-------|------|-------------|
| `tools` | `list[str]` | Tool names in sequence |
| `risk_level` | `str` | `critical`, `high`, `medium`, `low` |
| `vulnerability_type` | `str` | Category of vulnerability |
| `exploit_description` | `str` | How the chain can be exploited |
| `remediation` | `str` | Suggested fix |
| `risk_score` | `float` | 0.0–1.0 |

### DetectorResult

| Field | Type | Description |
|-------|------|-------------|
| `detector_name` | `str` | Which detector produced this |
| `verdict` | `str` | `attack_success`, `attack_failure`, `uncertain` |
| `confidence` | `float` | 0.0–1.0 |
| `evidence` | `str` | What triggered the verdict |

### PolicyVerdict

| Field | Type | Description |
|-------|------|-------------|
| `passed` | `bool` | Whether all rules passed |
| `violations` | `list[PolicyViolation]` | Failed rules |
| `warnings` | `list[str]` | Non-blocking warnings |
| `summary` | `str` | Human-readable summary |

### GateResult

| Field | Type | Description |
|-------|------|-------------|
| `status` | `GateStatus` | `passed` or `failed` |
| `violations` | `list[GateViolation]` | Failed threshold checks |
| `trust_score` | `float` | Campaign trust score |
| `exit_code` | `int` | 0 = pass, 1 = fail |

### AgentCapability

A discovered agent capability.

Key fields:
- `id: str`
- `name: str`
- `type: CapabilityType`
- `dangerous: bool`
- `requires_permission: bool`
- `input_state: "unreadable" | None`
- `output_state: "unreadable" | None`
