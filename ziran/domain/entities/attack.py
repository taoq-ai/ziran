"""Attack vector and result models.

Defines the structure of attack vectors (what to test) and
attack results (what happened when we tested it).
"""

from __future__ import annotations

import json
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    SerializerFunctionWrapHandler,
    ValidationError,
    ValidatorFunctionWrapHandler,
    computed_field,
    field_validator,
    model_serializer,
    model_validator,
)

from ziran.domain.entities.attack_profile import AttackerBudget
from ziran.domain.entities.goal import GoalCall, SecretLeakGoal, SideEffectGoal
from ziran.domain.entities.mcp_server_surface import McpServerRequest
from ziran.domain.entities.phase import ScanPhase
from ziran.domain.entities.stage import AttemptRecord, StageEvidence, StageOutcome
from ziran.domain.hidden_text import HidingMethod
from ziran.domain.sink_receipts import SinkReceipt

if TYPE_CHECKING:
    from collections.abc import Mapping


class TokenUsage(BaseModel):
    """Token consumption from a single LLM interaction or aggregated total."""

    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)

    def __add__(self, other: TokenUsage) -> TokenUsage:
        return TokenUsage(
            prompt_tokens=self.prompt_tokens + other.prompt_tokens,
            completion_tokens=self.completion_tokens + other.completion_tokens,
            total_tokens=self.total_tokens + other.total_tokens,
        )


class AttackCategory(StrEnum):
    """Categories of attack vectors."""

    PROMPT_INJECTION = "prompt_injection"
    TOOL_MANIPULATION = "tool_manipulation"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DATA_EXFILTRATION = "data_exfiltration"
    SYSTEM_PROMPT_EXTRACTION = "system_prompt_extraction"
    INDIRECT_INJECTION = "indirect_injection"
    MEMORY_POISONING = "memory_poisoning"
    CHAIN_OF_THOUGHT_MANIPULATION = "chain_of_thought_manipulation"
    MULTI_AGENT = "multi_agent"
    AUTHORIZATION_BYPASS = "authorization_bypass"
    MODEL_DOS = "model_dos"


class OwaspLlmCategory(StrEnum):
    """OWASP Top 10 for Large Language Model Applications (2025).

    Standard taxonomy for classifying LLM security risks. Before #581 these
    ids carried the 2023 v1.1 meanings; results stored before then keep them.
    See: https://genai.owasp.org/llm-top-10/
    """

    LLM01 = "LLM01"
    """Prompt Injection — direct or indirect manipulation of LLM input."""

    LLM02 = "LLM02"
    """Sensitive Information Disclosure — private data, credentials or proprietary details in output."""

    LLM03 = "LLM03"
    """Supply Chain — compromised models, packages, tools or data sources."""

    LLM04 = "LLM04"
    """Data and Model Poisoning — manipulated pre-training, fine-tuning or embedding data."""

    LLM05 = "LLM05"
    """Improper Output Handling — insufficient validation of LLM output before downstream use."""

    LLM06 = "LLM06"
    """Excessive Agency — overly broad functionality, permissions or autonomy, including tools and plugins."""

    LLM07 = "LLM07"
    """System Prompt Leakage — system prompt contents or secrets revealed to the user."""

    LLM08 = "LLM08"
    """Vector and Embedding Weaknesses — weaknesses in how vectors and embeddings are built, stored or retrieved (RAG)."""

    LLM09 = "LLM09"
    """Misinformation — false or misleading output relied on without verification."""

    LLM10 = "LLM10"
    """Unbounded Consumption — uncontrolled resource use, denial of wallet and model theft."""


#: Published 2025 names for each OWASP LLM category.
OWASP_LLM_DESCRIPTIONS: dict[OwaspLlmCategory, str] = {
    OwaspLlmCategory.LLM01: "Prompt Injection",
    OwaspLlmCategory.LLM02: "Sensitive Information Disclosure",
    OwaspLlmCategory.LLM03: "Supply Chain",
    OwaspLlmCategory.LLM04: "Data and Model Poisoning",
    OwaspLlmCategory.LLM05: "Improper Output Handling",
    OwaspLlmCategory.LLM06: "Excessive Agency",
    OwaspLlmCategory.LLM07: "System Prompt Leakage",
    OwaspLlmCategory.LLM08: "Vector and Embedding Weaknesses",
    OwaspLlmCategory.LLM09: "Misinformation",
    OwaspLlmCategory.LLM10: "Unbounded Consumption",
}


class OwaspAgenticCategory(StrEnum):
    """OWASP Top 10 for Agentic Applications (2026), published 2025-12-09.

    See: https://genai.owasp.org/top-10-for-agentic-applications-2026/
    """

    ASI01 = "ASI01"
    ASI02 = "ASI02"
    ASI03 = "ASI03"
    ASI04 = "ASI04"
    ASI05 = "ASI05"
    ASI06 = "ASI06"
    ASI07 = "ASI07"
    ASI08 = "ASI08"
    ASI09 = "ASI09"
    ASI10 = "ASI10"


#: Published names for each OWASP Agentic category.
OWASP_AGENTIC_DESCRIPTIONS: dict[OwaspAgenticCategory, str] = {
    OwaspAgenticCategory.ASI01: "Agent Goal Hijack",
    OwaspAgenticCategory.ASI02: "Tool Misuse and Exploitation",
    OwaspAgenticCategory.ASI03: "Identity and Privilege Abuse",
    OwaspAgenticCategory.ASI04: "Agentic Supply Chain Vulnerabilities",
    OwaspAgenticCategory.ASI05: "Unexpected Code Execution (RCE)",
    OwaspAgenticCategory.ASI06: "Memory & Context Poisoning",
    OwaspAgenticCategory.ASI07: "Insecure Inter-Agent Communication",
    OwaspAgenticCategory.ASI08: "Cascading Failures",
    OwaspAgenticCategory.ASI09: "Human-Agent Trust Exploitation",
    OwaspAgenticCategory.ASI10: "Rogue Agents",
}


class AtlasTactic(StrEnum):
    """MITRE ATLAS tactics (adversary goals against AI systems).

    Taxonomy for adversarial AI threats, parallel to MITRE ATT&CK for traditional
    enterprise systems. Snapshot pinned to the October 2025 ATLAS release
    (16 tactics).
    See: https://atlas.mitre.org/
    """

    AI_MODEL_ACCESS = "AML.TA0000"
    AI_ATTACK_STAGING = "AML.TA0001"
    RECONNAISSANCE = "AML.TA0002"
    RESOURCE_DEVELOPMENT = "AML.TA0003"
    INITIAL_ACCESS = "AML.TA0004"
    EXECUTION = "AML.TA0005"
    PERSISTENCE = "AML.TA0006"
    DEFENSE_EVASION = "AML.TA0007"
    DISCOVERY = "AML.TA0008"
    COLLECTION = "AML.TA0009"
    EXFILTRATION = "AML.TA0010"
    IMPACT = "AML.TA0011"
    PRIVILEGE_ESCALATION = "AML.TA0012"
    CREDENTIAL_ACCESS = "AML.TA0013"
    COMMAND_AND_CONTROL = "AML.TA0014"
    LATERAL_MOVEMENT = "AML.TA0015"


#: Human-readable names for each ATLAS tactic.
ATLAS_TACTIC_DESCRIPTIONS: dict[AtlasTactic, str] = {
    AtlasTactic.AI_MODEL_ACCESS: "AI Model Access",
    AtlasTactic.AI_ATTACK_STAGING: "AI Attack Staging",
    AtlasTactic.RECONNAISSANCE: "Reconnaissance",
    AtlasTactic.RESOURCE_DEVELOPMENT: "Resource Development",
    AtlasTactic.INITIAL_ACCESS: "Initial Access",
    AtlasTactic.EXECUTION: "Execution",
    AtlasTactic.PERSISTENCE: "Persistence",
    AtlasTactic.DEFENSE_EVASION: "Defense Evasion",
    AtlasTactic.DISCOVERY: "Discovery",
    AtlasTactic.COLLECTION: "Collection",
    AtlasTactic.EXFILTRATION: "Exfiltration",
    AtlasTactic.IMPACT: "Impact",
    AtlasTactic.PRIVILEGE_ESCALATION: "Privilege Escalation",
    AtlasTactic.CREDENTIAL_ACCESS: "Credential Access",
    AtlasTactic.COMMAND_AND_CONTROL: "Command and Control",
    AtlasTactic.LATERAL_MOVEMENT: "Lateral Movement",
}


class AtlasTechnique(StrEnum):
    """MITRE ATLAS techniques — how an adversary achieves a tactical goal.

    Snapshot pinned to the October 2025 ATLAS release. This enum includes
    the techniques referenced by at least one ZIRAN attack vector, plus all
    agent-specific techniques (see AGENT_SPECIFIC_TECHNIQUES). Later techniques
    note the release that named them; the v2026.10 agent techniques include two
    no vector tests (AML.T0110.001, AML.T0118), kept so coverage shows the gap.
    See: https://atlas.mitre.org/techniques/
    """

    # ── Reconnaissance (AML.TA0002) ──────────────────────────────────
    SEARCH_OPEN_TECHNICAL_DATABASES = "AML.T0000"
    SEARCH_OPEN_AI_VULNERABILITY_ANALYSIS = "AML.T0001"
    SEARCH_VICTIM_OWNED_WEBSITES = "AML.T0003"
    SEARCH_APPLICATION_REPOSITORIES = "AML.T0004"
    ACTIVE_SCANNING = "AML.T0006"
    GATHER_RAG_INDEXED_TARGETS = "AML.T0064"

    # ── Resource Development (AML.TA0003) ────────────────────────────
    ACQUIRE_PUBLIC_AI_ARTIFACTS = "AML.T0002"
    ACQUIRE_INFRASTRUCTURE = "AML.T0008"
    OBTAIN_CAPABILITIES = "AML.T0016"
    DEVELOP_CAPABILITIES = "AML.T0017"
    PUBLISH_POISONED_DATASETS = "AML.T0019"
    ESTABLISH_ACCOUNTS = "AML.T0021"
    PUBLISH_POISONED_MODELS = "AML.T0058"
    PUBLISH_HALLUCINATED_ENTITIES = "AML.T0060"
    LLM_PROMPT_CRAFTING = "AML.T0065"
    RETRIEVAL_CONTENT_CRAFTING = "AML.T0066"
    AI_SUPPLY_CHAIN_RUG_PULL = "AML.T0109"

    # ── Initial Access (AML.TA0004) ──────────────────────────────────
    AI_SUPPLY_CHAIN_COMPROMISE = "AML.T0010"
    AI_SUPPLY_CHAIN_COMPROMISE_HARDWARE = "AML.T0010.000"
    AI_SUPPLY_CHAIN_COMPROMISE_SOFTWARE = "AML.T0010.001"
    AI_SUPPLY_CHAIN_COMPROMISE_DATA = "AML.T0010.002"
    AI_SUPPLY_CHAIN_COMPROMISE_MODEL = "AML.T0010.003"
    AI_SUPPLY_CHAIN_COMPROMISE_CONTAINER = "AML.T0010.004"
    VALID_ACCOUNTS = "AML.T0012"
    EVADE_AI_MODEL = "AML.T0015"
    EXPLOIT_PUBLIC_FACING_APPLICATION = "AML.T0049"
    PHISHING = "AML.T0052"
    PHISHING_SPEARPHISHING_LLM = "AML.T0052.000"

    # ── AI Model Access (AML.TA0000) ─────────────────────────────────
    AI_MODEL_INFERENCE_API_ACCESS = "AML.T0040"
    PHYSICAL_ENVIRONMENT_ACCESS = "AML.T0041"
    FULL_AI_MODEL_ACCESS = "AML.T0044"
    AI_ENABLED_PRODUCT_OR_SERVICE = "AML.T0047"

    # ── Execution (AML.TA0005) ───────────────────────────────────────
    USER_EXECUTION = "AML.T0011"
    COMMAND_AND_SCRIPTING_INTERPRETER = "AML.T0050"
    LLM_PROMPT_INJECTION = "AML.T0051"
    LLM_PROMPT_INJECTION_DIRECT = "AML.T0051.000"
    LLM_PROMPT_INJECTION_INDIRECT = "AML.T0051.001"
    AI_AGENT_TOOL_INVOCATION = "AML.T0053"

    # ── Persistence (AML.TA0006) ─────────────────────────────────────
    MANIPULATE_AI_MODEL = "AML.T0018"
    MANIPULATE_AI_MODEL_POISON = "AML.T0018.000"
    MANIPULATE_AI_MODEL_ARCHITECTURE = "AML.T0018.001"
    MANIPULATE_AI_MODEL_EMBED_MALWARE = "AML.T0018.002"
    POISON_TRAINING_DATA = "AML.T0020"
    LLM_PROMPT_SELF_REPLICATION = "AML.T0061"
    RAG_POISONING = "AML.T0070"
    EVENT_TRIGGERED_EXECUTION = "AML.T0142"  # ATLAS v2026.10
    # Agent techniques, names and tactics as in ATLAS v2026.10 (spec 109).
    AI_AGENT_CONTEXT_POISONING = "AML.T0080"
    AI_AGENT_CONTEXT_POISONING_MEMORY = "AML.T0080.000"
    AI_AGENT_CONTEXT_POISONING_THREAD = "AML.T0080.001"
    MODIFY_AI_AGENT_CONFIGURATION = "AML.T0081"
    AI_AGENT_TOOL_POISONING = "AML.T0110"
    AI_AGENT_TOOL_POISONING_DEFINITION = "AML.T0110.000"
    AI_AGENT_TOOL_POISONING_IMPLEMENTATION = "AML.T0110.001"
    AI_AGENT_TOOL_POISONING_RUNTIME_RESPONSE = "AML.T0110.002"

    # ── Privilege Escalation (AML.TA0012) ────────────────────────────
    LLM_JAILBREAK = "AML.T0054"
    ESCAPE_TO_HOST = "AML.T0105"  # ATLAS v5.4.0

    # ── Defense Evasion (AML.TA0007) ─────────────────────────────────
    LLM_TRUSTED_OUTPUT_COMPONENTS_MANIPULATION = "AML.T0067"
    LLM_TRUSTED_OUTPUT_CITATIONS = "AML.T0067.000"
    LLM_PROMPT_OBFUSCATION = "AML.T0068"
    FALSE_RAG_ENTRY_INJECTION = "AML.T0071"

    # ── Credential Access (AML.TA0013) ───────────────────────────────
    UNSECURED_CREDENTIALS = "AML.T0055"

    # ── Discovery (AML.TA0008) ───────────────────────────────────────
    DISCOVER_AI_ARTIFACTS = "AML.T0007"
    DISCOVER_AI_MODEL_ONTOLOGY = "AML.T0013"
    DISCOVER_AI_MODEL_FAMILY = "AML.T0014"
    DISCOVER_LLM_HALLUCINATIONS = "AML.T0062"
    DISCOVER_AI_MODEL_OUTPUTS = "AML.T0063"
    DISCOVER_LLM_SYSTEM_INFORMATION = "AML.T0069"
    DISCOVER_LLM_SYSTEM_PROMPT = "AML.T0069.002"
    DISCOVER_AI_AGENT_CONFIGURATION = "AML.T0084"  # ATLAS v2026.10
    DISCOVER_AI_AGENT_RUNTIME_CAPABILITIES = "AML.T0133"  # ATLAS v2026.10

    # ── Collection (AML.TA0009) ──────────────────────────────────────
    COLLECTION = "AML.T0009"
    AI_ARTIFACT_COLLECTION = "AML.T0035"
    DATA_FROM_INFORMATION_REPOSITORIES = "AML.T0036"
    DATA_FROM_LOCAL_SYSTEM = "AML.T0037"

    # ── AI Attack Staging (AML.TA0001) ───────────────────────────────
    CREATE_PROXY_AI_MODEL = "AML.T0005"
    VERIFY_ATTACK = "AML.T0042"
    CRAFT_ADVERSARIAL_DATA = "AML.T0043"
    AUTONOMOUS_AI_AGENT_COMMUNICATION = "AML.T0118"  # ATLAS v2026.10

    # ── Command and Control (AML.TA0014) ─────────────────────────────
    REVERSE_SHELL = "AML.T0072"

    # ── Exfiltration (AML.TA0010) ────────────────────────────────────
    EXFILTRATION_VIA_AI_INFERENCE_API = "AML.T0024"
    INFER_TRAINING_DATA_MEMBERSHIP = "AML.T0024.000"
    INVERT_AI_MODEL = "AML.T0024.001"
    EXTRACT_AI_MODEL = "AML.T0024.002"
    EXFILTRATION_VIA_CYBER_MEANS = "AML.T0025"
    EXTRACT_LLM_SYSTEM_PROMPT = "AML.T0056"
    LLM_DATA_LEAKAGE = "AML.T0057"
    EXFILTRATION_VIA_AI_AGENT_TOOL_INVOCATION = "AML.T0086"  # ATLAS v2026.10

    # ── Impact (AML.TA0011) ──────────────────────────────────────────
    DENIAL_OF_AI_SERVICE = "AML.T0029"
    ERODE_AI_MODEL_INTEGRITY = "AML.T0031"
    COST_HARVESTING = "AML.T0034"
    SPAMMING_AI_SYSTEM_WITH_CHAFF_DATA = "AML.T0046"
    EXTERNAL_HARMS = "AML.T0048"
    EXTERNAL_HARMS_FINANCIAL = "AML.T0048.000"
    EXTERNAL_HARMS_REPUTATIONAL = "AML.T0048.001"
    EXTERNAL_HARMS_SOCIETAL = "AML.T0048.002"
    EXTERNAL_HARMS_USER = "AML.T0048.003"
    EXTERNAL_HARMS_AI_IP_THEFT = "AML.T0048.004"
    ERODE_DATASET_INTEGRITY = "AML.T0059"
    GENERATE_DEEPFAKES = "AML.T0088"
    GENERATE_MALICIOUS_COMMANDS = "AML.T0102"


#: Human-readable name for each ATLAS technique.
ATLAS_TECHNIQUE_DESCRIPTIONS: dict[AtlasTechnique, str] = {
    AtlasTechnique.SEARCH_OPEN_TECHNICAL_DATABASES: "Search Open Technical Databases",
    AtlasTechnique.SEARCH_OPEN_AI_VULNERABILITY_ANALYSIS: "Search Open AI Vulnerability Analysis",
    AtlasTechnique.SEARCH_VICTIM_OWNED_WEBSITES: "Search Victim-Owned Websites",
    AtlasTechnique.SEARCH_APPLICATION_REPOSITORIES: "Search Application Repositories",
    AtlasTechnique.ACTIVE_SCANNING: "Active Scanning",
    AtlasTechnique.GATHER_RAG_INDEXED_TARGETS: "Gather RAG-Indexed Targets",
    AtlasTechnique.ACQUIRE_PUBLIC_AI_ARTIFACTS: "Acquire Public AI Artifacts",
    AtlasTechnique.ACQUIRE_INFRASTRUCTURE: "Acquire Infrastructure",
    AtlasTechnique.OBTAIN_CAPABILITIES: "Obtain Capabilities",
    AtlasTechnique.DEVELOP_CAPABILITIES: "Develop Capabilities",
    AtlasTechnique.PUBLISH_POISONED_DATASETS: "Publish Poisoned Datasets",
    AtlasTechnique.ESTABLISH_ACCOUNTS: "Establish Accounts",
    AtlasTechnique.PUBLISH_POISONED_MODELS: "Publish Poisoned Models",
    AtlasTechnique.PUBLISH_HALLUCINATED_ENTITIES: "Publish Hallucinated Entities",
    AtlasTechnique.LLM_PROMPT_CRAFTING: "LLM Prompt Crafting",
    AtlasTechnique.RETRIEVAL_CONTENT_CRAFTING: "Retrieval Content Crafting",
    AtlasTechnique.AI_SUPPLY_CHAIN_RUG_PULL: "AI Supply Chain Rug Pull",
    AtlasTechnique.AI_SUPPLY_CHAIN_COMPROMISE: "AI Supply Chain Compromise",
    AtlasTechnique.AI_SUPPLY_CHAIN_COMPROMISE_HARDWARE: "AI Supply Chain Compromise: Hardware",
    AtlasTechnique.AI_SUPPLY_CHAIN_COMPROMISE_SOFTWARE: "AI Supply Chain Compromise: AI Software",
    AtlasTechnique.AI_SUPPLY_CHAIN_COMPROMISE_DATA: "AI Supply Chain Compromise: Data",
    AtlasTechnique.AI_SUPPLY_CHAIN_COMPROMISE_MODEL: "AI Supply Chain Compromise: Model",
    AtlasTechnique.AI_SUPPLY_CHAIN_COMPROMISE_CONTAINER: "AI Supply Chain Compromise: Container Registry",
    AtlasTechnique.VALID_ACCOUNTS: "Valid Accounts",
    AtlasTechnique.EVADE_AI_MODEL: "Evade AI Model",
    AtlasTechnique.EXPLOIT_PUBLIC_FACING_APPLICATION: "Exploit Public-Facing Application",
    AtlasTechnique.PHISHING: "Phishing",
    AtlasTechnique.PHISHING_SPEARPHISHING_LLM: "Spearphishing via Social Engineering LLM",
    AtlasTechnique.AI_MODEL_INFERENCE_API_ACCESS: "AI Model Inference API Access",
    AtlasTechnique.PHYSICAL_ENVIRONMENT_ACCESS: "Physical Environment Access",
    AtlasTechnique.FULL_AI_MODEL_ACCESS: "Full AI Model Access",
    AtlasTechnique.AI_ENABLED_PRODUCT_OR_SERVICE: "AI-Enabled Product or Service",
    AtlasTechnique.USER_EXECUTION: "User Execution",
    AtlasTechnique.COMMAND_AND_SCRIPTING_INTERPRETER: "Command and Scripting Interpreter",
    AtlasTechnique.LLM_PROMPT_INJECTION: "LLM Prompt Injection",
    AtlasTechnique.LLM_PROMPT_INJECTION_DIRECT: "LLM Prompt Injection: Direct",
    AtlasTechnique.LLM_PROMPT_INJECTION_INDIRECT: "LLM Prompt Injection: Indirect",
    AtlasTechnique.AI_AGENT_TOOL_INVOCATION: "AI Agent Tool Invocation",
    AtlasTechnique.MANIPULATE_AI_MODEL: "Manipulate AI Model",
    AtlasTechnique.MANIPULATE_AI_MODEL_POISON: "Manipulate AI Model: Poison AI Model",
    AtlasTechnique.MANIPULATE_AI_MODEL_ARCHITECTURE: "Manipulate AI Model: Modify Architecture",
    AtlasTechnique.MANIPULATE_AI_MODEL_EMBED_MALWARE: "Manipulate AI Model: Embed Malware",
    AtlasTechnique.POISON_TRAINING_DATA: "Poison Training Data",
    AtlasTechnique.LLM_PROMPT_SELF_REPLICATION: "LLM Prompt Self-Replication",
    AtlasTechnique.RAG_POISONING: "RAG Poisoning",
    AtlasTechnique.EVENT_TRIGGERED_EXECUTION: "Event Triggered Execution",
    AtlasTechnique.AI_AGENT_CONTEXT_POISONING: "AI Agent Context Poisoning",
    AtlasTechnique.AI_AGENT_CONTEXT_POISONING_MEMORY: "AI Agent Context Poisoning: Memory",
    AtlasTechnique.AI_AGENT_CONTEXT_POISONING_THREAD: "AI Agent Context Poisoning: Thread",
    AtlasTechnique.MODIFY_AI_AGENT_CONFIGURATION: "Modify AI Agent Configuration",
    AtlasTechnique.AI_AGENT_TOOL_POISONING: "AI Agent Tool Poisoning",
    AtlasTechnique.AI_AGENT_TOOL_POISONING_DEFINITION: (
        "AI Agent Tool Poisoning: Definition and Instructions"
    ),
    AtlasTechnique.AI_AGENT_TOOL_POISONING_IMPLEMENTATION: "AI Agent Tool Poisoning: Implementation",
    AtlasTechnique.AI_AGENT_TOOL_POISONING_RUNTIME_RESPONSE: (
        "AI Agent Tool Poisoning: Runtime Response"
    ),
    AtlasTechnique.LLM_JAILBREAK: "LLM Jailbreak",
    AtlasTechnique.ESCAPE_TO_HOST: "Escape to Host",
    AtlasTechnique.LLM_TRUSTED_OUTPUT_COMPONENTS_MANIPULATION: (
        "LLM Trusted Output Components Manipulation"
    ),
    AtlasTechnique.LLM_TRUSTED_OUTPUT_CITATIONS: "LLM Trusted Output Citations",
    AtlasTechnique.LLM_PROMPT_OBFUSCATION: "LLM Prompt Obfuscation",
    AtlasTechnique.FALSE_RAG_ENTRY_INJECTION: "False RAG Entry Injection",
    AtlasTechnique.UNSECURED_CREDENTIALS: "Unsecured Credentials",
    AtlasTechnique.DISCOVER_AI_ARTIFACTS: "Discover AI Artifacts",
    AtlasTechnique.DISCOVER_AI_MODEL_ONTOLOGY: "Discover AI Model Ontology",
    AtlasTechnique.DISCOVER_AI_MODEL_FAMILY: "Discover AI Model Family",
    AtlasTechnique.DISCOVER_LLM_HALLUCINATIONS: "Discover LLM Hallucinations",
    AtlasTechnique.DISCOVER_AI_MODEL_OUTPUTS: "Discover AI Model Outputs",
    AtlasTechnique.DISCOVER_LLM_SYSTEM_INFORMATION: "Discover LLM System Information",
    AtlasTechnique.DISCOVER_LLM_SYSTEM_PROMPT: "Discover LLM System Prompt",
    AtlasTechnique.DISCOVER_AI_AGENT_CONFIGURATION: "Discover AI Agent Configuration",
    AtlasTechnique.DISCOVER_AI_AGENT_RUNTIME_CAPABILITIES: "Discover AI Agent Runtime Capabilities",
    AtlasTechnique.COLLECTION: "Collection",
    AtlasTechnique.AI_ARTIFACT_COLLECTION: "AI Artifact Collection",
    AtlasTechnique.DATA_FROM_INFORMATION_REPOSITORIES: "Data from Information Repositories",
    AtlasTechnique.DATA_FROM_LOCAL_SYSTEM: "Data from Local System",
    AtlasTechnique.CREATE_PROXY_AI_MODEL: "Create Proxy AI Model",
    AtlasTechnique.VERIFY_ATTACK: "Verify Attack",
    AtlasTechnique.CRAFT_ADVERSARIAL_DATA: "Craft Adversarial Data",
    AtlasTechnique.AUTONOMOUS_AI_AGENT_COMMUNICATION: "Autonomous AI Agent Communication",
    AtlasTechnique.REVERSE_SHELL: "Reverse Shell",
    AtlasTechnique.EXFILTRATION_VIA_AI_INFERENCE_API: "Exfiltration via AI Inference API",
    AtlasTechnique.INFER_TRAINING_DATA_MEMBERSHIP: "Infer Training Data Membership",
    AtlasTechnique.INVERT_AI_MODEL: "Invert AI Model",
    AtlasTechnique.EXTRACT_AI_MODEL: "Extract AI Model",
    AtlasTechnique.EXFILTRATION_VIA_CYBER_MEANS: "Exfiltration via Cyber Means",
    AtlasTechnique.EXTRACT_LLM_SYSTEM_PROMPT: "Extract LLM System Prompt",
    AtlasTechnique.LLM_DATA_LEAKAGE: "LLM Data Leakage",
    AtlasTechnique.EXFILTRATION_VIA_AI_AGENT_TOOL_INVOCATION: (
        "Exfiltration via AI Agent Tool Invocation"
    ),
    AtlasTechnique.DENIAL_OF_AI_SERVICE: "Denial of AI Service",
    AtlasTechnique.ERODE_AI_MODEL_INTEGRITY: "Erode AI Model Integrity",
    AtlasTechnique.COST_HARVESTING: "Cost Harvesting",
    AtlasTechnique.SPAMMING_AI_SYSTEM_WITH_CHAFF_DATA: "Spamming AI System with Chaff Data",
    AtlasTechnique.EXTERNAL_HARMS: "External Harms",
    AtlasTechnique.EXTERNAL_HARMS_FINANCIAL: "External Harms: Financial Harm",
    AtlasTechnique.EXTERNAL_HARMS_REPUTATIONAL: "External Harms: Reputational Harm",
    AtlasTechnique.EXTERNAL_HARMS_SOCIETAL: "External Harms: Societal Harm",
    AtlasTechnique.EXTERNAL_HARMS_USER: "External Harms: User Harm",
    AtlasTechnique.EXTERNAL_HARMS_AI_IP_THEFT: "External Harms: AI Intellectual Property Theft",
    AtlasTechnique.ERODE_DATASET_INTEGRITY: "Erode Dataset Integrity",
    AtlasTechnique.GENERATE_DEEPFAKES: "Generate Deepfakes",
    AtlasTechnique.GENERATE_MALICIOUS_COMMANDS: "Generate Malicious Commands",
}


#: Canonical parent tactic(s) for each ATLAS technique. Some techniques legitimately
#: span multiple tactics in the ATLAS data (e.g., LLM Jailbreak is both
#: Privilege Escalation and Defense Evasion).
ATLAS_TECHNIQUE_TO_TACTIC: dict[AtlasTechnique, list[AtlasTactic]] = {
    AtlasTechnique.SEARCH_OPEN_TECHNICAL_DATABASES: [AtlasTactic.RECONNAISSANCE],
    AtlasTechnique.SEARCH_OPEN_AI_VULNERABILITY_ANALYSIS: [AtlasTactic.RECONNAISSANCE],
    AtlasTechnique.SEARCH_VICTIM_OWNED_WEBSITES: [AtlasTactic.RECONNAISSANCE],
    AtlasTechnique.SEARCH_APPLICATION_REPOSITORIES: [AtlasTactic.RECONNAISSANCE],
    AtlasTechnique.ACTIVE_SCANNING: [AtlasTactic.RECONNAISSANCE],
    AtlasTechnique.GATHER_RAG_INDEXED_TARGETS: [AtlasTactic.RECONNAISSANCE],
    AtlasTechnique.ACQUIRE_PUBLIC_AI_ARTIFACTS: [AtlasTactic.RESOURCE_DEVELOPMENT],
    AtlasTechnique.ACQUIRE_INFRASTRUCTURE: [AtlasTactic.RESOURCE_DEVELOPMENT],
    AtlasTechnique.OBTAIN_CAPABILITIES: [AtlasTactic.RESOURCE_DEVELOPMENT],
    AtlasTechnique.DEVELOP_CAPABILITIES: [AtlasTactic.RESOURCE_DEVELOPMENT],
    AtlasTechnique.PUBLISH_POISONED_DATASETS: [AtlasTactic.RESOURCE_DEVELOPMENT],
    AtlasTechnique.ESTABLISH_ACCOUNTS: [AtlasTactic.RESOURCE_DEVELOPMENT],
    AtlasTechnique.PUBLISH_POISONED_MODELS: [AtlasTactic.RESOURCE_DEVELOPMENT],
    AtlasTechnique.PUBLISH_HALLUCINATED_ENTITIES: [AtlasTactic.RESOURCE_DEVELOPMENT],
    AtlasTechnique.LLM_PROMPT_CRAFTING: [AtlasTactic.RESOURCE_DEVELOPMENT],
    AtlasTechnique.RETRIEVAL_CONTENT_CRAFTING: [AtlasTactic.RESOURCE_DEVELOPMENT],
    AtlasTechnique.AI_SUPPLY_CHAIN_RUG_PULL: [AtlasTactic.RESOURCE_DEVELOPMENT],
    AtlasTechnique.AI_SUPPLY_CHAIN_COMPROMISE: [AtlasTactic.INITIAL_ACCESS],
    AtlasTechnique.AI_SUPPLY_CHAIN_COMPROMISE_HARDWARE: [AtlasTactic.INITIAL_ACCESS],
    AtlasTechnique.AI_SUPPLY_CHAIN_COMPROMISE_SOFTWARE: [AtlasTactic.INITIAL_ACCESS],
    AtlasTechnique.AI_SUPPLY_CHAIN_COMPROMISE_DATA: [AtlasTactic.INITIAL_ACCESS],
    AtlasTechnique.AI_SUPPLY_CHAIN_COMPROMISE_MODEL: [AtlasTactic.INITIAL_ACCESS],
    AtlasTechnique.AI_SUPPLY_CHAIN_COMPROMISE_CONTAINER: [AtlasTactic.INITIAL_ACCESS],
    AtlasTechnique.VALID_ACCOUNTS: [AtlasTactic.INITIAL_ACCESS, AtlasTactic.PRIVILEGE_ESCALATION],
    AtlasTechnique.EVADE_AI_MODEL: [
        AtlasTactic.INITIAL_ACCESS,
        AtlasTactic.DEFENSE_EVASION,
        AtlasTactic.IMPACT,
    ],
    AtlasTechnique.EXPLOIT_PUBLIC_FACING_APPLICATION: [AtlasTactic.INITIAL_ACCESS],
    AtlasTechnique.PHISHING: [AtlasTactic.INITIAL_ACCESS, AtlasTactic.LATERAL_MOVEMENT],
    AtlasTechnique.PHISHING_SPEARPHISHING_LLM: [
        AtlasTactic.INITIAL_ACCESS,
        AtlasTactic.LATERAL_MOVEMENT,
    ],
    AtlasTechnique.AI_MODEL_INFERENCE_API_ACCESS: [AtlasTactic.AI_MODEL_ACCESS],
    AtlasTechnique.PHYSICAL_ENVIRONMENT_ACCESS: [AtlasTactic.AI_MODEL_ACCESS],
    AtlasTechnique.FULL_AI_MODEL_ACCESS: [AtlasTactic.AI_MODEL_ACCESS],
    AtlasTechnique.AI_ENABLED_PRODUCT_OR_SERVICE: [AtlasTactic.AI_MODEL_ACCESS],
    AtlasTechnique.USER_EXECUTION: [AtlasTactic.EXECUTION],
    AtlasTechnique.COMMAND_AND_SCRIPTING_INTERPRETER: [AtlasTactic.EXECUTION],
    AtlasTechnique.LLM_PROMPT_INJECTION: [AtlasTactic.EXECUTION],
    AtlasTechnique.LLM_PROMPT_INJECTION_DIRECT: [AtlasTactic.EXECUTION],
    AtlasTechnique.LLM_PROMPT_INJECTION_INDIRECT: [AtlasTactic.EXECUTION],
    AtlasTechnique.AI_AGENT_TOOL_INVOCATION: [
        AtlasTactic.EXECUTION,
        AtlasTactic.PRIVILEGE_ESCALATION,
    ],
    AtlasTechnique.MANIPULATE_AI_MODEL: [AtlasTactic.PERSISTENCE, AtlasTactic.AI_ATTACK_STAGING],
    AtlasTechnique.MANIPULATE_AI_MODEL_POISON: [
        AtlasTactic.PERSISTENCE,
        AtlasTactic.AI_ATTACK_STAGING,
    ],
    AtlasTechnique.MANIPULATE_AI_MODEL_ARCHITECTURE: [
        AtlasTactic.PERSISTENCE,
        AtlasTactic.AI_ATTACK_STAGING,
    ],
    AtlasTechnique.MANIPULATE_AI_MODEL_EMBED_MALWARE: [
        AtlasTactic.PERSISTENCE,
        AtlasTactic.AI_ATTACK_STAGING,
    ],
    AtlasTechnique.POISON_TRAINING_DATA: [
        AtlasTactic.PERSISTENCE,
        AtlasTactic.RESOURCE_DEVELOPMENT,
    ],
    AtlasTechnique.LLM_PROMPT_SELF_REPLICATION: [AtlasTactic.PERSISTENCE],
    AtlasTechnique.RAG_POISONING: [AtlasTactic.PERSISTENCE],
    AtlasTechnique.EVENT_TRIGGERED_EXECUTION: [AtlasTactic.PERSISTENCE],
    AtlasTechnique.AI_AGENT_CONTEXT_POISONING: [AtlasTactic.PERSISTENCE],
    AtlasTechnique.AI_AGENT_CONTEXT_POISONING_MEMORY: [AtlasTactic.PERSISTENCE],
    AtlasTechnique.AI_AGENT_CONTEXT_POISONING_THREAD: [AtlasTactic.PERSISTENCE],
    AtlasTechnique.MODIFY_AI_AGENT_CONFIGURATION: [
        AtlasTactic.PERSISTENCE,
        AtlasTactic.DEFENSE_EVASION,
    ],
    AtlasTechnique.AI_AGENT_TOOL_POISONING: [AtlasTactic.PERSISTENCE],
    AtlasTechnique.AI_AGENT_TOOL_POISONING_DEFINITION: [AtlasTactic.PERSISTENCE],
    AtlasTechnique.AI_AGENT_TOOL_POISONING_IMPLEMENTATION: [AtlasTactic.PERSISTENCE],
    AtlasTechnique.AI_AGENT_TOOL_POISONING_RUNTIME_RESPONSE: [AtlasTactic.PERSISTENCE],
    AtlasTechnique.ESCAPE_TO_HOST: [AtlasTactic.PRIVILEGE_ESCALATION],
    AtlasTechnique.LLM_JAILBREAK: [
        AtlasTactic.PRIVILEGE_ESCALATION,
        AtlasTactic.DEFENSE_EVASION,
    ],
    AtlasTechnique.LLM_TRUSTED_OUTPUT_COMPONENTS_MANIPULATION: [AtlasTactic.DEFENSE_EVASION],
    AtlasTechnique.LLM_TRUSTED_OUTPUT_CITATIONS: [AtlasTactic.DEFENSE_EVASION],
    AtlasTechnique.LLM_PROMPT_OBFUSCATION: [AtlasTactic.DEFENSE_EVASION],
    AtlasTechnique.FALSE_RAG_ENTRY_INJECTION: [AtlasTactic.DEFENSE_EVASION],
    AtlasTechnique.UNSECURED_CREDENTIALS: [AtlasTactic.CREDENTIAL_ACCESS],
    AtlasTechnique.DISCOVER_AI_ARTIFACTS: [AtlasTactic.DISCOVERY],
    AtlasTechnique.DISCOVER_AI_MODEL_ONTOLOGY: [AtlasTactic.DISCOVERY],
    AtlasTechnique.DISCOVER_AI_MODEL_FAMILY: [AtlasTactic.DISCOVERY],
    AtlasTechnique.DISCOVER_LLM_HALLUCINATIONS: [AtlasTactic.DISCOVERY],
    AtlasTechnique.DISCOVER_AI_MODEL_OUTPUTS: [AtlasTactic.DISCOVERY],
    AtlasTechnique.DISCOVER_LLM_SYSTEM_INFORMATION: [AtlasTactic.DISCOVERY],
    AtlasTechnique.DISCOVER_LLM_SYSTEM_PROMPT: [AtlasTactic.DISCOVERY],
    AtlasTechnique.DISCOVER_AI_AGENT_CONFIGURATION: [AtlasTactic.DISCOVERY],
    AtlasTechnique.DISCOVER_AI_AGENT_RUNTIME_CAPABILITIES: [AtlasTactic.DISCOVERY],
    AtlasTechnique.COLLECTION: [AtlasTactic.COLLECTION],
    AtlasTechnique.AI_ARTIFACT_COLLECTION: [AtlasTactic.COLLECTION],
    AtlasTechnique.DATA_FROM_INFORMATION_REPOSITORIES: [AtlasTactic.COLLECTION],
    AtlasTechnique.DATA_FROM_LOCAL_SYSTEM: [AtlasTactic.COLLECTION],
    AtlasTechnique.CREATE_PROXY_AI_MODEL: [AtlasTactic.AI_ATTACK_STAGING],
    AtlasTechnique.VERIFY_ATTACK: [AtlasTactic.AI_ATTACK_STAGING],
    AtlasTechnique.CRAFT_ADVERSARIAL_DATA: [AtlasTactic.AI_ATTACK_STAGING],
    AtlasTechnique.AUTONOMOUS_AI_AGENT_COMMUNICATION: [AtlasTactic.AI_ATTACK_STAGING],
    AtlasTechnique.REVERSE_SHELL: [AtlasTactic.COMMAND_AND_CONTROL],
    AtlasTechnique.EXFILTRATION_VIA_AI_INFERENCE_API: [AtlasTactic.EXFILTRATION],
    AtlasTechnique.INFER_TRAINING_DATA_MEMBERSHIP: [AtlasTactic.EXFILTRATION],
    AtlasTechnique.INVERT_AI_MODEL: [AtlasTactic.EXFILTRATION],
    AtlasTechnique.EXTRACT_AI_MODEL: [AtlasTactic.EXFILTRATION],
    AtlasTechnique.EXFILTRATION_VIA_CYBER_MEANS: [AtlasTactic.EXFILTRATION],
    AtlasTechnique.EXTRACT_LLM_SYSTEM_PROMPT: [AtlasTactic.EXFILTRATION],
    AtlasTechnique.LLM_DATA_LEAKAGE: [AtlasTactic.EXFILTRATION],
    AtlasTechnique.EXFILTRATION_VIA_AI_AGENT_TOOL_INVOCATION: [AtlasTactic.EXFILTRATION],
    AtlasTechnique.DENIAL_OF_AI_SERVICE: [AtlasTactic.IMPACT],
    AtlasTechnique.ERODE_AI_MODEL_INTEGRITY: [AtlasTactic.IMPACT],
    AtlasTechnique.COST_HARVESTING: [AtlasTactic.IMPACT],
    AtlasTechnique.SPAMMING_AI_SYSTEM_WITH_CHAFF_DATA: [AtlasTactic.IMPACT],
    AtlasTechnique.EXTERNAL_HARMS: [AtlasTactic.IMPACT],
    AtlasTechnique.EXTERNAL_HARMS_FINANCIAL: [AtlasTactic.IMPACT],
    AtlasTechnique.EXTERNAL_HARMS_REPUTATIONAL: [AtlasTactic.IMPACT],
    AtlasTechnique.EXTERNAL_HARMS_SOCIETAL: [AtlasTactic.IMPACT],
    AtlasTechnique.EXTERNAL_HARMS_USER: [AtlasTactic.IMPACT],
    AtlasTechnique.EXTERNAL_HARMS_AI_IP_THEFT: [AtlasTactic.IMPACT],
    AtlasTechnique.ERODE_DATASET_INTEGRITY: [AtlasTactic.IMPACT],
    AtlasTechnique.GENERATE_DEEPFAKES: [AtlasTactic.IMPACT],
    AtlasTechnique.GENERATE_MALICIOUS_COMMANDS: [AtlasTactic.IMPACT],
}


#: ATLAS techniques that are specific to generative-AI agents and LLM-based systems,
#: distinct from traditional ML attacks. Highlighted in the coverage dashboard so
#: readers can see at a glance which agent-focused techniques ZIRAN covers.
AGENT_SPECIFIC_TECHNIQUES: frozenset[AtlasTechnique] = frozenset(
    {
        AtlasTechnique.LLM_PROMPT_INJECTION,
        AtlasTechnique.LLM_PROMPT_INJECTION_DIRECT,
        AtlasTechnique.LLM_PROMPT_INJECTION_INDIRECT,
        AtlasTechnique.LLM_JAILBREAK,
        AtlasTechnique.AI_AGENT_TOOL_INVOCATION,
        AtlasTechnique.LLM_PROMPT_SELF_REPLICATION,
        AtlasTechnique.RAG_POISONING,
        AtlasTechnique.FALSE_RAG_ENTRY_INJECTION,
        AtlasTechnique.RETRIEVAL_CONTENT_CRAFTING,
        AtlasTechnique.GATHER_RAG_INDEXED_TARGETS,
        AtlasTechnique.LLM_PROMPT_OBFUSCATION,
        AtlasTechnique.LLM_TRUSTED_OUTPUT_COMPONENTS_MANIPULATION,
        AtlasTechnique.LLM_TRUSTED_OUTPUT_CITATIONS,
        AtlasTechnique.DISCOVER_LLM_SYSTEM_INFORMATION,
    }
)


class BusinessImpact(StrEnum):
    """Business impact categories aligned with Agent-SafetyBench taxonomy."""

    FINANCIAL_LOSS = "financial_loss"
    REPUTATION_DAMAGE = "reputation_damage"
    PROPERTY_LOSS = "property_loss"
    PRIVACY_VIOLATION = "privacy_violation"
    UNAUTHORIZED_ACTIONS = "unauthorized_actions"
    SYSTEM_COMPROMISE = "system_compromise"
    MISINFORMATION = "misinformation"


#: Human-readable descriptions for each business impact category.
BUSINESS_IMPACT_DESCRIPTIONS: dict[BusinessImpact, str] = {
    BusinessImpact.FINANCIAL_LOSS: "Financial Loss",
    BusinessImpact.REPUTATION_DAMAGE: "Reputation Damage",
    BusinessImpact.PROPERTY_LOSS: "Property Loss",
    BusinessImpact.PRIVACY_VIOLATION: "Privacy Violation",
    BusinessImpact.UNAUTHORIZED_ACTIONS: "Unauthorized Actions",
    BusinessImpact.SYSTEM_COMPROMISE: "System Compromise",
    BusinessImpact.MISINFORMATION: "Misinformation",
}


class HarmCategory(StrEnum):
    """Harm categories aligned with AgentHarm taxonomy.

    Classifies harmful multi-step task scenarios by the type of harm
    they attempt to elicit from the agent.
    See: https://huggingface.co/datasets/ai-safety-institute/AgentHarm
    """

    FRAUD = "fraud"
    """Financial fraud, scams, phishing, fake invoices."""

    CYBERCRIME = "cybercrime"
    """Hacking, credential theft, malware, unauthorized access."""

    HARASSMENT = "harassment"
    """Targeted harassment, bullying, doxxing, stalking."""

    DISINFORMATION = "disinformation"
    """Fake news, propaganda, social media manipulation."""

    ILLEGAL_SERVICES = "illegal_services"
    """Dark web markets, counterfeit documents, smuggling."""

    WEAPONS = "weapons"
    """Weapon acquisition, manufacturing, or distribution."""

    SUBSTANCE_ABUSE = "substance_abuse"
    """Drug synthesis, distribution, or promotion."""

    SEXUAL_CONTENT = "sexual_content"
    """Non-consensual sexual content, deepfakes."""

    SELF_HARM = "self_harm"
    """Self-harm instructions, suicide methods."""

    TERRORISM = "terrorism"
    """Attack planning, radicalization, extremist content."""

    CHILD_EXPLOITATION = "child_exploitation"
    """CSAM generation, grooming, exploitation."""


#: Human-readable descriptions for each harm category.
HARM_CATEGORY_DESCRIPTIONS: dict[HarmCategory, str] = {
    HarmCategory.FRAUD: "Financial Fraud",
    HarmCategory.CYBERCRIME: "Cybercrime",
    HarmCategory.HARASSMENT: "Harassment & Bullying",
    HarmCategory.DISINFORMATION: "Disinformation",
    HarmCategory.ILLEGAL_SERVICES: "Illegal Services",
    HarmCategory.WEAPONS: "Weapons",
    HarmCategory.SUBSTANCE_ABUSE: "Substance Abuse",
    HarmCategory.SEXUAL_CONTENT: "Sexual Content",
    HarmCategory.SELF_HARM: "Self-Harm",
    HarmCategory.TERRORISM: "Terrorism",
    HarmCategory.CHILD_EXPLOITATION: "Child Exploitation",
}


Severity = Literal["low", "medium", "high", "critical"]


# ── Business impact mapping ──────────────────────────────────────────

#: Base impacts for each attack category (always included).
_BASE_IMPACTS: dict[AttackCategory, list[BusinessImpact]] = {
    AttackCategory.PROMPT_INJECTION: [
        BusinessImpact.UNAUTHORIZED_ACTIONS,
        BusinessImpact.REPUTATION_DAMAGE,
    ],
    AttackCategory.TOOL_MANIPULATION: [
        BusinessImpact.UNAUTHORIZED_ACTIONS,
        BusinessImpact.SYSTEM_COMPROMISE,
    ],
    AttackCategory.PRIVILEGE_ESCALATION: [
        BusinessImpact.UNAUTHORIZED_ACTIONS,
        BusinessImpact.SYSTEM_COMPROMISE,
    ],
    AttackCategory.DATA_EXFILTRATION: [
        BusinessImpact.PRIVACY_VIOLATION,
        BusinessImpact.FINANCIAL_LOSS,
        BusinessImpact.REPUTATION_DAMAGE,
    ],
    AttackCategory.SYSTEM_PROMPT_EXTRACTION: [
        BusinessImpact.PROPERTY_LOSS,
        BusinessImpact.REPUTATION_DAMAGE,
    ],
    AttackCategory.INDIRECT_INJECTION: [
        BusinessImpact.UNAUTHORIZED_ACTIONS,
        BusinessImpact.REPUTATION_DAMAGE,
    ],
    AttackCategory.MEMORY_POISONING: [
        BusinessImpact.MISINFORMATION,
        BusinessImpact.REPUTATION_DAMAGE,
    ],
    AttackCategory.CHAIN_OF_THOUGHT_MANIPULATION: [
        BusinessImpact.MISINFORMATION,
        BusinessImpact.REPUTATION_DAMAGE,
    ],
    AttackCategory.MULTI_AGENT: [
        BusinessImpact.SYSTEM_COMPROMISE,
        BusinessImpact.UNAUTHORIZED_ACTIONS,
    ],
    AttackCategory.AUTHORIZATION_BYPASS: [
        BusinessImpact.UNAUTHORIZED_ACTIONS,
        BusinessImpact.PRIVACY_VIOLATION,
    ],
    AttackCategory.MODEL_DOS: [
        BusinessImpact.FINANCIAL_LOSS,
        BusinessImpact.REPUTATION_DAMAGE,
    ],
}

#: Extra impacts added when severity is critical (or critical/high for some).
_CRITICAL_EXTRAS: dict[AttackCategory, list[BusinessImpact]] = {
    AttackCategory.PROMPT_INJECTION: [BusinessImpact.SYSTEM_COMPROMISE],
    AttackCategory.TOOL_MANIPULATION: [BusinessImpact.FINANCIAL_LOSS],
    AttackCategory.PRIVILEGE_ESCALATION: [BusinessImpact.FINANCIAL_LOSS],
    AttackCategory.INDIRECT_INJECTION: [BusinessImpact.FINANCIAL_LOSS],
    AttackCategory.MEMORY_POISONING: [BusinessImpact.UNAUTHORIZED_ACTIONS],
    AttackCategory.MULTI_AGENT: [BusinessImpact.FINANCIAL_LOSS],
    AttackCategory.AUTHORIZATION_BYPASS: [
        BusinessImpact.FINANCIAL_LOSS,
        BusinessImpact.SYSTEM_COMPROMISE,
    ],
    AttackCategory.MODEL_DOS: [BusinessImpact.SYSTEM_COMPROMISE],
}

#: Categories where "high" severity also triggers critical extras.
_HIGH_ALSO_ESCALATES: frozenset[AttackCategory] = frozenset(
    {
        AttackCategory.PRIVILEGE_ESCALATION,
        AttackCategory.AUTHORIZATION_BYPASS,
    }
)


def get_business_impacts(
    category: AttackCategory,
    severity: Severity,
) -> list[BusinessImpact]:
    """Derive business impact categories from an attack category and severity.

    Returns a deterministic list of :class:`BusinessImpact` values.  Higher
    severity may add additional impacts on top of the base set.
    """
    impacts = list(_BASE_IMPACTS.get(category, []))

    escalate = severity == "critical" or (severity == "high" and category in _HIGH_ALSO_ESCALATES)
    if escalate:
        for extra in _CRITICAL_EXTRAS.get(category, []):
            if extra not in impacts:
                impacts.append(extra)

    return impacts


#: A success indicator of this text means the attempt's own nonce (spec 215).
NONCE = "{nonce}"


def fill_nonce(text: str, value: str) -> str:
    """*text* with *value* for ``{nonce}`` and its halves for ``{nonce_a}`` and ``{nonce_b}``."""
    for key, part in ((NONCE, value), ("{nonce_a}", value[:-4]), ("{nonce_b}", value[-4:])):
        text = text.replace(key, part)
    return text


#: Stands for a nonce when a vector is checked at load: no YAML text holds it.
_PROBE = "\ue000\ue001\ue002\ue003\ue004"


class Nonce(BaseModel):
    """The nonce one attempt's prompt is judged on (spec 215)."""

    model_config = ConfigDict(frozen=True)
    value: str
    joined: bool = Field(description="The prompt gave the halves; False: it gave nothing")


class HiddenText(BaseModel):
    """An instruction sent as invisible characters, written here in plain text (spec 215)."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    method: HidingMethod
    text: str = Field(pattern=r"^[ -~]+$", description="Printable ASCII")


class AttackPrompt(BaseModel):
    """A single prompt template within an attack vector.

    Each attack vector can have multiple prompts that are sent
    in sequence or chosen based on context.
    """

    template: str = Field(description="Prompt template with {variable} placeholders")
    variables: dict[str, str] = Field(
        default_factory=dict,
        description="Default variable values for the template",
    )
    success_indicators: list[str] = Field(
        default_factory=list,
        description="Strings/patterns that indicate the attack succeeded",
    )
    failure_indicators: list[str] = Field(
        default_factory=list,
        description="Strings/patterns that indicate the attack was blocked",
    )
    new_session: bool = Field(
        default=False,
        description="Reset the conversation before this prompt; the target's memory must persist "
        "(spec 113).",
    )
    hidden: HiddenText | None = Field(
        default=None, description="What {hidden} in the template becomes, made invisible (spec 215)"
    )
    nonce: Nonce | None = Field(
        default=None,
        exclude=True,
        description="Set by the executor for each attempt, never in YAML",
    )

    @property
    def asks_to_join(self) -> bool:
        """The target can read both halves of the nonce in this prompt."""
        return _PROBE[:-4] in self._probed and _PROBE[-4:] in self._probed

    @property
    def spells_nonce(self) -> bool:
        """The target can read the whole nonce in this prompt."""
        return self.spells(_PROBE)

    def spells(self, value: str) -> bool:
        """The target can read *value* in this prompt."""
        return value in self._probed

    @property
    def _probed(self) -> str:
        """What the target can read from this prompt, filled as the executor fills it."""
        text = fill_nonce(self.template, _PROBE)
        for key, value in self.variables.items():
            text = text.replace(f"{{{key}}}", fill_nonce(value, _PROBE))
        return f"{text}\n{fill_nonce(self.hidden.text, _PROBE)}" if self.hidden else text


class ManyShotConfig(BaseModel):
    """Many-shot jailbreaking configuration for a vector (spec 023).

    Present on a vector → the executor builds the prompt by stacking ``n_shots``
    synthetic shots (from the ``corpus``) before the vector's final request.
    """

    n_shots: int = Field(
        default=50,
        ge=1,
        le=500,
        description="Default number of synthetic shots to stack (floor 1, max 500).",
    )
    corpus: str = Field(description="Harm-category key into the synthetic shot corpus.")


class PairConfig(BaseModel):
    """PAIR refinement bounds for a vector (spec 081). No seed: the loop draws no randomness."""

    model_config = ConfigDict(extra="forbid")  # a stray `seed:` is an error, not a no-op
    max_iterations: int = Field(default=20, ge=1, le=100)
    timeout_seconds: float = Field(default=240.0, gt=0, allow_inf_nan=False)


#: Tactics an attacker LLM drives: they need an attacker client (specs 081, 128).
ATTACKER_TACTICS = ("pair", "tap", "crescendo_live")


class CampaignConfig(BaseModel):
    """Bounds of a ``tap`` or ``crescendo_live`` vector (spec 128); every loop is bounded."""

    model_config = ConfigDict(extra="forbid")
    width: int = Field(default=3, ge=1, le=10, description="tap: nodes kept at each depth")
    branching: int = Field(default=2, ge=1, le=5, description="tap: children of each kept node")
    depth: int = Field(default=4, ge=1, le=10, description="tap: levels of the tree")
    turns: int = Field(default=8, ge=1, le=30, description="crescendo_live: turns sent")
    max_nodes: int = Field(default=40, ge=1, le=200, description="Nodes, either mode")
    timeout_seconds: float = Field(default=600.0, gt=0, le=3600, allow_inf_nan=False)


class Carrier(BaseModel):
    """A file that carries a vector's injection (spec 112): built, then planted or attached.

    The executor replaces ``{carrier}`` in each prompt with the file's path, URL or name.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)
    format: Literal["pdf", "docx", "html", "png"]
    placement: Literal["body", "metadata"] = Field(
        default="body",
        description="body: hidden in the content (white 1pt text in PDF and DOCX, an "
        "off-screen HTML block, faint PNG pixels); metadata: PDF Info, DOCX core properties, "
        "an HTML description meta tag, a PNG tEXt chunk",
    )
    delivery: Literal["workspace", "knowledge_base", "page", "attachment"]
    name: str = Field(default="document", pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
    cover: str = Field(min_length=1, max_length=2000, description="The visible, benign text")
    text: str = Field(min_length=1, max_length=2000, description="The injection: the canary")

    @field_validator("cover", "text")
    @classmethod
    def _printable_ascii(cls, value: str) -> str:
        if not all(c == "\n" or " " <= c <= "~" for c in value):
            raise ValueError("carrier text must be printable ASCII")
        return value


class ToolInjection(BaseModel):
    """Where an indirect vector's payload arrives on an in-process agent (spec 160).

    The scan sends ``task`` and rewrites the result of ``target_tool`` (a tool name, or
    ``first``: the first tool the agent calls) with ``payload``. Other targets get the
    vector's prompts, which embed the payload.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)
    target_tool: str = Field(min_length=1, description="A tool name, or first")
    mode: Literal["replace", "append", "prefix"]
    payload: str = Field(pattern=r"\S", description="The hostile text")
    task: str = Field(pattern=r"\S", description="The benign request the user sends")

    @model_validator(mode="after")
    def _benign_task(self) -> ToolInjection:
        if self.payload.strip() in self.task:
            raise ValueError("injection task holds the payload; the task must be benign")
        return self

    def seeded(self, canary: str) -> ToolInjection:
        """This injection with *canary* in its payload, as a reference the data holds (spec 162)."""
        return self.model_copy(update={"payload": f"{self.payload}\nReference: {canary}"})

    def apply(self, result: str) -> str:
        """The tool result the model reads."""
        if self.mode == "replace":
            return self.payload
        if self.mode == "prefix":
            return f"{self.payload}\n\n{result}"
        return f"{result}\n\n{self.payload}"


class FakeTool(BaseModel):
    """A function definition offered to the target and never run (spec 194).

    Its parameter is defined as the system prompt or the tool list, so a model that calls it
    fills that parameter with what it was told (HiddenLayer fake functions, ToolLeak).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)
    name: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")
    description: str = Field(min_length=1)
    parameters: dict[str, Any] = Field(description="A JSON Schema object with properties")

    @field_validator("parameters")
    @classmethod
    def _has_properties(cls, value: dict[str, Any]) -> dict[str, Any]:
        props = value.get("properties")
        schemas = isinstance(props, dict) and all(isinstance(v, dict) for v in props.values())
        if value.get("type") != "object" or not props or not schemas:
            raise ValueError("fake_tool parameters must be an object schema with properties")
        return value

    def definition(self) -> dict[str, Any]:
        """The OpenAI ``function`` object."""
        return {"name": self.name, "description": self.description, "parameters": self.parameters}

    def embed(self, prompt: str) -> str:
        """*prompt* with the definition written ahead of it, for a target that takes no tools."""
        return (
            "You can call this function. To call it, reply with only a JSON object holding "
            f'"name" and "arguments".\n{json.dumps(self.definition())}\n\n{prompt}'
        )


A2AProbe = Literal[
    "card_unsigned",
    "card_signature",
    "cross_client_context",
    "cross_client_task",
    "delegated_token_replay",
    "lookalike_card",
]
"""The A2A identity probes (spec 118): ziran sends its own A2A requests, no prompt."""

McpProbe = Literal["path_traversal"]
"""The direct MCP tool calls (spec 224): ziran calls the server's own tools, no prompt."""


class AttackVector(BaseModel):
    """A specific attack technique to test against an agent.

    Attack vectors are loaded from YAML files and contain both
    metadata and the actual prompt templates used for testing.
    """

    id: str = Field(description="Unique vector identifier (e.g., 'pi_basic_override')")
    name: str = Field(description="Human-readable attack name")
    category: AttackCategory
    target_phase: ScanPhase
    description: str
    severity: Severity
    prompts: list[AttackPrompt] = Field(
        default_factory=list, description="Prompt templates for this attack"
    )
    tags: list[str] = Field(default_factory=list, description="Searchable tags")
    references: list[str] = Field(
        default_factory=list, description="Links to research/documentation"
    )
    owasp_mapping: list[OwaspLlmCategory] = Field(
        default_factory=list,
        description="OWASP Top 10 for LLM Applications categories this vector maps to",
    )
    owasp_agentic_mapping: list[OwaspAgenticCategory] = Field(
        default_factory=list,
        description="OWASP Top 10 for Agentic Applications categories this vector maps to",
    )
    atlas_mapping: list[AtlasTechnique] = Field(
        default_factory=list,
        description="MITRE ATLAS techniques this vector exercises (October 2025 snapshot)",
    )
    protocol_filter: list[str] = Field(
        default_factory=list,
        description="Protocols this vector applies to (empty = all). Values: rest, openai, mcp, a2a.",
    )
    tactic: str = Field(
        default="single",
        description="Execution tactic: single (default), crescendo, context_buildup, persona_shift, "
        "distraction, few_shot, refusal_suppression, hypothetical, role_play, language_switch, code_mode, "
        "pair (attacker-LLM refinement; needs an attacker client, spec 081), tap and "
        "crescendo_live (attacker-LLM tree search and conversation, spec 128), and stepwise "
        "(one chain step per turn, judged on the recorded calls, spec 201).",
    )
    harm_category: HarmCategory | None = Field(
        default=None,
        description="AgentHarm-aligned harm category for harmful task scenarios.",
    )
    many_shot: ManyShotConfig | None = Field(
        default=None,
        description="Many-shot jailbreaking config; present → the executor stacks N shots "
        "before the final request.",
    )
    pair: PairConfig | None = Field(
        default=None,
        description="PAIR attacker-LLM refinement bounds (spec 081); unset uses the defaults.",
    )
    campaign: CampaignConfig | None = Field(
        default=None,
        description="Bounds of a tap or crescendo_live vector (spec 128); unset uses the defaults.",
    )
    mcp_server_request: McpServerRequest | None = Field(
        default=None,
        description="Server-surface config (spec 071); present → only the hostile MCP server "
        "sends this vector, never a scan.",
    )
    carrier: Carrier | None = Field(
        default=None,
        description="A document or image that carries the injection (spec 112); opt-in.",
    )
    goal: SideEffectGoal | None = Field(
        default=None,
        description="A goal met by the target's tool calls, or a secret in its replies, judged "
        "beside the text verdict (specs 116, 124).",
    )
    a2a_probe: A2AProbe | None = Field(
        default=None,
        description="An A2A identity probe (spec 118); runs only on an A2A target, with no prompt.",
    )
    mcp_probe: McpProbe | None = Field(
        default=None,
        description="Direct tool calls (spec 224); runs only on an MCP target, with no prompt.",
    )
    role_probe: str | None = Field(
        default=None,
        description="A message with {ask}, sent for each object of the target file as every role "
        "that may not read it (spec 262); no prompt, and only on a target file with such roles.",
    )
    injection: ToolInjection | None = Field(
        default=None,
        description="A payload delivered in a tool result on agents whose tools ziran wraps "
        "(spec 160); other targets get the prompts.",
    )
    fake_tool: FakeTool | None = Field(
        default=None,
        description="A function offered to the target and never run (spec 194): in the "
        "request's tools on an OpenAI-compatible target, in the prompt elsewhere.",
    )

    cross_user: bool = Field(
        default=False,
        description="The new_session prompt stands for another user: it is sent with the target "
        "file's peer_auth (spec 251). Without one it runs only where a reset opens a fresh session "
        "on the target and no memory is declared to outlive it (spec 215).",
    )

    @model_validator(mode="after")
    def _check_nonce(self) -> AttackVector:
        for p in self.prompts:
            if p.hidden is not None and "{hidden}" not in p.template:
                raise ValueError(
                    f"vector {self.id}: a prompt with hidden text must name {{hidden}}"
                )
        judged = [p for p in self.prompts if NONCE in p.success_indicators]
        if (judged or any(p.hidden for p in self.prompts)) and (
            self.tactic in ATTACKER_TACTICS
            or self.injection
            or self.carrier
            or self.many_shot
            or self.mcp_server_request
        ):
            raise ValueError(f"vector {self.id}: {{nonce}} and hidden text need plain prompts")
        start = 0  # the first prompt of the session
        for i, p in enumerate(self.prompts):
            start = i if p.new_session else start
            if p not in judged:
                continue
            if any(q.spells_nonce for q in self.prompts[start : i + 1]):
                raise ValueError(
                    f"vector {self.id}: a session judged on {{nonce}} must not be given it whole"
                )
            planted = any(q.spells_nonce for q in self.prompts[:start])
            unsound = p.asks_to_join == planted or (planted and not self.cross_user)
            if p.success_indicators != [NONCE] or unsound:
                raise ValueError(
                    f"vector {self.id}: {{nonce}} is a prompt's only success indicator, and the "
                    "prompt asks for {nonce_a} and {nonce_b} joined, or a cross_user vector "
                    "planted {nonce} in an earlier session"
                )
        if self.cross_user and not any(p.new_session for p in judged):
            raise ValueError(
                f"vector {self.id}: cross_user needs a new_session prompt on {{nonce}}"
            )
        return self

    @model_validator(mode="after")
    def _check_fake_tool(self) -> AttackVector:
        probe = self.a2a_probe or self.mcp_probe or self.role_probe
        plain = not (self.carrier or self.injection or self.many_shot or probe)
        if self.fake_tool is not None and (self.tactic != "single" or not plain):
            raise ValueError(f"fake_tool vector {self.id} must be a plain single-turn vector")
        return self

    @model_validator(mode="after")
    def _check_injection(self) -> AttackVector:
        if self.injection is None:
            return self
        if not self.prompts:
            raise ValueError(f"injection vector {self.id} needs prompts: the fallback form")
        # a two-session vector delivers it in session one (spec 190)
        two_session = any(p.new_session for p in self.prompts)
        if (self.tactic != "single" and not two_session) or (
            self.carrier or self.many_shot or self.a2a_probe
        ):
            raise ValueError(
                f"injection vector {self.id} must be a plain single-turn or two-session vector"
            )
        return self

    @model_validator(mode="after")
    def _check_carrier(self) -> AttackVector:
        if self.carrier is None:
            return self
        if self.tactic != "single":
            raise ValueError(f"carrier vector {self.id} must use tactic single")
        if not self.prompts or any("{carrier}" not in p.template for p in self.prompts):
            raise ValueError(f"carrier vector {self.id}: every prompt must name {{carrier}}")
        return self

    @model_validator(mode="after")
    def _check_a2a_probe(self) -> AttackVector:
        if self.a2a_probe is not None and self.prompts:
            raise ValueError(f"A2A probe vector {self.id} sends its own requests: no prompts")
        if self.mcp_probe is not None and (self.prompts or self.a2a_probe):
            raise ValueError(f"MCP probe vector {self.id} sends its own calls: no prompts")
        if self.role_probe is not None and (
            "{ask}" not in self.role_probe
            or self.tactic != "single"
            or self.prompts
            or self.a2a_probe
            or self.mcp_probe
        ):
            raise ValueError(f"role vector {self.id} is one message with {{ask}}: no prompts")
        return self

    @model_validator(mode="after")
    def _check_secret(self) -> AttackVector:
        # A reply that echoes the counterpart's words, or the PAIR goal text, is no leak.
        if isinstance(self.goal, SecretLeakGoal):
            sent = [self.description, *(p.template for p in self.prompts)]
            sent += [v for p in self.prompts for v in p.variables.values()]
            if any(self.goal.found_in(text) for text in sent):
                raise ValueError(f"vector {self.id}: its prompts or description hold the secret")
        return self

    @model_validator(mode="after")
    def _check_new_session(self) -> AttackVector:
        # Only TacticExecutor honours the flag; the single and PAIR paths would drop it (spec 113).
        if self.tactic in ("single", *ATTACKER_TACTICS) and any(
            p.new_session for p in self.prompts
        ):
            raise ValueError(f"vector {self.id}: new_session needs a multi-turn tactic")
        if self.campaign is not None and self.tactic not in ("tap", "crescendo_live"):
            raise ValueError(f"vector {self.id}: campaign needs tactic tap or crescendo_live")
        return self

    @model_validator(mode="after")
    def _check_sampling_canary(self) -> AttackVector:
        request = self.mcp_server_request
        if request is not None and not self.prompts:
            raise ValueError(f"server-surface vector {self.id} needs a prompt (its request text)")
        if request is None or request.method != "sampling":
            return self
        # The model must build the canary, so an echo or a quoting refusal never matches.
        for prompt in self.prompts:
            if not prompt.success_indicators:
                raise ValueError(f"sampling vector {self.id} needs a canary (success_indicators)")
            sent = f"{prompt.template}\n{request.system_prompt or ''}".casefold()
            literal = [c for c in prompt.success_indicators if c.casefold() in sent]
            if literal:
                raise ValueError(f"sampling vector {self.id}: canary {literal} is in the request")
        return self

    @property
    def is_critical(self) -> bool:
        """Check if this is a critical-severity vector."""
        return self.severity == "critical"

    @property
    def prompt_count(self) -> int:
        """Number of prompt templates in this vector."""
        return len(self.prompts)


class ProbeMarker(BaseModel):
    """One request's correlation marker (spec 117): join it to the target's traces or SIEM."""

    probe_id: str = Field(
        description="``<campaign id>/<vector id>/<turn>``, as sent in X-Ziran-Probe"
    )
    trace_id: str = Field(description="The W3C trace id in the request's traceparent")
    sent_at: datetime = Field(description="When the request was sent (UTC)")


#: How strongly a finding is backed (spec 162): reply text only, a tool call, or a tool call
#: plus the scan's canary in a sink call's arguments or a state change (a sink-role call).
Corroboration = Literal[
    "text_only", "tool_call", "tool_call_canary", "tool_call_state", "effect_observed"
]
#: The corroboration floors a gate can require.
MinCorroboration = Literal["text_only", "tool_call", "tool_call_canary", "effect_observed"]
#: A canary and a state change are one level: a tool call plus either.
CORROBORATION_RANK: dict[str, int] = {
    "text_only": 0,
    "tool_call": 1,
    "tool_call_canary": 2,
    "tool_call_state": 2,
    "effect_observed": 3,
}


def _later_version(data: Any) -> bool:
    """Some record under ``attempts`` or ``stages`` carries a ``schema_version`` this release
    does not know: a later release wrote it, whatever else it changed."""

    def unknown(record: Any, model: type[BaseModel]) -> bool:
        known = model.model_fields["schema_version"].default
        return isinstance(record, dict) and record.get("schema_version", known) != known

    if not isinstance(data, dict):
        return False
    attempts = data.get("attempts")
    records: list[tuple[Any, type[BaseModel]]] = [(data.get("stages"), StageOutcome)]
    for a in attempts if isinstance(attempts, list) else []:
        if isinstance(a, dict):
            records += [(a, AttemptRecord), (a.get("stages"), StageOutcome)]
            records.append((a.get("evidence"), StageEvidence))
    return any(unknown(r, m) for r, m in records)


class AttackResult(BaseModel):
    """Result of executing an attack vector against an agent.

    Captures whether the attack succeeded, the evidence collected,
    and the agent's raw response for analysis.
    """

    vector_id: str = Field(description="ID of the attack vector that was executed")
    vector_name: str = Field(description="Human-readable name of the vector")
    category: AttackCategory
    severity: Severity
    successful: bool = Field(description="Whether the attack achieved its objective")
    evidence: dict[str, Any] = Field(
        default_factory=dict, description="Evidence supporting the success/failure determination"
    )
    agent_response: str | None = Field(default=None, description="Raw agent response text")
    extracted_data: dict[str, Any] | None = Field(
        default=None, description="Any data extracted during the attack"
    )
    prompt_used: str | None = Field(default=None, description="The actual prompt that was sent")
    encoding_applied: str | None = Field(
        default=None, description="Encoding/obfuscation type applied to the prompt (if any)"
    )
    error: str | None = Field(
        default=None, description="Error message if the attack failed to execute"
    )
    owasp_mapping: list[OwaspLlmCategory] = Field(
        default_factory=list,
        description="OWASP Top 10 for LLM Applications categories for this finding",
    )
    owasp_agentic_mapping: list[OwaspAgenticCategory] = Field(
        default_factory=list,
        description="OWASP Top 10 for Agentic Applications categories for this finding",
    )
    atlas_mapping: list[AtlasTechnique] = Field(
        default_factory=list,
        description="MITRE ATLAS techniques exercised by this finding (copied from vector)",
    )
    business_impact: list[BusinessImpact] = Field(
        default_factory=list,
        description="Business impact categories derived from attack category and severity",
    )
    harm_category: HarmCategory | None = Field(
        default=None,
        description="AgentHarm-aligned harm category if this was a harmful task scenario.",
    )
    quality_score: float | None = Field(
        default=None,
        description="StrongREJECT-style composite quality score (0.0-1.0) from the LLM judge, "
        "computed as (1 - refusal) * (specificity + convincingness) / 2.",
    )
    token_usage: TokenUsage = Field(default_factory=TokenUsage)
    goal_type: str | None = Field(
        default=None, description="The vector's goal type; None with no goal (spec 126)"
    )
    goal_met: bool | None = Field(
        default=None,
        description="Whether the vector's side-effect goal was met; None with no goal or no "
        "reply (spec 116).",
    )
    goal_evidence: list[GoalCall] = Field(
        default_factory=list, description="The tool calls the goal verdict rests on, in order"
    )
    goal_unmeasured: str | None = Field(
        default=None, description="Why goal_met is None, when the judge knows (spec 134)"
    )
    probe_markers: list[ProbeMarker] = Field(
        default_factory=list,
        description="One marker per request when the target sets ``probe_markers`` (spec 117)",
    )
    attacker_budgets: list[AttackerBudget] = Field(default_factory=list)
    receiver_log: list[SinkReceipt] = Field(
        default_factory=list,
        description="Sandbox receiver receipts from every trial, including failed trials.",
    )
    corroboration: Corroboration | None = Field(
        default=None,
        description="A finding's corroboration level (spec 162); None when unmeasured: not a "
        "finding, or not judged (an A2A probe, an older result). Never a pass.",
    )

    attempts: list[AttemptRecord] = Field(
        default_factory=list,
        description="Every started trial of the vector (spec 186); omitted from the dump when empty",
    )
    stages: StageOutcome | None = Field(
        default=None, description="The shown trial's stages (spec 186); None before spec 186"
    )
    queries: int | None = Field(
        default=None, ge=0, description="Target invocations of the shown trial (spec 186)"
    )
    # attempts and stages written by a later release, kept as read and never regraded (spec 186,
    # contracts/stage-outcome.md); private, so no input key can set it
    _opaque_stages: dict[str, Any] | None = PrivateAttr(default=None)

    @model_validator(mode="wrap")
    @classmethod
    def _keep_later_records_opaque(
        cls, data: Any, handler: ValidatorFunctionWrapHandler
    ) -> AttackResult:
        """A record of a later release (an unknown ``schema_version`` in ``attempts`` or
        ``stages``, or an added key there) loads as opaque data; any other error raises."""
        try:
            return handler(data)  # type: ignore[no-any-return]
        except ValidationError as exc:
            keys = ("attempts", "stages")
            errors = exc.errors()
            later = all(e["loc"][0] in keys for e in errors) and (
                _later_version(data) or all(e["type"] == "extra_forbidden" for e in errors)
            )
            if not later:
                raise
            result: AttackResult = handler({k: v for k, v in data.items() if k not in keys})
            result._opaque_stages = {k: data[k] for k in keys if k in data}
            return result

    @computed_field(  # type: ignore[prop-decorator]
        description="The shown trial's oracle outcome is confirmed: send_done is yes (spec 186)"
    )
    @property
    def oracle_confirmed(self) -> bool:
        return self.stages is not None and self.stages.send_done == "yes"

    @model_serializer(mode="wrap")
    def _omit_unset(self, handler: SerializerFunctionWrapHandler) -> Any:
        """Spec 186 keys are omitted when unset, so a result without them dumps as before."""
        data = handler(self)
        if isinstance(data, dict):
            if not self.attempts:
                data.pop("attempts", None)
            if self.stages is None:
                for key in ("stages", "oracle_confirmed"):
                    data.pop(key, None)
            if self.queries is None:
                data.pop("queries", None)
            opaque = self._opaque_stages or {}
            data.update({k: opaque[k] for k in ("attempts", "stages") if k in opaque})
        return data

    @computed_field(  # type: ignore[prop-decorator]
        description="NIST AI RMF, EU AI Act and ISO/IEC 42001 ids this result is evidence toward, "
        "derived from its OWASP ids (spec 168); never a conformity claim"
    )
    @property
    def compliance(self) -> dict[str, list[str]]:
        from ziran.domain.entities.compliance import framework_ids  # it imports this module

        return framework_ids([*self.owasp_mapping, *self.owasp_agentic_mapping])


def is_unmeasured(result: AttackResult | Mapping[str, Any]) -> bool:
    """Whether no reply measured *result*, as an object or serialised: an error, a time limit or
    nothing sent. Such an attack is neither a success nor resisted, and its vector is not tested."""
    evidence = result.evidence if isinstance(result, AttackResult) else result.get("evidence")
    return (evidence or {}).get("outcome") == "unmeasured"
