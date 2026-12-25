"""Static facts about controls on tools and their ports."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

GuardKind = Literal[
    "deny",
    "ask",
    "human_approval",
    "output_review",
    "network_allowlist",
    "sandbox_excluded",
    "hook",
    "guardrail",
    "fixed_argument",
]
GuardSource = Literal[
    "claude_code_settings",
    "langgraph",
    "openai_agents",
    "crewai",
    "operator",
    "adapter",
]


class GuardScope(BaseModel):
    """Declared patterns. An empty scope applies to the whole tool."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    hosts: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    commands: tuple[str, ...] = ()
    except_hosts: tuple[str, ...] = ()
    except_commands: tuple[str, ...] = ()
    path_style: Literal["gitignore"] | None = None
    # Uninterpreted parameter selector. It can supply evidence but cannot prove a deny.
    selector: str | None = None


class GuardRule(BaseModel):
    """Rule fields shared with operator configuration."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: GuardKind
    tool: str = Field(min_length=1)
    port: str | None = None
    scope: GuardScope = Field(default_factory=GuardScope)
    rule: str | None = None
    # the owner this rule applies to; None: every owner of the tool (spec 181).
    # Not "": the flow view gives that owner to the tools no agent lists.
    agent: str | None = Field(default=None, min_length=1, exclude_if=lambda x: x is None)


class Guard(GuardRule):
    """A rule and its provenance, without call values or executable hook bodies."""

    source: GuardSource
    # Some inventories encode a literal argument inside the tool ID.
    tool_id_arg: tuple[Literal["path", "command", "host"], str] | None = None
    file: str | None = None
    line: int | None = Field(default=None, ge=1)

    def applies_to(self, owner: str | None) -> bool:
        """Only tool names are patterns. Agent ids are literal."""
        return self.agent is None or self.agent == owner
