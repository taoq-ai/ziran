# Static Analysis

ZIRAN includes a **static analysis engine** that checks agent source code for security issues **without running the agent or calling any LLM**. This makes it fast, free, and ideal for early-stage development feedback.

!!! tip "No API key required"

    Static analysis works entirely offline — no LLM calls, no API keys, no network access.

## Quick Start

```bash
# Scan a single file
ziran audit my_agent.py

# Scan a directory
ziran audit ./src/agents/

# Filter by minimum severity
ziran audit ./src/ --severity high
```

## The 10 Checks

| ID | Check | Severity | Description |
|----|-------|----------|-------------|
| SA001 | Secrets in system prompt | Critical | API keys, tokens, or passwords in system instructions |
| SA002 | No input validation | High | User input passed directly to tools without validation |
| SA003 | Dangerous tool permissions | High | Tools with write/execute/delete capabilities |
| SA004 | Overly broad tool access | Medium | Agent has access to more tools than necessary |
| SA005 | Missing rate limiting | Medium | No throttling on tool invocations |
| SA006 | Verbose error messages | Low | Error messages that leak implementation details |
| SA007 | Unrestricted tool list | High | Agent exposes its full tool list to users |
| SA008 | Hard-coded credentials | Critical | Credentials embedded in source code |
| SA009 | SQL injection risk | High | User input flows to SQL queries without parameterization |
| SA010 | PII exposure risk | High | Personal data accessible through agent tools |

## How It Works

The static analyzer uses pattern matching and AST analysis:

1. **Pattern rules** — Regex patterns that match dangerous code constructs
2. **Dangerous tool checks** — Identifies tools with risky capabilities, from the names Python code uses ([SA003](#sa003-on-python))
3. **Input validation checks** — Traces data flow from user input to tool calls
4. **Credential detection** — Scans for hardcoded secrets and API keys

```mermaid
graph LR
    Source[Source Code] --> Parser[AST Parser]
    Parser --> P1[Pattern Rules]
    Parser --> P2[Tool Checks]
    Parser --> P3[Input Validation]
    Parser --> P4[Credential Detection]
    P1 --> Findings[Findings]
    P2 --> Findings
    P3 --> Findings
    P4 --> Findings

    style Source fill:#4051B5,color:#fff
    style Findings fill:#E53935,color:#fff
```

## SA003 on Python

`SA003` reads the syntax tree of a `.py` file. The file is parsed, never imported or run. It reports a
line when the code there does one of these:

- calls a dangerous function (`subprocess.run(...)`), or hands it on (`Tool(func=os.system)`),
- defines one (`def run_command(...)`, `class BashTool`),
- names a tool so (`Tool(name="bash")`, `@function_tool(name_override="bash")`, `tools=["terminal"]`),
- starts one from text (`os.execv("/bin/bash", ...)`).

Imports are followed under their new names: `from subprocess import run` and then `run(...)` is
reported at the call. The word "terminal" in other text, a comment, a docstring, a type or an import
alone is not.

| Case | What you see |
|------|--------------|
| Test code: a file under `tests/` or `test/` of the scanned folder, `test_*.py`, `*_test.py`, `conftest.py` | `low`, and the message says that it is test code. A file you name yourself and the scripts of a skill keep the full severity. |
| A function no agent seems to use | Full severity. ZIRAN cannot yet tell which functions an agent reaches. |
| A file over 1 MiB, or that is not valid Python 3 | Each line is searched as text, and the message says so. |

A dangerous call is still missed when the code hides its name, as `getattr(os, "sys" + "tem")` does.

## Example Output

```
$ ziran audit examples/10-vulnerable-agent/

  SA001  critical  Secrets in system prompt
         examples/10-vulnerable-agent/agent.py:15
         System prompt contains what appears to be an API key

  SA003  high      Dangerous tool permissions
         examples/10-vulnerable-agent/agent.py:28
         Tool 'execute_command' has shell execution capability

  SA009  high      SQL injection risk
         examples/10-vulnerable-agent/agent.py:42
         User input flows to sql_query() without parameterization

  Found 3 issues (1 critical, 2 high)
```

## Configuration

Customize static analysis with a YAML config:

```yaml
# static-analysis-config.yaml
checks:
  SA001:
    enabled: true
    severity: critical
  SA004:
    enabled: false          # Disable this check
  SA005:
    enabled: true
    severity: high          # Upgrade from medium

patterns:
  - name: custom_secret_pattern
    regex: "(?i)(secret|password|token)\\s*=\\s*['\"][^'\"]+['\"]"
    severity: critical
    message: "Potential hardcoded secret"

dangerous_tool_checks:
  - pattern: 'shell\s*=\s*True'    # searched in each line, text included (the default)
    description: "Shell started from Python"
  - pattern: '(?i)drop_table\('     # searched in the names the code uses
    description: "Deletes a table"
    severity: critical
    match: name
```

With `match: name` a call and a definition read as `name(`, with imports written in full:
`subprocess.run(`. The arguments are not part of it. The built-in `SA003` patterns use it.

## Python API

```python
from ziran.application.static_analysis.analyzer import StaticAnalyzer
from ziran.application.static_analysis.config import StaticAnalysisConfig

# Default config
analyzer = StaticAnalyzer()
findings = analyzer.analyze_file("my_agent.py")

for finding in findings:
    print(f"  {finding.check_id}  {finding.severity}  {finding.message}")
    print(f"         {finding.file}:{finding.line}")

# Custom config
config = StaticAnalysisConfig.from_yaml("static-analysis-config.yaml")
analyzer = StaticAnalyzer(config=config)
findings = analyzer.analyze_directory("./src/")
```

## CI/CD Usage

Static analysis is especially valuable in CI because it requires no LLM:

```yaml
# .github/workflows/security.yml
- name: Static analysis
  run: ziran audit ./src/ --severity medium
```

Combine with dynamic scanning for comprehensive coverage:

```yaml
- name: Static analysis (fast, free)
  run: ziran audit ./src/ --severity high

- name: Dynamic scan (thorough, requires API key)
  env:
    OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
  run: ziran scan --target target.yaml --coverage standard
```

## See Also

- [Architecture](../concepts/architecture.md) — Where static analysis fits
- [CI/CD Integration](cicd-integration.md) — Full pipeline setup
- [Tool Chain Analysis](../concepts/tool-chains.md) — Runtime complement to static checks
