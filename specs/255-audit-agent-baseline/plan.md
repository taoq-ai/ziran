# Plan

- `static_analysis/claude_code_baseline.py`: the model of a Python agent, the optional key `python`, two kinds of narrowing. `read_baseline` also survives deep nesting.
- `static_analysis/python_agent_baseline.py`: record the agents of a report, and compare a report with what was recorded.
- `static_analysis/analyzer.py`, `python_agent_audit.py`, `python_agents.py`: a report has the agents themselves where it had two counts, and a row knows its agent.
- `interfaces/cli/main.py`: both options take Python agents, the outputs show accepted rows, and the baseline is read as a regular file up to a limit.
- Docs: static analysis guide, CI guide, CLI reference, `action.yml`, changelog.
- `tests/unit/test_python_agent_baseline.py`: each rule through `ziran audit` on real files. Its helper checks that text, JSON and SARIF agree.

No option, dependency or second file is added.
