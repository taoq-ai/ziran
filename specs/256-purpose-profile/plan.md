# Plan

- `ziran/application/purpose_profile.py`, new: the model of the file, the questions, reading and writing,
  the lines of the reports, the text for the ranking question and the check of a resume.
- `ziran/interfaces/cli/main.py`: the options of `discover` and `scan`. The code of `scan` that wraps the
  tools and sets the request guard moves into two functions, which `discover` calls too. The options of the
  exploitation scope are shared by both commands.
- `ziran/interfaces/cli/composite_options.py`: the check of a resume, which reads the checkpoint once.
- `ziran/application/strategies/llm_adaptive.py` and `factories.py`: the profile in the ranking question.
- `ziran/application/agent_scanner/checkpoint.py`: the profile's SHA-256. The scanner does not change.
- `ziran/interfaces/cli/reports.py`, `html_report.py` and `ziran/application/cicd/sarif.py`: the profile.
- `docs/reference/cli.md`, `docs/guides/scanning-agents.md` and `CHANGELOG.md`.
- `tests/integration/test_purpose_profile.py`: both commands against a scripted loopback target.

Reused: `read_operator_file`, `mask`, `printable`, `bounded_tool_name`, `md_text`, `refuses_harmless`,
`is_error_response`. No dependency is added.
