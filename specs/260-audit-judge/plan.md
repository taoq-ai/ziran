# Plan

- `hybrid/prompts/plausibility/v2.md`, new: the strict wording, with a quoted line for each yes.
- `hybrid/jobs.py`: `judge_quoted_pairs` beside `judge_pairs`. Both run one shared function that takes the prompt version and the reader of the reply.
- `static_analysis/audit_judge.py`, new: asks three times, sets the state of each answer and pair, and moves a confirmed pair from the possible findings to the findings.
- `static_analysis/claude_code_audit.py`: the report keeps each agent with its typed chains, so the judge reads what the audit found and nothing is computed twice.
- `domain/tool_aliases.py`: `open_shell`, the test that the egress rule has inline. That file is at its size limit, so it keeps its own copy.
- `infrastructure/llm/litellm_client.py`: the labels of the hybrid jobs stay out of the provider call.
- `interfaces/cli/main.py`: the option, the note before anything is sent, the counts, the JSON block and the exit code.
- Docs: CLI reference, static analysis guide, tool chains, detection pipeline, changelog, decision 0007.

## Constitution check

The use case is in the application layer and takes a client. The CLI makes the client with `create_llm_client`. The hybrid package already reads the client's port module in `infrastructure/llm/base.py`, and the new module does the same. No dependency is added. The report rows are Pydantic models. Tests use a fake client.
