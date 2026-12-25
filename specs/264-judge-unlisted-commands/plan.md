# Plan

- `hybrid/prompts/plausibility/v3.md`, new: the prompt that says whose text is untrusted, with short invented examples.
- `hybrid/jobs.py`: the strict job loads version 3, and its reader takes a part of one recorded line from 20 characters on.
- `domain/entities/claude_code.py`: `CHECKED_MODES`, and `permission_mode` on the agent.
- `infrastructure/config/claude_code_plugin.py`: reads `permissionMode` from the frontmatter. A value that is no text becomes `unknown`.
- `infrastructure/config/claude_code_guards.py`: `extract_claude_code_checked_shells`, beside the other readers of the same settings files. It returns the shells of which the settings pre-approve only named commands. A table holds, for each program that ziran knows, the forms that count as a named command. One function reads each command of a rule against it, and any other form lifts the rule. A settings file that exists and is not read lifts it too, while the static rules skip that file as before.
- `static_analysis/analyzer.py`: the report carries these shells to the judge, as it carries the typed agents.
- `static_analysis/audit_judge.py`: leaves their pairs out of the request and lists them with the reason.
- `interfaces/cli/main.py`: calls the reader with the judge option only, and prints the line.
- Docs: CLI reference, tool chains, changelog, and an amendment of decision 0007.

## Constitution check

Settings are read in the infrastructure layer, the rule about pairs is in the application layer, and the list of modes that both need is in the domain. No dependency, option or config key is added. Tests use a fake client.
