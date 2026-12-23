# Ziran Development Guidelines

## Stack

Python 3.11+ with uv. CI covers Python 3.11, 3.12, and 3.13. The CLI uses Click, models use Pydantic, HTTP uses httpx, graphs use NetworkX, and YAML uses PyYAML. Tests use pytest, linting and formatting use Ruff, type checking uses mypy, and the documentation site uses MkDocs Material.

## Project Structure

- `ziran/domain/` defines entities and ports.
- `ziran/application/` implements use cases.
- `ziran/infrastructure/` implements adapters.
- `ziran/interfaces/` contains the CLI.
- `tests/unit/` and `tests/integration/` contain the test suites.
- `docs/` contains the documentation site sources.
- `.specify/` contains planning scripts, templates, and the constitution. Feature specs live under `specs/`.

## Code Style

Use type annotations and a 100-character line limit. Keep dependencies pointing toward the domain and use async I/O in application code and adapters.

## Speckit Workflow (MANDATORY)

All non-trivial features, refactors, and bug fixes MUST follow spec-driven development using speckit. Trivial changes (typo fixes, single-line config changes, comment updates) are exempt.

Apart from `/speckit-plan`, the repository does not hold the `/speckit.*` commands below: they are [GitHub Spec Kit](https://github.com/github/spec-kit) 0.3.2's Claude commands (the version in `.specify/init-options.json`), which `AGENTS=claude SCRIPTS=sh bash .github/workflows/scripts/create-release-packages.sh v0.3.2`, run in a checkout of that tag, writes to `.genreleases/sdd-claude-package-sh/.claude/commands/` for you to copy into your local `.claude/commands/`.

### Required workflow order

1. `/speckit.specify` — Create feature spec (what and why)
2. `/speckit.clarify` — Resolve ambiguities (if needed)
3. `/speckit-plan` — Design implementation (how) with the repository's Claude skill
4. `/speckit.tasks` — Generate ordered work breakdown
5. `/speckit.implement` — Execute tasks phase by phase

Keep feature-specific decisions in the plan. Maintain `CLAUDE.md` and `AGENTS.md` as standing repository guidance.

### Additional commands

- `/speckit.analyze` — Cross-artifact consistency analysis (spec ↔ plan ↔ tasks)
- `/speckit.checklist` — Generate quality checklists for requirements
- `/speckit.constitution` — View or amend the project constitution
- `/speckit.taskstoissues` — Convert tasks to GitHub issues

### Constitution

Read `.specify/memory/constitution.md` before starting any work. It defines architecture, type safety, test coverage, and quality gate requirements.

### Spec directory structure

- Active specs: `specs/NNN-feature-name/` (containing spec.md, plan.md, tasks.md)
- Archived specs: `specs/archive/NNN-feature-name/`
- Statuses: Draft → Active → Accepted → Superseded → Deprecated
- Specs are never deleted; archive when superseded or deprecated

### Quality gates (must pass before any PR)

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy ziran
uv run pytest -m "not integration" -q
uvx --with mkdocs-material mkdocs build
```

Maintain at least 85% test coverage on `main` as specified in the constitution.

### Branching (gitflow)

- This repo follows **gitflow**: `develop` is the integration branch, `main` is release-only.
- Branch feature/fix work off `develop`, and **open pull requests against `develop`** (NOT `main`). `main` only receives merges via release branches.
- CI workflows trigger on both `main` and `develop`.

### Commit rules

- **NEVER** add `Co-Authored-By` trailers to commits. Use only the default git author config.
- Conventional Commits format: `type: description` (e.g., `feat(ui): add findings page`)

### CI pipeline (MANDATORY)

- After every `git push`, ALWAYS check the CI pipeline status and wait for results.
- If any check fails, investigate and fix before proceeding to next work.
- Do NOT leave a PR with failing CI — fix it immediately.

## Testing in an archive copy

In a `git archive` copy (no `.git`):

- Set `SETUPTOOLS_SCM_PRETEND_VERSION=0.0.0` before `uv sync` or `uv build`.
- Pin `PYTHONPATH` to the copy and check `ziran.__file__` points inside it.
- Run ruff on named folders (`ziran tests benchmarks scripts`), not `.`.
- Run Git-dependent tests in a checkout with the refs configured by CI.
