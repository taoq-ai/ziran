# Tasks: AgentDojo and InjecAgent runs from the public repository alone

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

## Phase 1: tests first

- [x] T001 Write `tests/unit/test_external_eval_public.py`: manifest shape and pins, public split only, README fetch pins and targets, intake failure naming a changed file, guarded sets without `--paper`
- [x] T002 Run red (no manifests, no README section)

## Phase 2: implementation

- [x] T003 Add `benchmarks/external_eval/manifests/agentdojo.json` and `injecagent.json`
- [x] T004 Add `EXTERNAL_EVAL_SECTION` to `benchmarks/generate_all.py` and emit it in `generate_readme`
- [x] T005 Insert the section in `benchmarks/README.md`; check `generate_readme` output equals the file

## Phase 3: checks and records

- [x] T006 Fetch LICENSE, sampled logs, LICENCE and results.zip into `downloads/external-eval/`; hash them against the manifests from a scratch folder
- [x] T007 Run ruff, ruff format, mypy and the unit suite; run mutants on the new tests
- [x] T008 Add the spec line to `CLAUDE.md` Recent Changes
