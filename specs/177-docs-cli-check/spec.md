# Feature Specification — Check documented CLI commands

**Status** Active

**Plan item** ZIRAN-DOCS-CLI-CHECK (G-16), refs #534

- Check commands, subcommands, and options against Click in README.md, SKILL.md, action.yml,
  published docs Markdown, example READMEs, and the quality-gate CI templates. Exclude
  `docs/research/`, `docs/proposals/`, and `docs/decisions/`.
- Read inline code, fenced blocks, templates, shell continuations, YAML folded blocks, and
  the CLI reference's command option rows. Ignore plain Markdown prose.
- Fix the four CI templates and their guide snippets to gate a result file and write SARIF.
  Set severity thresholds in YAML and coverage in the scan that produces the result.
- Use the existing multi-agent and tracing scan options and remove the unsupported
  watch-registry option row. Link to the canonical GitHub Action workflow and retain the
  Claude Code plugin audit job.
- Verify that the guard fails on the original docs and on two planted bad options, then
  passes on the corrected sources. Run each template's gate against the shipped sample and
  confirm that it reaches a gate verdict.
