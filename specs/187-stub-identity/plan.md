# Implementation Plan — Stub identifies wrapped tools by object

[Specification](spec.md) · [Tasks](tasks.md)

`LangChainIntercept` gets a `marker` (`ziran-intercept:<uuid4 hex>`) per instance. `wrap` appends
it to `tool.tags` once the seam is replaced. `_StubGuard.on_tool_start` returns only when the
marker is in its `tags` keyword and the tool's name is in `wrapped`, and refuses otherwise. The
name check stays because a pydantic copy keeps the tag: a renamed copy with its own `func` would
otherwise run. LangChain builds the tool run's callback manager
with the tool's tags as local tags (`BaseTool.run` calls `CallbackManager.configure` with
`self.tags` as `local_tags`), so the tag reaches only that tool's own `on_tool_start`.

The budget table uses the same `_md_code(c).replace("|", "\\|")` cell form as the other tables
in `reports.py`. The package-version test moves to `tests/integration/` with the `integration`
marker and a `shutil.which("uv")` skip; the integration CI job has `uv` and full history.

For `pocs/`, documenting is the smaller change. Skipping PoC generation by default would drop
an output existing scans produce. Docs and help change; the PoC generator does not.

The changes stay inside the LangChain binder, one report table, help text, docs and tests. No
public API changes.
