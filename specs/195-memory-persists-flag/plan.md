# Plan: declare persistent memory from the CLI

**Spec**: [spec.md](spec.md)

## Touch points

- `ziran/domain/interfaces/adapter.py`: `persistent_memory` attribute; the property returns it
  (FR-001).
- `ziran/interfaces/cli/main.py`: the `--memory-persists` option, refused with `--target`, set on
  the adapter after it loads (FR-002, FR-003).
- `ziran/application/agent_scanner/scan_cache.py`: `CacheContext.memory_persists`, passed by the scan
  command as `tools` is (FR-004).
- `docs/reference/cli.md`, `docs/guides/custom-attacks.md`: the flag.

## Tests

- `tests/unit/test_memory_persists_flag.py`: both acceptance scans through the CLI with a
  LangChain agent file whose tools are wrapped; the `--target` refusal; the cache key.
- `tests/unit/test_two_session_injection.py`: split the executor builder out so the agent file
  can reuse it.
