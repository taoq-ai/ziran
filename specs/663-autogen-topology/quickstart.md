# Offline verification

After `uv sync --frozen --group test --extra all`, run
`uv run pytest tests/integration/test_autogen_topology.py tests/unit/test_autogen_adapter.py tests/unit/test_trifecta.py`.
