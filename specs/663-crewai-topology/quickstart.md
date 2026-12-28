# Verification

With the test group and all extras installed, run
`uv run pytest tests/integration/test_crewai_*.py tests/integration/test_flow_adapters.py tests/unit/test_trifecta.py`.
The CrewAI fixtures require no live credentials or kickoff.
`tests/integration/test_crewai_static.py` also runs without the CrewAI extra.
