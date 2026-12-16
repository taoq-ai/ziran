# Test plan for feat/docs-guard-edges

## Technical context

Extend the Python 3.11+ pytest guards in test_agent_docs.py and test_doc_commands.py.
Use the existing Markdown renderer, HTMLParser, shlex and Click. Never execute examples.

## Constitution check

The change stays in unit tests with typed helpers. It adds no runtime interfaces or
dependencies. Run both pytest selections, Ruff, mypy and the strict docs build.
