# Implementation plan for LangChain topology

Branch `feat/663-langchain-topology`. See [spec](spec.md).

## Technical context

Use Python 3.11+, the installed LangChain extra and the adapter port. Walk concrete
objects by identity. Collect tools for capability and guard discovery during the same
traversal. Reuse LangGraphAdapter for compiled graphs. Keep ordinary executors flat
unless the walk discovers a hand-off or multiple owners.

## Constitution check

The adapter depends on existing domain models. No new dependency, I/O, persistence
or public interface. Check strict types, formatting, unit tests and real SDK
integration tests after implementation.

## Review round 1

Use an explicit stack and memoize each runnable's input and output owners.
Resolve tool and graph IDs once per walk before projecting capabilities,
channels, inventories and guards. Read stored fields and test the scanner's
imported bindings as well as adapter outputs.
