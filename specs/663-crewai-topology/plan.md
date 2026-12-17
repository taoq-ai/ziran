# Implementation plan

On `feat/663-crewai-topology`, share the CrewAI owner and effective task tool walk
across capabilities, guards and structure. Build edges from retained objects in memory.
Keep the spec 181 importer, flow search and public interface unchanged.

Python 3.11+, pinned CrewAI 1.15.33, pytest. The adapter depends only on the current
domain contracts and SDK. No new dependencies, storage or I/O. Verify typing, formatting
and real SDK fixtures before delivery.
