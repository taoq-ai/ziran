# Implementation plan for feat/663-autogen-topology

Python 3.11+, AutoGen AgentChat 0.7, in-memory adapter discovery. Use one identity walk
for both discovery methods. Assign IDs before resolving each team's local roster.
Separate team transitions from the optional head and from each incoming call.
Keep time and space proportional to objects, declared relationships and tool schemas.

Constitution check before and after design passes. The adapter returns existing typed
domain entities. No new dependency, storage, invocation or application change is needed.
Exercise the adapter offline and verify the spec 181 importer and chain search with pytest.
