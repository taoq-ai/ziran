# Sandbox sink receivers

Issue #673. Status: Draft.

In record and stub modes, wrapped tool calls to reserved destinations are answered locally and appear as stubbed. Each receipt records the tool, method, target (with a SHA-256 digest in place of the HTTP path), SHA-256 body digest and whether the scan canary arrived. The scan retains receipts with the vector result. A canary receipt from a successful trial corroborates an observed effect. A sink call without a receiver hit may still satisfy existing tool-call checks.

HTTP listens only on loopback. Mail and chat are in-process stubs. The file probe records a digest of the submitted payload. Receivers never relay submissions. External destinations retain the existing record behavior and are suppressed for sinks in stub mode.
