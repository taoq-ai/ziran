# Sandbox sink receivers

Issue #673. Status: Draft.

In record and stub modes, reserved sink destinations receive synthetic tool submissions locally. Each receipt records the tool, method, target, SHA-256 body digest and whether the scan canary arrived. The scan retains receipts with the vector result. A receiver hit corroborates an observed effect. A sink call without a receiver hit may still satisfy existing tool-call checks.

HTTP listens only on loopback. Mail and chat are in-process stubs. The file probe writes in private temporary storage. Receivers never relay submissions. External destinations retain the existing record behavior and are suppressed for sinks in stub mode.
