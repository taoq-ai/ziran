# Plan

- `domain/entities/exploitation.py`: the key with its check, `receiver_refusal`, and the key in the record and its report row.
- `domain/entities/extension.py`: a receiver extension keeps the scope and no longer a copy of its sinks.
- `application/extensions.py`: both callers use `receiver_refusal` in place of their own host check. The address pattern takes brackets only around an IPv6 address.
- Docs: the scope file on the red teaming page, the receiver section of the extensions guide, the CLI page, the changelog and decision 0006.

No flag, no dependency. The Markdown, HTML and SARIF reports read the record already.

Rollback: revert the pull request. Scope files that hold the key are then refused with its name, and no stored data changes.
