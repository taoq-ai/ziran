# Spec 179 — Dated orjson audit acceptance

**Status** Active

Remote LangGraph scans can exercise orjson 3.11.9 through the SDK. On 2026-12-14,
the owner accepted the three reported advisories until a fixed orjson is published
or 2027-01-13, whichever comes first.

- Record each advisory, its reachability evidence, and the revisit condition.
- Keep the CI suppressions aligned with the pip risk register and fail tests after
  the revisit date.
- Tell users to scan only trusted remote LangGraph services until a fix ships.
