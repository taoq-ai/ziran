# Implementation plan

Use the existing pip acceptance decision for a separate reached-risk table with
an explicit UTC revisit date. Preserve the existing dependency table and link
each new pip-audit suppression to its advisory row.

Use pytest and the existing PyYAML dependency to read the dependency-audit job and
compare its advisory IDs with the pip tables, including duplicate detection. Validate
each dated row against the current UTC date.

Put the trust guidance in the LangGraph adapter guide. This changes documentation,
CI configuration, and tests. The application architecture and interfaces require
no changes.
