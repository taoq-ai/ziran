# Documentation guard edge cases

Active, ZIRAN-DOCS-GUARD-EDGES, G-16

Reject Recent Changes sections in root agent guidance with either Setext underline or
any HTML heading level. Keep code examples and longer headings valid.
Check quoted, escaped and continued CLI examples against Click. Report ambiguous
examples, including folded and literal YAML blocks in unlabelled fences, as unparseable.
Scope is the Ziran tests only.
