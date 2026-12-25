# Match semantics

Assumptions: The indicator displays the active expression. Consumers rely on
the count and score. Revisit this if the expression becomes a stable identifier.

Authorization counts non-overlapping matches. Checking only for presence loses
the count. After a match ends, punctuation alone can start another local part at
a word boundary. Keep this case when shortening the prefix. For substitutions,
consume failed runs unchanged so later attempts cannot rescan the same suffix.
