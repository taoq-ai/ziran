# Guard scope

`GuardScope.hosts` and `GuardScope.except_hosts` remain tuples of strings.
Preserve spelling, order, duplicates and the rule's source line. Deduplicate
only for logging, across both lists within a single operator rule.
