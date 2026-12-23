# Plan

`named_hosts` in `ziran/domain/entities/exploitation.py` is the floor. It finds what it found before.
Its two patterns took quadratic time and are rewritten: the URL pattern tries each run of scheme
characters once, and the mail pattern needs only the last character of the name. A first try
replaced it (https://github.com/taoq-ai/ziran/pull/824) and let two texts through that it refuses.

`ziran/application/knowledge_graph/scope_hosts.py` is new. `outside_hosts` is the one place that joins
the two answers: the union of what each reader finds outside. The strict reader walks the arguments
themselves, because JSON text doubles each backslash and escapes line breaks. It finds each address
and reads it with `_address_host` of `guards.py`, which gives `""` for one it cannot read for certain.

The module sits in the application layer because it uses the reader in `guards.py`, which does not
change. `ToolIntercept` and `scoped_state_checks` call it.

`call_hosts` is not used for the scope: it treats any `curl` option as unreadable, which would refuse
`curl -d` to a receiver, and it reads no mail address in a text.
