# Plan

`ziran/domain/hosts.py` takes the reader of `guards.py` without a change to its text. `guards.py`
imports it from there and still exports `call_hosts` for the trace analyzer.

`call_hosts` is not used for the scope as it stands. It treats any `curl` option as unreadable, which
would refuse `curl -d` to a receiver, and it reads no mail address in a text. `argument_hosts` walks
the arguments, finds each address, and reads it with the shared `_address_host`. `named_hosts` moves
next to it and gives `""` for an address that cannot be read.

`ExploitScope.outside` compares the hosts with the sinks. `ToolIntercept` calls it on the arguments
themselves, because JSON text doubles each backslash and escapes line breaks.

`_shell_hosts` splits a command into its parts with one pattern, and quoted text, redirects and
substitutions do not end a part. `_part_hosts` finds the network program, and `_request_hosts` reads
`curl` and `wget` with one table of options each.

`_origin` keeps `urlsplit` for the scheme and port and takes the host from the shared reader.
