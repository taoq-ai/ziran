# Why warn and keep the rule?

The matcher can read raw host values, so `*:25` and `example.com/*` can
match existing traces. Dropping a rule or an exception can change findings.

A single colon suggests a port. Multiple colons occur in IPv6 addresses
and wildcards such as `fd00::*`. Checking letters would risk rejecting
combining marks in names such as `*.भारत`. Brackets deserve a warning
because `[::1]` is a glob character class, yet classes such as
`api[12].example.com` can be intentional.
