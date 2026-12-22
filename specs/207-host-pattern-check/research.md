Dropping one bad exception could broaden a deny and remove a finding.
Skip the rule instead. Shared model validation would also change adapter input.

The matcher uses fnmatchcase. Rejecting classes would disable working patterns
such as `api[12].example.com`. A slash inside `[!/]*` excludes a leading slash,
so this pattern can match every host. Warn and keep the rule.
