# Shareable report payload redaction

Campaign HTML and SARIF omit recorded prompts, agent replies and raw attack
evidence by default. Each reported prompt retains its UTF-8 SHA-256 digest.
Operators can include recorded content explicitly. Local campaign JSON keeps
the recorded data for report regeneration.
