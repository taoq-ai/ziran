Load a detectors.yaml network_allowlist with hosts containing `0.0.0.0/0`.
Expect one warning naming the pattern and no guard.

Replace the range with `api[12].example.com`. Expect one warning naming the
file, rule line and pattern. The guard still matches api1 and api2 at that domain.
