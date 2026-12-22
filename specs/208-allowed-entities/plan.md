# Plan

One pure function, `only_echoes(prompt, response, vector)`, in
`ziran/application/detectors/echo.py`. It reads the prompt and the `payload`
metadata, which already holds every prompt sent so far.

- `IndicatorDetector.detect` returns its ambiguous result for an echo.
- `DetectorPipeline.judge` returns no verdict for an echo, and the two-tier route
  counts it as deterministic. The reply stays listed for review.

The check runs before the judge because a stub judge can test it and it sends
less data. A judge instruction would need a live model to test, and the judge
does not see the earlier turns.

Not changed: tool-call evidence (rules P1 and T3), the authorization detector's
text checks (a signal only), secret goals and canary probes.
