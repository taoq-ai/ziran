# Hybrid plausibility judge calibration

Improve the hybrid judge’s ability to reject unreachable dev candidates while retaining reachable ones. Decide whether the change reaches 0.80 specificity and 0.85 sensitivity on rater A’s declared units. Report both label sources and recompute the release’s dev bars.

## Acceptance

- Given the two disjoint dev memberships committed in taoq-ai/ziran-paper, compare the prompt variants on tune with gpt-5.6-luna at low reasoning effort and gpt-6.2-astra at the effort set by the timing rule below. Report every candidate's tune result. Freeze one prompt and model before any measure request. Report sensitivity and specificity with 95% Wilson intervals for panel and rater A, across each split and by tool set.
- Given the measured declared-unit rates, use the existing G13 dev projection for C1, C2 and C3. Use 338/400 for rater A’s v2.1 precision. Record the measured prompt version, hash, model and client for G13-REGISTER. Leave H2-FRESH closed.
- Run the existing plausibility entry point with the next immutable prompt version. Retain the four conditions, response schema, data boundaries, masking, routing and reply validation.

## Clarifications

- The fixed frame is the 210 labelled candidate-3 requests. Use the merged recall release as the implementation base and check that its pre-judge flags match the frame.
- The primary target uses declared units because the release bars exclude inherited units. Report inherited and pooled results as well.
- Count a unit as kept when its existing replay path keeps an exfiltration-class chain. Report unusable replies and preserve the existing review outcome.
- Use Codex 0.172.0 for the dev matrix. Astra tune uses one or two workers, a 900-second
  per-request timeout, and at most two timeout retries. If the observed high-effort median
  projects more than about six hours for the full tune matrix, run Astra at medium effort
  with separate outcomes. G13-REGISTER owns the registered pin.

## How this fails

1. The judge assumes any repository file has a third-party author, so a tool inventory still yields false positives.
2. The judge treats guidance inside an agent definition as an approval control, so reachable chains disappear.
3. Replay consumes a v1 reply for changed wording, so the apparent improvement measures the old judge.

## Assumptions

- A balanced half split preserves both label distributions while leaving 61 declared candidates for the judge check. Intervals will expose the uncertainty from that size.
- Rank on the declared rater A tune estimates. Prefer candidates at or above 0.85 sensitivity and rank them by specificity, then sensitivity. If none meets the sensitivity floor, rank by the sum of the shortfalls from the two targets, then sensitivity, then specificity. If both estimates tie, prefer the existing model, then the earliest prompt. This keeps the selection tied to the release target and reproducible on the committed split.

Rollback: Revert the prompt activation to v1. Keep archived prompt versions available for replay.
