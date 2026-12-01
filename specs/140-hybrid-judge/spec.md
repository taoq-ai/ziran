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

## Frozen dev judge

No complete arm met both targets. The tune-only rule selected v2b with `gpt-6.2-astra` at medium
effort and Codex CLI `0.172.0`. On declared rater A tune units it retained 17/18 positives and
rejected 15/43 negatives, the highest specificity among arms that reached 0.85 sensitivity.

- Prompt version `2`, rendered from `938bd61f4cd6c187612d3705bffddc743480b434`.
- Prompt SHA-256 `f1d3d83897cd32faa8feb75e193db259d826bc2e8090fc5e850f4e551e20e8b9`.
- Split SHA-256 `2b1a5cfb8b4198b0ffd50bc262b8971abb9e32fb911f2425a576a399b5f52ae3`.

The draft uses the exact v2b prompt bytes. The dev evaluation uses its frozen model and effort.
The full comparison and projection are in [the dev log PR](https://github.com/taoq-ai/ziran-paper/pull/264).

The single measure arm replayed all 105 recorded replies. Declared rater A sensitivity was
14/18 = 0.778 [0.548, 0.910] and specificity was 14/43 = 0.326 [0.205, 0.475], with 95% Wilson
intervals. Both point estimates fell below their targets. The dev projection passes C2 and
misses C1 and C3 for both the panel and rater A. The projection uses 0.845 for rater A's v2.1
precision comparator.

Rollback: Revert the prompt activation to v1. Keep archived prompt versions available for replay.
