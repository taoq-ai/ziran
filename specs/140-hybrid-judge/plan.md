# Plan for the hybrid plausibility judge

1. Freeze the candidate-3 memberships in ziran-paper before editing the judge. Confirm the pre-judge flag frame on `develop`.
2. Compare the old judge’s replies with tune labels. Tighten what counts as an untrusted ingress in the described workflow, preserving the four conditions and approval rules.
3. Use a failing job-level request and key test, then activate a new `prompts/plausibility/v2.md` in `jobs.py`. Keep older version bytes for pinned replay.
4. Record tune requests with the existing study renderer and mask. Use the existing table-B subscription and replay parser. Once the prompt is frozen, send the measure requests once. Project the dev bars using declared measure rates and the release’s reserve pre-judge inputs.
5. Run checks in the ziran worktree and report the measurements and immutable pin in the dev log.

## Constitution check

The change is a prompt file and its existing loader version in the application layer. The production path keeps its port, async behavior, typed reply contract, and dependencies. Test the request and a replay at the public job entry point.
