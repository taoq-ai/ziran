# Spec 202: Pillow ImageMath advisory recorded as not reachable

**Status** Active

GHSA-rr9w-vmjp-9cg9 (CVE-2026-137940), published on 2026-12-22, affects every Pillow
release up to 13.0.0, the latest. No version bump fixes it, so the dependency-audit
job fails on every code PR. The defect is a process crash in ImageMath when an
integer image holding INT32_MIN is divided by -1. Ziran never imports PIL, and no
installed Python source outside PIL references ImageMath.

- Record the advisory once in the pip risk register as `accept-risk-not-reachable`,
  with the packages that bring Pillow in, the evidence and a revisit condition.
- Ignore only this advisory in CI. Any other Pillow advisory still fails the job.
- Remove both entries when a fixed Pillow ships, and reassess if Ziran or a
  dependency starts using ImageMath.
