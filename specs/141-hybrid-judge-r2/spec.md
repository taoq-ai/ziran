# Hybrid plausibility judge, round 2

Round 1 (spec 140, #616) left the judge at a specificity of 0.326 on rater A's declared measure units. The owner
asked for a second try on 2026-12-04. This round rewrites the plausibility prompt as version 3 and lets ziran-paper
compare wordings and models on the frozen dev splits. It decides nothing about the release bars: ziran-paper writes a
bar proposal for the owner from the measured arm.

## Acceptance

- Given round 1's false flags on the tune split, the new prompt asks the same question, keeps the four conditions,
  the reasons and the reply form, and orders the work as three checks: outside content in the described use, a sink
  that can send, approval and confinement.
- Given prompt version 3, a reply recorded under version 1 or 2 does not replay.
- Given the wordings that were sent, each is a commit on this branch that ziran-paper renders by commit, and the
  branch head holds the wording of the arm ziran-paper's rule picked.
- Given this branch, no model is called from this repository and no routing, masking or reply validation changes.

## Clarifications

- Which wordings exist? v3a (`b05b9350`), v3b (`c19f81bc`), and the revisions v3c (`29f157df`) and v3d
  (`211feb32`), all bytes of `ziran/application/hybrid/prompts/plausibility/v3.md`. The revisions were written from
  tune outcomes only.
- Which wording is at the head? v3b, sha256 `7c25508349db7379fe34a5936898b0bf0a7f969b6e8108472394f92986a6a473`: the
  primary arm of ziran-paper's selection rule, on `gpt-5.6-luna` at low effort through Codex CLI 0.172.0.
- Does this branch merge as it is? Not before the owner answers the scope question on the bars. It stays a draft on
  top of #616.

## How this fails

1. The wording fits rater A's habits on 61 tune units and does not hold on other units. It did not hold on the
   measure split: sensitivity plus specificity fell from 1.370 on tune to 1.101.
2. The stricter wording drops reachable units, so the release loses the recall gain it was built for.
3. Replay consumes a version 1 or 2 reply for the new wording, so a result measures the old judge.

## Dev result

Figures are ziran-paper's, from `docs/G13-DEV-LOG.md` (round 2) and `study/results/g13_dev/judge_fix/round2/`, on
rater A's declared units with 95% Wilson intervals.

- Tune, v3b on Luna low: sensitivity 10/18 = 0.556 [0.337, 0.754], specificity 35/43 = 0.814 [0.674, 0.903].
- Measure, the same arm, read once: sensitivity 6/18 = 0.333 [0.163, 0.563], specificity 33/43 = 0.767
  [0.623, 0.868].
- Dev projection at the measure rates on rater A's labels: C1 -0.234, C2 0.190, C3 11.7 false flags per 100 declared
  units. The committed bars are -0.10, 0.20 and 10.
- Round 1's frozen arm summed to 1.103 in sensitivity plus specificity on the same units. This arm sums to 1.101.
  The new wording moves the judge from keeping most units to dropping most. It does not separate them better.
- On the open-weight Bedrock models (gpt-oss 120B and 20B, Qwen3 32B) every v3 wording kept half of the reachable
  tune units or fewer.

## Assumptions

- Version 3 is activated on this draft branch so ziran-paper can render it by commit. Why: the recorder renders the
  active version. Overturn: the owner keeps version 1 or 2 for the release; the prompt file can stay as an inactive
  version.
- A web search tool is not counted as a sink that can send. Why: rater A labels all 7 declared tune units without a
  shell as not reachable, and most of them have a search tool as their only sink. Overturn: the owner wants fix 6's
  reading kept in the judge.

Rollback: set `PLAUSIBILITY_VERSION` back to 2 (or 1). Older prompt files stay for replay.
