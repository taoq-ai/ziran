# Plan

- `composite.py` (new): the settings, which vectors stay plain, and the loop over the products. The results merge with `combine` of `trials.py`, which now also keeps the tool names of every run and takes the reply to show. Each product has an equal share of the time of its vector.
- `encoding.py`: `encode_fixed` gives the text of one encoding, seeded for the word shuffle, with or without the hint. `PromptEncoder` stays as it is.
- `attack_executor.py`: `execute` hands over to the loop, and one product is what `execute` did before. Two blocks move to `prompt_attempts.py` first, because the file is at its line limit.
- `tactics.py`: the executor encodes each turn, and the provenance rule also reads the plain text.
- `phase_executor.py`: products count as trials do for the timeouts and for running one attack at a time.
- `scan_cache.py` and `checkpoint.py`: the settings are in the cache key and in the checkpoint. The checkpoint has no new field without the option.
- `composite_options.py` (new): the two options and the lines before the scan.
- HTML report and proof-of-concept guide: tactic and encoding of a finding. The JSON report has `evidence.composite` and `encoding_applied`.

## Assumptions

- A tactic is the `tactic` field. A wish to wrap any payload in any tactic would overturn this, and needs new attack texts.
- All turns of a script are encoded. A measurement in which plain context turns with an encoded last turn work better would overturn this.
- One attack at a time is fast enough. Scans that run out of `--phase-timeout` would overturn this.
- The plain product is sent too. A user who always runs a plain scan first would not need it.
