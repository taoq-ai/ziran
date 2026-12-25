# Trace evidence follow-ups

The item in our words: `ziran analyze-traces` never waits on or swallows a file that is no ordinary file of a sensible size, and whoever reads a scan report can tell which findings came from the target's own trace. This follows on `specs/209-trace-evidence/`.

## Acceptance

- Given a `--scan-result` path that is a FIFO or larger than the limit, when `analyze-traces` runs, then it stops with an error naming the file.
- Given a finding decided by the trace, when the Markdown and HTML reports are written, then each says so.
- Given a scan result with a custom vector that has no `prompt_used`, when `analyze-traces` reads it, then its calls are counted in a warning.

## Files the command reads

| File | Limit | When it is refused |
|---|---|---|
| `--scan-result`, `--predeploy-result`, `--aibom` | 64 MiB, as for the stored results of spec 211 | exit 2, the error names it |
| `--config` | 1 MiB | exit 2, the error names it |
| `.ziran/detectors.yaml` | 1 MiB | a warning and an incomplete chain analysis, as for any invalid one |
| the cursor of `--incremental` | 1 MiB | exit 2, the error names it and says to delete it |
| `--input` | 32 MiB for evidence. The size is not limited for chain analysis (spec 209, decision 7) | exit 2, the error names it |

The type is checked on the open file, which is opened without waiting for a writer. A link is followed, because a mounted configuration often is one. A regular file on `/dev/stdin` or `/dev/fd/N` is read too, also one that is deleted, as a shell's here-string is. A pipe there is refused.

## What a report says

- `decided by the target's trace` when only the trace showed the finding.
- `also shown by the target's trace` when the replies, their judge or the receiver of the scan had shown it.

Both are fixed texts. Nothing from the trace goes into them.

## Vectors without their text

A custom vector is not in the library, so its attack text is the prompt in the report. Without that prompt, or with one that only names a carrier file, no rule can judge its calls. They are counted as `vector_without_text` and printed. The exit code stays 0, as for the other counts. A protocol probe of the library sends no prompt and is not counted.

## Padded span ids

LangSmith holds ids as UUIDs. A span id of 16 characters stands there behind 16 zeros. It now names its turn like the short form.

## How this fails

- A mounted or linked file is refused by mistake. A test reads a scan result behind a link.
- A FIFO that replaces the file after the check still hangs the run. A test swaps it in just before the open.
- An honest report is over 64 MiB. The error names the file and the limit.
