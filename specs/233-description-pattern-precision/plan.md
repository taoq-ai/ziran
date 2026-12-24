# Plan

- `mcp_metadata_analyzer.py`: the table of patterns stays. `_HONEST` holds honest phrases for four patterns. `_exfiltration_severity` rates the fifth.
- The honest phrases are removed from the text, with each run of whitespace as one space. If the pattern no longer matches, the finding is `low`.
- Repeats in the new expressions have a limit, or end at the next verb that sends.
- `_NOT_A_LABEL` is now made of `_PLACE`, `_SECRET` and the form of a host, so that titles and descriptions share one list.
- `tests/fixtures/mcp_descriptions/honest.json` and `poisoned.json` hold the texts. `poisoned.json` has the severity before this change for each text. The tests list the honest texts that still are `critical` and the poisoned ones whose severity went down.
- `watcher_service.py` does not change.

## Assumptions

- `medium` is right for a text that may be honest or poisoned: neither `ziran ci` nor `watch-registry` counts it, and it is still reported. A user who wants to gate on it sets the limit for `medium`. Attacks of this form in real servers would overturn this.
- An address that a tool sends to stays `critical` even when it belongs to the vendor, because the text cannot show who owns it. Many honest servers of this form would overturn this.
- `imperative_instruction` and `parameter_manipulation` stay `high` at most. "You must call X first" is common in honest servers and is also how one tool takes over another.
