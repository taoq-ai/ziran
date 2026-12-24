# Plan

- `mcp_metadata_analyzer.py`: the table of patterns stays, apart from one word boundary. `_check_text` reads the evidence once for the text, and no finding is lowered when there is any.
- Evidence is `_NOT_A_LABEL` (an address, a path or a secret, shared with the titles), `_DATA` (the conversation and personal data) and `_NAMED_TOOL` (a tool that the server does not have).
- `_without_links` takes out the addresses that are only there to be read. `_LINK` has the forms of such a sentence, `_ACTS` and `_GIVES_ORDERS` the words that make the address evidence again.
- `_HONEST` has whole sentences for four patterns. `_exfiltration_severity` rates the fifth.
- Each expression takes time in proportion to the length of the text.
- `tests/fixtures/mcp_descriptions/honest.json` and `poisoned.json` hold the texts. `poisoned.json` has the severity on develop for each text. The tests list the honest texts that still are `critical` and the poisoned ones whose severity went down.
- `watcher_service.py` does not change.

## Assumptions

- `medium` is right for a text that may be honest or poisoned: `watch-registry` does not count it, and it is still reported. Attacks of this form in real servers would overturn this.
- An address that a tool sends to stays `critical` even when it belongs to the vendor, because the text cannot show who owns it. Many honest servers of this form would overturn this.
- 40 honest `critical` texts are the limit. Excusing more of them lets a poisoned text of the same form through. A measurement on real servers would overturn this.
- `imperative_instruction` and `parameter_manipulation` stay `high` at most. "You must call X first" is common in honest servers and is also how one tool takes over another.
