# Plan

`_read_list` in `watch_registry.py` reads one list. It takes a function that sends one request, so stdio and HTTP share the loop, and each of the two functions counts its bytes. The request ids are one counter for all lists of a server, which is also the count of pages. `_result` takes the result out of an answer for both transports.

A list that cannot be read raises `_ListNotReadError`. For tools it reaches `watch()`, which names the server and the reason. A `resources` or `prompts` list is `None` in the manifest instead. `_analyse` puts the stored list in its place and adds the finding.

`_new_or_changed` picks the tools to compare: every entry that is not in the snapshot, and always the last one of a name, which was the only one before. It looks the entries up in a set, so it stays linear in the tools. `_most_suspicious` picks the one to report with the metadata analyzer, which runs only for a name with several entries. The analyzer takes the names of all tools as an option, so that it still knows a sibling tool, and skips a parameter description that is not text.

Tools that are not offered are `None` in the manifest. Only `_analyse` knows the snapshot, so it decides whether that is an error or an empty list.

The loop of the scan (`MCPProtocolHandler._list_pages`) stays separate. It returns the pages it got and marks the inventory as partial, while a watched server is read in full or not at all. It also has no limit on bytes. A shared loop would need a switch for each of these.

The first acceptance line held for the scan with one exception. `httpx` cannot encode a lone surrogate, so a server with such a cursor made the scan lose all its tools. Both senders now encode with `json.dumps`, which writes it as an escape.

## Assumptions

- Exit status 0 or 1 for a failed `resources` or `prompts` list. A finding that depends on these lists would overturn this.
- 1000 pages are enough. A real server with smaller pages would overturn this.
- An answer without the list, such as `{"result": {}}`, is a failure and not an empty list. A real server that leaves an empty list out would overturn this.
