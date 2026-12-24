# Plan

- `ziran/domain/text.py` gets `fitted(text, limit, escape)`: the escape of the text, or of as much of its start as fits. Both sinks use it.
- `github_issue_sink.py` shows every text through `_inert`, which uses the existing `md_code` and `md_block`. The existing `md_text` is not enough for GitHub: a backslash does not stop `#1` or a SHA from becoming a link. `md_code` falls back to it when a run of backticks is too long to fence, so `_inert` shortens such a run first.
- `github_issue_sink.py` checks each search hit: marker in the last line, then the author.
- `slack_sink.py` uses `plain_text` objects in the blocks and `html.escape` for the notification text. A line break in a value is followed by `> ` unless a list item follows, so that a value cannot look like the next field.
- `DriftFinding.watched_server` is the server to name, group and fingerprint by.
- `build_digest` puts each title on one line, because its field holds one line for each finding.

## Assumptions

- The links in a trace alert lose their click, because the address comes from the trace's own metadata. An address built from the user's configuration would overturn this.
- The labels of Slack fields are no longer bold, because a `plain_text` object has no formatting. A need for bold labels would mean `rich_text` blocks.
- GitHub shows a code span in an issue title as code and does not read mentions in it. Its documentation does not say so.
- Incoming webhooks take `parse`, `mrkdwn`, `unfurl_links` and `unfurl_media` as `chat.postMessage` does. Slack says webhooks follow the same rules but does not list them. The escaped text is safe without them.
- `GET /user` answers an App's installation token with 403. GitHub lists the token types that work and the installation token is not among them. A 403 that names a rate limit, in a header or its text, is a failed lookup instead.
