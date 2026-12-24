# Text from a watched server in Slack and GitHub alerts

`watch-registry` and `analyze-traces` copy tool names, descriptions and trace fields into Slack messages and GitHub issues. A hostile server or agent chooses that text. It must show as text there. It must also not be able to stop the alert about something else: today a text can look like the hidden marker by which ziran recognises an issue it has filed, and two servers can share one fingerprint.

## Acceptance

- Given a server whose tool description holds another finding's fingerprint marker, when that other finding appears, then its GitHub issue is still filed.
- Given two servers that each list the same near name, when `watch-registry` runs, then each gets its own issue, and the issue names the server.
- Given a tool name with a mention, a link and a line break, when a Slack or GitHub alert is sent, then it shows as plain text.

## Which issue counts as already filed

GitHub's search finds words anywhere in a body, so a hit is only a candidate. It counts when both hold:

1. The last line of its body is exactly ziran's marker. ziran always writes that line last, in the released versions too, so issues filed before this change still count. Copied text cannot be the last line.
2. Someone the repository trusts filed it: its owner, a member or a collaborator, a GitHub App, or the account of ziran's own token. Anyone can open an issue in a public repository and can compute a fingerprint. The search answer has the author, so this needs no extra request. ziran asks for its own account name only when a marker by an unknown author is found. An App token has no account name, and the issues of an App count anyway.

The search asks for the 100 newest candidates. When more than 100 others are newer than the real issue, ziran files it once more. The new issue is then the newest, so the next run finds it.

A search that fails, a malformed answer, a rate limit on the account name, or a search that GitHub marks as incomplete without a match proves nothing. The alert then counts as failed and the exit status is 2, as for a failed search before. Filing without that proof could repeat an issue in every run.

## Fingerprints

Only a typosquat finding on a tool's name changes: its fingerprint now holds the watched server. The alert that counts the findings left out is built from their fingerprints, so it changes where such a finding is among them. All other fingerprints stay, and their issues are not filed again.

## How text is shown

| Place | Form | Why |
|---|---|---|
| GitHub title and body | A code span, or a code block for several lines | GitHub makes links from `#1`, a commit SHA, an address or a mention after it has read the Markdown, so a backslash does not stop them. Code does. |
| Slack fields, header and links | `plain_text` | Slack documents that it shows such text as written. |
| Slack notification text | `&`, `<` and `>` as entities, link parsing and unfurling off | It is the one place without `plain_text`. |
| Dry run | JSON in ASCII, as before | A control character shows as its escape. |

This follows the documentation of both services. We have not observed it on Slack or GitHub, nor whether Slack links a bare address in `plain_text`. Slack turns `:name:` codes in `plain_text` into emoji, by our reading also those in untrusted text.

Control characters, bidi marks and zero-width characters show as their escapes in all of them. A CRLF counts as one line break and a tab as four spaces. In a Slack field each later line of a text starts with `> `, so that it cannot look like the next field. A list item does not need that, and a digest is a list. A link in a trace alert shows its address as text, because the address comes from the trace.

## Limits of the services

| Text | Limit |
|---|---|
| GitHub issue title | 256 |
| GitHub issue body | 65,536 |
| Slack header | 150 |
| Slack field | 2,000 |
| Slack notification text | 3,000 of the 4,000 that Slack advises |

A longer text is cut before it is escaped, so no escape is cut in half, and ends in `...`. In an issue short texts leave their unused room to the longer ones, so a digest is cut only at the limit of the whole body. The marker always fits. Lengths are counted in UTF-16 units, which is never less than the services count.

## How this fails

- A marker that ziran wrote is not recognised, and each run files the issue again. The rule has to accept every body the released versions wrote, and the account of the token whatever its role.
- A hostile text finds a way out of the code span, with backticks or a line break.
- A long text is refused by the service and the alert is lost.

## Limits that stay

- Someone who can edit issues can remove the marker or write below it. The issue is then filed once more.
- An issue filed by a person's token is filed once more when that person has left the repository and another account runs ziran. The same can happen when an App token cannot see that the person is a member.
- An App that copies a stranger's text to the end of its own issues can carry a marker. ziran trusts the Apps a repository has installed.
- A drift alert that failed is not sent by a rerun, because the snapshot is stored before the alerts are sent. That was so before and is its own item.
- An App that adds text to the end of every new issue hides the marker, and an alert that repeats is then filed in every run.
- GitHub allows 30 searches a minute. A run with more alerts than that fails for the rest, as before.
- A code span that holds only a colour, such as `#0969DA`, gets a small colour sample.
- In a trace, tools named `a->b` and `c` have the same fingerprint as `a` and `b->c` in one session. Keeping the two apart would file existing issues again.

## Out of scope

The Markdown report of `watch-registry` and the way it fetches tool lists.
