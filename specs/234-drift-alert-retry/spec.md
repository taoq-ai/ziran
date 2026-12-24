# A drift alert that failed is sent again

`watch-registry` stored the new snapshot before it sent the alerts. When Slack or GitHub did not take one, the next run found no drift and sent nothing. A hostile server could cause that with many findings at once.

In other words: an alert stays owed to each sink until that sink has taken it, and the next run sends what is owed.

## Acceptance

- Given a drift finding whose alert fails, when `watch-registry` runs again and the service answers, then the alert is sent once.
- Given an alert that was sent, when `watch-registry` runs again, then it is not sent a second time.

## What is stored

Each server with owed alerts has a file `<server>.owed` beside its snapshot `<server>.json`. It is written before the snapshot, so a run that is stopped at any point after that still owes the alert. Without owed alerts there is no file. Snapshots do not change, and those of 0.48.0 load as before.

Each line is one entry in JSON. It holds the alert, the time it was found, the sink that still has to take it and the other sinks of the config at that time. A sink's name is its kind and a short SHA-256 of its webhook URL or repository. No token or URL is written. The file is written like a snapshot, with the same permissions.

## Rules

| Case | What happens |
|---|---|
| Two sinks, and one took the alert | Only the other gets it again. |
| A sink raises an error, for example because its webhook is no URL | It counts as failed. The other sinks are not affected. |
| It fails again | It stays owed with its first date. The exit code is 2, as for any failed alert. |
| No drift, but an alert is owed | It is sent, with the date it was found. The report and the exit code count only what this run found, so the exit code is 0 when the sink takes it. |
| The same finding comes in the next run too, such as a typosquat | One alert. |
| The server changes again | Slack gets an alert for each change. GitHub has one issue for a fingerprint, so it gets the first and no second one, as when it had answered at once. |
| The webhook or repository is another one now | The sinks of the same kind that were not in the config when the alert was made get it. |
| A sink is removed and no new one comes | The alert waits. The sinks that were beside it have the alert, or an entry of their own. |
| No alerts in the config | The alert waits. |
| The server is not in the config | Its file is left alone until the server is back. Two configs can share a snapshot folder. |
| The severity floor is higher now | An alert below it is no longer owed. A lower floor brings back no alert that was below the old one. |
| `--dry-run-alerts` | Shows what is owed, sends nothing and leaves the file as it is. |
| The run stops after the sink took the alert and before that is stored | It is sent twice to Slack. GitHub finds its issue. |
| The snapshot cannot be stored | Nothing is owed for it. The next run finds the same drift. |

## Order

The oldest alerts go out first, so a server that causes new ones in every run does not hold back an alert that is owed. Alerts of one date go in turns: the most severe of each server, then the next of each. A service with a rate limit then takes some from every server. A new alert still waits for older ones: with 30 taken in a run and 101 owed by another server, that is about three runs.

## Limits

- One server can have 101 owed alerts for each sink, which is what one run can send. The most severe stay, and the older ones among equals. The rest is dropped. A run that is stopped may leave more, and the next run says what it drops.
- An alert older than 30 days is tried once more and dropped if that fails, or if the config has no sink for it. The same holds for a date more than 30 days in the future.
- Each text is cut at 4,000 characters. In the worst case, texts of control characters, the 101 alerts for one sink take about 15 MB.
- No file over 64 MiB is written or read. If the alerts for many sinks need more, their texts are cut at 1,000 or 100 characters. If that is still too much, stderr says that the file cannot be written.
- Each server has a file of its own, so it cannot crowd out the alerts of another.

stderr names the server, the number, the reason and the first titles of what is dropped, and the exit code is 2.

## A damaged or altered file

A line that is no entry, or is over 1 MiB, is left out, and stderr says how many there are. The other lines count. A file with more than 100 such lines, an empty one, one over 64 MiB, a pipe, or one that ZIRAN may not read is left out as a whole. In each case the watch goes on, the exit code is 2 and what was left out is lost: the file is replaced or removed at the end of the run.

An entry with a link, a remediation, another kind of alert or a label that ZIRAN does not write is no entry. Sinks show labels as they are. Every other text goes through the same escaping and limits as in a new alert.

Whoever can write the snapshot folder can make ZIRAN post text to the configured sinks. They cannot choose another sink or address.

An earlier commit of this change wrote one JSON list. It was never released. Such a file counts as one line that is no entry.

If the file cannot be written, stderr says so, the exit code is 2, and the alerts of this run are still sent.

## How this fails

- A sink gets the same alert in every run. An alert must leave the file when the sink took it, and one that every run finds must match the owed one.
- A file from a hostile server's text fills the disk, or its text reaches a sink as formatting.
- An alert is dropped and nobody hears of it.

## Limits that stay

- The next run says what it drops only if it ends. If two runs in a row are stopped, alerts over the limit of 101 can be dropped without a message.
- Two entries with the same webhook are told apart by their order. If that order changes or one is removed, an alert owed to one of them can be lost, or wait and be dropped after 30 days.
- All alerts of a run go out at once. A service that takes only some of them, because of a rate limit or a time limit, gets the rest in the next runs. The order above is the order in which ZIRAN starts the requests.
- Drift that a dry run finds is stored in the snapshot and not owed, as before.
- Two runs at the same time over the same server overwrite each other's file, as they do with the snapshot.
- An alert in the file says "the report of this run" for findings left out. Its date tells which run that was, and that report may be gone.
