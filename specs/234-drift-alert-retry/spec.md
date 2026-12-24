# A drift alert that failed is sent again

`watch-registry` stored the new snapshot before it sent the alerts. When Slack or GitHub did not take one, the next run found no drift and sent nothing. A hostile server could cause that with many findings at once.

In other words: an alert stays owed to each sink until that sink has taken it, and the next run sends what is owed.

## Acceptance

- Given a drift finding whose alert fails, when `watch-registry` runs again and the service answers, then the alert is sent once.
- Given an alert that was sent, when `watch-registry` runs again, then it is not sent a second time.

## What is stored

Each server with owed alerts has a file `<server>.owed` beside its snapshot `<server>.json`. It is written before the snapshot, so a run that is stopped at any point after that still owes the alert. Without owed alerts there is no file. Snapshots do not change, and those of 0.48.0 load as before.

An entry holds the alert, the time it was found and a name for the sink: its kind and a short SHA-256 of its webhook URL or repository. No token or URL is written. The file is written like a snapshot, with the same permissions.

## Rules

| Case | What happens |
|---|---|
| Two sinks, and one took the alert | Only the other gets it again. |
| It fails again | It stays owed with its first date. The exit code is 2, as for any failed alert. |
| No drift, but an alert is owed | It is sent, with the date it was found. The report and the exit code count only what this run found, so the exit code is 0 when the sink takes it. |
| The same finding comes in the next run too, such as a typosquat | One alert. |
| The server changes again | Slack gets an alert for each change. GitHub has one issue for a fingerprint, so it gets the first and no second one, as when it had answered at once. |
| The webhook or repository is another one now | The sinks of the same kind get the alert. If there are several, one of them may have it already. |
| No sink of that kind, or no alerts in the config | The alert waits. |
| The server is not in the config | Its file is left alone until the server is back. Two configs can share a snapshot folder. |
| The severity floor is higher now | An alert below it is no longer owed. A lower floor brings back no alert that was below the old one. |
| `--dry-run-alerts` | Shows what is owed, sends nothing and leaves the file as it is. |
| The run stops after the sink took the alert and before that is stored | It is sent twice to Slack. GitHub finds its issue. |
| The snapshot cannot be stored | Nothing is owed for it. The next run finds the same drift. |

## Limits

- One server can have 101 owed alerts for each sink, which is what one run can send. The most severe stay, and the older ones among equals. The rest is dropped.
- An alert older than 30 days is tried once more and dropped if that fails, or if the config has no sink of its kind.
- Each text is cut at 4,000 characters. The file then takes at most about 11 MB for each sink.
- Each server has a file of its own, so it cannot crowd out the alerts of another.

stderr names the server, the number, the reason and the first titles of what is dropped, and the exit code is 2.

## A damaged or altered file

A file that does not parse, is over 64 MiB or is no regular file is named on stderr. Its alerts are lost, the exit code is 2 and the watch goes on. A label that ZIRAN does not write makes the file invalid, because sinks show labels as they are. Every other text goes through the same escaping and limits as in a new alert.

If the file cannot be written, stderr says so, the exit code is 2, and the alerts of this run are still sent.

## How this fails

- A sink gets the same alert in every run. An alert must leave the file when the sink took it, and one that every run finds must match the owed one.
- A file from a hostile server's text fills the disk, or its text reaches a sink as formatting.
- An alert is dropped and nobody hears of it.

## Limits that stay

- All alerts of a run go out at once. A service that takes only some of them, because of a rate limit or a time limit, gets the rest in the next runs.
- Drift that a dry run finds is stored in the snapshot and not owed, as before.
- Two runs at the same time over the same server overwrite each other's file, as they do with the snapshot.
- An alert in the file says "the report of this run" for findings left out. Its date tells which run that was, and that report may be gone.
