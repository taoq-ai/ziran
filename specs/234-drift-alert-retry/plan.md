# Plan

## Two designs

| | (a) Keep what a sink did not take | (b) Do not store the snapshot while an alert is unsent |
|---|---|---|
| An alert that another sink took | It is not sent there again. | Slack gets it in every run until the last sink answers. |
| Report and exit code of the next run | They show what that run found. | The same drift is reported again, with exit code 1 if it is `high`. |
| The server changes again in between | Each change has its alert. | Only the difference to the old snapshot is left. A change that is undone before the next run is lost. |
| New state | A file with limits of its own. | None. |

Design (a) is built. In (b) a hostile server decides whether its alert survives: it changes back and the drift is gone.

## Changes

- `outbox.py`: `Outbox` holds the owed alerts and those of this run. `owing` stores them around the write of a snapshot, and `deliver` sends them and keeps what is left.
- `watch()` takes `owing` as an optional argument. Without it nothing is owed.
- `emit_findings` becomes `alerts_for`, which only makes the alerts. The outbox sends each to the one sink it is owed to, through the existing `dispatch`.
- `JsonFileStore` gets `load_owed` and `save_owed`, and shares its atomic write with them.
- `OwedAlert` and `AlertConfig.sink_names` are in `domain/entities/alerting.py`. `OwedAlert` refuses unknown labels.

One file for all servers would need a limit for all of them, and one server could use it up. A file for each server needs no such limit.

## Assumptions

- 30 days and 101 alerts for each server and sink are enough. An outage of a service that lasts longer would overturn this.
- An alert that had to be dropped counts as a delivery failure, exit code 2. A wish for a warning only would overturn this.
- 4,000 characters of a text are enough in an alert that is sent late. Slack shows 2,000. A need for the full text in GitHub would overturn this.
- After a changed webhook a second copy in another channel is better than none.
