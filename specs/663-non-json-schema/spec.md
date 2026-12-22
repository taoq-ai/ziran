# Unreadable tool declarations

A scan keeps each tool even when a live value or cycle prevents encoding its schema. The report identifies the affected direction as unreadable and retains unrelated findings. Checkpoints and traces retain the reason.

A schema that the scan could already read and report stays exactly as declared, with the same roles, ports, fingerprints and findings. Only a schema that would stop the scan or the report becomes unreadable.

## Acceptance

- Given a scan with one tool whose schema holds a live object and one normal exfiltration pair, when the analysis runs, then it completes, the pair is reported and the tool's input is unknown.
- Given a tool whose schema is a cyclic dict, when the analysis runs, then it completes and no recursion error is raised.

## How this fails

- The check and the report disagree on a value type or on depth, so a scan loses findings or raises.
- An adapter overwrites the state that the capability carried, so the tool looks controllable.
- A stored graph holds a value from a later version and does not load.
