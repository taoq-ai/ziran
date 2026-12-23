# Environment of a watched stdio server

`watch-registry` starts servers it is meant to distrust. A stdio server receives a short list of ordinary variables, such as `PATH` and `HOME`, and what its own config entry names under `env`. Nothing else in ziran's environment is passed on. This replaces "merged over the inherited environment" in FR-006 of spec 035.

## Acceptance

- Given a secret in ziran's environment that the server's entry does not name, when `watch-registry` starts that stdio server, then the server's environment does not hold it.
- Given an entry that names a variable by reference (`!env VAR` or `${VAR}`), when the server starts, then it receives the value.
- Given a stdio server that cannot start, when the run ends, then the error says how to pass a variable and prints no value.

## How this fails

- A server behind a proxy or a private CA worked by inheritance and is now unreachable. The error and the docs say what to add.
- The list omits a variable that a launcher needs, so `npx`, `uvx` or `python` entries stop working.
- Another code path starts a server with the full environment.

## Out of scope

This is not a sandbox. The server runs as the same user, so it can read that user's files and, on Linux, the environment of ziran and of the shell that started it through `/proc`.
