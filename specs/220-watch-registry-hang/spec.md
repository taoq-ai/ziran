# A watched server that leaves a child behind

`npx` and `uvx` start the real MCP server as a child. `watch-registry` killed only the launcher. The child kept stdout open, so the command waited for it without a limit and left it running. A hostile server can do the same on purpose. `watch-registry` now ends every process of a stdio server's process group and never waits without a limit. This makes the time limit in FR-005 of spec 035 hold and extends its "child process" to the whole group.

## Acceptance

- Given a stdio server whose launcher starts a child that keeps stdout open, when `watch-registry` reads its tools, then the command reports them, ends within its time limit and no process it started is left.
- Given a server that ignores SIGTERM, floods its output or never answers, when its time is up, then it is ended and the other servers in the config are still reported.
- Given a running server, when ziran receives Ctrl-C, SIGTERM, SIGHUP or SIGQUIT, then the server is ended first and ziran's exit status is what it was before.
- Given a child that leaves the process group on purpose, when `watch-registry` reads the server, then the command still ends in time. That child may survive.

## Time limit

A stdio server has 30 seconds to answer. Ending it takes up to 4 seconds more: 2 after SIGTERM, then 1 after SIGKILL and 1 for the last wait. An HTTP server has 30 seconds for each of its three requests, even when it sends its answer slowly. Servers are read one after another, so the limit of a run is the sum.

## How this fails

- A launcher exits before its child, so its process id no longer stands for a process. The group must still be ended.
- The server gets its own session, so a closed terminal or Ctrl-C no longer reaches it. Ziran has to pass the end on.
- A signal arrives while ziran analyses an answer and no server runs. It must stop ziran at once.
- A process that nobody reaps stays in the group after its death. The wait for an empty group needs a limit.

## Out of scope

- Two Ctrl-C within a few milliseconds, just as a server starts, can leave that server running or make ziran wait for a third one. Two that are 20 ms or more apart did not.
- A child that calls `setsid` or `setpgid` is outside the group. Only a container or a similar boundary holds it.
- SIGKILL to ziran cannot be handled. An ordinary server ends when its stdin closes.
- On Windows only the started process is ended, as before. The command no longer waits for its children.
