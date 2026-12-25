# Plan

Start the server with `start_new_session=True` in `MCPManifestFetcher._fetch_stdio`. On every way out, send SIGTERM to the group, poll until it is empty, then send SIGKILL. Close the pipes before the last wait, because asyncio reports the exit only once they are closed. The start is shielded, so a cancel during it cannot lose the process.

While a stdio server runs, SIGTERM, SIGHUP and SIGQUIT cancel the main task, as `asyncio.run` does on SIGINT, and the signal is raised again after the cleanup. Outside that time they have their default effect, so one that arrives during the analysis of an answer stops ziran at once. The handlers use `signal.signal`, because a callback queued on the loop would lose a signal that arrives just before the removal. A signal that is ignored at the start, as under `nohup`, stays ignored.

The repository has one helper that kills a group, `_kill_group` in `benchmarks/external_eval/run.py`. It blocks, sends no SIGTERM, and the benchmarks are not part of the installed package, so the command cannot import it.

## Assumptions

- The 30 seconds stay the time to answer, and the ending comes on top. A first `npx` run downloads its package and needs that time. A strict limit of 30 seconds in total would overturn this.
- The pipes are closed through the private `_transport` of asyncio's `Process`, which has no public call for it. `loop.subprocess_exec` returns the transport publicly, but then needs the undocumented `SubprocessStreamProtocol`. A public call on `Process` would overturn this.
- Windows behaviour is unverified on Windows. A job object would be needed to end a whole tree there.
