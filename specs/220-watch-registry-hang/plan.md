# Plan

Start the server with `start_new_session=True` in `MCPManifestFetcher._fetch_stdio`. On every way out, send SIGTERM to the group, poll until it is empty, then send SIGKILL. Close the pipes before the last wait, because asyncio reports the exit only once they are closed. The start is shielded, so a cancel during it cannot lose the process.

The command cancels its main task on SIGTERM, SIGHUP and SIGQUIT, as `asyncio.run` does on SIGINT, and raises the signal again after the cleanup. A signal that is ignored at the start, as under `nohup`, stays ignored.

The repository has one helper that kills a group, `_kill_group` in `benchmarks/external_eval/run.py`. It blocks, sends no SIGTERM, and the benchmarks are not part of the installed package, so the command cannot import it.

## Assumptions

- The 30 seconds stay the time to answer, and the ending comes on top. A first `npx` run downloads its package and needs that time. A strict limit of 30 seconds in total would overturn this.
- The pipes are closed through asyncio's private `_transport`. asyncio has no public call for it. A public one would overturn this.
- Windows behaviour is unverified on Windows. A job object would be needed to end a whole tree there.
