# Plan

Build the child's environment in `MCPManifestFetcher._fetch_stdio` from a constant list of names, then put the entry's `env` on top. The list is the one in the `mcp` package's stdio client. Both configuration loaders resolve references before the fetcher runs, so they do not change.

## Assumptions

- The list is copied. `mcp` is an optional extra and `watch-registry` runs without it. Making `mcp` a core dependency would overturn this.
- The list depends on the platform, as the `mcp` one does. The Windows names are unverified on Windows.
- Proxy, CA, `NODE_*` and `UV_*` variables are not on the list, because a proxy URL can hold a password and a package index URL can hold a token. A user names them in the entry.
