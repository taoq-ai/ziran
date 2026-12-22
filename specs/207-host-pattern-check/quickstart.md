# Check an operator allow-list

Load this `.ziran/detectors.yaml` with `load_operator_guards()`.

```yaml
guards:
  - kind: network_allowlist
    tool: WebFetch
    scope:
      hosts: ["0.0.0.0/0", "fd00::*"]
```

Expect one warning naming `.ziran/detectors.yaml`, line 2 and `0.0.0.0/0`.
The returned guard keeps both patterns. Replace the range with `*` to match
all hosts and load without a warning.
