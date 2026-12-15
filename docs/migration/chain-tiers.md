# Migrating chain analysis

This breaking 0.x release changes which findings can fail a gate. Keep a copy
of the previous report, suppressions, and audit baseline before upgrading.

## Two tiers of chain findings (spec 180)

A gate that failed previously can pass after the upgrade. By default the gate
counts **evidenced** chains. A network allow-list or a fixed destination can
move an egress chain to **possible**. A fixed command or code argument can do
the same for execution. An approval prompt, an unproven scoped deny, and an
unrelated fixed argument leave the tier unchanged. A bare shell's description
now qualifies its network access. Its identity stays the same.

With `--typed-chains`, review both new code-tool pairs and pairs whose only
role proof was a fallback. For example, a Python interpreter can execute code
even when its ability to send data is unknown. That possible send becomes
evidenced if another permitted web tool in the same scope supports it, unless
a restriction or a no-network claim applies.

1. Run `ziran audit . --format json` before and after the upgrade. Save stdout
   as `before.json` and `after.json` respectively.
   Use the same checkout, settings and inventory snapshots. Keep the reports
   even when the audit exits with a finding.

    ```sh
    diff -u <(jq -S '.findings | map([.agent,.rule,.tools,.severity])' before.json) \
            <(jq -S '.findings | map([.agent,.rule,.tools,.severity])' after.json)
    jq '.possible_findings' after.json
    ```

2. For saved scans, compare `ziran ci scan.json` with
   `ziran ci scan.json --tier all`. Update JSON consumers to read
   `possible_tool_chains` alongside `dangerous_tool_chains`. Both tiers
   appear in SARIF. Possible rows have level `note` and retain their risk
   in properties. Older chains without a tier read as evidenced.
3. Review each inventory gap and its members. Existing evidenced suppressions
   keep their hashes. Recheck a changed hash before accepting a moved chain or
   a different inventory membership.
4. Keep version 1 for the default audit. To accept both tiers after review,
   write a separate file with `ziran audit . --tier all --write-baseline v2.json`
   and check it with `ziran audit . --tier all --baseline v2.json`. A promotion
   or a new member triggers BL003. Above 1,000 members a digest change requires
   review. Older clients need the version 1 file. Baselines exclude typed mode.

See [Tool chain analysis](../concepts/tool-chains.md) for the evidence fields
and the effect of tier selection on scans and traces.

## Hand-off edges (spec 181)

## Chain labels (spec 182)

## Exploit prior (spec 183)

## Chain targeting under declared guards (spec 184)

## Campaign scheduler (spec 185)

## Dynamic results (spec 186)
