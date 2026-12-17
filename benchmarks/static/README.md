# Static benchmark dataset card

Canary static-dev. This is a dev fixture set for checking analysis changes.
The agent declarations come from taoq-ai/ziran at 941dede5. Each item records
its source and rights. Five generated examples exercise the mutations in
mutants.py. All are model-assisted fixtures. Matching initial answers encode
synthetic expectations and cannot estimate independent reviewer agreement.
No private split or human challenge draw has been published.

Use the [rubric](rubric.md). Compare identical data versions only. Items in a
linked component share weight in the component mean. Pooled estimates are
descriptive. The paired dev heuristic has no family-wide error guarantee.
The manifest covers raw item and panel bytes and the linkage file. Protect
the canaries from training ingestion.

## Template for the first frozen release

Record version, retrieval dates, sources, licences, attribution and rights review.
List frame digests, inclusion rules, common tools, hubs, exclusions, quarantine,
component sizes, strata, bands, ordering, seeds and split digests. Describe
the pilot, rubric changes, reviewer independence, agreement audit, adjudication,
missing labels, family coverage and sampling limits. Record reserve policy and
contact for corrections. Keep private records in the private data repository.
Withhold release metrics until G-12 is lifted.

## Role calibration release inputs

Use the same private data directory for the frozen manifest, linkage,
calibration plan and labelled `panels/{cal_roles,test,reserve}/*.json`.
Register the provider with the smallest SHA-256 of UTF-8 `seed:provider_id`
in each eligible component. Use `panel:provider:tool` binding IDs and
record `provider_type` for the descriptive breakdown. Mark an operator
override on its binding with `role_override`. Omit catalogued tools from
the sampling frame.

Before freezing linkage, export the test and reserve panels without
binding labels to `panel_inputs/{test,reserve}/*.json`. In `linkage.json`
record each split's `panel_inputs_sha256` as the SHA-256 of the compact JSON
array of file SHA-256 hex strings in filename order. Use an empty array for
an empty reserve. For splits shared with systems, record `item_hashes`
by split, mapping each relative `items/<split>/<file>.json` path to its
SHA-256. These hashes let the role job verify the split without opening
system labels. Freeze the linkage digest in the public manifest.

Run `python -m benchmarks.static.issue --data DIR --out ziran_results/calibration/VERSION.json`
in the private release job. Keep the same persistent output directory across
releases so the append-only ledger records prior looks. Keep the artifact,
record and ledger private. Only the lock belongs in the public checkout.
Pull requests run `python -m benchmarks.static.check_lock`. Release verification
adds `--release --artifact FILE`.

Use regular files and UTF-8 JSON with unique keys. The 1 MiB limit applies
to each artifact, lock, manifest, plan and dev pool file.
The append-only ledger can grow across releases, so the limit applies
to each JSON line in that file.
Invalid files give exit 2. If the lock names a release for the same
data version, restore its complete ledger before reissuing. Keep every failed look.
An oversized outcome records a failed exposure. If the exposure itself cannot
fit, reconcile it manually before removing the issuance lock.

For dev review, `python -m benchmarks.label_queue --pool DIR --top 50` reads
unlabelled panel JSON files. Without a fitted artifact the dev reference
score is 0.5. Keep reviewer decisions separate from the generated queue.
