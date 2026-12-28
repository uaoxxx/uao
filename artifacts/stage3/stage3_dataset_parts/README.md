# Stage3 dataset, split for publication

The 6000-record dataset `artifacts/stage3/stage3_dataset.jsonl`
(now 5,682,604 bytes; 5,568,604 bytes at first publication) could
not be pushed as one file: GitHub returned
HTTP 413. By owner decision it is published as 12 text parts of 500
records each, split at line boundaries.

Reassemble and verify:

```sh
cat artifacts/stage3/stage3_dataset_parts/part-*.jsonl > artifacts/stage3/stage3_dataset.jsonl
sha256sum artifacts/stage3/stage3_dataset.jsonl
```

The result must match `sha256` in `MANIFEST.json` in this directory
and `dataset_sha256` in `artifacts/stage3/stage3_report.json`.

Digest change (2026-12-28, reviewer-break N-07/N-08): the
reassembled sha256 changed from the previous value solely
because every record's `label_source` was corrected to
`implementer_formula_repeating_policy_rules_not_kernel_decision`;
features, labels and candidate weights are unchanged (verified
by before/after comparison). See `digest_change_note` in
`MANIFEST.json` for the computed old and new digests.
