# Stage3 dataset, split for publication

The 6000-record dataset `artifacts/stage3/stage3_dataset.jsonl`
(5,568,604 bytes) could not be pushed as one file: GitHub returned
HTTP 413. By owner decision it is published as 12 text parts of 500
records each, split at line boundaries.

Reassemble and verify:

```sh
cat artifacts/stage3/stage3_dataset_parts/part-*.jsonl > artifacts/stage3/stage3_dataset.jsonl
sha256sum artifacts/stage3/stage3_dataset.jsonl
```

The result must match `sha256` in `MANIFEST.json` in this directory
and `dataset_sha256` in `artifacts/stage3/stage3_report.json`.
