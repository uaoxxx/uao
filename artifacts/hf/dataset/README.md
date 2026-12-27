---
license: other
license_name: proprietary
---

# uaoxxx/dataset

Kernel-generated scripted scenarios from several cycles (mixed
training / validation / evaluation files -- not cycle-4 data only),
not production data. License: proprietary, all rights reserved (owner decision
2026-12-26); access grants no license to use, copy, or distribute.

| file | records |
|---|---|
| `cycle6_fresh_training.jsonl` | 1200 |
| `held_out.jsonl` | 430 |
| `replay.jsonl` | 20 |
| `shift5_evaluation.jsonl` | 600 |
| `shift6_evaluation.jsonl` | 600 |
| `shift_evaluation.jsonl` | 600 |
| `train.jsonl` | 1670 |
| `validation6_threshold.jsonl` | 600 |
| `validation_threshold.jsonl` | 600 |

Total published records: 6320.

## Corrections (comprehensive audit H-03/H-09/L-09/M-03)

- `dataset_digest.json` in this repo is computed from the published
  `.jsonl` files exactly (per-file sha256 + combined sha256
  `bdb0dfc5e02507c4d97039a781d9a76fb2f3e0e7a1646474354528edb0dbb9a9`) and signed; anyone can recompute it
  with `training.data.published_dataset_digest`. CORRECTION
  (audit v3 M-12): the previous signed digest (3320 records) DOES
  reproduce from the published files with the original sort-by-id
  algorithm over train+held_out+replay+cycle6_fresh_training
  (measured by `training.data.historical_dataset_digest_reproduction`);
  the earlier declaration that it could not was wrong. It covers
  only that subset, not this whole dataset.
- Historical record ids collide: 1200
  ids (the `kernel3-*` prefix, reused for cycle-4 train/held_out and
  cycle-6 fresh training data) name different content in different
  files; 5120 unique ids over
  6320 records. Published ids are not
  rewritten; future generators emit namespace-index-contenthash ids.
- `operation_known` is constant 0 in 100% of the shift/validation
  evaluation files (`shift_evaluation`, `validation_threshold`,
  `shift5_evaluation`, `validation6_threshold`,
  `shift6_evaluation`: 3000 records) due to the T-05 defect.
  Correction (audit F-18): cycles 4-6 HAVE been re-measured
  (2026-12-26) -- but the corrected feature values are regenerated
  by code (`training.remeasure.fix_operation_known`, from the
  kernel policy registry) and are NOT in these published files,
  which are preserved byte-identical as the historical record.
  Reproducing the re-measured numbers requires the code, not the
  published `.jsonl` alone. Result: the feature changed in
  560-574 of each 600 shift/validation records, but its weight is
  0.0 in every model (monotonic projection), so retrained weights
  and all metric deltas were exactly 0.0 -- contamination was real
  in feature values, numerically inert for these models, and that
  does not generalise. Signed report:
  `uaoxxx/model` `manifests/remeasure_4_6_report.json`.
- Record `context` in the published files was assigned cyclically
  by index from a legacy vocabulary, not from the scenario
  (audit F-14), and does not match runtime shell environments
  except `company` (F-15). New generators record the actual
  scenario environment; published files are unchanged.
- `replay.jsonl` is 20 cases with only 4 distinct feature vectors.
