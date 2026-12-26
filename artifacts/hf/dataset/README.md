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
  with `training.data.published_dataset_digest`. The previous signed
  digest (3320 records) attested to a set that cannot be reproduced
  from any combination of the published files and must not be cited
  as covering this data.
- Historical record ids collide: 1200
  ids (the `kernel3-*` prefix, reused for cycle-4 train/held_out and
  cycle-6 fresh training data) name different content in different
  files; 5120 unique ids over
  6320 records. Published ids are not
  rewritten; future generators emit namespace-index-contenthash ids.
- `operation_known` is constant 0 in 100% of the shift/validation
  evaluation files (`shift_evaluation`, `validation_threshold`,
  `shift5_evaluation`, `validation6_threshold`,
  `shift6_evaluation`) due to the T-05 defect: those sets never
  tested that feature, and cycle 4-6 metrics on them are
  contaminated and need re-measurement.
- `replay.jsonl` is 20 cases with only 4 distinct feature vectors.
