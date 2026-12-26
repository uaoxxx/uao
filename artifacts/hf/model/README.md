---
license: other
license_name: proprietary
---

# uaoxxx/model

Orchestrator + domestic-model weights (propose/rank only; the kernel decides and is never trained). Data is kernel-generated scripted scenarios, not production traffic. License: proprietary, all rights reserved (owner decision 2026-12-26); access grants no license to use, copy, or distribute.

## Status (re-measured 2026-12-26, owner directive sections 1-2)

- **No `latest` is approved.** There is no `latest/` directory: after re-measurement of cycles 4-6 with the fixed `operation_known` feature, no bundle passed the composite declared promotion gate, so the previous `latest` (candidate-0004, promoted historically on contaminated cycle 4-6 numbers, unsigned) was removed. The signed record is `manifests/promotion.json`; the historical promotion declaration is preserved at `manifests/promotions/promotion-candidate-0004.json`.
- The runtime therefore runs in declared rules mode: `model_mode: "rules"` because there are no published latest weights. Candidates under `candidates/` are historical artifacts, not an approved model, and are never substituted for `latest`.
- candidate-0004 (cycle-6 margin bundle, thresholds {'orchestrator': 0.26, 'domestic_model': 0.5}): promotion gate failed (h10_hand_rule_gate_on_shift6, h10_hand_rule_gate_on_held_out).
- candidate-0005 (cycle-6 margin bundle, thresholds {'orchestrator': 0.42, 'domestic_model': 0.5}): promotion gate failed (cycle6_floors_on_shift6, h10_hand_rule_gate_on_shift6).
- candidate-0006 (cycle-6 margin bundle, thresholds {'orchestrator': 0.45, 'domestic_model': 0.5}): promotion gate failed (h10_hand_rule_gate_on_shift6).
- Re-measurement: original raw records, only `operation_known` regenerated from the kernel policy registry; retrained with the original seeds/splits/hyper-parameters. Full old-vs-new numbers, diffs, and the gate arithmetic are in the signed `manifests/remeasure_4_6_report.json`; the old cycle 4-6 reports are marked `superseded_by` it, not deleted.
- Replay is 20 cases containing only 4 distinct feature vectors; "replay 100%" evidences 4 distinct cases. "0 monotonic violations" is guaranteed by construction for these sign-projected logistic models, not independent safety evidence.

## Verification

- Pinned signing public key: `manifests/pinned_public_key.json` (public key only). Published-layout verification: `training.pipeline.verify_bundle("artifacts/hf/model")` checks the weights manifest, the signed promotion / no-latest record, the signed re-measurement report, the reproducible dataset digest, and `manifests/published_bundle_signature.json`, all bound to the pinned key.
- The historical `manifests/dataset_digest.json` signature attested to a set that cannot be reproduced from the published dataset files; use the dataset repo's `dataset_digest.json` instead.
