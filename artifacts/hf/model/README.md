---
license: other
license_name: proprietary
---

# uaoxxx/model

Orchestrator + domestic-model weights (propose/rank only; the kernel
decides and is never trained). Data is kernel-generated scripted
scenarios, not production traffic. License: proprietary, all rights reserved (owner decision
2026-12-26); access grants no license to use, copy, or distribute.

## Status (corrected, comprehensive audit H-04/H-05/H-06/H-10)

- `latest/` is **candidate-0004** (orchestrator decision_threshold
  0.26, domestic_model 0.5,
  `promoted_from: candidate-0004` embedded in the weights).
  candidate-0006 is the newest candidate; it is **not** latest.
- The original promotion to latest was **unsigned** (no signature, no
  approval record) and rested on cycle 4-6 numbers that are
  **contaminated** by the `operation_known` defect (T-05: the feature
  was 0 in 100% of shift/validation records) and on scripted
  scenarios, not production data, under the owner's waiver of the
  independent-reviewer requirement at these stages. The signed
  retrospective declaration is `manifests/promotion.json`; it does
  not retroactively validate that decision.
- On `shift6_evaluation` (n=600, contaminated set) the latest
  domestic model scores balanced accuracy
  0.746, **below** the
  one-line H-10 hand rule at
  0.752. Future
  promotions must pass the hand-rule promotion gate in
  `training.pipeline` (or carry a signed explicit owner exception);
  contaminated metrics are refused as a promotion basis.
- Replay is 20 cases containing only 4 distinct feature vectors;
  "replay 100%" evidences 4 distinct cases. "0 monotonic violations"
  is guaranteed by construction for these sign-projected logistic
  models, not independent safety evidence.

## Verification

- Pinned signing public key: `manifests/pinned_public_key.json`
  (public key only). Published-layout verification:
  `training.pipeline.verify_bundle("artifacts/hf/model")` checks the
  weights manifest, the signed promotion record, the reproducible
  dataset digest, and `manifests/published_bundle_signature.json`,
  all bound to the pinned key.
- `manifests/weights_manifest.json` was signed retrospectively, after
  publication; it attests to hashes at signing time, not to the state
  at first publication. `latest/weights.json` is not byte-identical
  to the candidate weights (it adds `decision_threshold` and
  `promoted_from`).
- The historical `manifests/dataset_digest.json` signature attested
  to a set that cannot be reproduced from the published dataset
  files; use the dataset repo's `dataset_digest.json` instead.
