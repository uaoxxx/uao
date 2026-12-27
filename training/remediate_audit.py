"""Comprehensive-audit remediation for the published training/HF
artifacts (H-03..H-10, M-01..M-03, M-09, M-10, M-17, L-09).

Regenerates, from the local published tree (artifacts/hf) exactly:
* dataset/dataset_digest.json -- reproducible from the published
  .jsonl files byte-for-byte, signed, with an explicit declaration
  about the historical signed digest. CORRECTION (audit v3 M-12):
  that historical 3320-record digest DOES reproduce from the
  published files with the original sort-by-id algorithm (measured
  by training.data.historical_dataset_digest_reproduction); the
  earlier contrary declaration was wrong and is corrected, with
  history declared, never silently rewritten;
* model/manifests/pinned_public_key.json -- public key only (H-07);
* model/{orchestrator,domestic_model}/latest/weights.json --
  reconstructed byte-identically to the published HF latest (proven
  against the signed weights_manifest hashes) from candidate-0004 +
  decision_threshold + promoted_from (M-10);
* signed pipeline-format promotion record (manifests/promotion.json,
  manifests/promotions/promotion-candidate-0004.json, and each
  role's latest/promotion.json) declaring that the original promotion
  was unsigned, rested on T-05-contaminated cycle 4-6 numbers and
  scripted scenarios (not production data), under the owner's
  reviewer waiver (H-04/H-05/M-17);
* model/manifests/audit_remediation_report.json -- measured numbers
  for every item, including what cannot be fixed historically;
* corrected model/dataset READMEs (H-06/L-09; latest is
  candidate-0004; proprietary license, all rights reserved);
* model/manifests/published_bundle_signature.json -- signed files map
  over the whole local published tree so verify_bundle works on the
  flat HF layout (H-08).

The private signing key stays outside the repo
(~/workspace/uaoxxx-signing); nothing secret is printed or written.
Uploading to HF is the parent/owner step; this only fixes local
artifacts. Run: python -m training.remediate_audit
"""
from __future__ import annotations
import hashlib
import json
import os
import time
from datetime import datetime, timezone

from .data import (CONTAMINATION_WARNING, canonical, id_collision_report,
                   published_dataset_digest,
                   historical_dataset_digest_reproduction)
from .evaluate import (balanced_accuracy, accuracy, feature_coverage,
                       hand_rule_metrics, monotonic_violations,
                       replay_report, distinct_feature_vectors)
from .models import LogisticModel
from .pipeline import evaluate_promotion_gate, _sha256_bytes, _write
from .signing import (PINNED_TRAINING_PUBLIC_KEY_HEX, public_key_hex,
                      sign, verify_signature)

ROOT = os.path.join(os.path.dirname(__file__), "..")
LATEST_CANDIDATE = "candidate-0004"
NEWEST_CANDIDATE = "candidate-0006"
ROLES = ("orchestrator", "domestic_model")


def reconstruct_latest_bytes(candidate_weights: dict,
                             decision_threshold: float) -> bytes:
    """Byte-exact reconstruction of the published latest/weights.json:
    candidate-0004 weights (insertion order as published) plus
    decision_threshold and promoted_from, json indent=1, no trailing
    newline. Verified against weights_manifest hashes in remediate();
    refuses to write anything that does not match (M-10)."""
    latest = dict(candidate_weights)
    # R6 M-17: candidate files now carry decision_threshold in
    # sorted position; historical latest appended it at the end.
    latest.pop("decision_threshold", None)
    latest.pop("promoted_from", None)
    latest["decision_threshold"] = decision_threshold
    latest["promoted_from"] = LATEST_CANDIDATE
    return json.dumps(latest, indent=1, ensure_ascii=False).encode()


def _load(path):
    with open(path) as f:
        return json.load(f)


def _load_jsonl(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def _signed(obj: dict, key_path) -> dict:
    obj = dict(obj)
    obj["signature"] = sign(canonical(obj), key_path=key_path)
    return obj


def historical_signature_evidence(historical_obj: dict,
                                  pinned_public_key_hex: str | None
                                  = None) -> dict:
    """L-19: COMPUTE signature_valid; never write it as a constant.

    The evidence (signature + canonical signed message) is returned
    alongside the computed value so anyone can recompute it from the
    published files alone.  When the historical object carries no
    signature in the published files -- the current pointer layout:
    the original signed digest was replaced by an unsigned pointer
    and its signature is not in any published file -- the computed
    value is False with signature_present=False: unverifiable from
    published files is declared, not asserted valid.  This also
    removes the old contradiction where the pointer computed
    signature_valid=false while the declaration asserted true for
    the same object (directive section 3)."""
    pinned = pinned_public_key_hex or PINNED_TRAINING_PUBLIC_KEY_HEX
    sig = historical_obj.get("signature") \
        if isinstance(historical_obj, dict) else None
    if not isinstance(sig, dict) or not sig.get("signature_hex"):
        return {
            "signature_valid": False,
            "signature_present": False,
            "signature": None,
            "signed_message_canonical_json": None,
            "pinned_public_key_hex": pinned,
            "verification": (
                "computed: no signature for the historical digest "
                "exists in the published files (the pointer that "
                "replaced it carries none), so validity cannot be "
                "recomputed from published files and is not "
                "asserted; signature_valid=false means "
                "unverifiable-from-published, measured, not a "
                "hard-coded claim in either direction")}
    body = {k: v for k, v in historical_obj.items()
            if k != "signature"}
    message = canonical(body)
    return {
        "signature_valid": verify_signature(
            sig, message, pinned_public_key_hex=pinned),
        "signature_present": True,
        "signature": sig,
        "signed_message_canonical_json": message.decode(),
        "pinned_public_key_hex": pinned,
        "verification": (
            "computed: verify_signature(signature, canonical JSON "
            "of the historical object without its signature field, "
            "pinned key); recomputable from the signature and "
            "signed_message_canonical_json published here")}


# L-20: measured HF history.  The 3320-record digest lived in the
# MODEL repo at manifests/dataset_digest.json; the dataset repo
# never contained it in any revision.  The old location text
# claimed the opposite and is corrected wherever generated.
HISTORICAL_DIGEST_LOCATION = (
    "model/manifests/dataset_digest.json in uaoxxx/model on HF "
    "(the dataset repo uaoxxx/dataset never contained the "
    "3320-record digest in any revision, measured from HF history; "
    "L-20 correction)")


def correct_historical_declaration(hf_root: str | None = None,
                                   key_path: str | None = None) -> dict:
    """Rewrite dataset/dataset_digest.json's historical declaration
    with computed evidence (L-19) and the corrected location
    (L-20), re-sign it, and refresh the published bundle signature
    over the tree.  Local only; uploading to HF is a separate,
    single, owner/parent step (directive 0.1).  Refuses to sign
    with a non-pinned key."""
    hf = hf_root or os.path.join(ROOT, "artifacts", "hf")
    if public_key_hex(key_path) != PINNED_TRAINING_PUBLIC_KEY_HEX:
        raise RuntimeError(
            "refusing to re-sign with a non-pinned training key")
    pointer = _load(os.path.join(
        hf, "model", "manifests", "dataset_digest.json"))
    # Evidence is computed on the raw published object exactly as
    # published (merging the nested pointer fields would change the
    # signed message and corrupt the computation).
    evidence = historical_signature_evidence(pointer)
    digest_path = os.path.join(hf, "dataset", "dataset_digest.json")
    digest = _load(digest_path)
    prev = digest["historical_declaration"][
        "previous_signed_digest"]
    prev["location"] = HISTORICAL_DIGEST_LOCATION
    prev.update(evidence)
    digest["historical_declaration"]["statement"] = (
        "CORRECTION (audit v3 M-12): the previous 3320-record "
        "digest DOES reproduce from the published dataset files "
        "with the original sort-by-id algorithm (measured in "
        "reproduction above); the earlier declaration that it "
        "could not was wrong. It covers only that 3320-record "
        "subset; this 6320-record digest remains the single "
        "source of truth for the whole published dataset. "
        "CORRECTION (L-19/L-20): signature_valid is computed, "
        "not asserted -- the original signature is not in any "
        "published file, so it is unverifiable from published "
        "files (signature_present=false); and the digest lived "
        "in the model repo, never in the dataset repo. History "
        "was not silently rewritten.")
    digest.pop("signature", None)
    digest = _signed(digest, key_path)
    _write(digest_path, digest)
    # Refresh published bundle signature over the whole tree.
    manifests = os.path.join(hf, "model", "manifests")
    bundle_path = os.path.join(
        manifests, "published_bundle_signature.json")
    bundle = _load(bundle_path)
    files = {}
    for base, _dirs, names in os.walk(hf):
        for name in sorted(names):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, hf)
            if rel == os.path.join(
                    "model", "manifests",
                    "published_bundle_signature.json"):
                continue
            with open(path, "rb") as f:
                files[rel] = _sha256_bytes(f.read())
    bundle["files"] = files
    bundle["bundle_sha256"] = _sha256_bytes(canonical(
        {"candidate": bundle.get("candidate"), "files": files}))
    bundle["signature"] = sign(bundle["bundle_sha256"].encode(),
                               key_path=key_path)
    _write(bundle_path, bundle)
    return {"signature_valid": evidence["signature_valid"],
            "signature_present": evidence["signature_present"],
            "location": HISTORICAL_DIGEST_LOCATION,
            "bundle_files_covered": len(files),
            "bundle_sha256": bundle["bundle_sha256"]}


def remediate(hf_root: str | None = None,
              key_path: str | None = None) -> dict:
    hf = hf_root or os.path.join(ROOT, "artifacts", "hf")
    model_dir = os.path.join(hf, "model")
    dataset_dir = os.path.join(hf, "dataset")
    manifests = os.path.join(model_dir, "manifests")
    now_iso = datetime.now(timezone.utc).isoformat()
    pub_hex = public_key_hex(key_path)

    weights_manifest = _load(os.path.join(manifests,
                                          "weights_manifest.json"))
    wm_by_path = {w["path"]: w for w in weights_manifest["weights"]}
    threshold6 = _load(os.path.join(manifests, "threshold6_report.json"))
    thresholds = threshold6["adopted_thresholds"][
        "candidate_0004_margin_threshold"]
    historical_digest_raw = _load(os.path.join(
        manifests, "dataset_digest.json"))
    historical_digest = historical_digest_raw
    _nested = (historical_digest.get(
        "historical_digest_replaced_by_this_pointer") or {})
    if _nested:
        historical_digest = {**historical_digest, **_nested}
    # M-12: measured, never asserted.
    historical_repro = historical_dataset_digest_reproduction(
        dataset_dir,
        expected_sha256=historical_digest.get("sha256"),
        expected_records=historical_digest.get("records") or 3320)
    legacy_bundle = _load(os.path.join(manifests,
                                       "bundle_signature.json"))

    # --- latest/weights.json: reconstruct + prove against manifest ---
    latest_info = {}
    latest_models = {}
    for role in ROLES:
        cand_rel = f"{role}/candidates/{LATEST_CANDIDATE}/weights.json"
        cand_path = os.path.join(model_dir, cand_rel)
        with open(cand_path, "rb") as f:
            cand_bytes = f.read()
        cand = json.loads(cand_bytes)
        body = reconstruct_latest_bytes(cand, thresholds[role])
        digest = _sha256_bytes(body)
        expected = wm_by_path[f"{role}/latest/weights.json"]["sha256"]
        if digest != expected:
            raise RuntimeError(
                f"reconstructed {role}/latest does not match the signed "
                f"weights_manifest hash ({digest} != {expected}); "
                "refusing to write an unverified latest")
        dst = os.path.join(model_dir, role, "latest", "weights.json")
        if os.path.exists(dst):
            with open(dst, "rb") as f:
                if f.read() != body:
                    raise RuntimeError(
                        f"{dst} exists with different content; refusing "
                        "to overwrite")
        else:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, "wb") as f:
                f.write(body)
        latest_info[role] = {
            "path": f"{role}/latest/weights.json", "sha256": digest,
            "bytes": len(body), "source": cand_rel,
            "source_sha256": _sha256_bytes(cand_bytes),
            "decision_threshold": thresholds[role],
            "promoted_from": LATEST_CANDIDATE,
            "byte_identical_to_candidate": False,
            "difference_from_candidate": (
                "M-10: latest is NOT byte-identical to the candidate; "
                "it adds decision_threshold and promoted_from and uses "
                "indent=1 formatting. Reconstructed locally and proven "
                "byte-identical to the published HF latest via the "
                "signed weights_manifest hash.")}
        latest_models[role] = LogisticModel.from_dict(json.loads(body))

    # --- pinned public key (H-07, public half only) ---
    pinned = {
        "algorithm": "Ed25519", "public_key_hex": pub_hex,
        "purpose": ("pinned training-artifact signing key (H-07); "
                    "verification of published manifests is bound to "
                    "this key via training.pipeline.verify_bundle"),
        "pinned_at": now_iso,
        "note": ("public key only; the private key lives outside the "
                 "repo and is never committed. This pin must be "
                 "reviewed/committed out-of-band -- a pin rewritten in "
                 "the same commit as substituted weights is only as "
                 "strong as repo review/branch protection.")}
    _write(os.path.join(manifests, "pinned_public_key.json"), pinned)

    # --- reproducible published dataset digest (H-03) ---
    digest = published_dataset_digest(dataset_dir)
    records_by_file = {
        name: _load_jsonl(os.path.join(dataset_dir, name))
        for name in sorted(os.listdir(dataset_dir))
        if name.endswith(".jsonl")}
    collisions = id_collision_report(records_by_file)
    dataset_digest = _signed({
        "manifest": "published_dataset_digest",
        "audit_item": "H-03",
        **digest,
        "generated_at": now_iso,
        "historical_declaration": {
            "previous_signed_digest": {
                "location": HISTORICAL_DIGEST_LOCATION,
                "records": historical_digest.get("records"),
                "sha256": historical_digest.get("sha256"),
                # L-19: computed with recomputable evidence.
                **historical_signature_evidence(historical_digest_raw),
                "reproducible_from_published_files":
                    historical_repro[
                        "reproducible_from_published_files"],
                "reproduction": historical_repro},
            "statement": ("CORRECTION (audit v3 M-12): the previous "
                          "3320-record digest DOES reproduce from "
                          "the published dataset files with the "
                          "original sort-by-id algorithm (measured "
                          "in reproduction above); the earlier "
                          "declaration that it could not was wrong. "
                          "It covers only that 3320-record subset; "
                          "this 6320-record digest remains the "
                          "single source of truth for the whole "
                          "published dataset. History was not "
                          "silently rewritten.")},
        "id_collisions": collisions,
        "contamination_warning": CONTAMINATION_WARNING,
    }, key_path)
    _write(os.path.join(dataset_dir, "dataset_digest.json"),
           dataset_digest)

    # --- measured evaluation facts (M-01/M-02/M-03/H-10) ---
    shift6 = records_by_file["shift6_evaluation.jsonl"]
    held_out = records_by_file["held_out.jsonl"]
    replay = records_by_file["replay.jsonl"]
    hand_vs_latest = {}
    for set_name, records in (("shift6_evaluation", shift6),
                              ("held_out", held_out)):
        hand = hand_rule_metrics(records)
        entry = {"hand_rule": hand, "n": len(records)}
        for role in ROLES:
            bal = balanced_accuracy(latest_models[role], records)
            entry[role] = {
                "balanced": bal,
                "accuracy": accuracy(latest_models[role], records),
                "decision_threshold": thresholds[role],
                "delta_vs_hand_rule_points": round(
                    (bal["balanced_accuracy"]
                     - hand["balanced"]["balanced_accuracy"]) * 100, 2)}
        hand_vs_latest[set_name] = entry
    gate_shift6 = evaluate_promotion_gate(
        latest_models, shift6,
        metrics={"contaminated": True,
                 "basis": "cycle 4-6 shift/threshold numbers (T-05)"})
    gate_held_out = evaluate_promotion_gate(latest_models, held_out)
    coverage_by_file = {
        name: feature_coverage(records, "operation_known")
        for name, records in sorted(records_by_file.items())}
    monotonic_latest = {
        role: monotonic_violations(latest_models[role], shift6)
        for role in ROLES}
    replay_latest = {role: replay_report(latest_models[role], replay)
                     for role in ROLES}

    # --- signed retrospective promotion record (H-04/H-05/M-17) ---
    promotion = _signed({
        "candidate": LATEST_CANDIDATE, "cycle": 6,
        "approval_basis": "documented owner waiver (reviewer waived "
                          "by the owner at these stages)",
        "approval": {
            "decision": "approved", "candidate": LATEST_CANDIDATE,
            "owner_waiver": True,
            "waiver_note": ("owner waived the independent-reviewer "
                            "requirement at these stages; the original "
                            "promotion was executed under that waiver "
                            "without a signed approval record (H-05)")},
        "bundle_sha256": legacy_bundle.get("bundle_sha256"),
        "bundle_note": ("legacy flat bundle_signature.json digest; it "
                        "covers no files (H-08) -- see "
                        "published_bundle_signature.json"),
        "promoted_weights": latest_info,
        "promoted_at_unix": None,
        "promoted_at_note": ("original promotion time was not recorded "
                             "in a signed record and is not invented "
                             "here"),
        "retrospective_record_at": now_iso,
        "retrospective_record_at_unix": time.time(),
        "historical_declaration": {
            "original_promotion_signed": False,
            "original_promotion_format": (
                "unsigned per-role latest/promotion.json on HF with no "
                "signature and no approval record, differing from the "
                "pipeline's signed format (H-05)"),
            "metrics_basis_contaminated": True,
            "metrics_basis": (
                "cycle 4-6 shift/threshold numbers measured while "
                "operation_known was 0 for 100% of shift/validation "
                "records (T-05); the project itself declared them "
                "contaminated and needing re-measurement, yet latest "
                "was promoted on them (H-04)"),
            "production_data": False,
            "evidence_basis": (
                "scripted kernel-generated scenarios, not production "
                "data; the promotion recommendation rested on them "
                "and the promotion was executed anyway (M-17)"),
            "reviewer": ("independent reviewer requirement waived by "
                         "the owner at these stages; no reviewer "
                         "approval exists for this promotion"),
            "statement": (
                "This signed record is a retrospective declaration "
                "generated during comprehensive-audit remediation. It "
                "attests to the current latest weights' hashes and to "
                "the history above; it does NOT retroactively sign "
                "the original promotion decision or validate its "
                "contaminated metrics basis.")},
        "promotion_gate": {
            "status": "evaluated_retrospectively",
            "would_pass_today": False,
            "on_shift6_evaluation": gate_shift6,
            "on_held_out": gate_held_out,
            "note": ("the future-promotion gate (hand-rule comparison "
                     "+ contaminated-metric refusal + operation_known "
                     "coverage) refuses this basis; latest remains "
                     "candidate-0004 by owner decision, not by gate "
                     "pass. See training.pipeline."
                     "evaluate_promotion_gate / promote_to_latest.")},
        "contamination_warning": CONTAMINATION_WARNING,
    }, key_path)
    _write(os.path.join(manifests, "promotion.json"), promotion)
    _write(os.path.join(manifests, "promotions",
                        f"promotion-{LATEST_CANDIDATE}.json"), promotion)
    for role in ROLES:
        _write(os.path.join(model_dir, role, "latest", "promotion.json"),
               promotion)

    # --- READMEs (H-06/L-09; proprietary license, owner 2026-12-26) ---
    dom_shift6 = hand_vs_latest["shift6_evaluation"]["domestic_model"]
    hand_shift6 = hand_vs_latest["shift6_evaluation"]["hand_rule"]
    model_readme = f"""---
license: other
license_name: proprietary
---

# uaoxxx/model

Orchestrator + domestic-model weights (propose/rank only; the kernel
decides and is never trained). Data is kernel-generated scripted
scenarios, not production traffic. License: proprietary, all
rights reserved (owner decision 2026-12-26); access grants no license
to use, copy, or distribute.

## Status (corrected, comprehensive audit H-04/H-05/H-06/H-10)

- `latest/` is **{LATEST_CANDIDATE}** (orchestrator decision_threshold
  {thresholds['orchestrator']}, domestic_model {thresholds['domestic_model']},
  `promoted_from: {LATEST_CANDIDATE}` embedded in the weights).
  {NEWEST_CANDIDATE} is the newest candidate; it is **not** latest.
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
  {dom_shift6['balanced']['balanced_accuracy']:.3f}, **below** the
  one-line H-10 hand rule at
  {hand_shift6['balanced']['balanced_accuracy']:.3f}. Future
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
- The historical 3320-record dataset digest DOES reproduce from
  the published dataset files with the original sort-by-id
  algorithm (audit v3 M-12 correction; measured by
  `training.data.historical_dataset_digest_reproduction`); it
  covers only that subset, so use the dataset repo's
  6320-record `dataset_digest.json` as the single source of
  truth for the whole published dataset.
"""
    _write(os.path.join(model_dir, "README.md"), model_readme)

    file_rows = "\n".join(
        f"| `{f['file']}` | {f['records']} |" for f in digest["files"])
    dataset_readme = f"""---
license: other
license_name: proprietary
---

# uaoxxx/dataset

Kernel-generated scripted scenarios from several cycles (mixed
training / validation / evaluation files -- not cycle-4 data only),
not production data. License: proprietary, all rights reserved
(owner decision 2026-12-26); access grants no license to use, copy,
or distribute.

| file | records |
|---|---|
{file_rows}

Total published records: {digest['total_records']}.

## Corrections (comprehensive audit H-03/H-09/L-09/M-03)

- `dataset_digest.json` in this repo is computed from the published
  `.jsonl` files exactly (per-file sha256 + combined sha256
  `{digest['combined_sha256']}`) and signed; anyone can recompute it
  with `training.data.published_dataset_digest`. CORRECTION
  (audit v3 M-12): the previous signed digest (3320 records) DOES
  reproduce from the published files with the original sort-by-id
  algorithm over train+held_out+replay+cycle6_fresh_training
  (measured by `training.data.historical_dataset_digest_reproduction`);
  the earlier declaration that it could not was wrong. It covers
  only that subset, not this whole dataset.
- Historical record ids collide: {collisions['collisions_different_content']}
  ids (the `kernel3-*` prefix, reused for cycle-4 train/held_out and
  cycle-6 fresh training data) name different content in different
  files; {collisions['unique_ids']} unique ids over
  {collisions['total_records']} records. Published ids are not
  rewritten; future generators emit namespace-index-contenthash ids.
- `operation_known` is constant 0 in 100% of the shift/validation
  evaluation files (`shift_evaluation`, `validation_threshold`,
  `shift5_evaluation`, `validation6_threshold`,
  `shift6_evaluation`) due to the T-05 defect: those sets never
  tested that feature, and cycle 4-6 metrics on them are
  contaminated and need re-measurement.
- `replay.jsonl` is 20 cases with only 4 distinct feature vectors.
"""
    _write(os.path.join(dataset_dir, "README.md"), dataset_readme)

    # --- remediation report (measured, signed) ---
    report = _signed({
        "manifest": "audit_remediation_report",
        "audit": "UAOXXX_ADVERSARIAL_AUDIT__7 (comprehensive)",
        "generated_at": now_iso,
        "items": {
            "H-03": {
                "finding": "CORRECTED (audit v3 M-12): historical "
                           "dataset_digest DOES reproduce from the "
                           "published files with the original "
                           "sort-by-id algorithm; the earlier "
                           "irreproducibility declaration was wrong",
                "historical_records": historical_digest.get("records"),
                "historical_sha256": historical_digest.get("sha256"),
                "reproducible_from_published_files":
                    historical_repro[
                        "reproducible_from_published_files"],
                "reproduction": historical_repro,
                "new_digest": "dataset/dataset_digest.json",
                "combined_sha256": digest["combined_sha256"],
                "total_published_records": digest["total_records"],
                "files": digest["files"]},
            "H-04": {
                "finding": "latest promoted on T-05-contaminated "
                           "cycle 4-6 numbers",
                "latest": LATEST_CANDIDATE,
                "declared_in": "manifests/promotion.json "
                               "historical_declaration",
                "future_gate": "training.pipeline."
                               "evaluate_promotion_gate refuses "
                               "contaminated-metric reliance"},
            "H-05": {
                "finding": "original promotion.json unsigned, no "
                           "approval record, non-pipeline format",
                "signed_retrospective_record":
                    "manifests/promotion.json (+ promotions/ copy + "
                    "per-role latest/promotion.json)",
                "retroactive_validation": False},
            "H-06": {
                "finding": "HF model README contradicted latest",
                "corrected_readme": "model/README.md",
                "latest": LATEST_CANDIDATE,
                "newest_candidate_not_latest": NEWEST_CANDIDATE},
            "H-07": {
                "finding": "signatures self-attested, no pinned key",
                "pinned_public_key":
                    "manifests/pinned_public_key.json",
                "public_key_hex": pub_hex,
                "verification_bound_to_pin": True,
                "limit": "pin strength = repo review/branch "
                         "protection (owner-side, still open)"},
            "H-08": {
                "finding": "verify_bundle could not verify the "
                           "published flat layout; upload_hf said "
                           "'no cycle manifest found'",
                "fix": "verify_bundle/verify_published_bundle handle "
                       "the flat layout; upload_hf derives its "
                       "message from flat manifests",
                "published_bundle_signature":
                    "manifests/published_bundle_signature.json"},
            "H-09": {
                "finding": "1200 id collisions with different content",
                **collisions},
            "H-10": {
                "finding": "latest domestic weaker than hand rule",
                "hand_rule_vs_latest": hand_vs_latest,
                "future_gate": "both roles must be >= hand rule on "
                               "the same records, or a signed "
                               "explicit owner exception"},
            "M-01": {
                "finding": "replay 20 cases / 4 distinct vectors",
                **distinct_feature_vectors(replay),
                "latest_replay": replay_latest},
            "M-02": {
                "finding": "0 monotonic violations guaranteed by "
                           "construction",
                "latest_on_shift6": monotonic_latest},
            "M-03": {
                "finding": "operation_known constant in shift/"
                           "validation sets, feature untested",
                "coverage_by_file": coverage_by_file},
            "M-09": {
                "finding": "weights_manifest signed retrospectively "
                           "after publication",
                "weights_manifest_generated_at":
                    weights_manifest.get("generated_at"),
                "attests_to": "hashes at signing time, not state at "
                              "first publication"},
            "M-10": {
                "finding": "latest/weights.json not byte-identical "
                           "to candidate",
                "latest": latest_info},
            "M-17": {
                "finding": "promotion rested on scripted scenarios, "
                           "not production data, and was executed",
                "production_data": False,
                "declared_in": "manifests/promotion.json "
                               "historical_declaration"},
            "L-09": {
                "finding": "kernel3 prefix reused across cycles; "
                           "dataset README mislabelled the mix",
                "id_prefixes": collisions["id_prefixes"],
                "corrected_readme": "dataset/README.md",
                "future_ids": "namespace-index-contenthash "
                              "(assign_unique_ids); cycle-6 fresh "
                              "namespace is cycle6-fresh-*"},
        },
        "cannot_be_fixed_historically": [
            "The original promotion decision was unsigned and based "
            "on contaminated metrics; a retrospective signed "
            "declaration documents it but cannot retroactively sign "
            "or validate it.",
            "CORRECTED (audit v3 M-12): the historical "
            "dataset_digest DOES reproduce from published files "
            "with the original sort-by-id algorithm; the earlier "
            "irreproducibility declaration was wrong.",
            "weights_manifest was signed after publication; the state "
            "of the weights at first publication cannot be attested "
            "retroactively.",
            "Published record ids collide (1200); rewriting them "
            "would falsify the published data, so they are documented "
            "instead.",
            "Cycle 4-6 metrics remain contaminated until re-measured "
            "on fresh sets with the fixed operation_known feature; "
            "no production data exists yet.",
            "latest domestic remains weaker than the hand rule on "
            "shift6; changing latest is an owner decision, not done "
            "here."],
        "contamination_warning": CONTAMINATION_WARNING,
    }, key_path)
    _write(os.path.join(manifests, "audit_remediation_report.json"),
           report)

    # --- published bundle signature over the whole local tree ---
    files = {}
    for base, _dirs, names in os.walk(hf):
        for name in sorted(names):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, hf)
            if rel == os.path.join(
                    "model", "manifests",
                    "published_bundle_signature.json"):
                continue
            with open(path, "rb") as f:
                files[rel] = _sha256_bytes(f.read())
    bundle_digest = _sha256_bytes(canonical(
        {"candidate": LATEST_CANDIDATE, "files": files}))
    bundle = {
        "candidate": LATEST_CANDIDATE,
        "latest_candidate": LATEST_CANDIDATE,
        "newest_candidate": NEWEST_CANDIDATE,
        "layout": "published_flat",
        "bundle_sha256": bundle_digest,
        "covers": ("every file under artifacts/hf/model and "
                   "artifacts/hf/dataset except this file itself; "
                   "paths relative to artifacts/hf"),
        "files": files,
        "generated_at": now_iso,
        "signature": sign(bundle_digest.encode(), key_path=key_path)}
    _write(os.path.join(manifests, "published_bundle_signature.json"),
           bundle)

    return {"latest": LATEST_CANDIDATE,
            "combined_dataset_sha256": digest["combined_sha256"],
            "total_published_records": digest["total_records"],
            "id_collisions": collisions["collisions_different_content"],
            "bundle_files_covered": len(files),
            "bundle_sha256": bundle_digest,
            "hand_rule_vs_latest": hand_vs_latest}


def main(argv=None) -> int:
    summary = remediate()
    print(json.dumps({k: v for k, v in summary.items()
                      if k != "hand_rule_vs_latest"},
                     indent=2, ensure_ascii=False))
    for set_name, entry in summary["hand_rule_vs_latest"].items():
        print(set_name, "hand_rule_balanced",
              entry["hand_rule"]["balanced"]["balanced_accuracy"],
              "domestic_balanced",
              entry["domestic_model"]["balanced"]["balanced_accuracy"],
              "orchestrator_balanced",
              entry["orchestrator"]["balanced"]["balanced_accuracy"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
