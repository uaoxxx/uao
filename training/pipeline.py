"""Joint training cycles: collect -> freeze+sign -> train both on the same
snapshot -> evaluate -> candidate artifacts + signed manifests + anchor.

Cycle 1: labelled seed data. Cycle 2: kernel-generated outcomes (scripted
scenarios actually run through ToolGateway; not production traffic), plus
an explicit comparison against the previous candidate on the same held-out
set. Promotion to latest is a separate explicit step
(``promote_to_latest`` with an approval record -- svvvuy, or the owner's
documented waiver for these stages -- and an explicit out_root); training
itself never promotes.
"""
from __future__ import annotations
import hashlib, json, os, shutil, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.audit import AuditChain, ExternalAnchor  # noqa: E402
from .data import (CONTAMINATION_WARNING, HISTORICAL_DIGEST_RECORDS,
                   HISTORICAL_DIGEST_SHA256, collect_seed,
                   golden_replay_cases, split, freeze_dataset, canonical,
                   historical_dataset_digest_reproduction)
from .kernel_scenarios import collect_kernel_outcomes
from .models import make_orchestrator, make_domestic, LogisticModel
from .evaluate import (evaluate, accuracy, balanced_accuracy,
                       feature_coverage, hand_rule_metrics,
                       monotonic_violations, replay_report)
from .signing import (PINNED_TRAINING_PUBLIC_KEY_HEX,
                      load_pinned_public_key, sign, verify_signature,
                      verify_signed_dict)

ROOT = os.path.join(os.path.dirname(__file__), "..")
CANDIDATE_ID = "candidate-0001"  # cycle-1 default (back-compat for tests)
# Pre-declared BEFORE cycle-3 results are seen (declared in code + docs):
PROMOTION_THRESHOLD = {
    "min_delta_points": 3.0,
    "rule": ("recommend promotion only if BOTH models gain >= +3.0 points "
             "vs candidate-0001/latest on the same held-out, OR one gains "
             ">= +3.0 and the other does not regress; AND monotonic "
             "violations == 0 AND replay == 100% for both"),
    "declared": "before cycle-3 training/evaluation"}

class PromotionRefused(Exception):
    pass

class ManifestConflict(RuntimeError):
    """Refusing to overwrite a preserved per-cycle manifest (T-04)."""

def _serialized(obj) -> bytes:
    """Exact bytes _write puts on disk, so hashes are externally checkable."""
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj)
    if isinstance(obj, str):
        return obj.encode()
    return json.dumps(obj, indent=2, ensure_ascii=False,
                      sort_keys=True).encode()

def _sha256_bytes(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()

def _write_no_overwrite_different(path: str, obj) -> None:
    """T-04: preserved artifacts may be rewritten only byte-identically."""
    body = _serialized(obj)
    if os.path.exists(path):
        with open(path, "rb") as f:
            if f.read() != body:
                raise ManifestConflict(
                    f"refusing to overwrite preserved artifact {path} "
                    "with different content (T-04); use a new cycle/"
                    "candidate instead")
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(body)

def write_cycle_artifacts(out: str, cycle: int, candidate: str,
                          weights_by_role: dict, manifests: dict,
                          extra_files: dict | None = None,
                          signing_key_path: str | None = None,
                          allow_key_generation: bool = False) -> dict:
    """Write candidate weights + per-cycle manifests as one signed bundle.

    T-01/T-02: weights.json files are hashed (sha256 over exact file
    bytes) into weights_manifest.json, and the signed bundle digest
    covers BOTH every manifest and every weights file (path -> sha256
    map in bundle_signature.json), so substituted weights are detected.
    T-04: manifests are preserved under model/manifests/cycle-XXXX/ and
    never overwritten with different content; model/manifests/*.json is
    only a latest-cycle mirror for back-compat readers.
    """
    model_dir = os.path.join(out, "model")
    cycle_dir_name = f"cycle-{cycle:04d}"
    weights_info = {}
    files: dict[str, str] = {}
    for role, weights in sorted(weights_by_role.items()):
        rel = f"{role}/candidates/{candidate}/weights.json"
        body = _serialized(weights)
        weights_info[role] = {"path": rel, "sha256": _sha256_bytes(body),
                              "bytes": len(body)}
        files[rel] = weights_info[role]["sha256"]
    manifests = dict(manifests)
    manifests["weights_manifest.json"] = {
        "candidate": candidate, "cycle": cycle, "weights": weights_info,
        "hash_method": "sha256 over exact weights.json file bytes",
        "contamination_warning": CONTAMINATION_WARNING}
    for name, obj in manifests.items():
        files[f"manifests/{cycle_dir_name}/{name}"] = _sha256_bytes(
            _serialized(obj))
    for name, obj in (extra_files or {}).items():
        files[f"manifests/{cycle_dir_name}/{name}"] = _sha256_bytes(
            _serialized(obj))
    bundle_digest = _sha256_bytes(canonical(
        {"candidate": candidate, "cycle": cycle, "files": files}))
    bundle = {"candidate": candidate, "cycle": cycle,
              "bundle_sha256": bundle_digest,
              "covers": ("weights.json for every role + every manifest "
                         "in manifests/" + cycle_dir_name + "/ "
                         "(bundle_signature.json itself excluded)"),
              "files": files,
              "signature": sign(bundle_digest.encode(),
                                key_path=signing_key_path,
                                allow_generation=allow_key_generation)}
    manifests["bundle_signature.json"] = bundle
    # Weights: preserved per candidate, never silently replaced.
    for role, weights in weights_by_role.items():
        _write_no_overwrite_different(
            os.path.join(model_dir, role, "candidates", candidate,
                         "weights.json"), weights)
    cycle_dir = os.path.join(model_dir, "manifests", cycle_dir_name)
    for name, obj in manifests.items():
        _write_no_overwrite_different(os.path.join(cycle_dir, name), obj)
    for name, obj in (extra_files or {}).items():
        _write_no_overwrite_different(os.path.join(cycle_dir, name), obj)
    # Latest-cycle mirror (back-compat); preserved copies live above.
    for name, obj in manifests.items():
        _write(os.path.join(model_dir, "manifests", name), obj)
    return bundle

def _resolve_model_dir(out: str) -> str:
    """Accept an hf root (containing model/) or a model dir directly
    (containing manifests/) -- the published HF layout is the latter."""
    if os.path.isdir(os.path.join(out, "model", "manifests")):
        return os.path.join(out, "model")
    if os.path.isdir(os.path.join(out, "manifests")):
        return out
    return os.path.join(out, "model")

def _load_json(path):
    with open(path) as f:
        return json.load(f)

def _bundle_pin_consistency(manifests_dir: str,
                            pinned: str | None = None) -> dict:
    """R6 H-05: the verification trust root is the code constant
    PINNED_TRAINING_PUBLIC_KEY_HEX (same key the runtime pins in
    src/uaoxxx/models.py), never a file inside the bundle under
    verification -- a bundle-sourced pin let a fully forged bundle
    (substituted weights + attacker key + re-signed manifests) pass
    with pinned_key_checked=True. The bundle's own
    pinned_public_key.json, when present, is compared against the
    constant as a consistency check only; a difference is a
    verification failure, and its absence never weakens the binding
    (signatures are checked against the constant either way)."""
    pinned = pinned or PINNED_TRAINING_PUBLIC_KEY_HEX
    declared = load_pinned_public_key(
        path=os.path.join(manifests_dir, "pinned_public_key.json"))
    return {"present": declared is not None,
            "matches_code_pin": declared == pinned
            if declared is not None else None,
            "declared_public_key_hex": declared,
            "code_pinned_public_key_hex": pinned,
            "trust_root": "training.signing.PINNED_TRAINING_PUBLIC_KEY_HEX"
                          " (code constant, = runtime pin)"}

def verify_bundle(out: str, cycle: int | None = None,
                  pinned_public_key_hex: str | None = None) -> dict:
    """External verification (T-01 + comprehensive audit H-08).

    Two layouts:
    * per-cycle bundle (manifests/cycle-XXXX/bundle_signature.json with
      a files map): recompute every covered file hash and verify the
      bundle signature, bound to the code-pinned key
      (training.signing.PINNED_TRAINING_PUBLIC_KEY_HEX, R6 H-05); a
      pinned_public_key.json inside the bundle is only checked for
      consistency with that constant, never trusted.
    * published flat layout (artifacts/hf/model as on HF: flat
      manifests/, candidates/, latest/, no cycle-XXXX directory):
      verify_published_bundle -- weights_manifest hashes, signed
      promotion record, reproducible dataset digest, pinned key.
      cycle may be omitted, or given for a cycle whose directory does
      not exist in the published tree.
    Anyone with the artifact tree can run this; no training state."""
    model_dir = _resolve_model_dir(out)
    if cycle is not None:
        path = os.path.join(model_dir, "manifests", f"cycle-{cycle:04d}",
                            "bundle_signature.json")
        if os.path.exists(path):
            bundle = _load_json(path)
            if "files" in bundle and "candidate" in bundle:
                return _verify_cycle_bundle(
                    model_dir, bundle, cycle,
                    pinned_public_key_hex=pinned_public_key_hex)
    return verify_published_bundle(
        out, pinned_public_key_hex=pinned_public_key_hex)

def _verify_cycle_bundle(model_dir: str, bundle: dict, cycle: int,
                         pinned_public_key_hex: str | None = None) -> dict:
    # Default trust root is the code constant (published bundles).
    # An explicit argument is for local bundles signed by a local
    # operator key; it is reported as source="arg", never silently
    # read from inside the bundle (R6 H-05).
    pinned = pinned_public_key_hex or PINNED_TRAINING_PUBLIC_KEY_HEX
    pin_check = _bundle_pin_consistency(
        os.path.join(model_dir, "manifests"), pinned)
    mismatches = []
    if pin_check["present"] and not pin_check["matches_code_pin"]:
        mismatches.append({
            "path": "manifests/pinned_public_key.json",
            "problem": "bundle pin differs from the code-pinned key "
                       "(R6 H-05); the bundle pin is not a trust root"})
    for rel, expected in sorted(bundle["files"].items()):
        fpath = os.path.join(model_dir, rel)
        if not os.path.exists(fpath):
            mismatches.append({"path": rel, "problem": "missing"})
            continue
        with open(fpath, "rb") as f:
            actual = _sha256_bytes(f.read())
        if actual != expected:
            mismatches.append({"path": rel, "problem": "sha256 mismatch",
                               "expected": expected, "actual": actual})
    digest = _sha256_bytes(canonical(
        {"candidate": bundle["candidate"], "cycle": bundle["cycle"],
         "files": bundle["files"]}))
    signature_valid = verify_signature(
        bundle["signature"], bundle["bundle_sha256"].encode(),
        pinned_public_key_hex=pinned)
    return {"layout": "per_cycle", "candidate": bundle["candidate"],
            "cycle": cycle, "bundle_sha256": bundle["bundle_sha256"],
            "digest_matches": digest == bundle["bundle_sha256"],
            "signature_valid": signature_valid,
            # True because the signature above was actually checked
            # against the code-pinned key (R6 H-05), not because a
            # pin file happened to exist in the bundle.
            "pinned_key_checked": True,
            "pinned_key_source": ("arg" if pinned_public_key_hex
                                  else "code_constant"),
            "bundle_pin": pin_check,
            "file_mismatches": mismatches,
            "passed": bool(digest == bundle["bundle_sha256"]
                           and not mismatches and signature_valid)}

def verify_published_bundle(out: str,
                            pinned_public_key_hex: str | None = None) -> dict:
    """H-08: verify the published flat HF layout (artifacts/hf/model,
    with the sibling dataset/ when present) honestly:

    * every signed manifest below must be signed BY the code-pinned
      key (training.signing.PINNED_TRAINING_PUBLIC_KEY_HEX, the same
      key the runtime pins; R6 H-05), not merely self-consistently
      and not by a key declared inside the bundle; the bundle's
      pinned_public_key.json must be present and equal to the code
      constant (consistency check only);
    * weights_manifest.json: signature + every listed weights file
      present locally with matching sha256 (candidates and latest);
    * manifests/promotion.json: signed pipeline-format record whose
      promoted_weights hashes match the local latest/ files;
    * dataset/dataset_digest.json: reproducible from the published
      .jsonl files exactly (H-03) and signed by the pinned key;
    * manifests/published_bundle_signature.json (when present): signed
      files map over the whole local model+dataset tree;
    * legacy flat bundle_signature.json and the historical
      manifests/dataset_digest.json are reported as history with
      warnings -- their signatures are checked, but the historical
      dataset digest is NOT counted as covering the published data
      (H-03) and the legacy bundle covers no files (H-08).
    Missing/tampered covered files fail; nothing is skipped silently.
    """
    model_dir = _resolve_model_dir(out)
    manifests = os.path.join(model_dir, "manifests")
    dataset_dir = os.path.join(os.path.dirname(os.path.abspath(model_dir)),
                               "dataset")
    if not os.path.isdir(dataset_dir):
        dataset_dir = os.path.join(out, "dataset")
    checks: dict = {}
    mismatches: list = []
    warnings: list = []

    pinned = pinned_public_key_hex or PINNED_TRAINING_PUBLIC_KEY_HEX
    pin_check = _bundle_pin_consistency(manifests, pinned)
    checks["pinned_public_key"] = {
        "present": pin_check["present"],
        "path": "manifests/pinned_public_key.json",
        "matches_code_pin": pin_check["matches_code_pin"],
        "trust_root": pin_check["trust_root"],
        "note": ("R6 H-05: signatures below are bound to the "
                 "code-pinned key, never to a key read from inside "
                 "the bundle; the bundle pin file is a consistency "
                 "check only and a difference fails verification")}
    if not pin_check["present"]:
        mismatches.append({"path": "manifests/pinned_public_key.json",
                           "problem": "missing pinned public key (H-07)"})
    elif not pin_check["matches_code_pin"]:
        mismatches.append({
            "path": "manifests/pinned_public_key.json",
            "problem": "bundle pin differs from the code-pinned key "
                       "(R6 H-05); refusing bundle-declared trust root"})

    # weights_manifest: signed hash record over candidates + latest.
    wm_path = os.path.join(manifests, "weights_manifest.json")
    if os.path.exists(wm_path):
        wm = _load_json(wm_path)
        entries = wm.get("weights", [])
        if isinstance(entries, dict):  # per-cycle shape, not published
            entries = [{"path": v.get("path"), "sha256": v.get("sha256")}
                       for v in entries.values()]
        wm_mismatches = []
        # Re-audit N-05: the manifest must cover EVERY weights file
        # present; an uncovered weights file is a stale manifest,
        # not a pass.
        covered = {entry.get("path") for entry in entries
                   if isinstance(entry, dict)}
        for role in ("orchestrator", "domestic_model"):
            role_dir = os.path.join(model_dir, role)
            for dirpath, _dirs, files in os.walk(role_dir):
                for name in files:
                    if name != "weights.json":
                        continue
                    rel = os.path.relpath(
                        os.path.join(dirpath, name), model_dir)
                    if rel not in covered:
                        wm_mismatches.append({
                            "path": rel,
                            "problem": "weights file present but not "
                                       "covered by weights_manifest "
                                       "(stale manifest, N-05)"})
        for entry in entries:
            rel, expected = entry.get("path"), entry.get("sha256")
            fpath = os.path.join(model_dir, rel or "")
            if not rel or not os.path.exists(fpath):
                wm_mismatches.append({"path": rel, "problem": "missing"})
                continue
            with open(fpath, "rb") as f:
                actual = _sha256_bytes(f.read())
            if actual != expected:
                wm_mismatches.append({"path": rel,
                                      "problem": "sha256 mismatch",
                                      "expected": expected,
                                      "actual": actual})
        sig_ok = verify_signed_dict(wm, pinned_public_key_hex=pinned)
        checks["weights_manifest"] = {
            "signature_valid": sig_ok, "entries": len(entries),
            "file_mismatches": wm_mismatches,
            "retroactive_note": ("M-09: this manifest was signed after "
                                 "publication; it attests to the hashes "
                                 "at signing time, not to the state at "
                                 "first publication")}
        mismatches += wm_mismatches
        if not sig_ok:
            mismatches.append({"path": "manifests/weights_manifest.json",
                               "problem": "signature invalid or not by "
                                          "pinned key"})
    else:
        checks["weights_manifest"] = {"present": False}
        mismatches.append({"path": "manifests/weights_manifest.json",
                           "problem": "missing"})

    # Signed promotion record (H-05) + latest hashes (M-10), or a
    # signed no-latest-approved record (owner directive 2026-12-26
    # section 2, case B): then there must be NO latest weights at
    # all -- announcing latest without a gate pass is the defect
    # this record exists to prevent.
    promo_path = os.path.join(manifests, "promotion.json")
    if os.path.exists(promo_path):
        promo = _load_json(promo_path)
        sig_ok = verify_signed_dict(promo, pinned_public_key_hex=pinned)
        promo_mismatches = []
        if promo.get("latest_status") == "none_approved":
            for role in ("orchestrator", "domestic_model"):
                for rel in (f"{role}/latest/weights.json",
                            f"latest/{role}/weights.json"):
                    if os.path.exists(os.path.join(model_dir, rel)):
                        promo_mismatches.append({
                            "path": rel,
                            "problem": "latest weights present but the "
                                       "signed record declares no "
                                       "approved latest"})
            if promo.get("candidate") is not None:
                promo_mismatches.append({
                    "path": "manifests/promotion.json",
                    "problem": "no-latest record names a candidate"})
        for role, info in sorted(
                (promo.get("promoted_weights") or {}).items()):
            rel = info.get("path") or f"{role}/latest/weights.json"
            fpath = os.path.join(model_dir, rel)
            if not os.path.exists(fpath):
                promo_mismatches.append({"path": rel, "problem": "missing"})
                continue
            with open(fpath, "rb") as f:
                actual = _sha256_bytes(f.read())
            if actual != info.get("sha256"):
                promo_mismatches.append({"path": rel,
                                         "problem": "sha256 mismatch",
                                         "expected": info.get("sha256"),
                                         "actual": actual})
        checks["promotion"] = {
            "candidate": promo.get("candidate"),
            "latest_status": promo.get("latest_status"),
            "signature_valid": sig_ok,
            "file_mismatches": promo_mismatches,
            "historical_declaration": promo.get("historical_declaration")}
        mismatches += promo_mismatches
        if not sig_ok:
            mismatches.append({"path": "manifests/promotion.json",
                               "problem": "signature invalid or not by "
                                          "pinned key"})
    else:
        checks["promotion"] = {"present": False}
        mismatches.append({"path": "manifests/promotion.json",
                           "problem": "missing signed promotion record "
                                      "(H-05)"})

    # Signed cycles 4-6 re-measurement report, when present: its
    # signature must verify under the pinned key, and a latest/
    # announcement must be backed by a gate pass in it.
    remeasure_path = os.path.join(manifests,
                                  "remeasure_4_6_report.json")
    if os.path.exists(remeasure_path):
        remeasure = _load_json(remeasure_path)
        sig_ok = verify_signed_dict(remeasure,
                                    pinned_public_key_hex=pinned)
        # Re-audit N-05: every published_weights_sha256 recorded
        # in the signed report must match the weights file now in
        # the bundle.  Editing a published weights file (e.g. the
        # M-17 decision_threshold correction) without regenerating
        # + re-signing the report left 3 stale fingerprints while
        # this verifier still passed; that is now a failure.
        fingerprint_mismatches = []
        training = remeasure.get("training") or {}
        for candidate, info in sorted(training.items()):
            comparison = (info or {}).get(
                "vs_published_candidate_weights") or {}
            for role, row in sorted(comparison.items()):
                expected = (row or {}).get("published_weights_sha256")
                rel = (f"{role}/candidates/{candidate}/weights.json")
                fpath = os.path.join(model_dir, rel)
                if not expected or not os.path.exists(fpath):
                    fingerprint_mismatches.append({
                        "path": rel,
                        "problem": "remeasure report fingerprint "
                                   "missing or weights file missing "
                                   "(N-05)"})
                    continue
                with open(fpath, "rb") as f:
                    actual = _sha256_bytes(f.read())
                if actual != expected:
                    fingerprint_mismatches.append({
                        "path": rel,
                        "problem": "stale published_weights_sha256 "
                                   "in signed remeasure report "
                                   "(N-05): regenerate and re-sign "
                                   "the report after any weights "
                                   "correction",
                        "expected": expected, "actual": actual})
        # M-17 consistency: candidate weights thresholds must equal
        # the thresholds the report's gate evaluated.
        threshold_mismatches = []
        gate = remeasure.get("promotion_gate") or {}
        for candidate, g in sorted(gate.items()):
            for role, threshold in sorted(
                    ((g or {}).get("decision_thresholds")
                     or {}).items()):
                rel = f"{role}/candidates/{candidate}/weights.json"
                fpath = os.path.join(model_dir, rel)
                if not os.path.exists(fpath):
                    continue
                actual_threshold = _load_json(fpath).get(
                    "decision_threshold")
                if actual_threshold != threshold:
                    threshold_mismatches.append({
                        "path": rel,
                        "problem": "decision_threshold in weights "
                                   "file differs from the threshold "
                                   "the remeasure gate evaluated "
                                   "(M-17)",
                        "expected": threshold,
                        "actual": actual_threshold})
        checks["remeasure_4_6_report"] = {
            "signature_valid": sig_ok,
            "gate_passing_candidates":
                remeasure.get("gate_passing_candidates"),
            "latest_decision": remeasure.get("latest_decision"),
            "published_weights_fingerprint_mismatches":
                fingerprint_mismatches,
            "decision_threshold_mismatches": threshold_mismatches}
        mismatches += fingerprint_mismatches + threshold_mismatches
        if not sig_ok:
            mismatches.append({
                "path": "manifests/remeasure_4_6_report.json",
                "problem": "signature invalid or not by pinned key"})
        # promotion.json must point at THIS report file, by hash.
        if os.path.exists(promo_path):
            promo_obj = _load_json(promo_path)
            recorded = promo_obj.get("remeasure_report_sha256")
            if recorded:
                with open(remeasure_path, "rb") as f:
                    actual_report_sha = _sha256_bytes(f.read())
                if recorded != actual_report_sha:
                    mismatches.append({
                        "path": "manifests/promotion.json",
                        "problem": "remeasure_report_sha256 does not "
                                   "match the remeasure report in "
                                   "the bundle (stale pointer, N-05)",
                        "expected": recorded,
                        "actual": actual_report_sha})
        latest_present = any(
            os.path.exists(os.path.join(model_dir, role, "latest",
                                        "weights.json"))
            for role in ("orchestrator", "domestic_model"))
        if latest_present and not remeasure.get(
                "gate_passing_candidates"):
            mismatches.append({
                "path": "manifests/remeasure_4_6_report.json",
                "problem": "latest weights announced but no bundle "
                           "passed the re-measurement promotion gate"})

    # Reproducible published dataset digest (H-03).
    digest_path = os.path.join(dataset_dir, "dataset_digest.json")
    if os.path.isdir(dataset_dir) and os.path.exists(digest_path):
        from .data import verify_published_dataset_digest
        digest_obj = _load_json(digest_path)
        result = verify_published_dataset_digest(
            dataset_dir, digest_obj, pinned_public_key_hex=pinned)
        checks["published_dataset_digest"] = result
        if not result["passed"]:
            mismatches.append({"path": "dataset/dataset_digest.json",
                               "problem": "digest/signature verification "
                                          "failed", "detail": result})
    else:
        checks["published_dataset_digest"] = {
            "present": False,
            "note": ("dataset/dataset_digest.json not found; the "
                     "published dataset digest cannot be verified "
                     "without it (H-03)")}
        mismatches.append({"path": "dataset/dataset_digest.json",
                           "problem": "missing (H-03)"})

    # Historical manifests: checked, warned about, never relied on.
    legacy_path = os.path.join(manifests, "bundle_signature.json")
    if os.path.exists(legacy_path):
        legacy = _load_json(legacy_path)
        if "files" in legacy:
            checks["legacy_bundle_signature"] = {
                "format": "per-cycle files map in flat manifests/"}
        else:
            sig_ok = verify_signature(
                legacy.get("signature", {}),
                str(legacy.get("bundle_sha256", "")).encode(),
                pinned_public_key_hex=pinned)
            checks["legacy_bundle_signature"] = {
                "format": "legacy flat (bundle_sha256 + signature only)",
                "signature_valid": sig_ok, "covers_files": False,
                "note": ("H-08: covers no files and names no candidate; "
                         "kept as history, not relied on")}
            warnings.append("legacy flat bundle_signature.json covers no "
                            "files (H-08); see published_bundle_signature")
            if not sig_ok:
                mismatches.append(
                    {"path": "manifests/bundle_signature.json",
                     "problem": "legacy signature invalid or not by "
                                "pinned key"})
    hist_digest_path = os.path.join(manifests, "dataset_digest.json")
    if os.path.exists(hist_digest_path):
        hist = _load_json(hist_digest_path)
        # Audit v3 M-12/L-16: reproducibility is COMPUTED from the
        # published files with the original algorithm, never
        # hard-coded. The historical digest (3320 records) does
        # reproduce; the earlier contrary claim was wrong.
        nested = (hist.get("historical_digest_replaced_by_this_pointer")
                  or {})
        # Directive section 3: the comparison reference must not
        # come from the unsigned pointer alone.  Expected values are
        # the code constants (also carried in the SIGNED
        # dataset/dataset_digest.json declaration, verified above);
        # the pointer is only cross-checked against them, and a
        # pointer that disagrees is a mismatch, not a new truth.
        expected_sha = HISTORICAL_DIGEST_SHA256
        expected_records = HISTORICAL_DIGEST_RECORDS
        pointer_sha = nested.get("sha256") or hist.get("sha256")
        pointer_records = nested.get("records") or hist.get("records")
        if pointer_sha != expected_sha or \
                pointer_records != expected_records:
            mismatches.append({
                "path": "manifests/dataset_digest.json",
                "problem": "unsigned historical pointer disagrees "
                           "with the code-pinned/signed historical "
                           "digest reference (directive section 3)",
                "expected": {"sha256": expected_sha,
                             "records": expected_records},
                "actual": {"sha256": pointer_sha,
                           "records": pointer_records}})
        if os.path.isdir(dataset_dir):
            repro = historical_dataset_digest_reproduction(
                dataset_dir, expected_sha256=expected_sha,
                expected_records=expected_records)
        else:
            repro = {"reproducible_from_published_files": False,
                     "computed": False,
                     "reason": "published dataset dir not present"}
        checks["historical_dataset_digest"] = {
            "records": expected_records, "sha256": expected_sha,
            "signature_valid": verify_signed_dict(
                hist, pinned_public_key_hex=pinned),
            "reproducible_from_published_files":
                repro["reproducible_from_published_files"],
            "reproduction": repro,
            "note": ("M-12 correction: the historical 3320-record "
                     "digest reproduces from the published files "
                     "with the original sort-by-id algorithm "
                     "(measured above, not asserted); it covers "
                     "only that subset -- the 6320-record "
                     "dataset/dataset_digest.json remains the "
                     "single source of truth for the whole "
                     "published dataset")}
        if not repro["reproducible_from_published_files"]:
            warnings.append(
                "historical manifests/dataset_digest.json did not "
                "reproduce from published files (computed)")

    # Signed files map over the whole local published tree.
    pub_path = os.path.join(manifests, "published_bundle_signature.json")
    if os.path.exists(pub_path):
        pub = _load_json(pub_path)
        hf_root = os.path.dirname(os.path.abspath(model_dir))
        pub_mismatches = []
        # Re-audit N-05: every file present in the tree must be
        # covered by the signed files map (except this manifest
        # itself); an uncovered file means the signature attests
        # to a different tree than the one being verified.  Only
        # model/ is walked when verifying a model-only copy (the
        # HF model repo layout), model/+dataset/ for a local tree.
        covered = set((pub.get("files") or {}).keys())
        # R6 round-2: Hugging Face auto-creates .gitattributes at
        # each repo root; it is HF metadata, not bundle content,
        # and the signed files map (built from the local tree)
        # cannot cover it.  Exempt exactly that known file at
        # exactly the model/ and dataset/ roots -- recorded in
        # the check output, never silent -- while every other
        # uncovered file still fails as a stale signature.
        hf_metadata_exempt = {os.path.join("model", ".gitattributes"),
                              os.path.join("dataset", ".gitattributes")}
        hf_metadata_ignored = []
        walk_roots = ([model_dir]
                      if os.path.basename(os.path.abspath(model_dir))
                      == "model" else [])
        dataset_sibling = os.path.join(hf_root, "dataset")
        if os.path.isdir(dataset_sibling):
            walk_roots.append(dataset_sibling)
        for walk_root in walk_roots:
            for dirpath, _dirs, files in os.walk(walk_root):
                for name in files:
                    rel = os.path.relpath(
                        os.path.join(dirpath, name), hf_root)
                    if rel == os.path.join(
                            "model", "manifests",
                            "published_bundle_signature.json"):
                        continue
                    if rel in hf_metadata_exempt \
                            and rel not in covered:
                        hf_metadata_ignored.append(rel)
                        continue
                    if rel not in covered:
                        pub_mismatches.append({
                            "path": rel,
                            "problem": "file present but not covered "
                                       "by published_bundle_signature "
                                       "(stale bundle signature, "
                                       "N-05)"})
        for rel, expected in sorted((pub.get("files") or {}).items()):
            fpath = os.path.join(hf_root, rel)
            if not os.path.exists(fpath):
                pub_mismatches.append({"path": rel, "problem": "missing"})
                continue
            with open(fpath, "rb") as f:
                actual = _sha256_bytes(f.read())
            if actual != expected:
                pub_mismatches.append({"path": rel,
                                       "problem": "sha256 mismatch",
                                       "expected": expected,
                                       "actual": actual})
        digest = _sha256_bytes(canonical(
            {"candidate": pub.get("candidate"), "files": pub.get("files")}))
        sig_ok = verify_signature(
            pub.get("signature", {}),
            str(pub.get("bundle_sha256", "")).encode(),
            pinned_public_key_hex=pinned)
        checks["published_bundle_signature"] = {
            "candidate": pub.get("candidate"),
            "files_covered": len(pub.get("files") or {}),
            "digest_matches": digest == pub.get("bundle_sha256"),
            "signature_valid": sig_ok,
            "hf_metadata_ignored": sorted(hf_metadata_ignored),
            "file_mismatches": pub_mismatches}
        mismatches += pub_mismatches
        if not (sig_ok and digest == pub.get("bundle_sha256")):
            mismatches.append(
                {"path": "manifests/published_bundle_signature.json",
                 "problem": "signature/digest invalid or not by pinned key"})
    else:
        checks["published_bundle_signature"] = {"present": False}
        warnings.append("no published_bundle_signature.json: tree is "
                        "covered only by weights/promotion/dataset "
                        "manifests, not as a whole")

    return {"layout": "published_flat", "model_dir": model_dir,
            # True because every signature below was checked against
            # the code-pinned key (R6 H-05).
            "pinned_key_checked": True,
            "pinned_key_source": ("arg" if pinned_public_key_hex
                                  else "code_constant"),
            "checks": checks, "file_mismatches": mismatches,
            "warnings": warnings, "passed": not mismatches}

def _metrics_tagged_contaminated(metrics) -> bool:
    """True iff metrics explicitly tag themselves contaminated
    (contaminated=True / metrics_status='contaminated' /
    relies_on_contaminated_metrics=True, anywhere nested). A mere
    contamination_warning disclosure string is not reliance."""
    if isinstance(metrics, dict):
        if (metrics.get("contaminated") is True
                or metrics.get("metrics_status") == "contaminated"
                or metrics.get("relies_on_contaminated_metrics") is True):
            return True
        return any(_metrics_tagged_contaminated(v)
                   for v in metrics.values())
    if isinstance(metrics, (list, tuple)):
        return any(_metrics_tagged_contaminated(v) for v in metrics)
    return False

def evaluate_promotion_gate(models: dict, records: list,
                            metrics=None) -> dict:
    """Future-promotion gate (H-04/H-10/M-03/M-17).

    A candidate may be promoted only if, on the SAME evaluation
    records, every role's balanced accuracy is at least the H-10 hand
    rule's, the metrics relied on are not tagged contaminated
    (cycles 4-6 numbers, T-05), and operation_known actually varies
    in the evaluation set (a constant feature was not tested, M-03).
    Scripted-scenario metrics are not production evidence (M-17) and
    are labelled as such in the result. The only override is a signed
    explicit owner exception (see _signed_owner_exception_ok), and it
    never overrides contaminated-metric reliance."""
    hand = hand_rule_metrics(records)
    hand_bal = hand["balanced"]["balanced_accuracy"]
    per_role, weaker = {}, []
    for role, model in sorted(models.items()):
        bal = balanced_accuracy(model, records)
        per_role[role] = {"balanced": bal,
                          "accuracy": accuracy(model, records),
                          "delta_vs_hand_rule_points": (
                              round((bal["balanced_accuracy"] - hand_bal)
                                    * 100, 2)
                              if bal["balanced_accuracy"] is not None
                              and hand_bal is not None else None)}
        if (bal["balanced_accuracy"] is None or hand_bal is None
                or bal["balanced_accuracy"] < hand_bal):
            weaker.append(role)
    coverage = feature_coverage(records, "operation_known")
    contaminated = _metrics_tagged_contaminated(metrics)
    reasons = []
    if weaker:
        reasons.append(
            f"weaker than the H-10 hand rule on the same records: "
            f"{weaker} (hand rule balanced {hand_bal})")
    if contaminated:
        reasons.append("metrics relied on are tagged contaminated "
                       "(T-05 cycles 4-6); re-measure before promotion")
    if coverage["present"] and coverage["constant"]:
        reasons.append("operation_known is constant in the evaluation "
                       "set (M-03): the feature was not tested")
    return {"passed": not reasons, "reasons": reasons,
            "hand_rule": hand, "per_role": per_role,
            "weaker_than_hand_rule": weaker,
            "operation_known_coverage": coverage,
            "contaminated_metrics": contaminated,
            "evidence_limits": ("scripted kernel-generated scenarios, "
                                "not production data (M-17); passing "
                                "this gate is not production evidence")}

def _signed_owner_exception_ok(exception, candidate,
                               pinned_public_key_hex=None) -> tuple[bool, str]:
    """A signed, explicit owner exception to the hand-rule gate:
    {decision: approved, candidate, owner_exception: True,
    exception_note/evidence, signature over the canonical record}.
    Unsigned or wrong-candidate exceptions never override the gate."""
    if not isinstance(exception, dict):
        return False, "no signed owner exception"
    if exception.get("decision") != "approved":
        return False, "owner exception is not an approved decision"
    if exception.get("candidate") != candidate:
        return False, (f"owner exception is for "
                       f"{exception.get('candidate')!r}, not {candidate}")
    if exception.get("owner_exception") is not True:
        return False, "owner_exception flag missing"
    if not (exception.get("exception_note") or exception.get("evidence")):
        return False, "owner exception has no note/evidence"
    if not verify_signed_dict(exception,
                              pinned_public_key_hex=pinned_public_key_hex):
        return False, ("owner exception signature invalid"
                       + (" or not by pinned key"
                          if pinned_public_key_hex else ""))
    return True, "signed explicit owner exception"

def verify_anchor_proof(proof: dict) -> dict:
    """Self-attestation chain check (T-06/M-03): rebuild the chain
    from the chain_jsonl embedded in / saved beside the proof and
    check length, head hash and internal chain integrity.  This is
    NOT external verification: there is no independent anchor, WORM
    store or transparency log, so externally_verifiable stays
    False and a forged-but-consistent chain is not excluded."""
    try:
        chain = AuditChain.from_jsonl(proof["chain_jsonl"])
    except Exception as e:  # tampered/unparseable chain: fail, don't raise
        return {"chain_verified": False, "detail": f"{type(e).__name__}: {e}",
                "length_matches": False, "head_matches": False,
                "chain_jsonl_sha256_matches":
                    _sha256_bytes(proof["chain_jsonl"].encode())
                    == proof.get("chain_jsonl_sha256"),
                "passed": False}
    ok, why = chain.verify()
    return {"chain_verified": ok, "detail": why,
            "length_matches": len(chain.entries) == proof["length"],
            "head_matches": chain.head_hash == proof["head_hash"],
            "chain_jsonl_sha256_matches":
                _sha256_bytes(proof["chain_jsonl"].encode())
                == proof["chain_jsonl_sha256"],
            "passed": bool(ok and len(chain.entries) == proof["length"]
                           and chain.head_hash == proof["head_hash"])}

def _approval_ok(approval, candidate) -> tuple[bool, str]:
    if not approval or approval.get("decision") != "approved":
        return False, "no approved approval record"
    if approval.get("candidate") != candidate:
        return False, f"approval is for {approval.get('candidate')!r}, not {candidate}"
    if approval.get("reviewer") == "svvvuy":
        return True, "svvvuy approval"
    if approval.get("owner_waiver") is True and (
            approval.get("waiver_note") or approval.get("evidence")):
        return True, "documented owner waiver"
    return False, ("requires svvvuy approval or a documented owner waiver "
                   "(owner_waiver=True plus waiver_note/evidence)")

def promote_to_latest(approval: dict | None, candidate: str = CANDIDATE_ID,
                      out_root: str | None = None,
                      signing_key_path: str | None = None,
                      allow_key_generation: bool = False,
                      evaluation_records: list | None = None,
                      gate_metrics=None,
                      signed_owner_exception: dict | None = None,
                      require_promotion_gate: bool = False,
                      pinned_public_key_hex: str | None = None) -> dict:
    """Local, honest promotion (T-01/T-02): copy a signed candidate's
    weights to <role>/latest/weights.json and write a signed
    promotion manifest, gated on svvvuy approval or a documented owner
    waiver. Refuses (PromotionRefused, with the reason) when approval is
    missing/undocumented, when out_root is not explicit, when the
    candidate has no signed bundle covering its weights, when bundle
    verification fails, or when latest already holds different weights
    without approval['replace_existing']=True. Uploading latest/ to HF
    remains a separate owner step; upload_hf refuses latest/ by design.

    Promotion gate (H-04/H-10): when evaluation_records are supplied
    (or require_promotion_gate / approval['promotion_gate_required']
    is set, in which case records are mandatory), both roles must be
    at least as strong as the H-10 hand rule on those records, with
    operation_known actually varying; a weaker candidate is refused
    unless a signed explicit owner exception is supplied. Metrics
    tagged contaminated (T-05) are refused as a basis for promotion
    unconditionally -- no exception overrides that. Without records
    and without the requirement flag (legacy callers), the promotion
    manifest records promotion_gate.status='not_evaluated' loudly
    instead of implying the gate passed.
    """
    ok, why = _approval_ok(approval, candidate)
    if not ok:
        raise PromotionRefused(
            f"promotion to latest refused for {candidate}: {why}")
    if not out_root:
        raise PromotionRefused(
            "promotion to latest refused: approval present but out_root "
            "must be given explicitly so the promotion target is never "
            "implicit")
    model_dir = os.path.join(out_root, "model")
    # Find the signed cycle bundle covering this candidate's weights.
    bundle, cycle = None, None
    manifests_root = os.path.join(model_dir, "manifests")
    if os.path.isdir(manifests_root):
        for name in sorted(os.listdir(manifests_root)):
            if not name.startswith("cycle-"):
                continue
            bpath = os.path.join(manifests_root, name,
                                 "bundle_signature.json")
            if os.path.exists(bpath):
                with open(bpath) as f:
                    found = json.load(f)
                if found.get("candidate") == candidate:
                    bundle, cycle = found, int(name.split("-")[1])
    if bundle is None:
        raise PromotionRefused(
            f"promotion refused: no signed bundle manifest covers "
            f"{candidate} weights (unsigned candidates cannot be promoted)")
    # Re-audit N-14: verification binds to the trust root -- the
    # code-pinned training key by default, or an explicitly
    # supplied pinned_public_key_hex for a local bundle -- NEVER
    # to whatever key the promoter presents for signing.  The
    # previous code verified the bundle against the promoter's
    # own signing key, which is self-consistency, not trust: a
    # substituted bundle signed by a substituted key verified
    # cleanly at promotion time.  The signing key must also BE
    # the pinned key, so the promotion manifest it signs is
    # verifiable against the same trust root.
    pinned = pinned_public_key_hex or PINNED_TRAINING_PUBLIC_KEY_HEX
    if signing_key_path:
        from .signing import public_key_hex as _pub_hex
        if _pub_hex(signing_key_path) != pinned:
            raise PromotionRefused(
                "promotion refused: signing key is not the pinned "
                "trust-root key (code pin by default; pass "
                "pinned_public_key_hex explicitly for a local "
                "bundle) -- a promoter may not self-certify with "
                "its own key (N-14)")
    check = verify_bundle(out_root, cycle,
                          pinned_public_key_hex=pinned)
    if not check["passed"]:
        raise PromotionRefused(
            f"promotion refused: bundle verification failed for "
            f"{candidate}: {check}")
    # --- Promotion gate (H-04/H-10/M-03) ---
    if _metrics_tagged_contaminated(gate_metrics) or \
            _metrics_tagged_contaminated(
                (approval or {}).get("metrics")):
        raise PromotionRefused(
            "promotion refused: metrics relied on are tagged "
            "contaminated (T-05, cycles 4-6); re-measure with the fixed "
            "operation_known feature before any promotion relies on them")
    gate_required = bool(require_promotion_gate or (approval or {}).get(
        "promotion_gate_required"))
    # R6 H-05 / N-14: owner-exception signatures bind to the same
    # pinned trust root as bundle verification above, never to a
    # pin file inside the bundle or the promoter's presented key.
    exception = signed_owner_exception or (approval or {}).get(
        "signed_owner_exception")
    if evaluation_records is not None:
        models = {}
        for role in ("orchestrator", "domestic_model"):
            wpath = os.path.join(model_dir, role, "candidates",
                                 candidate, "weights.json")
            with open(wpath) as f:
                models[role] = LogisticModel.from_dict(json.load(f))
        gate = evaluate_promotion_gate(models, evaluation_records,
                                       metrics=gate_metrics)
        if not gate["passed"]:
            exc_ok, exc_why = _signed_owner_exception_ok(
                exception, candidate, pinned_public_key_hex=pinned)
            # Contamination is never exception-overridable: tagged
            # contaminated metrics (checked above) and a constant
            # operation_known evaluation set (the same T-05 defect in
            # the records) both refuse regardless of any exception.
            # The signed exception overrides only "weaker than the
            # hand rule" (H-10).
            cov = gate["operation_known_coverage"]
            overridable = (not gate["contaminated_metrics"]
                           and not (cov["present"] and cov["constant"]))
            if exc_ok and overridable:
                gate = {**gate, "passed": False,
                        "overridden_by_signed_owner_exception": True,
                        "exception_basis": exc_why}
            else:
                raise PromotionRefused(
                    f"promotion refused by promotion gate for "
                    f"{candidate}: {'; '.join(gate['reasons'])} "
                    f"(signed owner exception: {exc_why})")
        gate_record = {"status": "evaluated", **gate}
        if exception is not None:
            gate_record["signed_owner_exception"] = exception
    elif gate_required:
        raise PromotionRefused(
            "promotion refused: promotion gate is required but no "
            "evaluation_records were supplied to compare against the "
            "H-10 hand rule")
    else:
        gate_record = {
            "status": "not_evaluated",
            "warning": ("legacy promotion without hand-rule gate "
                        "evidence; this manifest does NOT claim the "
                        "candidate beats the H-10 hand rule or that "
                        "its metrics are uncontaminated. Future "
                        "promotions must pass evaluation_records "
                        "(require_promotion_gate=True).")}
    promoted = {}
    for role in ("orchestrator", "domestic_model"):
        rel = f"{role}/candidates/{candidate}/weights.json"
        if rel not in bundle["files"]:
            raise PromotionRefused(
                f"promotion refused: bundle does not cover {rel}")
        src = os.path.join(model_dir, rel)
        dst = os.path.join(model_dir, role, "latest", "weights.json")
        with open(src, "rb") as f:
            body = f.read()
        if os.path.exists(dst):
            with open(dst, "rb") as f:
                existing = f.read()
            if existing != body and not approval.get("replace_existing"):
                raise PromotionRefused(
                    f"promotion refused: {role}/latest already holds "
                    "different weights; set replace_existing=True in the "
                    "approval record to replace them")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as f:
            f.write(body)
        promoted[role] = {"path": f"{role}/latest/weights.json",
                          "sha256": _sha256_bytes(body),
                          "source": rel}
    promotion = {"candidate": candidate, "cycle": cycle,
                 "approval_basis": why, "approval": approval,
                 "bundle_sha256": bundle["bundle_sha256"],
                 "promoted_weights": promoted,
                 "promotion_gate": gate_record,
                 "promoted_at_unix": time.time(),
                 "contamination_warning": CONTAMINATION_WARNING}
    promotion["signature"] = sign(canonical(promotion),
                                  key_path=signing_key_path,
                                  allow_generation=allow_key_generation)
    promo_dir = os.path.join(manifests_root, "promotions")
    _write(os.path.join(promo_dir, f"promotion-{candidate}.json"), promotion)
    _write(os.path.join(manifests_root, "promotion.json"), promotion)
    return promotion

def _write(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        if isinstance(obj, str):
            f.write(obj)
        else:
            json.dump(obj, f, indent=2, ensure_ascii=False, sort_keys=True)

def _load_previous(out: str, prev_id: str):
    models = {}
    for role in ("orchestrator", "domestic_model"):
        path = os.path.join(out, "model", role, "candidates", prev_id, "weights.json")
        if os.path.exists(path):
            with open(path) as f:
                models[role] = LogisticModel.from_dict(json.load(f))
    return models or None

def _side(model, held, replay):
    return {"held_out": accuracy(model, held),
            "replay": replay_report(model, replay),
            "monotonic_passed": monotonic_violations(model, held)["passed"],
            "features": model.features}

def _compare(prev: dict, orchestrator, domestic, held, replay,
             prev_id: str = "candidate-0001", cycle: int = 2) -> dict:
    """Same held-out + replay for both candidates; honest verdict.
    Previous candidates are evaluated AS-IS with their original feature
    sets (that is the latest/candidate being replaced); records carry the
    legacy features too, so this is exact, not an approximation."""
    comp = {"previous_candidate": prev_id,
            "evaluated_on": f"cycle-{cycle} held-out + golden replay (same sets, both candidates)",
            "method": ("previous candidate evaluated as-is with its original "
                       "features; current with its features; same records"),
            "orchestrator": {"previous": _side(prev["orchestrator"], held, replay),
                             "current": _side(orchestrator, held, replay)},
            "domestic_model": {"previous": _side(prev["domestic_model"], held, replay),
                               "current": _side(domestic, held, replay)}}
    deltas = {}
    for role in ("orchestrator", "domestic_model"):
        deltas[role] = round(comp[role]["current"]["held_out"]["accuracy"]
                             - comp[role]["previous"]["held_out"]["accuracy"], 4)
    comp["held_out_accuracy_delta"] = deltas
    comp["improved_on_held_out"] = all(d > 0 for d in deltas.values())
    return comp

def _promotion_verdict(comp_vs_latest: dict, evaluation: dict) -> dict:
    """Apply the pre-declared threshold; no post-hoc threshold shopping."""
    d = {k: round(v * 100, 2)
         for k, v in comp_vs_latest["held_out_accuracy_delta"].items()}
    mono_ok = all(evaluation["monotonic_safety"][r]["passed"]
                  for r in ("orchestrator", "domestic_model"))
    replay_ok = all(evaluation["replay"][r]["accuracy"] == 1.0
                    for r in ("orchestrator", "domestic_model"))
    both = all(v >= PROMOTION_THRESHOLD["min_delta_points"] for v in d.values())
    one = (max(d.values()) >= PROMOTION_THRESHOLD["min_delta_points"]
           and min(d.values()) >= 0)
    recommend = bool((both or one) and mono_ok and replay_ok)
    return {"threshold": PROMOTION_THRESHOLD,
            "delta_points_vs_candidate_0001_latest": d,
            "monotonic_ok": mono_ok, "replay_100": replay_ok,
            "recommend_promotion": recommend,
            "verdict": ("PROMOTE: pre-declared threshold met" if recommend else
                        "DO NOT PROMOTE: pre-declared threshold not met")}

def run_cycle(out_root: str | None = None, cycle: int = 1,
              signing_key_path: str | None = None,
              allow_key_generation: bool = False) -> dict:
    out = out_root or os.path.join(ROOT, "artifacts", "hf")
    candidate = f"candidate-{cycle:04d}"
    chain = AuditChain()
    scenario_summary = None
    if cycle == 1:
        records = collect_seed()
        source_note = "seed_synthetic (labelled; not operational data)"
    elif cycle == 2:
        records, scenario_summary = collect_kernel_outcomes()
        source_note = scenario_summary["source_note"]
    else:
        records, scenario_summary = collect_kernel_outcomes(
            n=1200, seed=20261227, cycle=3,
            id_namespace=f"kernel{cycle}-seed20261227")
        source_note = (scenario_summary["source_note"] +
                       "; cycle 3: decisive pre-decision features, broader "
                       "approval/authority/adapter failure scenarios")
    replay = golden_replay_cases()
    chain.append("training.collect", "kai",
                 {"cycle": cycle, "records": len(records),
                  "source": records[0]["source"], "replay_cases": len(replay)})
    frozen = freeze_dataset(records + replay)
    signature = sign(canonical(frozen), key_path=signing_key_path,
                     allow_generation=allow_key_generation)
    chain.append("training.freeze", "kai", {"dataset_sha256": frozen["sha256"]})

    train, held = split(records)
    orchestrator, domestic = make_orchestrator(v3=cycle >= 3), make_domestic(v3=cycle >= 3)
    # Cycle>=3 hyperparams chosen on train-internal validation only
    # (projected gradient, 1000 epochs, lr 1.0); held-out untouched.
    hp = {"epochs": 1000, "lr": 1.0, "projected": True} if cycle >= 3 else {}
    orch_report = orchestrator.train(train, **hp)
    dom_report = domestic.train(train, **hp)
    chain.append("training.train_both", "kai",
                 {"dataset_sha256": frozen["sha256"], "train_records": len(train),
                  "held_out_records": len(held)})

    evaluation = evaluate(orchestrator, domestic, held, replay)
    gate_passed = (
        evaluation["monotonic_safety"]["orchestrator"]["passed"]
        and evaluation["monotonic_safety"]["domestic_model"]["passed"]
        and evaluation["replay"]["orchestrator"]["accuracy"] == 1.0
        and evaluation["replay"]["domestic_model"]["accuracy"] == 1.0)
    evaluation["contamination_warning"] = CONTAMINATION_WARNING
    evaluation["gate"] = {
        "passed": gate_passed,
        "criteria": ("monotonic safety (guaranteed by construction "
                     "for sign-projected models, M-02) + replay 100% "
                     f"over {evaluation['replay']['distinct_feature_vectors']} "
                     "distinct feature vectors (M-01)"),
        "promotion": ("candidates only here; latest promotion is parent/owner "
                      "decision (svvvuy approval or documented owner waiver)")}
    chain.append("training.evaluate", "kai", {"gate_passed": gate_passed})

    comparison = None
    if cycle == 2:
        prev = _load_previous(out, "candidate-0001")
        if prev:
            comparison = _compare(prev, orchestrator, domestic, held, replay,
                                  "candidate-0001", cycle)
            improved = comparison["improved_on_held_out"]
            comparison["recommendation"] = (
                "candidate-0002 improves held-out accuracy for both models on "
                "kernel-generated outcomes; promotion is the parent/owner decision "
                "(reviewer waived by owner for these stages)"
                if improved else
                "candidate-0002 does NOT clearly improve over candidate-0001/latest "
                "on the same held-out set; do not promote on accuracy grounds")
            comparison["caveat"] = ("cycle-1 held-out was seed-labelled, cycle-2 held-out is "
                                    "kernel-generated; cross-cycle headline numbers are not "
                                    "directly comparable — this same-set comparison is")
            evaluation["comparison_vs_previous"] = comparison
    elif cycle >= 3:
        comparisons = {}
        for prev_id in ("candidate-0001", "candidate-0002"):
            prev = _load_previous(out, prev_id)
            if prev:
                comparisons[prev_id] = _compare(
                    prev, orchestrator, domestic, held, replay, prev_id, cycle)
        # Ablation: same cycle-3 train data, legacy 8/5 features only.
        # Isolates the feature expansion from the data change.
        abl_orch, abl_dom = make_orchestrator(), make_domestic()
        abl_orch.train(train, **hp); abl_dom.train(train, **hp)
        ablation = {
            "method": ("legacy-feature models retrained on the SAME cycle-3 "
                       "train split; difference vs candidate-0003 isolates "
                       "the decisive-feature expansion"),
            "orchestrator_legacy_features": _side(abl_orch, held, replay),
            "domestic_legacy_features": _side(abl_dom, held, replay),
            "candidate_0003_orchestrator": _side(orchestrator, held, replay),
            "candidate_0003_domestic": _side(domestic, held, replay)}
        verdict = (_promotion_verdict(comparisons["candidate-0001"], evaluation)
                   if "candidate-0001" in comparisons else None)
        comparison = {"comparisons": comparisons, "ablation": ablation,
                      "promotion_verdict": verdict,
                      "caveat": ("decisive features are pre-decision observables; "
                                 "several are near-deterministic because the "
                                 "kernel is deterministic — gains show rule-"
                                 "surface capture on scripted scenarios, not "
                                 "production generalization")}
        evaluation["comparison_vs_previous"] = comparison

    chain.append("training.anchor", "training_pipeline",
                 {"candidate": candidate, "cycle": cycle})
    anchor = ExternalAnchor()
    snap = anchor.anchor(chain)
    ok, why = anchor.verify_against(chain)
    chain_jsonl = chain.to_jsonl() + "\n"
    # T-06/M-03: the full chain is embedded in the proof and saved
    # beside it (audit_chain.jsonl in the cycle manifest dir,
    # covered by the signed bundle) so its internal consistency can
    # be rechecked via verify_anchor_proof.  That is still
    # self-attestation, not external verification: the anchor is a
    # local abstraction with no independent WORM/transparency log,
    # so the proof emits self_verified (not verified),
    # externally_verifiable=False, and no external-verification
    # field.  The published artifact keeps its old fields until an
    # owner re-sign/HF decision; it is not rewritten here.
    anchor_proof = {"length": snap["length"], "head_hash": snap["head_hash"],
                    "self_verified": ok, "verify_detail": why,
                    "verified_scope": "self_attestation_local_anchor_only",
                    "externally_verifiable": False,
                    "chain_jsonl": chain_jsonl,
                    "chain_file": f"manifests/cycle-{cycle:04d}/audit_chain.jsonl",
                    "chain_jsonl_sha256": hashlib.sha256(chain_jsonl.encode()).hexdigest(),
                    "note": "local anchor abstraction; production WORM/transparency log is a documented gap"}

    training_report = {
        "candidate": candidate, "cycle": cycle,
        "seed_only": frozen["seed_only"],
        "kernel_generated": frozen["kernel_generated"],
        "production_data": False, "source_note": source_note,
        "scenario_summary": scenario_summary,
        "dataset_sha256": frozen["sha256"],
        "records": {"total": len(records), "train": len(train),
                    "held_out": len(held), "replay": len(replay)},
        "orchestrator": orch_report, "domestic_model": dom_report,
        "kernel_trained": False,
        "roles": "orchestrator+domestic propose; kernel decides",
        "contamination_warning": CONTAMINATION_WARNING,
        "trained_at_unix": time.time()}
    manifests = {
        "dataset_digest.json": {**frozen, "signature": signature},
        "training_report.json": training_report,
        "evaluation_report.json": evaluation,
        "anchor_proof.json": anchor_proof,
    }
    bundle = write_cycle_artifacts(
        out, cycle, candidate,
        {"orchestrator": orchestrator.to_dict(),
         "domestic_model": domestic.to_dict()},
        manifests, extra_files={"audit_chain.jsonl": chain_jsonl},
        signing_key_path=signing_key_path,
        allow_key_generation=allow_key_generation)
    model_dir = os.path.join(out, "model")
    _write(os.path.join(model_dir, "README.md"),
           "# uaoxxx/model\n\nOrchestrator + domestic-model weights. "
           f"Latest candidate: `{candidate}` (cycle {cycle}). Promotion to "
           "`latest/` requires svvvuy approval or the owner's documented "
           "waiver for these stages, via training.pipeline.promote_to_latest "
           "with an explicit out_root. Kernel has no weights and is never "
           "trained. "
           + ("Cycle 1 is seed data" if cycle == 1 else
              f"Cycle {cycle} data is kernel-generated outcomes from scripted "
              "local scenarios, not production traffic")
           + f" — see manifests/cycle-{cycle:04d}/ (signed bundle covers "
             "weights + manifests).\n\n" + CONTAMINATION_WARNING + "\n")
    ds_dir = os.path.join(out, "dataset")
    _write(os.path.join(ds_dir, "train.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in train) + "\n")
    _write(os.path.join(ds_dir, "held_out.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in held) + "\n")
    _write(os.path.join(ds_dir, "replay.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in replay) + "\n")
    _write(os.path.join(ds_dir, "README.md"),
           f"# uaoxxx/dataset\n\nCycle-{cycle} dataset. {source_note}. "
           f"Digest: `{frozen['sha256']}`. Not production data.\n")
    return {"candidate": candidate, "cycle": cycle, "frozen": frozen,
            "training_report": training_report, "evaluation": evaluation,
            "comparison": comparison, "anchor_proof": anchor_proof,
            "bundle": bundle, "out": out}

if __name__ == "__main__":
    cycle = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    result = run_cycle(cycle=cycle)
    ev = result["evaluation"]
    print(json.dumps({"candidate": result["candidate"], "cycle": cycle,
                      "dataset_sha256": result["frozen"]["sha256"],
                      "records": result["training_report"]["records"],
                      "scenario_summary": result["training_report"]["scenario_summary"],
                      "held_out": ev["held_out"], "replay": ev["replay"],
                      "alignment": ev["orchestrator_model_alignment"],
                      "bias_gap": {k: v["max_context_accuracy_gap"]
                                   for k, v in ev["bias"].items()},
                      "comparison": result["comparison"],
                      "gate": ev["gate"]}, indent=2, ensure_ascii=False))
