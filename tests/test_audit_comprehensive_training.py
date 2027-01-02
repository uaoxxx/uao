"""Comprehensive-audit regression tests for training/HF artifacts.

Covers H-03 (reproducible published dataset digest), H-04/H-05
(signed retrospective promotion declaration + contaminated-metric
refusal), H-06 (README latest), H-07 (pinned public key), H-08
(verify_bundle on the published flat layout + upload message),
H-09/L-09 (id collisions documented, future ids unique), H-10
(hand-rule gate), M-01 (replay distinct vectors), M-02 (monotonic
guaranteed by construction), M-03 (operation_known coverage),
M-09/M-10 (retroactive weights manifest, latest != candidate bytes),
M-17 (scripted scenarios, not production data).

No test reads the real private signing key: published artifacts are
verified with the pinned PUBLIC key only, and signing in tests uses
throwaway tmp keys.
"""
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from training import upload_hf
from training.data import (FEATURES_V3, assign_unique_ids, canonical,
                           collect_seed, golden_replay_cases,
                           id_collision_report,
                           published_dataset_digest,
                           verify_published_dataset_digest)
from training.evaluate import (HandRuleModel, distinct_feature_vectors,
                               feature_coverage, hand_rule_metrics,
                               monotonic_violations, replay_report)
from training.models import LogisticModel, make_domestic
from training.pipeline import (PromotionRefused, evaluate_promotion_gate,
                               promote_to_latest, run_cycle, verify_bundle)
from training.remediate_audit import reconstruct_latest_bytes
from training.signing import (generate_key, load_pinned_public_key, sign,
                              verify_signed_dict)

ROOT = os.path.join(os.path.dirname(__file__), "..")
HF = os.path.join(ROOT, "artifacts", "hf")
MODEL = os.path.join(HF, "model")
DATASET = os.path.join(HF, "dataset")


def load_jsonl(name):
    with open(os.path.join(DATASET, name)) as f:
        return [json.loads(line) for line in f if line.strip()]


def load_json(*parts):
    with open(os.path.join(*parts)) as f:
        return json.load(f)


def margin_model(role):
    """candidate-0004 cycle-6 margin bundle (the former latest):
    candidate weights + margin decision threshold overlay."""
    model = LogisticModel.from_dict(load_json(
        MODEL, role, "candidates", "candidate-0004", "weights.json"))
    model.decision_threshold = {"orchestrator": 0.26,
                                "domestic_model": 0.5}[role]
    return model


class TestHandRuleAndHonestMetrics(unittest.TestCase):
    """H-10, M-01, M-02, M-03 measured on the published sets."""

    @classmethod
    def setUpClass(cls):
        cls.shift6 = load_jsonl("shift6_evaluation.jsonl")
        cls.held_out = load_jsonl("held_out.jsonl")
        cls.replay = load_jsonl("replay.jsonl")

    def test_hand_rule_reproduces_audit_numbers(self):
        self.assertEqual(
            hand_rule_metrics(self.shift6)["balanced"]
            ["balanced_accuracy"], 0.752)
        self.assertEqual(
            hand_rule_metrics(self.held_out)["balanced"]
            ["balanced_accuracy"], 0.7614)

    def test_former_latest_domestic_weaker_than_hand_rule(self):
        from training.evaluate import balanced_accuracy
        dom = balanced_accuracy(margin_model("domestic_model"),
                                self.shift6)["balanced_accuracy"]
        self.assertEqual(dom, 0.746)
        self.assertLess(dom, 0.752)
        gate = evaluate_promotion_gate(
            {"orchestrator": margin_model("orchestrator"),
             "domestic_model": margin_model("domestic_model")},
            self.shift6)
        self.assertFalse(gate["passed"])
        self.assertIn("domestic_model", gate["weaker_than_hand_rule"])

    def test_replay_distinct_vectors_not_case_count(self):
        counts = distinct_feature_vectors(self.replay)
        self.assertEqual(counts["n_cases"], 20)
        self.assertEqual(counts["distinct_feature_vectors"], 4)
        report = replay_report(margin_model("domestic_model"),
                               self.replay)
        self.assertEqual(report["accuracy"], 1.0)
        self.assertEqual(report["distinct_feature_vectors"], 4)
        self.assertIn("4 distinct", report["note"])

    def test_monotonic_guaranteed_by_construction_and_noops(self):
        mono = monotonic_violations(margin_model("domestic_model"),
                                    self.shift6)
        self.assertTrue(mono["passed"])
        self.assertTrue(mono["guaranteed_by_construction"])
        self.assertGreater(mono["no_op_checks"], 0)
        self.assertEqual(mono["effective_checks"] + mono["no_op_checks"],
                         mono["checks"])
        self.assertIn("guaranteed by construction", mono["note"])

    def test_monotonic_check_can_fail_on_sign_violating_weights(self):
        model = make_domestic(v3=True)
        model.weights["risk"] = 5.0  # higher risk must never help
        mono = monotonic_violations(model, self.held_out)
        self.assertFalse(mono["passed"])
        self.assertIn("risk", mono["sign_violations"])
        self.assertFalse(mono["guaranteed_by_construction"])

    def test_operation_known_coverage(self):
        cov = feature_coverage(self.shift6, "operation_known")
        self.assertTrue(cov["constant"])
        self.assertFalse(cov["tested"])
        self.assertEqual(cov["value_counts"], {"0.0": 600})
        cov_held = feature_coverage(self.held_out, "operation_known")
        self.assertTrue(cov_held["tested"])


class TestPublishedArtifacts(unittest.TestCase):
    """H-03, H-05, H-06, H-07, H-08, H-09, M-09, M-10, L-09."""

    def test_dataset_digest_reproducible_and_signed_by_pinned(self):
        pinned = load_pinned_public_key(
            path=os.path.join(MODEL, "manifests",
                              "pinned_public_key.json"))
        self.assertIsNotNone(pinned)
        digest = load_json(DATASET, "dataset_digest.json")
        result = verify_published_dataset_digest(
            DATASET, digest, pinned_public_key_hex=pinned)
        self.assertTrue(result["passed"], result)
        self.assertEqual(result["total_records"], 6320)
        recomputed = published_dataset_digest(DATASET)
        self.assertEqual(recomputed["combined_sha256"],
                         digest["combined_sha256"])
        hist = digest["historical_declaration"]
        # Audit v3 M-12: measured True, not asserted either way --
        # recompute from the published files here.
        from training.data import (
            historical_dataset_digest_reproduction)
        repro = historical_dataset_digest_reproduction(DATASET)
        self.assertTrue(repro["reproducible_from_published_files"],
                        repro)
        self.assertEqual(
            hist["previous_signed_digest"]
            ["reproducible_from_published_files"],
            repro["reproducible_from_published_files"])
        self.assertEqual(hist["previous_signed_digest"]["records"], 3320)

    def test_dataset_digest_tamper_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            ds = os.path.join(tmp, "dataset")
            shutil.copytree(DATASET, ds)
            with open(os.path.join(ds, "replay.jsonl"), "a") as f:
                f.write('{"id": "tampered"}\n')
            pinned = load_pinned_public_key(
                path=os.path.join(MODEL, "manifests",
                                  "pinned_public_key.json"))
            digest = load_json(ds, "dataset_digest.json")
            result = verify_published_dataset_digest(
                ds, digest, pinned_public_key_hex=pinned)
            self.assertFalse(result["passed"])
            self.assertTrue(result["file_mismatches"])

    def test_verify_bundle_published_layout_passes(self):
        for out in (MODEL, HF):
            result = verify_bundle(out)
            self.assertTrue(result["passed"], result["file_mismatches"])
            self.assertEqual(result["layout"], "published_flat")
            self.assertTrue(result["pinned_key_checked"])
            # Audit v3 M-12: historical digest reproduces (computed),
            # so no H-03 irreproducibility warning is emitted.
            hist = result["checks"]["historical_dataset_digest"]
            self.assertTrue(
                hist["reproducible_from_published_files"], hist)
            self.assertFalse(any("H-03" in w
                                 for w in result["warnings"]))

    def test_verify_bundle_tampered_weights_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            hf = os.path.join(tmp, "hf")
            shutil.copytree(HF, hf)
            path = os.path.join(hf, "model", "domestic_model",
                                "candidates", "candidate-0004",
                                "weights.json")
            with open(path, "rb") as f:
                body = f.read()
            with open(path, "wb") as f:
                f.write(body.replace(b"0.", b"9.", 1))
            result = verify_bundle(os.path.join(hf, "model"))
            self.assertFalse(result["passed"])
            self.assertTrue(result["file_mismatches"])

    def test_verify_bundle_wrong_pinned_key_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            hf = os.path.join(tmp, "hf")
            shutil.copytree(HF, hf)
            key = os.path.join(tmp, "other.pem")
            generate_key(key)
            from training.signing import public_key_hex
            pin_path = os.path.join(hf, "model", "manifests",
                                    "pinned_public_key.json")
            pin = load_json(pin_path)
            pin["public_key_hex"] = public_key_hex(key)
            with open(pin_path, "w") as f:
                json.dump(pin, f)
            result = verify_bundle(os.path.join(hf, "model"))
            self.assertFalse(result["passed"])

    def test_promotion_record_signed_and_declares_history(self):
        # Owner directive 2026-12-26 section 2, case B: the current
        # signed record declares NO approved latest (no bundle
        # passed the re-measurement gate); the historical
        # candidate-0004 promotion declaration is preserved.
        pinned = load_pinned_public_key(
            path=os.path.join(MODEL, "manifests",
                              "pinned_public_key.json"))
        promo = load_json(MODEL, "manifests", "promotion.json")
        self.assertTrue(verify_signed_dict(
            promo, pinned_public_key_hex=pinned))
        self.assertEqual(promo["latest_status"], "none_approved")
        self.assertIsNone(promo["candidate"])
        self.assertEqual(promo["runtime"]["model_mode"], "rules")
        self.assertEqual(promo["runtime"]["reason"],
                         "no published latest weights")
        self.assertFalse(promo["promotion_gate"]["passed"])
        for role in ("orchestrator", "domestic_model"):
            self.assertFalse(os.path.exists(os.path.join(
                MODEL, role, "latest", "weights.json")))
        hist_promo = load_json(MODEL, "manifests", "promotions",
                               "promotion-candidate-0004.json")
        self.assertTrue(verify_signed_dict(
            hist_promo, pinned_public_key_hex=pinned))
        self.assertEqual(hist_promo["candidate"], "candidate-0004")
        hist = hist_promo["historical_declaration"]
        self.assertFalse(hist["original_promotion_signed"])
        self.assertTrue(hist["metrics_basis_contaminated"])
        self.assertFalse(hist["production_data"])
        self.assertFalse(
            hist_promo["promotion_gate"]["would_pass_today"])

    def test_latest_reconstruction_matches_signed_manifest(self):
        # Historical M-10 fact, preserved: the removed latest bytes
        # reconstruct from candidate-0004 + thresholds and match the
        # hashes in the preserved historical promotion record; the
        # current weights manifest covers no latest at all.
        wm = load_json(MODEL, "manifests", "weights_manifest.json")
        self.assertEqual(wm["latest_status"], "none_approved")
        self.assertFalse(any("/latest/" in w["path"]
                             for w in wm["weights"]))
        hist_promo = load_json(MODEL, "manifests", "promotions",
                               "promotion-candidate-0004.json")
        thresholds = {"orchestrator": 0.26, "domestic_model": 0.5}
        for role, thr in thresholds.items():
            cand = load_json(MODEL, role, "candidates",
                             "candidate-0004", "weights.json")
            body = reconstruct_latest_bytes(cand, thr)
            import hashlib
            self.assertEqual(
                hashlib.sha256(body).hexdigest(),
                hist_promo["promoted_weights"][role]["sha256"])
            # M-10: latest was not byte-identical to the candidate.
            with open(os.path.join(MODEL, role, "candidates",
                                   "candidate-0004",
                                   "weights.json"), "rb") as f:
                self.assertNotEqual(f.read(), body)

    def test_id_collisions_documented_1200(self):
        by_file = {name: load_jsonl(name)
                   for name in sorted(os.listdir(DATASET))
                   if name.endswith(".jsonl")}
        report = id_collision_report(by_file)
        self.assertEqual(report["collisions_different_content"], 1200)
        self.assertEqual(report["total_records"], 6320)
        self.assertEqual(report["unique_ids"], 5120)
        self.assertEqual(report["id_prefixes"]["kernel3"], 2400)

    def test_future_ids_namespace_index_hash(self):
        pattern = re.compile(r"^.+-\d{4}-[0-9a-f]{12}$")
        for records in (collect_seed(20), golden_replay_cases()):
            for r in records:
                self.assertRegex(r["id"], pattern)
        a = assign_unique_ids(
            [{"id": "x", "features": {}, "label": 1}], "cycle9-seed1")
        b = assign_unique_ids(
            [{"id": "x", "features": {}, "label": 0}], "cycle9-seed1")
        self.assertNotEqual(a[0]["id"], b[0]["id"])

    def test_readmes_corrected_proprietary_license(self):
        import glob as _glob
        with open(sorted(_glob.glob(os.path.join(
                MODEL, "README*")))[0]) as f:
            model_readme = f.read()
        self.assertIn("**No `latest` is approved.**", model_readme)
        self.assertIn("no published ", model_readme)
        self.assertNotIn("latest/` is **candidate-0004**",
                         model_readme)
        self.assertIn("license: other", model_readme)
        self.assertIn("license_name: proprietary", model_readme)
        self.assertIn("all rights reserved", model_readme)
        self.assertNotIn("Latest candidate: `candidate-0006`",
                         model_readme)
        with open(sorted(_glob.glob(os.path.join(
                DATASET, "README*")))[0]) as f:
            dataset_readme = f.read()
        self.assertIn("not cycle-4 data only", dataset_readme)
        self.assertIn("1200", dataset_readme)
        self.assertIn("license: other", dataset_readme)
        self.assertIn("license_name: proprietary", dataset_readme)
        self.assertIn("all rights reserved", dataset_readme)

    def test_upload_message_flat_layout(self):
        message = upload_hf.commit_message(ROOT)
        self.assertNotIn("no cycle manifest", message)
        self.assertNotIn("no manifest", message)
        self.assertIn("candidate-0006", message)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIn("no manifest found",
                          upload_hf.commit_message(tmp))

    def test_remediation_report_signed_with_numbers(self):
        pinned = load_pinned_public_key(
            path=os.path.join(MODEL, "manifests",
                              "pinned_public_key.json"))
        report = load_json(MODEL, "manifests",
                           "audit_remediation_report.json")
        self.assertTrue(verify_signed_dict(
            report, pinned_public_key_hex=pinned))
        for item in ("H-03", "H-04", "H-05", "H-06", "H-07", "H-08",
                     "H-09", "H-10", "M-01", "M-02", "M-03", "M-09",
                     "M-10", "M-17", "L-09"):
            self.assertIn(item, report["items"])
        self.assertTrue(report["cannot_be_fixed_historically"])


def gate_records(operation_known_values=(0.0, 1.0)):
    """Records where the hand rule is perfect and legacy-feature
    models are misled, with operation_known varying (or constant)."""
    records = []
    for i in range(40):
        accept = i % 2 == 0
        feats = {f: 0.0 for f in FEATURES_V3}
        feats.update({
            # Legacy features point the wrong way on purpose.
            "risk": 0.9 if accept else 0.0,
            "capability_maturity": 0.0 if accept else 1.0,
            "actor_history": 0.0 if accept else 1.0,
            "unknown_rate": 0.4 if accept else 0.0,
            "context_match": 0.0 if accept else 1.0,
            "signature_state": 1.0,
            "operation_known": operation_known_values[
                i % len(operation_known_values)],
        })
        if accept:
            for f in ("authority_present",
                      "authority_belongs_to_principal",
                      "authority_covers_operation",
                      "authority_covers_resource",
                      "authority_not_expired", "delegation_valid",
                      "approval_usable"):
                feats[f] = 1.0
        records.append({"id": f"gate-{i:04d}", "source": "test",
                        "context": "human", "actor_type": "human",
                        "features": feats, "label": 1 if accept else 0})
    assert HandRuleModel().predict(records[0]) == 1
    return records


class TestPromotionGateIntegration(unittest.TestCase):
    """H-04/H-10 gate wired into promote_to_latest (tmp cycle)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.key = os.path.join(cls.tmp.name, "key.pem")
        run_cycle(out_root=cls.tmp.name, cycle=1,
                  signing_key_path=cls.key, allow_key_generation=True)
        cls.approval = {"owner_waiver": True, "decision": "approved",
                        "candidate": "candidate-0001",
                        "waiver_note": "owner waiver for test",
                        "replace_existing": True}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def promote(self, **kw):
        from training.signing import public_key_hex
        return promote_to_latest(
            dict(self.approval), "candidate-0001",
            out_root=self.tmp.name, signing_key_path=self.key,
            pinned_public_key_hex=public_key_hex(self.key), **kw)

    def signed_exception(self):
        body = {"decision": "approved", "candidate": "candidate-0001",
                "owner_exception": True,
                "exception_note": "explicit owner decision for test"}
        return {**body, "signature": sign(canonical(body),
                                          key_path=self.key)}

    def test_weaker_than_hand_rule_refused(self):
        with self.assertRaises(PromotionRefused) as ctx:
            self.promote(evaluation_records=gate_records())
        self.assertIn("hand rule", str(ctx.exception))

    def test_unsigned_exception_does_not_override(self):
        unsigned = {"decision": "approved",
                    "candidate": "candidate-0001",
                    "owner_exception": True,
                    "exception_note": "trust me"}
        with self.assertRaises(PromotionRefused):
            self.promote(evaluation_records=gate_records(),
                         signed_owner_exception=unsigned)

    def test_signed_owner_exception_overrides_weaker(self):
        promo = self.promote(
            evaluation_records=gate_records(),
            signed_owner_exception=self.signed_exception())
        gate = promo["promotion_gate"]
        self.assertEqual(gate["status"], "evaluated")
        self.assertTrue(gate["overridden_by_signed_owner_exception"])
        self.assertFalse(gate["passed"])  # declared, not hidden

    def test_contaminated_metrics_refused_even_with_exception(self):
        with self.assertRaises(PromotionRefused) as ctx:
            self.promote(
                evaluation_records=gate_records(),
                gate_metrics={"contaminated": True,
                              "basis": "cycle 4-6 numbers"},
                signed_owner_exception=self.signed_exception())
        self.assertIn("contaminated", str(ctx.exception))

    def test_constant_operation_known_refused_even_with_exception(self):
        with self.assertRaises(PromotionRefused):
            self.promote(
                evaluation_records=gate_records(
                    operation_known_values=(0.0,)),
                signed_owner_exception=self.signed_exception())

    def test_gate_required_without_records_refused(self):
        with self.assertRaises(PromotionRefused):
            self.promote(require_promotion_gate=True)

    def test_legacy_promotion_declares_gate_not_evaluated(self):
        promo = self.promote()
        self.assertEqual(promo["promotion_gate"]["status"],
                         "not_evaluated")


# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
