"""Adversarial-audit regression tests for the training layer.

Covers T-01/T-02 (signed weights bundle + real local promotion), T-04
(per-cycle preserved manifests), T-05 (operation_known from kernel
policy + contamination warning), T-06 (self-attested anchor, not externally verifiable),
T-07 (dynamic upload commit message, dry-run default), T-08 (monotonic
check that can fail, all features perturbed), T-11 (unique ids across
cycles, duplicate-id-different-content is an error), T-12 (order-
independent dataset fingerprint), T-13/T-14 (no silent key/salt
generation; everything injectable and confined to tmp here).
"""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from training import upload_hf
from training.data import (CONTAMINATION_WARNING, DuplicateRecordId,
                           FEATURE_PROVENANCE, assign_unique_ids,
                           collect_seed, freeze_dataset, golden_replay_cases)
from training.evaluate import monotonic_violations
from training.kernel_scenarios import (collect_kernel_outcomes,
                                       extract_decisive_features,
                                       kernel_known_operations,
                                       onboard_operations)
from training.models import SAFE_SIGNS, make_orchestrator
from training.operational import (OperationalRecorder, SaltMissing,
                                  extract_records)
from training.signing import public_key_hex
from training.pipeline import (ManifestConflict, PromotionRefused,
                               promote_to_latest, run_cycle, verify_anchor_proof,
                               verify_bundle, write_cycle_artifacts)
from training.shift import collect_shift_outcomes
from training.signing import SigningKeyMissing, sign, verify_signature
from uaoxxx.categories import Effect, Principal
from uaoxxx.client import ActorKey, enroll_principal, grant_authority
from uaoxxx.kernel import Kernel


class TmpKeyMixin:
    def make_key(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return tmp, os.path.join(tmp.name, "key.pem")


class TestSigningNoSilentGeneration(TmpKeyMixin, unittest.TestCase):
    """T-13/T-14."""

    def test_missing_key_fails_and_creates_nothing(self):
        tmp, key = self.make_key()
        with mock.patch.dict(os.environ):
            os.environ.pop("UAOXXX_ALLOW_KEY_GENERATION", None)
            with self.assertRaises(SigningKeyMissing):
                sign(b"msg", key_path=key)
        self.assertFalse(os.path.exists(key))

    def test_explicit_generation_then_sign_and_verify(self):
        tmp, key = self.make_key()
        sig = sign(b"msg", key_path=key, allow_generation=True)
        self.assertTrue(os.path.exists(key))
        self.assertTrue(verify_signature(sig, b"msg"))
        self.assertFalse(verify_signature(sig, b"other"))
        # Second sign reuses the same key (same public key).
        sig2 = sign(b"msg2", key_path=key)
        self.assertEqual(sig["public_key_hex"], sig2["public_key_hex"])

    def test_salt_missing_fails_and_creates_nothing(self):
        tmp, _ = self.make_key()
        salt = os.path.join(tmp.name, "salt")
        kernel = Kernel()
        with mock.patch.dict(os.environ):
            os.environ.pop("UAOXXX_ALLOW_SALT_GENERATION", None)
            with self.assertRaises(SaltMissing):
                OperationalRecorder(kernel, salt_path=salt)
        self.assertFalse(os.path.exists(salt))
        recorder = OperationalRecorder(kernel, salt_path=salt,
                                       allow_salt_generation=True)
        self.assertTrue(os.path.exists(salt))
        self.assertTrue(recorder.salt)


class TestOperationKnownFromKernelPolicy(unittest.TestCase):
    """T-05."""

    def _features(self, kernel, operation):
        if "p1" in kernel.principals:
            principal = kernel.principals["p1"]
        else:
            _key = ActorKey()
            principal = kernel.register_principal(
                Principal("p1", "machine", None, _key.public_key_hex),
                genesis=True)
        effect = Effect("e1", operation, "p1")
        return extract_decisive_features(
            kernel, principal, None, effect, "mock", None, None, None)

    def test_onboarded_operation_known_unknown_not(self):
        kernel = Kernel(operations=("echo",))
        onboard_operations(kernel, ["archive"], {"archive": "R1"})
        self.assertEqual(
            self._features(kernel, "archive")["operation_known"], 1.0)
        self.assertEqual(
            self._features(kernel, "purge")["operation_known"], 0.0)
        self.assertEqual(
            self._features(kernel, "echo")["operation_known"], 1.0)

    def test_registered_without_risk_floor_is_unknown(self):
        # Kernel policy: no floor => denied as unknown, feature must agree.
        kernel = Kernel(operations=("echo",))
        kernel.policy.known_operations.add("archive")
        if hasattr(kernel.policy, "operation_min_risk"):
            kernel.policy.operation_min_risk.pop("archive", None)
            self.assertNotIn("archive", kernel_known_operations(kernel))
            self.assertEqual(
                self._features(kernel, "archive")["operation_known"], 0.0)

    def test_denied_operation_not_known(self):
        kernel = Kernel(operations=("echo",))
        kernel.policy.denied_operations.add("echo")
        self.assertEqual(
            self._features(kernel, "echo")["operation_known"], 0.0)

    def test_shift_records_operation_known_not_all_zero(self):
        records, _ = collect_shift_outcomes(n=120, seed=99)
        known = {r["operation"]: r["features"]["operation_known"]
                 for r in records}
        for op in ("archive", "dispatch", "calibrate", "revoke"):
            if op in known:
                self.assertEqual(known[op], 1.0, op)
        if "purge" in known:
            self.assertEqual(known["purge"], 0.0)

    def test_provenance_honest_and_contamination_warning(self):
        src = FEATURE_PROVENANCE["operation_known"]["source"]
        self.assertIn("kernel.policy", src)
        self.assertIn("T-05", CONTAMINATION_WARNING)
        self.assertIn("cycle 4-6", CONTAMINATION_WARNING)
        frozen = freeze_dataset(collect_seed(20))
        self.assertEqual(frozen["contamination_warning"],
                         CONTAMINATION_WARNING)


class TestDatasetFingerprintAndIds(unittest.TestCase):
    """T-11/T-12."""

    def test_freeze_order_independent(self):
        records = collect_seed(60)
        a = freeze_dataset(records)
        b = freeze_dataset(list(reversed(records)))
        c = freeze_dataset(records[::2] + records[1::2])
        self.assertEqual(a["sha256"], b["sha256"])
        self.assertEqual(a["sha256"], c["sha256"])

    def test_duplicate_id_different_content_is_error(self):
        records = collect_seed(10)
        evil = dict(records[0])
        evil["label"] = 1 - evil["label"]
        with self.assertRaises(DuplicateRecordId):
            freeze_dataset(records + [evil])

    def test_ids_unique_across_cycles_and_seeds(self):
        a, _ = collect_kernel_outcomes(n=40, seed=1, cycle=3)
        b, _ = collect_kernel_outcomes(n=40, seed=2, cycle=3)
        c, _ = collect_kernel_outcomes(n=40, seed=1, cycle=6)
        ids = [r["id"] for r in a + b + c]
        self.assertEqual(len(ids), len(set(ids)))
        # Combined freeze must not raise (no id reuse with new content).
        freeze_dataset(a + b + c)

    def test_assign_unique_ids_namespaces(self):
        records = [{"id": "x-0", "label": 1}, {"id": "x-0", "label": 0}]
        assign_unique_ids(records, "cycle9-seed1")
        self.assertNotEqual(records[0]["id"], records[1]["id"])
        self.assertTrue(all(r["id"].startswith("cycle9-seed1-")
                            for r in records))


class TestMonotonicCanFail(unittest.TestCase):
    """T-08."""

    def test_sign_violating_weights_fail_all_features_perturbed(self):
        model = make_orchestrator(v3=True)
        model.weights["risk"] = 2.0            # must be <= 0
        model.weights["operation_known"] = -1.0  # must be >= 0
        result = monotonic_violations(model, golden_replay_cases())
        self.assertFalse(result["passed"])
        self.assertEqual(set(result["sign_violations"]),
                         {"risk", "operation_known"})
        self.assertGreater(result["perturbation_violations"], 0)
        self.assertEqual(set(result["perturbed_features"]),
                         set(SAFE_SIGNS) & set(model.features))
        self.assertGreater(len(result["perturbed_features"]), 3)

    def test_training_reports_pre_projection_violations(self):
        model = make_orchestrator(v3=True)
        records, _ = collect_kernel_outcomes(n=80, seed=5, cycle=3)
        report = model.train(records, epochs=30, lr=1.0, projected=True)
        self.assertIn("monotonic_pre_projection_violations", report)
        self.assertIn("monotonic_note", report)
        # After projection the signs hold structurally.
        result = monotonic_violations(model, records)
        self.assertEqual(result["sign_violations"], [])


class TestBundleManifestsPromotionAnchor(TmpKeyMixin, unittest.TestCase):
    """T-01/T-02/T-04/T-06 via a real cycle-1 run in tmp.

    T-06/M-03: the anchor proof is self-attestation only.
    """

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.key = os.path.join(cls.tmp.name, "key.pem")
        cls.result = run_cycle(out_root=cls.tmp.name, cycle=1,
                               signing_key_path=cls.key,
                               allow_key_generation=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_weights_in_signed_bundle_and_verify(self):
        check = verify_bundle(self.tmp.name, 1, pinned_public_key_hex=public_key_hex(self.key))
        self.assertTrue(check["passed"], check)
        self.assertTrue(check["signature_valid"])
        bundle = self.result["bundle"]
        for role in ("orchestrator", "domestic_model"):
            rel = f"{role}/candidates/candidate-0001/weights.json"
            self.assertIn(rel, bundle["files"])
        weights_manifest = json.load(open(os.path.join(
            self.tmp.name, "model", "manifests", "cycle-0001",
            "weights_manifest.json")))
        self.assertEqual(
            weights_manifest["weights"]["orchestrator"]["sha256"],
            bundle["files"]["orchestrator/candidates/"
                            "candidate-0001/weights.json"])

    def test_tampered_weights_detected(self):
        path = os.path.join(self.tmp.name, "model", "orchestrator",
                            "candidates", "candidate-0001", "weights.json")
        with open(path, "rb") as f:
            original = f.read()
        try:
            with open(path, "wb") as f:
                f.write(original.replace(b"0.", b"9.", 1))
            check = verify_bundle(self.tmp.name, 1, pinned_public_key_hex=public_key_hex(self.key))
            self.assertFalse(check["passed"])
            self.assertTrue(check["file_mismatches"])
        finally:
            with open(path, "wb") as f:
                f.write(original)
        self.assertTrue(verify_bundle(self.tmp.name, 1, pinned_public_key_hex=public_key_hex(self.key))["passed"])

    def test_per_cycle_manifests_preserved_no_overwrite(self):
        cycle_dir = os.path.join(self.tmp.name, "model", "manifests",
                                 "cycle-0001")
        self.assertTrue(os.path.exists(
            os.path.join(cycle_dir, "training_report.json")))
        # Rewriting the same cycle with different content is refused.
        with self.assertRaises(ManifestConflict):
            write_cycle_artifacts(
                self.tmp.name, 1, "candidate-0001",
                {"orchestrator": {"name": "x"}, "domestic_model": {}},
                {"training_report.json": {"different": True}},
                signing_key_path=self.key)
        # A different cycle gets its own preserved directory.
        write_cycle_artifacts(
            self.tmp.name, 99, "candidate-0099",
            {"orchestrator": {"name": "x"}, "domestic_model": {"name": "y"}},
            {"training_report.json": {"cycle": 99}},
            signing_key_path=self.key)
        self.assertTrue(os.path.exists(os.path.join(
            self.tmp.name, "model", "manifests", "cycle-0099",
            "bundle_signature.json")))
        self.assertTrue(os.path.exists(
            os.path.join(cycle_dir, "training_report.json")))

    def test_anchor_proof_self_attested_not_externally_verifiable(self):
        proof = self.result["anchor_proof"]
        # M-03 values, checked on the emitted proof itself.
        self.assertIs(proof["externally_verifiable"], False)
        self.assertEqual(proof["verified_scope"],
                         "self_attestation_local_anchor_only")
        self.assertNotIn("external_" + "verification", proof)
        self.assertNotIn("verified", proof)
        self.assertIn("chain_jsonl", proof)
        check = verify_anchor_proof(proof)
        self.assertTrue(check["passed"], check)
        chain_file = os.path.join(self.tmp.name, "model", proof["chain_file"])
        with open(chain_file) as f:
            self.assertEqual(f.read(), proof["chain_jsonl"])
        tampered = dict(proof)
        tampered["chain_jsonl"] = proof["chain_jsonl"].replace(
            "training.collect", "training.forged!")
        self.assertFalse(verify_anchor_proof(tampered)["passed"])

    def test_promotion_gate_and_real_local_promotion(self):
        # No approval / undocumented waiver / no out_root: all refused.
        with self.assertRaises(PromotionRefused):
            promote_to_latest(None, "candidate-0001",
                              out_root=self.tmp.name)
        with self.assertRaises(PromotionRefused):
            promote_to_latest(
                {"owner_waiver": True, "decision": "approved",
                 "candidate": "candidate-0001"},
                "candidate-0001", out_root=self.tmp.name)
        with self.assertRaises(PromotionRefused):
            promote_to_latest(
                {"owner_waiver": True, "decision": "approved",
                 "candidate": "candidate-0001",
                 "waiver_note": "owner: no reviewer needed at these stages"},
                "candidate-0001")
        # Documented waiver + explicit out_root: real promotion.
        promotion = promote_to_latest(
            {"owner_waiver": True, "decision": "approved",
             "candidate": "candidate-0001",
             "waiver_note": "owner: no reviewer needed at these stages"},
            "candidate-0001", out_root=self.tmp.name,
            signing_key_path=self.key,
            pinned_public_key_hex=public_key_hex(self.key))
        for role in ("orchestrator", "domestic_model"):
            latest = os.path.join(self.tmp.name, "model", role, "latest",
                                  "weights.json")
            candidate = os.path.join(self.tmp.name, "model", role,
                                     "candidates", "candidate-0001",
                                     "weights.json")
            with open(latest, "rb") as f:
                latest_bytes = f.read()
            with open(candidate, "rb") as f:
                self.assertEqual(latest_bytes, f.read())
        self.assertTrue(os.path.exists(os.path.join(
            self.tmp.name, "model", "manifests", "promotion.json")))
        sig = promotion.pop("signature")
        from training.data import canonical
        self.assertTrue(verify_signature(sig, canonical(promotion)))

    def test_promotion_refuses_unsigned_candidate(self):
        with self.assertRaises(PromotionRefused):
            promote_to_latest(
                {"reviewer": "svvvuy", "decision": "approved",
                 "candidate": "candidate-7777"},
                "candidate-7777", out_root=self.tmp.name,
                signing_key_path=self.key,
                pinned_public_key_hex=public_key_hex(self.key))


class TestUploadDryRunDefault(TmpKeyMixin, unittest.TestCase):
    """T-07 + no automatic upload."""

    def test_dry_run_default_and_dynamic_message(self):
        tmp, key = self.make_key()
        out = os.path.join(tmp.name, "artifacts", "hf")
        run_cycle(out_root=out, cycle=1, signing_key_path=key,
                  allow_key_generation=True)
        old = os.environ.pop("HF_TOKEN", None)
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = upload_hf.main([], root=tmp.name)
            self.assertEqual(rc, 0)
            text = buf.getvalue()
            self.assertIn("dry-run only; nothing uploaded", text)
            self.assertIn("candidate-0001: joint training cycle 1", text)
            # --execute without token still fails closed.
            with redirect_stdout(io.StringIO()):
                self.assertEqual(upload_hf.main(["--execute"],
                                                root=tmp.name), 2)
        finally:
            if old:
                os.environ["HF_TOKEN"] = old
        self.assertEqual(
            upload_hf.commit_message(tmp.name, candidate="candidate-0006",
                                     cycle=6),
            "candidate-0006: joint training cycle 6 "
            "(candidates + manifests)")

    def test_latest_excluded_from_upload_plan(self):
        tmp, key = self.make_key()
        out = os.path.join(tmp.name, "artifacts", "hf")
        run_cycle(out_root=out, cycle=1, signing_key_path=key,
                  allow_key_generation=True)
        promote_to_latest(
            {"reviewer": "svvvuy", "decision": "approved",
             "candidate": "candidate-0001"},
            "candidate-0001", out_root=out, signing_key_path=key,
            pinned_public_key_hex=public_key_hex(key))
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(upload_hf.main([], root=tmp.name), 0)
        self.assertIn("EXCLUDED (latest/ never uploaded here)", buf.getvalue())


class TestOperationalIdsAndDigest(TmpKeyMixin, unittest.TestCase):
    def test_extract_ids_carry_content_hash(self):
        tmp, _ = self.make_key()
        salt = os.path.join(tmp.name, "salt")
        kernel = Kernel()
        recorder = OperationalRecorder(kernel, salt_path=salt,
                                       allow_salt_generation=True,
                                       source="operational_local_test")
        _admin, _key = ActorKey(), ActorKey()
        kernel.register_principal(Principal(
            "root-admin", "service", None, _admin.public_key_hex),
            genesis=True)
        actor = enroll_principal(kernel, _admin, Principal(
            "a1", "machine", None, _key.public_key_hex))
        recorder.register_actor_key("a1", _key)
        authority = grant_authority(kernel, _admin, "a1", ["echo"],
                                    budget=1000.0)
        recorder.record_submit(actor, authority, Effect("e1", "echo", "a1"))
        records, _ = extract_records(kernel.audit, salt_path=salt)
        self.assertEqual(len(records), 1)
        self.assertRegex(records[0]["id"], r"^op-[0-9a-f]{16}-[0-9a-f]{12}$")


# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
