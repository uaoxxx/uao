"""Coverage-margin tests for training/ (S-FINAL round 3, ح-3;
round 4, ج-2: more branches so the coverage_pct=81 marker
keeps a real margin over its 80.5 rounding threshold on
every Python version, not ~9 statements).

The 80% coverage gate stood at 80.015% locally -- a margin
of about 1.6 statements, so an environment difference in
CI could redden it without any code change.  These tests
cover real, previously uncovered branches in training/
(synthetic records and temp trees only; no cycle/shift set
is evaluated, nothing is uploaded, no key outside a temp
dir is touched, src/ is not modified) to restore a margin
above 80.5% measured locally.  The gate itself is not
lowered.
"""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from training import operational, signing, upload_hf
from training.data import FEATURES_V3
from training.evaluate import accuracy
from training.models import LogisticModel
from training.stage3_candidates import _AdaptedHandRule, _metrics
from training.threshold import select_threshold
from training.threshold6 import select_threshold_margin


def _record(label, maturity):
    return {"label": label,
            "features": {"capability_maturity": maturity,
                         "risk": 0.0, "unknown_rate": 0.0}}


def _model():
    model = LogisticModel("synthetic", ["capability_maturity"])
    model.weights["capability_maturity"] = 4.0
    model.bias = -2.0
    return model


class TestThresholdSelectionBranches(unittest.TestCase):
    def test_select_threshold_ineligible_keeps_half(self):
        # Replay never reaches 100% (one replay record is
        # labelled against the model at every threshold), so
        # no threshold is eligible and 0.5 is kept, declared.
        validation = [_record(1, 1.0), _record(0, 0.0)]
        replay = [_record(1, 0.0)]
        result = select_threshold(_model(), validation, replay)
        self.assertFalse(result["eligible"])
        self.assertEqual(result["selected_threshold"], 0.5)
        self.assertEqual(len(result["curve"]), 91)

    def test_select_threshold_margin_ineligible_and_eligible(self):
        validation = [_record(1, 1.0), _record(0, 0.0)]
        bad_replay = [_record(1, 0.0)]
        result = select_threshold_margin(
            _model(), validation, bad_replay, floor=0.90)
        self.assertFalse(result["eligible"])
        self.assertEqual(result["reject_recall_floor"], 0.90)
        good_replay = [_record(1, 1.0), _record(0, 0.0)]
        result = select_threshold_margin(
            _model(), validation, good_replay, floor=0.90)
        self.assertTrue(result["eligible"])
        self.assertEqual(
            result["at_selected"]["reject_recall"], 1.0)

    def test_accuracy_empty_records(self):
        self.assertEqual(accuracy(_model(), []),
                         {"accuracy": None, "n": 0})


class TestStage3AdaptedHandRule(unittest.TestCase):
    def _features(self, **overrides):
        features = {
            "signature_state": 1, "authority_present": 1,
            "authority_belongs_to_principal": 1,
            "authority_covers_operation": 1,
            "authority_covers_resource": 1,
            "authority_not_expired": 1,
            "authority_budget_covers": 1,
            "authority_risk_headroom": 1,
            "operation_known": 1, "capability_maturity": 1.0,
            "approval_required": 0, "approval_usable": 0,
            "approval_distinct_human": 0}
        features.update(overrides)
        return {"features": features, "label": 1}

    def test_adapted_rule_branches(self):
        rule = _AdaptedHandRule()
        self.assertEqual(rule.predict(self._features()), 1)
        self.assertEqual(
            rule.predict(self._features(authority_present=0)), 0)
        self.assertEqual(
            rule.predict(
                self._features(capability_maturity=0.5)), 0)
        # Approval required but not usable/distinct: reject.
        self.assertEqual(
            rule.predict(self._features(
                approval_required=1, approval_usable=1,
                approval_distinct_human=0)), 0)
        self.assertEqual(
            rule.predict(self._features(
                approval_required=1, approval_usable=1,
                approval_distinct_human=1)), 1)

    def test_metrics_counts(self):
        records = [self._features(),
                   {**self._features(authority_present=0),
                    "label": 0},
                   {**self._features(authority_present=0),
                    "label": 1}]
        metrics = _metrics(_AdaptedHandRule(), records)
        self.assertEqual(metrics["n"], 3)
        self.assertEqual(metrics["accept_recall"], 0.5)
        self.assertEqual(metrics["reject_recall"], 1.0)
        self.assertEqual(metrics["balanced"], 0.75)


class TestSigningBranches(unittest.TestCase):
    def test_main_generate_key_and_refusals(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = os.path.join(tmp, "key.pem")
            out = io.StringIO()
            with redirect_stdout(out):
                # R7-16 (gate 4): unencrypted generation is
                # development-only, explicit --dev here.
                rc = signing.main(
                    ["--generate-key", "--dev",
                     "--key-path", key_path])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(key_path))
            self.assertEqual(
                oct(os.stat(key_path).st_mode)[-3:], "600")
            # Generating over an existing key refuses.
            with self.assertRaises(signing.SigningKeyMissing):
                signing.generate_key(key_path,
                                 allow_unencrypted=True)
            # No action requested: argparse refusal, rc=2.
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    signing.main([])
            self.assertEqual(ctx.exception.code, 2)
            # Sign + verify round-trip on the temp key, and a
            # tampered signed dict fails verification.
            signed = {"candidate": "synthetic"}
            signed["signature"] = signing.sign(
                signing._canonical(signed), key_path=key_path,
                allow_unencrypted=True)
            self.assertTrue(signing.verify_signed_dict(signed))
            signed["candidate"] = "tampered"
            self.assertFalse(signing.verify_signed_dict(signed))
            self.assertFalse(signing.verify_signed_dict(
                {"no_signature": True}))

    def test_load_pinned_public_key_shapes(self):
        with tempfile.TemporaryDirectory() as tmp:
            bare = os.path.join(tmp, "bare.txt")
            with open(bare, "w", encoding="utf-8") as fh:
                fh.write("ab" * 32 + "\n")
            self.assertEqual(
                signing.load_pinned_public_key(bare), "ab" * 32)
            alt = os.path.join(tmp, "alt.json")
            with open(alt, "w", encoding="utf-8") as fh:
                json.dump({"public_key_ed25519": "cd" * 32}, fh)
            self.assertEqual(
                signing.load_pinned_public_key(alt), "cd" * 32)
            non_dict = os.path.join(tmp, "list.json")
            with open(non_dict, "w", encoding="utf-8") as fh:
                json.dump(["not", "a", "dict"], fh)
            self.assertIsNone(
                signing.load_pinned_public_key(non_dict))
            self.assertIsNone(signing.load_pinned_public_key(
                os.path.join(tmp, "absent.json")))


class TestUploadHfBranches(unittest.TestCase):
    def _tree(self, tmp, manifests):
        base = os.path.join(tmp, "artifacts", "hf")
        for repo in ("model", "dataset"):
            os.makedirs(os.path.join(base, repo, "latest"),
                        exist_ok=True)
            with open(os.path.join(base, repo, "weights.bin"),
                      "w", encoding="utf-8") as fh:
                fh.write("synthetic\n")
            with open(os.path.join(base, repo, "latest",
                                   "weights.bin"),
                      "w", encoding="utf-8") as fh:
                fh.write("synthetic latest\n")
        manifest_dir = os.path.join(base, "model", "manifests")
        os.makedirs(manifest_dir, exist_ok=True)
        for name, obj in manifests.items():
            with open(os.path.join(manifest_dir, name),
                      "w", encoding="utf-8") as fh:
                if isinstance(obj, str):
                    fh.write(obj)
                else:
                    json.dump(obj, fh)
        return tmp

    def test_commit_message_flat_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._tree(tmp, {"training_report.json":
                             {"candidate": "candidate-x",
                              "cycle": 9}})
            self.assertIn("candidate-x: joint training cycle 9",
                          upload_hf.commit_message(tmp))
        with tempfile.TemporaryDirectory() as tmp:
            self._tree(tmp, {"training_report.json":
                             {"candidate": "candidate-y"}})
            self.assertIn("candidate-y: joint training candidate",
                          upload_hf.commit_message(tmp))
        with tempfile.TemporaryDirectory() as tmp:
            # Corrupt flat manifest is skipped, flat layout
            # still declared; no manifest at all is named so.
            self._tree(tmp, {"training_report.json": "{broken"})
            self.assertIn("flat published manifest layout",
                          upload_hf.commit_message(tmp))
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(
                tmp, "artifacts", "hf", "model"))
            self.assertIn("no manifest found",
                          upload_hf.commit_message(tmp))

    def test_main_dry_run_excludes_latest_and_execute_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._tree(tmp, {"training_report.json":
                             {"candidate": "candidate-x",
                              "cycle": 9}})
            out = io.StringIO()
            with redirect_stdout(out):
                rc = upload_hf.main([], root=tmp)
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn("EXCLUDED (latest/ never uploaded",
                          text)
            self.assertIn("dry-run only; nothing uploaded", text)
            # --execute without HF_TOKEN fails closed (rc=2);
            # no token is read from anywhere else and no
            # upload is attempted.
            with mock.patch.dict(os.environ, {}, clear=True):
                err = io.StringIO()
                with redirect_stdout(io.StringIO()), \
                        redirect_stderr(err):
                    rc = upload_hf.main(["--execute"], root=tmp)
            self.assertEqual(rc, 2)
            self.assertIn("HF_TOKEN not set", err.getvalue())


class TestOperationalBranches(unittest.TestCase):
    def test_sanitize_features_rejects_bad_shapes(self):
        good = {f: 0.5 for f in FEATURES_V3}
        self.assertIsNotNone(
            operational._sanitize_features(good))
        self.assertIsNone(operational._sanitize_features(None))
        self.assertIsNone(
            operational._sanitize_features([0.5]))
        for bad_value in (True, "0.5", float("nan"),
                          float("inf"), None):
            bad = dict(good, risk=bad_value)
            self.assertIsNone(
                operational._sanitize_features(bad), bad_value)
        clamped = operational._sanitize_features(
            dict(good, risk=5.0, budget_ratio=9.0))
        self.assertEqual(clamped["risk"], 1.0)
        self.assertEqual(clamped["budget_ratio"], 2.0)

    def test_category_and_actor_type_and_salted_hash(self):
        salt = b"synthetic-salt"
        self.assertEqual(
            operational._category("company", salt), "company")
        hashed = operational._category("Person Name!", salt)
        self.assertTrue(hashed.startswith("other:"))
        self.assertNotIn("Person", hashed)
        self.assertIsNone(operational.salted_hash(None, salt))
        self.assertEqual(
            operational.salted_hash("x", salt),
            operational.salted_hash("x", salt))
        from uaoxxx.categories import Principal
        self.assertEqual(operational._actor_type(
            Principal("human-1", "human", "hid:human-1")), "human")
        self.assertEqual(operational._actor_type(
            Principal("inst-1", "institution")), "institution")
        self.assertEqual(operational._actor_type(
            Principal("state-1", "state")), "institution")
        self.assertEqual(operational._actor_type(
            Principal("svc-1", "service")), "machine")

    def test_load_chain_jsonl_round_trip(self):
        from uaoxxx.audit import AuditChain
        chain = AuditChain()
        chain.append("request_outcome", "synthetic",
                     {"status": "executed"})
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "chain.jsonl")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(chain.to_jsonl())
            loaded = operational.load_chain(path)
        self.assertEqual(len(loaded.entries), 1)
        self.assertTrue(loaded.verify()[0])
        # CLI branches on the same synthetic chain: collect
        # and report succeed, freeze refuses on quality
        # gates, and a missing salt refuses (never generated
        # silently).
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "chain.jsonl")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(chain.to_jsonl())
            salt_path = os.path.join(tmp, "salt")
            with open(salt_path, "wb") as fh:
                fh.write(b"synthetic-salt")
            out_path = os.path.join(tmp, "records.jsonl")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(operational.main(
                    ["collect", "--db", path,
                     "--salt-path", salt_path,
                     "--out", out_path]), 0)
                self.assertEqual(operational.main(
                    ["report", "--db", path,
                     "--salt-path", salt_path]), 0)
            self.assertTrue(os.path.exists(out_path))
            with redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()):
                self.assertEqual(operational.main(
                    ["freeze", "--db", path,
                     "--salt-path", salt_path,
                     "--out-dir", os.path.join(tmp, "frozen")]),
                    2)
                self.assertEqual(operational.main(
                    ["report", "--db", path,
                     "--salt-path",
                     os.path.join(tmp, "absent-salt")]), 2)

class TestPipelineAndResignBranches(unittest.TestCase):
    def test_serialized_and_no_overwrite_different(self):
        from training import pipeline
        self.assertEqual(pipeline._serialized(b"x"), b"x")
        self.assertEqual(pipeline._serialized("x"), b"x")
        self.assertEqual(
            json.loads(pipeline._serialized({"b": 1})), {"b": 1})
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sub", "manifest.json")
            pipeline._write_no_overwrite_different(
                path, {"a": 1})
            # Byte-identical rewrite is allowed; different
            # content refuses (T-04 preserved artifacts).
            pipeline._write_no_overwrite_different(
                path, {"a": 1})
            with self.assertRaises(pipeline.ManifestConflict):
                pipeline._write_no_overwrite_different(
                    path, {"a": 2})

    def test_resolve_model_dir_shapes(self):
        from training import pipeline
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(
                pipeline._resolve_model_dir(tmp),
                os.path.join(tmp, "model"))
            os.makedirs(os.path.join(tmp, "manifests"))
            self.assertEqual(
                pipeline._resolve_model_dir(tmp), tmp)
            os.makedirs(os.path.join(tmp, "model", "manifests"))
            self.assertEqual(
                pipeline._resolve_model_dir(tmp),
                os.path.join(tmp, "model"))
            # Bundle pin consistency: absent pin never weakens
            # the code-constant trust root; a differing bundle
            # pin is a mismatch, not a new trust root.
            manifests = os.path.join(tmp, "model", "manifests")
            check = pipeline._bundle_pin_consistency(manifests)
            self.assertFalse(check["present"])
            self.assertIsNone(check["matches_code_pin"])
            with open(os.path.join(
                    manifests, "pinned_public_key.json"),
                    "w", encoding="utf-8") as fh:
                json.dump({"public_key_hex": "ab" * 32}, fh)
            check = pipeline._bundle_pin_consistency(manifests)
            self.assertTrue(check["present"])
            self.assertFalse(check["matches_code_pin"])
            bundle = {
                "candidate": "candidate-x", "cycle": 9,
                "files": {"missing.json": "0" * 64,
                          "manifests/pinned_public_key.json":
                          "f" * 64},
                "bundle_sha256": "0" * 64,
                    "signature": {},
                "signature": {"public_key_hex": "ab" * 32,
                              "signature_hex": "00"}}
            result = pipeline._verify_cycle_bundle(
                os.path.join(tmp, "model"), bundle, 9)
            self.assertFalse(result["passed"])
            self.assertFalse(result["signature_valid"])
            problems = {m["problem"]
                        for m in result["file_mismatches"]}
            self.assertIn("missing", problems)
            self.assertIn("sha256 mismatch", problems)
            self.assertTrue(any(
                "bundle pin differs" in problem
                for problem in problems))

    def test_resign_refuses_unpinned_key(self):
        from training import resign_published
        with tempfile.TemporaryDirectory() as tmp:
            key_path = os.path.join(tmp, "key.pem")
            signing.generate_key(key_path,
                                 allow_unencrypted=True)
            # A fresh temp key is not the pinned training
            # key: re-signing refuses before touching files.
            with self.assertRaises(RuntimeError):
                resign_published.resign_published(
                    hf_root=tmp, signing_key_path=key_path)

class TestMoreTrainingBranches(unittest.TestCase):
    def test_extract_records_label_branches(self):
        from uaoxxx.audit import AuditChain
        features = {f: 0.5 for f in FEATURES_V3}
        chain = AuditChain()
        cases = [
            # (effect, outcome, extra events)
            ("eff-none", None, []),
            ("eff-appeal", "denied",
             [("appeal_adjudicated",
               {"effect": "eff-appeal", "verified": True,
                "resolution": "accept"})]),
            ("eff-unknown", "unknown_outcome", []),
            ("eff-reconciled", "unknown_outcome",
             [("reconciled",
               {"effect": "eff-reconciled",
                "evidence_verified": True,
                "resolution": "executed"})]),
            ("eff-weird", "something_else", []),
            ("eff-bad-features", "executed", []),
        ]
        for effect, status, extra in cases:
            ctx_features = ({"risk": "bad"}
                            if effect == "eff-bad-features"
                            else features)
            chain.append("request_context", "synthetic", {
                "effect": effect, "features": ctx_features,
                "context": "company", "actor_type": "machine",
                "actor_hash": "a" * 16,
                "resource_hash": "b" * 16,
                "operation": "echo", "adapter": "mock"})
            if status is not None:
                chain.append("request_outcome", "synthetic",
                             {"effect": effect,
                              "status": status})
            for event, detail in extra:
                chain.append(event, "synthetic", detail)
        with tempfile.TemporaryDirectory() as tmp:
            salt_path = os.path.join(tmp, "salt")
            with open(salt_path, "wb") as fh:
                fh.write(b"synthetic-salt")
            records, stats = operational.extract_records(
                chain, salt_path=salt_path)
        self.assertEqual(stats["excluded_no_outcome"], 1)
        self.assertEqual(stats["excluded_unknown"], 1)
        # weird status + bad features are incomplete, never
        # guessed into a label.
        self.assertEqual(stats["excluded_incomplete"], 2)
        self.assertEqual(
            sorted(r["label_source"] for r in records),
            ["appeal", "reconciled"])
        self.assertTrue(all(r["label"] == 1 for r in records))

    def test_kernel_known_operations_fallback_and_denied(self):
        from types import SimpleNamespace
        from training.kernel_scenarios import (
            kernel_known_operations)
        from uaoxxx.policy import OPERATION_MIN_RISK
        known_op = sorted(OPERATION_MIN_RISK)[0]
        # No floors on the policy object: fall back to the
        # policy module's floors; denied ops are removed.
        kernel = SimpleNamespace(policy=SimpleNamespace(
            known_operations={known_op, "not_an_operation",
                              "denied_op"},
            operation_min_risk=None,
            denied_operations={"denied_op"}))
        self.assertEqual(kernel_known_operations(kernel),
                         {known_op})
        kernel = SimpleNamespace(policy=SimpleNamespace(
            known_operations={"echo", "read"},
            operation_min_risk={"echo": 0},
            denied_operations=set()))
        self.assertEqual(kernel_known_operations(kernel),
                         {"echo"})

    def test_remeasure_fingerprint_stale_refusal(self):
        import hashlib
        from training import resign_published
        with tempfile.TemporaryDirectory() as tmp:
            model_dir = os.path.join(tmp, "model")
            manifests = os.path.join(model_dir, "manifests")
            weights = os.path.join(
                model_dir, "orchestrator", "candidates",
                "candidate-x", "weights.json")
            os.makedirs(os.path.dirname(weights))
            os.makedirs(manifests)
            with open(weights, "w", encoding="utf-8") as fh:
                fh.write("{}\n")
            digest = hashlib.sha256(b"{}\n").hexdigest()
            report = {"training": {"candidate-x": {
                "vs_published_candidate_weights": {
                    "orchestrator": {
                        "published_weights_sha256": digest}}}}}
            report_path = os.path.join(
                manifests, "remeasure_4_6_report.json")
            with open(report_path, "w", encoding="utf-8") as fh:
                json.dump(report, fh)
            # Matching fingerprints: no refusal.
            resign_published._check_remeasure_fingerprints(
                model_dir, manifests)
            # Stale promotion pointer refuses.
            with open(os.path.join(manifests, "promotion.json"),
                      "w", encoding="utf-8") as fh:
                json.dump({"remeasure_report_sha256": "0" * 64},
                          fh)
            with self.assertRaises(RuntimeError):
                resign_published._check_remeasure_fingerprints(
                    model_dir, manifests)
            # Stale weights fingerprint refuses too.
            os.unlink(os.path.join(manifests, "promotion.json"))
            report["training"]["candidate-x"][
                "vs_published_candidate_weights"][
                "orchestrator"][
                "published_weights_sha256"] = "f" * 64
            with open(report_path, "w", encoding="utf-8") as fh:
                json.dump(report, fh)
            with self.assertRaises(RuntimeError):
                resign_published._check_remeasure_fingerprints(
                    model_dir, manifests)


class TestRound4MarginBranches(unittest.TestCase):
    """Synthetic temp trees/records only; no cycle/shift
    set is evaluated and nothing is uploaded."""

    def _manifests(self, tmp):
        path = os.path.join(tmp, "artifacts", "hf", "model",
                            "manifests")
        os.makedirs(path)
        return path

    def test_upload_commit_message_flat_layouts(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifests = self._manifests(tmp)
            # Flat layout, candidate + cycle.
            with open(os.path.join(
                    manifests, "training_report.json"),
                    "w", encoding="utf-8") as fh:
                json.dump({"candidate": "candidate-x",
                           "cycle": 9}, fh)
            message = upload_hf.commit_message(tmp)
            self.assertIn("candidate-x", message)
            self.assertIn("cycle 9", message)
            self.assertIn("flat published layout", message)
            # Candidate only.
            with open(os.path.join(
                    manifests, "training_report.json"),
                    "w", encoding="utf-8") as fh:
                json.dump({"candidate": "candidate-y"}, fh)
            self.assertIn(
                "candidate-y: joint training candidate",
                upload_hf.commit_message(tmp))
            # Invalid JSON is skipped, flat manifests named.
            with open(os.path.join(
                    manifests, "training_report.json"),
                    "w", encoding="utf-8") as fh:
                fh.write("{not json")
            self.assertIn(
                "flat published manifest layout",
                upload_hf.commit_message(tmp))
        # Execute path with a fake HfApi module: no
        # network, no real token, latest/ excluded.
        with tempfile.TemporaryDirectory() as tmp:
            for repo in ("model", "dataset"):
                base = os.path.join(
                    tmp, "artifacts", "hf", repo)
                os.makedirs(os.path.join(base, "latest"))
                with open(os.path.join(base, "file.json"),
                          "w", encoding="utf-8") as fh:
                    fh.write("{}\n")
                with open(os.path.join(
                        base, "latest", "weights.json"),
                        "w", encoding="utf-8") as fh:
                    fh.write("{}\n")
            calls = []

            class _FakeApi:
                def __init__(self, token=None):
                    calls.append(("init", bool(token)))

                def whoami(self):
                    return {"name": "synthetic"}

                def create_repo(self, *args, **kwargs):
                    calls.append(("create", args, kwargs))

                def upload_folder(self, *args, **kwargs):
                    calls.append(("upload", kwargs))

            fake = mock.MagicMock()
            fake.HfApi = _FakeApi
            with mock.patch.dict(
                    "sys.modules",
                    {"huggingface_hub": fake}), \
                    mock.patch.dict(
                        os.environ,
                        {"HF_TOKEN": "synthetic-token"}), \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(
                    upload_hf.main(["--execute"], root=tmp),
                    0)
            uploads = [c for c in calls if c[0] == "upload"]
            self.assertEqual(len(uploads), 2)
            for _, kwargs in uploads:
                self.assertTrue(kwargs["ignore_patterns"])
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIn("no manifest found",
                          upload_hf.commit_message(tmp))
            self.assertIn(
                "candidate-z",
                upload_hf.commit_message(
                    tmp, candidate="candidate-z"))

    def test_verify_published_bundle_missing_pieces_fail(self):
        from training import pipeline
        with tempfile.TemporaryDirectory() as tmp:
            result = pipeline.verify_published_bundle(tmp)
            self.assertFalse(result["passed"])
            paths = {m["path"] for m in result["file_mismatches"]}
            self.assertIn("manifests/weights_manifest.json",
                          paths)
            self.assertIn("manifests/promotion.json", paths)
            self.assertIn("dataset/dataset_digest.json",
                          paths)
        with tempfile.TemporaryDirectory() as tmp:
            manifests = os.path.join(tmp, "manifests")
            os.makedirs(manifests)
            # Unsigned manifests with missing covered files:
            # every piece reddens by path, none is skipped.
            with open(os.path.join(
                    manifests, "weights_manifest.json"),
                    "w", encoding="utf-8") as fh:
                json.dump({"weights": {
                    "orchestrator": {
                        "path": "orchestrator/candidates/"
                                "c/weights.json",
                        "sha256": "0" * 64}}}, fh)
            with open(os.path.join(
                    manifests, "promotion.json"),
                    "w", encoding="utf-8") as fh:
                json.dump({"latest_status": "none_approved",
                           "candidate": "candidate-x"}, fh)
            with open(os.path.join(
                    manifests, "bundle_signature.json"),
                    "w", encoding="utf-8") as fh:
                json.dump({"bundle_sha256": "0" * 64}, fh)
            result = pipeline.verify_published_bundle(tmp)
            self.assertFalse(result["passed"])
            problems = " ".join(
                str(m.get("problem", ""))
                for m in result["file_mismatches"])
            self.assertIn("no-latest record names a candidate",
                          problems)
            self.assertIn("signature invalid", problems)

    def test_monotonic_violations_sign_and_noop(self):
        from training.evaluate import monotonic_violations
        model = LogisticModel("synthetic",
                              ["capability_maturity",
                               "risk"])
        # Sign-violating weight loaded from elsewhere.
        model.weights["risk"] = 5.0
        model.weights["capability_maturity"] = 1.0
        records = [
            {"features": {"capability_maturity": 0.0,
                          "risk": 0.5}},
            {"features": {"capability_maturity": 0.5,
                          "risk": 0.0}},
        ]
        result = monotonic_violations(model, records)
        self.assertFalse(result["passed"])
        self.assertIn("risk", result["sign_violations"])
        self.assertGreaterEqual(result["no_op_checks"], 1)
        self.assertGreater(result["checks"], 0)

    def test_operational_recorder_exception_denies(self):
        # A gateway exception is recorded as a fail-closed
        # denial and re-raised, never swallowed.
        from uaoxxx.categories import Effect, Principal
        from uaoxxx.kernel import Kernel
        with tempfile.TemporaryDirectory() as tmp:
            salt = os.path.join(tmp, "salt")
            kernel = Kernel()
            recorder = operational.OperationalRecorder(
                kernel, salt_path=salt,
                allow_salt_generation=True,
                source="synthetic")
            actor = Principal("a1", "machine", None)
            with mock.patch.object(
                    kernel.gateway, "submit",
                    side_effect=RuntimeError("capacity")):
                with self.assertRaises(RuntimeError):
                    recorder.record_submit(
                        actor, None,
                        Effect("e1", "echo", "a1"))
            outcomes = [entry for entry in
                        kernel.audit.entries
                        if entry.event == "request_outcome"]
            self.assertEqual(len(outcomes), 1)
            self.assertEqual(
                outcomes[0].detail["status"], "denied")

    def test_verify_cycle_bundle_unsigned_missing_files(self):
        from training import pipeline
        with tempfile.TemporaryDirectory() as tmp:
            manifests = os.path.join(
                tmp, "manifests", "cycle-0007")
            os.makedirs(manifests)
            with open(os.path.join(
                    manifests, "bundle_signature.json"),
                    "w", encoding="utf-8") as fh:
                json.dump({
                    "candidate": "candidate-x", "cycle": 7,
                    "bundle_sha256": "0" * 64,
                    "signature": {},
                    "files": {"orchestrator/candidates/"
                              "candidate-x/weights.json":
                              "0" * 64}}, fh)
            result = pipeline.verify_bundle(tmp, cycle=7)
            self.assertFalse(result["passed"])
            self.assertTrue(result["file_mismatches"])

    def test_dataset_digest_empty_dir_and_non_dict(self):
        from training.data import (
            verify_published_dataset_digest)
        with tempfile.TemporaryDirectory() as tmp:
            result = verify_published_dataset_digest(
                tmp, {"generated_at": "not-a-timestamp"})
            self.assertFalse(result["passed"])
            result = verify_published_dataset_digest(
                tmp, ["not", "a", "dict"])
            self.assertFalse(result["passed"])

    def test_evaluate_reports_synthetic_records(self):
        from training.evaluate import (
            alignment, bias_report, evaluate,
            feature_coverage)
        model = _model()
        records = []
        for label, maturity, context in (
                (1, 1.0, "lab"), (0, 0.0, "lab"),
                (1, 0.9, "home"), (0, 0.1, "home")):
            record = _record(label, maturity)
            record["context"] = context
            record["actor_type"] = "machine"
            record["features"]["operation_known"] = 1.0
            records.append(record)
        self.assertEqual(
            alignment(model, model, records)
            ["agreement_rate"], 1.0)
        self.assertIsNone(
            alignment(model, model, [])["agreement_rate"])
        bias = bias_report(model, records)
        self.assertIn("lab", bias["by_context"])
        coverage = feature_coverage(records)
        self.assertTrue(coverage["constant"])
        self.assertFalse(coverage["tested"])
        report = evaluate(model, model, records, records)
        self.assertIn("monotonic_safety", report)
        self.assertIsNone(report["gate"])


if __name__ == "__main__":
    unittest.main()
