"""Operational pipeline tests: audit log -> training records.

All data here is local test data through the real gateway; no production
traffic exists yet and none is claimed.
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from uaoxxx.audit import AuditChain
from uaoxxx.categories import Effect, Evidence, Principal
from uaoxxx.client import ActorKey, enroll_principal, grant_authority, mature_capability, run_capability_check
from uaoxxx.kernel import Kernel
from uaoxxx.shell import MockAdapter
from uaoxxx.store import AuditStore
from training.data import FEATURES_V3, canonical
from training.operational import (
    ALLOWED_RECORD_FIELDS, OperationalRecorder, QualityGateError,
    check_gates, dedup_records, extract_records, freeze_operational,
    main, quality_report, run_local_gateway_demo, signed_evidence, temporal_split)

# N-06: tests must pass with a completely clean HOME and must never read
# or write ~/workspace/uaoxxx-signing. Generate a throwaway signing key
# and hashing salt in tmp (explicit generation, T-13/T-14) and point the
# injectable env paths at them for this test process.
_FIXTURE_TMP = tempfile.TemporaryDirectory(prefix="uaoxxx-test-signing-")
from training.signing import generate_key as _generate_key
_FIXTURE_KEY = os.path.join(_FIXTURE_TMP.name, "training_key.pem")
_generate_key(_FIXTURE_KEY, allow_unencrypted=True)  # R7-16 dev fixture
os.environ["UAOXXX_TRAINING_KEY_PATH"] = _FIXTURE_KEY
_FIXTURE_SALT = os.path.join(_FIXTURE_TMP.name, "operational_salt")
_fd = os.open(_FIXTURE_SALT, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(_fd, "wb") as _f:
    _f.write(b"uaoxxx-test-salt-not-a-secret")
os.environ["UAOXXX_OPERATIONAL_SALT_PATH"] = _FIXTURE_SALT


def small_kernel():
    kernel = Kernel()
    kernel.adapters["ambiguous"] = MockAdapter(fail_mode="ambiguous")
    kernel.gateway.adapters = kernel.adapters
    if "ambiguous" not in kernel.shell.context.adapters:
        kernel.shell.context.adapters.append("ambiguous")
    recorder = OperationalRecorder(kernel, source="operational_local_test")
    admin_key, actor_key = ActorKey(), ActorKey()
    kernel.register_principal(Principal(
        "root-admin", "service", None, admin_key.public_key_hex),
        genesis=True)
    actor = enroll_principal(kernel, admin_key, Principal(
        "actor-secret-id", "machine", None, actor_key.public_key_hex))
    recorder.register_actor_key(actor.principal_id, actor_key)
    authority = grant_authority(kernel, admin_key, actor.principal_id,
                                ["echo", "read", "pay"], budget=1000.0)
    # P-05: pay seeds proposed; attested human matures it.
    bob_key = ActorKey()
    bob = enroll_principal(kernel, admin_key, Principal(
        "bob", "human", "human-bob", bob_key.public_key_hex))
    mature_capability(kernel, bob_key, bob, "internal:pay", resources=["r1"], test_evidence=run_capability_check(kernel, "internal:pay", ["r1"]))
    return kernel, recorder, actor, authority, bob_key


class TestExtractionAndLabels(unittest.TestCase):
    def test_executed_denied_unknown_reconciled_appeal(self):
        kernel, recorder, actor, authority, bob_key = small_kernel()
        # executed
        recorder.record_submit(actor, authority,
                               Effect("e1", "echo", actor.principal_id,
                                      parameters={"secret_token": "PLANTED"}))
        # denied: unknown operation
        recorder.record_submit(actor, authority,
                               Effect("e2", "destroy", actor.principal_id))
        # unknown, never reconciled -> excluded, counted
        recorder.record_submit(actor, authority,
                               Effect("e3", "echo", actor.principal_id),
                               adapter_name="ambiguous")
        # unknown, reconciled executed with verified evidence -> label 1
        eff4 = Effect("e4", "echo", actor.principal_id)
        recorder.record_submit(actor, authority, eff4,
                               adapter_name="ambiguous")
        recorder.record_reconciliation(
            eff4, signed_evidence("ev4", "receipt", "e4", {"resolution": "executed"}, bob_key),
            "executed")
        # denied then verified appeal accept -> label 1, source appeal
        recorder.record_submit(actor, authority,
                               Effect("e5", "destroy", actor.principal_id))
        recorder.record_appeal("e5", "accept", verified=True)
        # unverified appeal must NOT flip the label
        recorder.record_submit(actor, authority,
                               Effect("e6", "destroy", actor.principal_id))
        recorder.record_appeal("e6", "accept", verified=False)

        records, stats = extract_records(kernel.audit)
        by_status = {(r["outcome_status"], r["label_source"]): r["label"]
                     for r in records}
        self.assertEqual(stats["excluded_unknown"], 1)
        self.assertEqual(len(records), 5)
        self.assertEqual(by_status[("executed", "executed")], 1)
        self.assertEqual(by_status[("denied", "denied")], 0)
        self.assertEqual(by_status[("unknown_outcome", "reconciled")], 1)
        self.assertEqual(by_status[("denied", "appeal")], 1)
        for r in records:
            self.assertEqual(set(r["features"]), set(FEATURES_V3))
            self.assertTrue(set(r) <= ALLOWED_RECORD_FIELDS)

    def test_planted_sensitive_field_never_passes(self):
        kernel, recorder, actor, authority, bob_key = small_kernel()
        recorder.record_submit(
            actor, authority,
            Effect("e1", "echo", actor.principal_id,
                   resource="db:very-secret-resource",
                   parameters={"secret_token": "PLANTED-SECRET",
                               "password": "hunter2"}))
        # Plant sensitive keys directly into the audit context detail.
        for e in kernel.audit.entries:
            if e.event == "request_context":
                e.detail["secret_token"] = "PLANTED-SECRET"
                e.detail["parameters"] = {"password": "hunter2"}
                e.entry_hash = e.compute_hash()
        # Re-chain hashes after the plant so verification still passes;
        # the point is the extractor allowlist, not tamper detection.
        prev = "0" * 64
        for e in kernel.audit.entries:
            e.prev_hash = prev
            e.entry_hash = e.compute_hash()
            prev = e.entry_hash
        records, _ = extract_records(kernel.audit)
        blob = json.dumps(records)
        self.assertNotIn("PLANTED-SECRET", blob)
        self.assertNotIn("hunter2", blob)
        self.assertNotIn("actor-secret-id", blob)
        self.assertNotIn("very-secret-resource", blob)
        self.assertIsNotNone(records[0]["actor_hash"])
        self.assertIsNotNone(records[0]["resource_hash"])

    def test_tampered_chain_refused(self):
        kernel, recorder, actor, authority, bob_key = small_kernel()
        recorder.record_submit(actor, authority,
                               Effect("e1", "echo", actor.principal_id))
        kernel.audit.entries[-1].detail["status"] = "denied"  # tamper
        with self.assertRaises(QualityGateError):
            extract_records(kernel.audit)


class TestQualityGatesAndSplit(unittest.TestCase):
    def _records(self, n, accept):
        return [{"id": f"r{i}", "timestamp": float(i), "label": 1 if i < accept else 0,
                 "actor_hash": f"a{i}", "operation": "echo", "adapter": "mock",
                 "context": "home",
                 "features": {f: 0.5 for f in FEATURES_V3}}
                for i in range(n)]

    def test_gates_reject_small_and_imbalanced(self):
        self.assertTrue(check_gates(self._records(100, 50)))       # too small
        self.assertTrue(check_gates(self._records(600, 10)))       # minority
        self.assertEqual(check_gates(self._records(600, 300)), [])  # fit
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(QualityGateError):
                freeze_operational(self._records(100, 50), d)

    def test_temporal_split_is_ordered(self):
        records = self._records(100, 50)
        shuffled = records[::2] + records[1::2]
        train, val, test = temporal_split(shuffled)
        self.assertEqual((len(train), len(val), len(test)), (70, 15, 15))
        self.assertLess(max(r["timestamp"] for r in train),
                        min(r["timestamp"] for r in val))
        self.assertLess(max(r["timestamp"] for r in val),
                        min(r["timestamp"] for r in test))

    def test_dedup_and_drift_report(self):
        records = self._records(40, 20)
        records.append(dict(records[0]))  # exact duplicate
        deduped, removed = dedup_records(records)
        self.assertEqual(removed, 1)
        report = quality_report(deduped)
        self.assertIn("max_drift_feature", report)
        self.assertEqual(report["accept"], 20)


class TestFreezeAndCli(unittest.TestCase):
    def test_freeze_manifest_signature_verifies(self):
        kernel, _rec, counts = run_local_gateway_demo(900)
        records, stats = extract_records(kernel.audit)
        self.assertGreater(stats["excluded_unknown"], 0)
        with tempfile.TemporaryDirectory() as d:
            manifest = freeze_operational(records, d, extraction_stats=stats)
            self.assertFalse(manifest["production_data"])
            self.assertEqual(manifest["sources"], ["operational_local_test"])
            sig = manifest["signature"]
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PublicKey)
            pub = Ed25519PublicKey.from_public_bytes(
                bytes.fromhex(sig["public_key_hex"]))
            pub.verify(bytes.fromhex(sig["signature_hex"]),
                       canonical({"sha256": manifest["sha256"],
                                  "records": manifest["records"]}))
            for name in ("train", "validation", "test"):
                lines = open(os.path.join(d, f"{name}.jsonl")).readlines()
                self.assertEqual(len(lines), manifest["splits"][name]["records"])
                for line in lines:
                    self.assertTrue(set(json.loads(line)) <= ALLOWED_RECORD_FIELDS)

    def test_cli_collect_report_freeze_on_sqlite(self):
        kernel, _rec, _counts = run_local_gateway_demo(900)
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "audit.db")
            store = AuditStore(db)
            store.save(kernel.audit)
            store.close()
            out = os.path.join(d, "records.jsonl")
            self.assertEqual(main(["collect", "--db", db, "--out", out]), 0)
            self.assertGreater(len(open(out).readlines()), 500)
            self.assertEqual(main(["report", "--db", db]), 0)
            frozen = os.path.join(d, "frozen")
            self.assertEqual(
                main(["freeze", "--db", db, "--out-dir", frozen]), 0)
            self.assertTrue(os.path.exists(os.path.join(frozen, "manifest.json")))
            # Gate refusal is loud (exit 2), not a silent empty dataset.
            self.assertEqual(
                main(["freeze", "--db", db, "--out-dir", frozen,
                      "--min-records", "100000"]), 2)


# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
