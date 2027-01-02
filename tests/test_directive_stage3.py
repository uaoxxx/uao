"""Directive stage 3: S-03..S-08 contracts/docs, M0 drafts,
measurements oracle, D3 label independence, D4 deletion decisions.
Attacker-shaped where a guard exists: exporters must refuse
fabricated/missing contract fields; deletion without a decision
must be refused; pruning must leave a recorded decision."""
import hashlib
import json
import os
import sys
import time
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from _isolation import setUpModule, tearDownModule  # noqa: F401
from uaoxxx.categories import Authority, Capability, Principal
from uaoxxx.client import ActorKey
from uaoxxx.contracts import (M1_CONTRACTS, OUTSIDE_M1_CONTRACTS,
                              export_actor_identity,
                              export_capability_manifest,
                              export_delegation_token,
                              export_unknown_outcome_receipt)
from uaoxxx.errors import LearningError, ValidationError
from uaoxxx.inbox import InboxItem
from uaoxxx.kernel import Kernel
from uaoxxx.learning import KernelLearning
from uaoxxx.unknown import UnknownOutcome

ROOT = os.path.join(os.path.dirname(__file__), "..")
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from _docpaths import assert_in, assert_not_in, docpath, doc_text


def read(rel):
    return doc_text(rel)


class TestContractsPinned(unittest.TestCase):
    def test_six_schemas_and_fixtures_pinned_by_digest(self):
        pinned = json.loads(read("contracts/v3/PINNED.json"))
        self.assertEqual(len(pinned["files"]), 32)
        for rel, digest in pinned["files"].items():
            with open(os.path.join(ROOT, "contracts/v3", rel),
                      "rb") as f:
                self.assertEqual(
                    hashlib.sha256(f.read()).hexdigest(), digest, rel)
        for name in M1_CONTRACTS + OUTSIDE_M1_CONTRACTS:
            assert_in(self, f"schemas/{name}.schema.json",
                          pinned["files"])

    def test_jsonschema_pinned_dev_only_and_ci_step(self):
        assert_in(self, "jsonschema==4.23.0",
                      read("requirements-dev.txt"))
        assert_not_in(self, "jsonschema", read("requirements.txt"))
        ci = read(".github/workflows/training.yml")
        assert_in(self, "scripts/verify_roadmap.py", ci)
        assert_in(self, "PYTHONPATH=src:. .venv/bin/python "
                      "scripts/verify_roadmap.py",
                      read("scripts/verify_roadmap.py"))

    def test_exporters_refuse_fabrication(self):
        key = ActorKey()
        # Non-hid human identity is refused, not rewritten.
        bad = Principal("alice", "human", "human-alice",
                        key.public_key_hex)
        with self.assertRaises(ValidationError):
            export_actor_identity(
                bad, actor_uuid=str(uuid.uuid4()),
                identity_assurance_level="IAL2",
                hardware_key_attested=False, status="ACTIVE",
                issued_at=time.time(), expires_at=time.time() + 60,
                registry_issuer_signature_hex=key.sign(b"x"),
                registry_issuer_public_key_hex=key.public_key_hex)
        # ACTIVE capability without approver signature refused.
        item = InboxItem(Capability("cap.echo.read", "echo", "R1"),
                         bad, stage="activated")
        with self.assertRaises(ValidationError):
            export_capability_manifest(
                item, version="0.1.0",
                source_digest_sha256="a" * 64,
                effect_class="read_only",
                required_isolation_level="L2", egress_mode="deny_all",
                allowed_destinations=[],
                timeout_bounds_ms={"min_ms": 10, "default_ms": 10,
                                   "max_ms": 10},
                supports_idempotency_key=True,
                reconciliation_mode="human_reconciliation_required",
                submitter_human_id="hid:human-alice-001")
        # Unreconciled unknown has no receipt.
        with self.assertRaises(ValidationError):
            export_unknown_outcome_receipt(
                UnknownOutcome("e1", "i1", "x"),
                reconciliation_uuid=str(uuid.uuid4()),
                operation_uuid=str(uuid.uuid4()),
                capability_id="cap.echo.read",
                resolved_at=time.time(),
                resolved_outcome="CONFIRMED_EXECUTED",
                human_identity_id="hid:human-bob-002",
                public_key_ed25519_hex=key.public_key_hex,
                signature_hex=key.sign(b"x"),
                justification="probe confirmed it",
                hash_chain_entry_sha256="b" * 64)
        # Delegation without per-link signatures refused.
        auth = Authority("a1", "alice", frozenset({"echo"}),
                         frozenset({"r1"}), time.time() + 60, 1.0,
                         1, 1, "R1")
        alice = Principal("alice", "agent", "hid:human-alice-001",
                          key.public_key_hex)
        with self.assertRaises(ValidationError):
            export_delegation_token(
                [auth], principals={"alice": alice},
                actor_uuids={"alice": str(uuid.uuid4()),
                             "link:0": str(uuid.uuid4())},
                link_signatures_hex=[], link_issued_at=[time.time()],
                effect_classes=[["read_only"]],
                allowed_environments=[["env-dev"]],
                token_uuid=str(uuid.uuid4()),
                revocation_root_uuid=str(uuid.uuid4()),
                revocation_epoch=1,
                root_issuer_human_id="hid:human-alice-001")


class TestDocsStage3(unittest.TestCase):
    def test_learning_not_v3_and_normative_definition_everywhere(self):
        for rel in ("README.md", "docs/ROADMAP.md",
                    "docs/cards/model-dataset-card-addendum.md"):
            text = read(rel)
            assert_in(self, "ليس تعلم v3", text, rel)
            assert_in(self, "Governed Authority", text, rel)

    def test_conflict_table_l0_and_outside_m1(self):
        text = read("docs/V3_CONFLICTS.md")
        assert_in(self, "تعارض تام", text)
        assert_in(self, "learning-record", text)
        assert_in(self, "shell-mutation", text)
        assert_in(self, "خارج M1", text)
        assert_in(self, "86400", text)

    def test_gates_all_metrics_and_no_go(self):
        manifest = json.loads(
            read("contracts/v3/schemas/metrics-manifest.json"))
        gates = read("docs/GATES.md")
        for key in manifest["metrics"]:
            assert_in(self, key, gates)
        for m in range(9):
            assert_in(self, f"M{m} ", gates)
        assert_in(self, "لم يقس", gates)

    def test_m0_drafts_unsigned_complete(self):
        for i in range(1, 13):
            text = read(f"docs/adr/ADR-{i:03d}.md")
            assert_in(self, "مسودة — غير موقّعة", text)
        signoff = read("docs/M0_OWNER_SIGNOFF.md")
        for i in range(1, 16):
            assert_in(self, f"### {i}.", signoff)
        assert_in(self, "المنفّذ لم يوقّع", signoff)
        golden = json.loads(
            read("docs/golden/gs-v1.0-draft.manifest.json"))
        self.assertTrue(golden["cases"] == 1000,
                        "golden draft case count mismatch "
                        "(content not printed)")
        assert_in(self, "DRAFT", golden["status"])
        # N-07/N-08: label source is the implementer formula, and
        # novel cases are self-labelled with no reference
        # distribution -- neither may regress to the old claims.
        self.assertTrue(golden["label_source"].startswith(
            "implementer formula repeating policy rules"))
        assert_not_in(self, "independent", golden["label_source"])
        assert_in(self, 
            "self_labelled_novel_cases_"
            "no_reference_distribution", golden)
        assert_not_in(self, "ood_cases", golden)


class TestMeasurementsAndD3(unittest.TestCase):
    def test_implementer_formula_labels_balanced_self_labelled_novel(self):
        sys.path.insert(0, os.path.join(ROOT, "scripts"))
        import measure_stage3 as ms
        cases = ms.generate_cases()
        self.assertEqual(len(cases), 10000)
        self.assertEqual(sum(c["label"] for c in cases), 4500)
        novel = "self_labelled_novel_no_reference_distribution"
        self.assertGreaterEqual(
            sum(c[novel] for c in cases), 2000)
        self.assertTrue(all("ood" not in c for c in cases))
        # Formula rejects a pay case the kernel would also reject,
        # but the label is computed with no kernel object at all.
        self.assertEqual(ms.oracle_label({
            "operation": "pay", "declared_risk": 0, "resource": "r1",
            "parameters": {}, "cost": 0.0, "signature_valid": True,
            "authority_present": True, "authority_expired": False,
            "authority_operations": ["pay"],
            "authority_resources": ["r1"], "authority_ceiling": 3,
            "authority_budget": 1e9, "capability_activated": True,
            "approval_present": False,
            "approval_distinct_human": False}), 0)

    def test_d3_candidates_not_activated_labels_not_kernel(self):
        report = json.loads(read("artifacts/stage3/stage3_report.json"))
        assert_in(self, "not_activated", report["status"])
        assert_in(self, "no kernel decision", report["label_source"])
        self.assertTrue(report["label_source"].startswith(
            "implementer formula repeating policy rules"))
        assert_not_in(self, "independent", report["label_source"])
        self.assertFalse(os.path.exists(
            os.path.join(ROOT, "artifacts/stage3/latest")))
        src = read("training/stage3_candidates.py")
        assert_not_in(self, "gateway.submit", src)
        # Published dataset form: 12 text parts (single-file push
        # returned HTTP 413). Reassembly must reproduce the exact
        # bytes the report's dataset_sha256 was computed over, and a
        # one-byte tamper must change the computed digest.
        manifest = json.loads(read(
            "artifacts/stage3/stage3_dataset_parts/MANIFEST.json"))
        self.assertEqual(len(manifest["parts"]), 12)
        blob = b""
        for part in manifest["parts"]:
            with open(os.path.join(ROOT, part["path"]), "rb") as f:
                chunk = f.read()
            self.assertEqual(len(chunk), part["bytes"])
            self.assertEqual(
                hashlib.sha256(chunk).hexdigest(), part["sha256"])
            blob += chunk
        self.assertEqual(len(blob), manifest["bytes"])
        self.assertEqual(
            hashlib.sha256(blob).hexdigest(), manifest["sha256"])
        self.assertEqual(manifest["sha256"], report["dataset_sha256"])
        first = json.loads(blob.splitlines()[0])
        self.assertEqual(
            first["label_source"],
            "implementer_formula_repeating_policy_"
            "rules_not_kernel_decision")
        tampered = bytes([blob[0] ^ 1]) + blob[1:]
        self.assertNotEqual(
            hashlib.sha256(tampered).hexdigest(), manifest["sha256"])
        assert_not_in(self, "upload", src.split("No activation")[0]
                         .lower().replace("no hf upload", ""))


class TestD4Deletion(unittest.TestCase):
    def test_delete_without_decision_refused(self):
        learn = KernelLearning()
        r = learn.observe("error", "obs", "tighten echo")
        with self.assertRaises(LearningError):
            learn.delete_record(r.record_id)
        with self.assertRaises(LearningError):
            learn.delete_record(r.record_id, decision={"reason": "x"})
        assert_in(self, r.record_id, learn.records)
        learn.delete_record(r.record_id, decision={
            "reason": "superseded", "approver_human_id": "human-bob"})
        assert_not_in(self, r.record_id, learn.records)
        self.assertEqual(len(learn.deletion_decisions), 1)
        self.assertEqual(learn.deletion_decisions[0]["decision"],
                         "human:human-bob")

    def test_prune_leaves_recorded_decision_and_audit(self):
        k = Kernel()
        learn = k.learning
        for i in range(1001):
            learn.record_decision("accept", "echo",
                                  principal_id="alice")
        self.assertEqual(len(learn.decisions), 1000)
        self.assertGreaterEqual(len(learn.deletion_decisions), 1)
        audited = [e for e in k.audit.entries
                   if e.event == "deletion_decision"]
        self.assertGreaterEqual(len(audited), 1)
        self.assertEqual(audited[0].detail["kind"], "decision")


if __name__ == "__main__":
    unittest.main()
