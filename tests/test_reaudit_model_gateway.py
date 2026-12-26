"""Re-audit 2026-12-26 remediation: N-R1 (dispatch record),
N-R4 (code-pinned model key), N-R10/C-03 (gate-rejected latest,
tighten-only model gate), plus the read-only gateway refusal.

Adversarial intent: every check here must be able to fail -- a
counting adapter proves non-execution, a persist callback that
fails at a chosen point proves the outcome changes, and a
self-signed bundle proves the pin is not taken from the bundle.
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest
import uuid
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from uaoxxx.approvals import approval_signing_message
from uaoxxx.categories import Effect, Principal, canonical_json
from uaoxxx.client import (ActorKey, enroll_principal, grant_authority,
                           sign_request)
from uaoxxx.kernel import Kernel
from uaoxxx.models import (PINNED_MODEL_PUBLIC_KEY_HEX, LogisticModel,
                           ModelBundle, load_model_bundle)
from uaoxxx.shell import ContextPack, MockAdapter

ROOT = os.path.join(os.path.dirname(__file__), "..")
COMPANY = ContextPack("company", "company", ["company", "mock"],
                      ["echo", "read", "write", "pay", "execute"])
ENV_KEYS = ("UAOXXX_PINNED_MODEL_KEY_HEX",
            "UAOXXX_MODEL_OWNER_OVERRIDE", "UAOXXX_MODEL_DIR")


class CountingAdapter(MockAdapter):
    def __init__(self):
        super().__init__()
        self.calls = 0

    def execute(self, effect):
        self.calls += 1
        return super().execute(effect)


def make_kernel():
    k = Kernel()
    k.shell.context = COMPANY
    admin_key = ActorKey()
    k.register_principal(Principal(
        "root-admin", "service", "human-root",
        admin_key.public_key_hex), genesis=True)
    alice_key, bob_key = ActorKey(), ActorKey()
    alice = enroll_principal(k, admin_key, Principal(
        "alice", "agent", "human-alice", alice_key.public_key_hex))
    bob = enroll_principal(k, admin_key, Principal(
        "bob", "human", "human-bob", bob_key.public_key_hex))
    auth = grant_authority(
        k, admin_key, "alice", ["echo", "pay"], resources=["r1"],
        budget=1000.0, max_calls=1000, risk_ceiling="R3")
    adapter = CountingAdapter()
    k.adapters["mock"] = adapter
    k.gateway.adapters = k.adapters
    k.gateway.model_bundle = None  # isolate unless a test sets one
    return k, alice_key, bob_key, alice, bob, auth, adapter


def echo_effect(**kw):
    return Effect(uuid.uuid4().hex, "echo", "alice", None, {}, 0.0,
                  "R1", **kw)


def submit(k, alice, auth, alice_key, effect, approval_id=None):
    return k.gateway.submit(
        alice, auth, effect, "mock",
        signature_hex=sign_request(
            alice_key, effect, "mock", approval_id,
            deployment_id=k.deployment_id),
        approval_id=approval_id)


def synthetic_bundle(bias):
    model = LogisticModel(
        role="orchestrator", path="orchestrator/latest/weights.json",
        sha256="0" * 64, bias=bias, weights={"risk": 0.0},
        features=["risk"], decision_threshold=0.5,
        candidate="candidate-synthetic")
    return ModelBundle(mode="weights", reason="synthetic test bundle",
                       models={"orchestrator": model},
                       candidate="candidate-synthetic")


def write_model_dir(d, signer_key, candidate=None, promotion=None,
                    pin_file_key=None):
    """Signed latest/ bundle; optionally a promotion record and/or
    an in-bundle pin file (which must be ignored, N-R4)."""
    model_dir = os.path.join(d, "model")
    entries = []
    for role in ("orchestrator", "domestic_model"):
        weights = {
            "bias": -20.0, "context_adapter": {},
            "features": ["risk"], "decision_threshold": 0.5,
            "weights": {"risk": -1.0}}
        if candidate:
            weights["promoted_from"] = candidate
        raw = json.dumps(weights, sort_keys=True).encode()
        rel = f"{role}/latest/weights.json"
        path = os.path.join(model_dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(raw)
        entries.append({"path": rel,
                        "sha256": hashlib.sha256(raw).hexdigest(),
                        "bytes": len(raw)})
    manifest = {"manifest": "weights_manifest", "weights": entries}
    manifest["signature"] = {
        "algorithm": "Ed25519",
        "public_key_hex": signer_key.public_key_hex,
        "signature_hex": signer_key.sign(canonical_json(manifest))}
    os.makedirs(os.path.join(model_dir, "manifests"), exist_ok=True)
    with open(os.path.join(model_dir, "manifests",
                           "weights_manifest.json"), "w") as f:
        json.dump(manifest, f)
    if promotion is not None:
        with open(os.path.join(model_dir, "manifests",
                               "promotion.json"), "w") as f:
            json.dump(promotion, f)
    if pin_file_key is not None:
        for rel in ("pinned_public_key.json",
                    os.path.join("manifests",
                                 "pinned_public_key.json")):
            with open(os.path.join(model_dir, rel), "w") as f:
                json.dump({"public_key_hex": pin_file_key}, f)
    return model_dir


class CleanEnvTestCase(unittest.TestCase):
    def setUp(self):
        self._env = mock.patch.dict(os.environ)
        self._env.start()
        for key in ENV_KEYS:
            os.environ.pop(key, None)
        self.addCleanup(self._env.stop)


class TestDispatchIntentPersist(CleanEnvTestCase):
    def test_intent_persisted_before_adapter_and_executed_after(self):
        k, alice_key, _bk, alice, _bob, auth, adapter = make_kernel()
        persists = []
        k.gateway.persist_callback = lambda: persists.append(1)
        e = echo_effect()
        r = submit(k, alice, auth, alice_key, e)
        self.assertEqual(r.status, "executed", r.reason)
        self.assertEqual(adapter.calls, 1)
        events = [x.event for x in k.audit.entries]
        self.assertLess(events.index("dispatch_intent"),
                        events.index("executed"))
        intent = [x for x in k.audit.entries
                  if x.event == "dispatch_intent"][-1]
        self.assertEqual(intent.detail["effect"], e.effect_id)
        self.assertEqual(intent.detail["adapter"], "mock")
        self.assertEqual(intent.detail["decision_id"], r.decision_id)
        self.assertEqual(intent.detail["fingerprint"],
                         e.request_fingerprint())
        # dispatch_intent persist + executed/final persist, no more.
        self.assertEqual(len(persists), 2)

    def test_persist_failure_before_dispatch_never_executes(self):
        k, alice_key, _bk, alice, _bob, auth, adapter = make_kernel()

        def fail():
            raise OSError("disk gone")
        k.gateway.persist_callback = fail
        r = submit(k, alice, auth, alice_key, echo_effect())
        self.assertEqual(r.status, "denied")
        self.assertIn("dispatch_intent could not be persisted",
                      r.reason)
        self.assertIn("adapter not executed", r.reason)
        self.assertEqual(adapter.calls, 0)
        events = [x.event for x in k.audit.entries]
        self.assertIn("dispatch_intent", events)
        self.assertIn("deny", events)

    def test_on_append_failure_before_dispatch_never_executes(self):
        k, alice_key, _bk, alice, _bob, auth, adapter = make_kernel()

        def fail(_entry):
            raise OSError("save would replace the stored audit prefix")
        k.audit.on_append = fail
        persists = []
        k.gateway.persist_callback = lambda: persists.append(1)
        r = submit(k, alice, auth, alice_key, echo_effect())
        self.assertEqual(r.status, "denied")
        self.assertIn("dispatch_intent", r.reason)
        self.assertEqual(adapter.calls, 0)

    def test_persist_failure_after_adapter_is_unknown_not_executed(self):
        k, alice_key, _bk, alice, _bob, auth, adapter = make_kernel()
        calls = []

        def fail_on_executed_persist():
            calls.append(1)
            if len(calls) == 2:  # 1=dispatch_intent, 2=executed/final
                raise OSError("disk gone after dispatch")
        k.gateway.persist_callback = fail_on_executed_persist
        e = echo_effect()
        r = submit(k, alice, auth, alice_key, e)
        self.assertEqual(adapter.calls, 1)
        self.assertEqual(r.status, "unknown_outcome")
        self.assertIn("persisting the executed record failed", r.reason)
        self.assertTrue(k.reconciler.is_unknown(e.effect_id))
        events = [x.event for x in k.audit.entries]
        self.assertIn("unknown_outcome", events)

    def test_executed_audit_append_failure_is_unknown(self):
        k, alice_key, _bk, alice, _bob, auth, adapter = make_kernel()

        def fail_executed(entry):
            if entry.event == "executed":
                raise OSError("audit save failed")
        k.audit.on_append = fail_executed
        e = echo_effect()
        r = submit(k, alice, auth, alice_key, e)
        self.assertEqual(adapter.calls, 1)
        self.assertEqual(r.status, "unknown_outcome")
        self.assertTrue(k.reconciler.is_unknown(e.effect_id))
        self.assertIn("unknown_outcome",
                      [x.event for x in k.audit.entries])

    def test_read_only_refuses_step0_without_reservation(self):
        k, alice_key, _bk, alice, _bob, auth, adapter = make_kernel()
        self.assertFalse(k.gateway.read_only)  # default
        k.gateway.read_only = True
        e = echo_effect()
        r = submit(k, alice, auth, alice_key, e)
        self.assertEqual(r.status, "denied")
        self.assertIn("read-only kernel refuses execution (N-R1)",
                      r.reason)
        self.assertEqual(adapter.calls, 0)
        deny = [x for x in k.audit.entries if x.event == "deny"][-1]
        self.assertEqual(deny.detail["step"], 0)
        self.assertNotIn("dispatch_intent",
                         [x.event for x in k.audit.entries])
        # Nothing was reserved: the same signed request executes
        # once the gateway is writable again.
        k.gateway.read_only = False
        r2 = submit(k, alice, auth, alice_key, e)
        self.assertEqual(r2.status, "executed", r2.reason)
        self.assertEqual(adapter.calls, 1)


class TestCodePinnedKey(CleanEnvTestCase):
    def test_code_pin_is_the_published_signer(self):
        manifest_path = os.path.join(
            ROOT, "artifacts", "hf", "model", "manifests",
            "weights_manifest.json")
        with open(manifest_path) as f:
            manifest = json.load(f)
        self.assertEqual(
            PINNED_MODEL_PUBLIC_KEY_HEX,
            manifest["signature"]["public_key_hex"])

    def test_self_signed_bundle_without_pin_file_refused_rules(self):
        signer = ActorKey()
        with tempfile.TemporaryDirectory() as d:
            model_dir = write_model_dir(d, signer)
            bundle = load_model_bundle(model_dir)
            self.assertEqual(bundle.mode, "rules")
            self.assertIn("pinned", bundle.reason)
            self.assertIn("code-pinned", bundle.reason)
            self.assertEqual(bundle.models, {})

    def test_forged_in_bundle_pin_is_ignored(self):
        signer = ActorKey()
        with tempfile.TemporaryDirectory() as d:
            model_dir = write_model_dir(
                d, signer, pin_file_key=signer.public_key_hex)
            bundle = load_model_bundle(model_dir)
            self.assertEqual(bundle.mode, "rules")
            self.assertIn("pinned", bundle.reason)

    def test_explicit_override_only_env_must_confirm_code_pin(self):
        # F-25: an explicit parameter (tests) may pin a local key,
        # but the environment may only confirm the code constant --
        # a differing env value refuses the weights (rules mode).
        signer = ActorKey()
        with tempfile.TemporaryDirectory() as d:
            model_dir = write_model_dir(d, signer)
            bundle = load_model_bundle(
                model_dir,
                pinned_public_key_hex=signer.public_key_hex)
            self.assertEqual(bundle.mode, "weights", bundle.reason)
            os.environ["UAOXXX_PINNED_MODEL_KEY_HEX"] = \
                signer.public_key_hex
            bundle = load_model_bundle(model_dir)
            self.assertEqual(bundle.mode, "rules", bundle.reason)
            self.assertIn("differs from the code-pinned", bundle.reason)

    def test_empty_or_malformed_explicit_or_env_pin_is_rules(self):
        signer = ActorKey()
        with tempfile.TemporaryDirectory() as d:
            model_dir = write_model_dir(d, signer)
            for bad in ("", "   ", "not-hex", "ab" * 10):
                bundle = load_model_bundle(
                    model_dir, pinned_public_key_hex=bad)
                self.assertEqual(bundle.mode, "rules", bad)
                self.assertIn("empty or malformed", bundle.reason)
            for bad in ("", "zz" * 32):
                os.environ["UAOXXX_PINNED_MODEL_KEY_HEX"] = bad
                bundle = load_model_bundle(model_dir)
                self.assertEqual(bundle.mode, "rules", bad)
                self.assertIn("empty or malformed", bundle.reason)


class TestPromotionGate(CleanEnvTestCase):
    def _gate_rejected_dir(self, d, signer):
        return write_model_dir(
            d, signer, candidate="candidate-9999",
            promotion={
                "candidate": "candidate-9999",
                "promotion_gate": {
                    "on_held_out": {
                        "passed": False,
                        "reasons": ["weaker than the hand rule"]}}})

    def test_gate_rejected_latest_refused_rules(self):
        signer = ActorKey()
        with tempfile.TemporaryDirectory() as d:
            model_dir = self._gate_rejected_dir(d, signer)
            bundle = load_model_bundle(
                model_dir,
                pinned_public_key_hex=signer.public_key_hex)
            self.assertEqual(bundle.mode, "rules")
            self.assertEqual(bundle.candidate, "candidate-9999")
            self.assertEqual(bundle.promotion_gate, "rejected")
            self.assertFalse(bundle.owner_override)
            self.assertIn("promotion gate rejected", bundle.reason)
            self.assertEqual(bundle.models, {})
            self.assertIsNone(bundle.propose({"risk": 0.0}))

    def test_owner_override_loads_and_is_documented(self):
        signer = ActorKey()
        with tempfile.TemporaryDirectory() as d:
            model_dir = self._gate_rejected_dir(d, signer)
            os.environ["UAOXXX_MODEL_OWNER_OVERRIDE"] = "0"
            bundle = load_model_bundle(
                model_dir,
                pinned_public_key_hex=signer.public_key_hex)
            self.assertEqual(bundle.mode, "rules")
            os.environ["UAOXXX_MODEL_OWNER_OVERRIDE"] = "1"
            bundle = load_model_bundle(
                model_dir,
                pinned_public_key_hex=signer.public_key_hex)
            self.assertEqual(bundle.mode, "weights", bundle.reason)
            self.assertTrue(bundle.owner_override)
            self.assertEqual(bundle.promotion_gate,
                             "rejected_owner_override")
            self.assertIn("UAOXXX_MODEL_OWNER_OVERRIDE=1",
                          bundle.reason)
            self.assertIn("not a gate pass", bundle.reason)
            st = bundle.status()
            self.assertTrue(st["model_owner_override"])
            self.assertEqual(st["model_promotion_gate"],
                             "rejected_owner_override")

    def test_gate_record_for_other_candidate_does_not_apply(self):
        signer = ActorKey()
        with tempfile.TemporaryDirectory() as d:
            model_dir = write_model_dir(
                d, signer, candidate="candidate-9999",
                promotion={"candidate": "candidate-0001",
                           "promotion_gate": {"passed": False}})
            bundle = load_model_bundle(
                model_dir,
                pinned_public_key_hex=signer.public_key_hex)
            self.assertEqual(bundle.mode, "weights", bundle.reason)

    def test_published_no_latest_rules_no_override(self):
        # Owner directive 2026-12-26 section 2, case B: after the
        # cycles 4-6 re-measurement no bundle passed the gate, so
        # latest/ was removed.  Rules mode because there are no
        # published latest weights -- not gate-rejected -- and the
        # owner override cannot resurrect a removed latest.
        model_dir = os.path.join(ROOT, "artifacts", "hf", "model")
        bundle = load_model_bundle(model_dir)
        self.assertEqual(bundle.mode, "rules", bundle.reason)
        self.assertIn("no published latest weights", bundle.reason)
        self.assertIsNone(bundle.candidate)
        self.assertEqual(bundle.promotion_gate, "no_latest_approved")
        os.environ["UAOXXX_MODEL_OWNER_OVERRIDE"] = "1"
        bundle = load_model_bundle(model_dir)
        self.assertEqual(bundle.mode, "rules", bundle.reason)
        self.assertFalse(bundle.owner_override)


class TestModelGateTightenOnly(CleanEnvTestCase):
    def test_reject_forces_distinct_human_approval(self):
        k, alice_key, bob_key, alice, bob, auth, adapter = make_kernel()
        k.gateway.model_bundle = synthetic_bundle(bias=-100.0)
        # Policy alone would execute this echo with no approval.
        r = submit(k, alice, auth, alice_key, echo_effect())
        self.assertEqual(r.status, "denied")
        self.assertIn("model gate", r.reason)
        self.assertEqual(r.model_proposal["proposal"], "reject")
        self.assertEqual(adapter.calls, 0)
        deny = [x for x in k.audit.entries if x.event == "deny"][-1]
        self.assertIn("model_proposal", deny.detail)
        # With a valid distinct-human approval it executes.
        e = echo_effect()
        sig = bob_key.sign(approval_signing_message(
            e, "alice", "bob", deployment_id=k.deployment_id))
        approval = k.approve_effect(e, alice, bob, signature_hex=sig)
        r2 = submit(k, alice, auth, alice_key, e,
                    approval_id=approval.approval_id)
        self.assertEqual(r2.status, "executed", r2.reason)
        self.assertEqual(r2.model_proposal["proposal"], "reject")
        self.assertEqual(adapter.calls, 1)

    def test_accept_never_overrides_policy_denial(self):
        k, alice_key, _bk, alice, _bob, auth, adapter = make_kernel()
        k.gateway.model_bundle = synthetic_bundle(bias=100.0)
        # Cost far above the authority budget: policy denies.
        e = Effect(uuid.uuid4().hex, "echo", "alice", None, {},
                   100000.0, "R1")
        r = submit(k, alice, auth, alice_key, e)
        self.assertEqual(r.status, "denied")
        self.assertEqual(r.model_proposal["proposal"], "accept")
        self.assertEqual(adapter.calls, 0)


# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
