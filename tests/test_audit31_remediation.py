"""Audit __31 HF-02: verify_published_dataset_digest must recompute
the historical signature claim, not pass contradictory declarations.

The HF copy (signature_valid: true, no signature anywhere) and the
repo copy (signature_valid: false, signature_present: false) both
passed verify_bundle, because each outer signature is valid over
its own content and the historical claim was never recomputed.
These tests re-sign a tampered digest with a throwaway key (the
HF situation: outer signature valid, inner claim false) and
require rejection.  No real signing key is read.
"""
import copy
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "src"))

from training.data import (HISTORICAL_DIGEST_RECORDS,
                           HISTORICAL_DIGEST_SHA256,
                           HISTORICAL_VERIFICATION_PRESENT,
                           canonical,
                           verify_published_dataset_digest)
from training.signing import (PINNED_TRAINING_PUBLIC_KEY_HEX,
                              generate_key, public_key_hex, sign,
                              verify_signature)

DATASET = os.path.join(ROOT, "artifacts", "hf", "dataset")


class TestHF02HistoricalClaimRecomputed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(DATASET, "dataset_digest.json")) as f:
            cls.digest = json.load(f)
        cls.tmp = tempfile.TemporaryDirectory()
        cls.key = os.path.join(cls.tmp.name, "throwaway.pem")
        generate_key(cls.key)
        cls.pinned = public_key_hex(cls.key)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _resigned(self, mutate):
        digest = copy.deepcopy(self.digest)
        mutate(digest["historical_declaration"]
               ["previous_signed_digest"])
        digest.pop("signature", None)
        digest["signature"] = sign(canonical(digest),
                                   key_path=self.key)
        return digest

    def _resigned_digest(self, mutate):
        digest = copy.deepcopy(self.digest)
        mutate(digest)
        digest.pop("signature", None)
        digest["signature"] = sign(canonical(digest),
                                   key_path=self.key)
        return digest

    def _verify(self, digest):
        return verify_published_dataset_digest(
            DATASET, digest, pinned_public_key_hex=self.pinned)

    def test_honest_declaration_still_passes(self):
        result = self._verify(self._resigned(lambda prev: None))
        self.assertTrue(result["passed"], result)
        hist = result["historical_declaration"]
        self.assertFalse(hist["computed_signature_valid"])
        self.assertFalse(hist["computed_signature_present"])
        self.assertEqual(hist["mismatches"], [])

    def test_signature_valid_true_without_signature_rejected(self):
        # The exact HF-01/HF-02 shape: claim true, no signature.
        def mutate(prev):
            prev["signature_valid"] = True
            prev.pop("signature_present", None)
            prev.pop("signature", None)
            prev.pop("signed_message_canonical_json", None)
        result = self._verify(self._resigned(mutate))
        self.assertFalse(result["passed"], result)
        self.assertTrue(
            result["historical_declaration"]["mismatches"], result)

    def test_signature_present_mismatch_rejected(self):
        def mutate(prev):
            prev["signature_present"] = True
        result = self._verify(self._resigned(mutate))
        self.assertFalse(result["passed"], result)

    def test_forged_signature_claim_rejected(self):
        # A signature object exists but does not verify over the
        # published message under the pinned key.
        def mutate(prev):
            prev["signature"] = {
                "algorithm": "Ed25519",
                "public_key_hex": self.pinned,
                "signature_hex": "00" * 64}
            prev["signature_present"] = True
            prev["signature_valid"] = True
            prev["signed_message_canonical_json"] = "{}"
        result = self._verify(self._resigned(mutate))
        self.assertFalse(result["passed"], result)

    def test_reproducibility_claim_mismatch_rejected(self):
        def mutate(prev):
            prev["reproducible_from_published_files"] = False
        result = self._verify(self._resigned(mutate))
        self.assertFalse(result["passed"], result)
        self.assertTrue(
            result["historical_declaration"]["mismatches"], result)

    # --- Independent-reviewer breaks on the first HF-02 fix: the
    # historical signature was not bound to the historical digest
    # identity, so replay / arbitrary identity / deletion / extra
    # claim fields all passed.  Each test below failed before the
    # binding fix and must pass after it.

    def test_replayed_current_signature_rejected(self):
        # Replay the CURRENT digest's real pinned signature and its
        # signed message as if they were the historical signature.
        # The signature is cryptographically valid under the pinned
        # key (asserted), but over the wrong identity.
        outer_sig = copy.deepcopy(self.digest["signature"])
        body = {k: v for k, v in self.digest.items()
                if k != "signature"}
        message = canonical(body).decode()
        self.assertTrue(verify_signature(
            outer_sig, message.encode(),
            pinned_public_key_hex=PINNED_TRAINING_PUBLIC_KEY_HEX))

        def mutate(digest):
            prev = digest["historical_declaration"][
                "previous_signed_digest"]
            prev["signature"] = outer_sig
            prev["signed_message_canonical_json"] = message
            prev["signature_present"] = True
            prev["signature_valid"] = True
            # Statement made consistent with the attack, so only
            # the message-identity binding can reject this.
            digest["historical_declaration"]["statement"] = (
                "signature_present=true and "
                "signature_valid=true; the previous "
                "3320-record digest does reproduce")
        result = self._verify(self._resigned_digest(mutate))
        self.assertFalse(result["passed"], result)
        self.assertTrue(
            result["historical_declaration"]["mismatches"], result)

    def test_arbitrary_historical_identity_rejected(self):
        # An invented identity (zero sha, 1 record) with honest-
        # looking false claims must not pass: the declaration is
        # about one specific historical digest.
        def mutate(prev):
            prev["sha256"] = "00" * 32
            prev["records"] = 1
            prev["reproducible_from_published_files"] = False
        result = self._verify(self._resigned(mutate))
        self.assertFalse(result["passed"], result)

        def mutate_no_repro_field(prev):
            prev["sha256"] = "11" * 32
            prev.pop("reproducible_from_published_files", None)
        result = self._verify(self._resigned(mutate_no_repro_field))
        self.assertFalse(result["passed"], result)

        # Isolated identity lies: every other claim stays honest,
        # so only the identity binding can reject these.
        for field, value in (("sha256", "22" * 32), ("records", 1)):
            with self.subTest(field=field):
                def mutate_one(prev, field=field, value=value):
                    prev[field] = value
                result = self._verify(self._resigned(mutate_one))
                self.assertFalse(result["passed"], (field, result))

    def test_deleted_or_malformed_declaration_rejected(self):
        cases = {
            "deleted": lambda d: d.pop("historical_declaration"),
            "prev_is_text": lambda d: d["historical_declaration"]
                .__setitem__("previous_signed_digest", "signed!"),
            "decl_is_text": lambda d: d.__setitem__(
                "historical_declaration", "trust me"),
            "statement_deleted": lambda d: d[
                "historical_declaration"].pop("statement"),
            "records_is_text": lambda d: d["historical_declaration"]
                ["previous_signed_digest"].__setitem__(
                    "records", "3320"),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                result = self._verify(self._resigned_digest(mutate))
                self.assertFalse(result["passed"], (name, result))
                self.assertTrue(result["historical_declaration"]
                                ["mismatches"], (name, result))

    def test_statement_lie_rejected(self):
        lies = (
            "signature_present=true and signature_valid=true",
            "the previous digest does not reproduce from the "
            "published files",
            "the previous 9999-record digest is the historical one",
        )
        for lie in lies:
            with self.subTest(lie=lie):
                def mutate(digest, lie=lie):
                    digest["historical_declaration"][
                        "statement"] = lie
                result = self._verify(self._resigned_digest(mutate))
                self.assertFalse(result["passed"], (lie, result))

    def test_extra_claim_fields_rejected(self):
        def extra_in_prev(prev):
            prev["also_valid"] = True
        result = self._verify(self._resigned(extra_in_prev))
        self.assertFalse(result["passed"], result)

        def extra_in_decl(digest):
            digest["historical_declaration"]["also_valid"] = True
        result = self._verify(self._resigned_digest(extra_in_decl))
        self.assertFalse(result["passed"], result)

    def test_unbound_signed_message_rejected_even_if_declared_invalid(
            self):
        # A present signature over a message naming a different
        # digest is not evidence about the historical digest, even
        # when validity is honestly declared false.
        message = canonical({"sha256": "00" * 32,
                             "records": HISTORICAL_DIGEST_RECORDS}
                            ).decode()

        def mutate(digest):
            prev = digest["historical_declaration"][
                "previous_signed_digest"]
            prev["signature"] = sign(message.encode(),
                                     key_path=self.key)
            prev["signed_message_canonical_json"] = message
            prev["signature_present"] = True
            prev["signature_valid"] = False
            digest["historical_declaration"]["statement"] = (
                "signature_present=true and "
                "signature_valid=false; the previous "
                "3320-record digest does reproduce")
        result = self._verify(self._resigned_digest(mutate))
        self.assertFalse(result["passed"], result)

    def test_bound_historical_signature_accepted_under_its_pin(self):
        # Positive path: a signature over a message binding the
        # historical sha256+records, by the pinned key, declared
        # present/valid, passes.  The pin is patched to the
        # throwaway key (the real pinned private key is never
        # available to tests); this also documents the constraint
        # that a historical signature under a rotated, non-pinned
        # key computes valid=false until the code pin is updated.
        message = canonical({
            "sha256": HISTORICAL_DIGEST_SHA256,
            "records": HISTORICAL_DIGEST_RECORDS}).decode()

        def mutate(digest):
            prev = digest["historical_declaration"][
                "previous_signed_digest"]
            prev["signature"] = sign(message.encode(),
                                     key_path=self.key)
            prev["signed_message_canonical_json"] = message
            prev["signature_present"] = True
            prev["signature_valid"] = True
            prev["pinned_public_key_hex"] = self.pinned
            # The builder writes the present-evidence
            # verification text when a signature is present;
            # the verifier strict-compares it (HF-02 round 3).
            prev["verification"] = \
                HISTORICAL_VERIFICATION_PRESENT
            digest["historical_declaration"]["statement"] = (
                "signature_present=true and signature_valid=true; "
                "the previous 3320-record digest does reproduce")
        digest = self._resigned_digest(mutate)
        with mock.patch(
                "training.signing.PINNED_TRAINING_PUBLIC_KEY_HEX",
                self.pinned):
            result = self._verify(digest)
        self.assertTrue(result["passed"], result)
        self.assertTrue(result["historical_declaration"]
                        ["computed_signature_valid"], result)


    # --- Second reviewer round: top-level claim fields, the
    # reproduction evidence object, and more statement shapes
    # all passed while lying.

    def test_top_level_extra_claim_fields_rejected(self):
        for field in ("also_valid", "historical_signature_valid"):
            with self.subTest(field=field):
                def mutate(digest, field=field):
                    digest[field] = True
                result = self._verify(self._resigned_digest(mutate))
                self.assertFalse(result["passed"], (field, result))

    def test_reproduction_evidence_must_recompute_exactly(self):
        cases = {
            "computed_false_but_reproducible_true":
                lambda r: r.update(computed=False),
            "alien_files": lambda r: r.update(
                files=["elsewhere.jsonl"]),
            "false_method": lambda r: r.update(
                method="trust me, it reproduces"),
            "records_float": lambda r: r.update(records=3320.0),
            "expected_records_float":
                lambda r: r.update(expected_records=3320.0),
            "reproducible_int_one": lambda r: r.update(
                reproducible_from_published_files=1),
            "computed_int_one": lambda r: r.update(computed=1),
            "extra_key": lambda r: r.update(also_valid=True),
            "method_deleted": lambda r: r.pop("method"),
            "sha_deleted": lambda r: r.pop("sha256"),
        }
        for name, mutate_repro in cases.items():
            with self.subTest(case=name):
                def mutate(prev, mutate_repro=mutate_repro):
                    mutate_repro(prev["reproduction"])
                result = self._verify(self._resigned(mutate))
                self.assertFalse(result["passed"], (name, result))
                self.assertTrue(result["historical_declaration"]
                                ["mismatches"], (name, result))

    def test_reproduction_deleted_rejected(self):
        def mutate(prev):
            prev.pop("reproduction")
        result = self._verify(self._resigned(mutate))
        self.assertFalse(result["passed"], result)

    def test_statement_machine_claim_shapes_rejected(self):
        lies = (
            "the previous digest covers 9999 records",
            "the previous digest cannot reproduce",
            "the previous digest is non-reproducible",
            "reproducibility: false",
            "reproducible: false",
            "signature valid: true",
            "signature present: true",
        )
        for lie in lies:
            with self.subTest(lie=lie):
                def mutate(digest, lie=lie):
                    digest["historical_declaration"][
                        "statement"] = lie
                result = self._verify(self._resigned_digest(mutate))
                self.assertFalse(result["passed"], (lie, result))

    # --- Third reviewer round: the top-level whitelist checked
    # keys only, never values.  total_records/production_data/
    # kernel_generated/note/manifest/digest_method/audit_item
    # lies, deleted id_collisions/contamination_warning,
    # float/duplicate files[] entries, prev.signature={} and
    # prev.location=123 all passed with passed=True.  The whole
    # digest dict must strict-equal the recomputed dict, with
    # only named, shape-checked exceptions (outer signature,
    # generated_at, statement prose, historical signature
    # evidence).

    def test_full_digest_values_must_recompute_exactly(self):
        def prev(digest):
            return digest["historical_declaration"][
                "previous_signed_digest"]
        cases = {
            "total_records_value":
                lambda d: d.update(total_records=9999),
            "total_records_text":
                lambda d: d.update(total_records="6320"),
            "total_records_float":
                lambda d: d.update(total_records=6320.0),
            "total_records_deleted":
                lambda d: d.pop("total_records"),
            "production_data_true":
                lambda d: d.update(production_data=True),
            "production_data_int_one":
                lambda d: d.update(production_data=1),
            "kernel_generated_false":
                lambda d: d.update(kernel_generated=False),
            "kernel_generated_int_one":
                lambda d: d.update(kernel_generated=1),
            "id_collisions_deleted":
                lambda d: d.pop("id_collisions"),
            "id_collisions_count_lie": lambda d: d[
                "id_collisions"].update(
                    collisions_different_content=0),
            "contamination_warning_deleted":
                lambda d: d.pop("contamination_warning"),
            "contamination_warning_lie":
                lambda d: d.update(contamination_warning="none"),
            "note_arbitrary": lambda d: d.update(note="trust me"),
            "manifest_arbitrary":
                lambda d: d.update(manifest="whatever"),
            "digest_method_arbitrary":
                lambda d: d.update(digest_method="by hand"),
            "audit_item_arbitrary":
                lambda d: d.update(audit_item="ZZ-99"),
            "generated_at_int": lambda d: d.update(generated_at=123),
            "generated_at_not_a_date":
                lambda d: d.update(generated_at="yesterday"),
            "generated_at_deleted": lambda d: d.pop("generated_at"),
            "files_records_float": lambda d: d["files"][0].update(
                records=float(d["files"][0]["records"])),
            "files_bytes_float": lambda d: d["files"][0].update(
                bytes=float(d["files"][0]["bytes"])),
            "files_duplicate_entry":
                lambda d: d["files"].append(dict(d["files"][0])),
            "files_entry_extra_key":
                lambda d: d["files"][0].update(also_valid=True),
            "files_entry_key_deleted":
                lambda d: d["files"][0].pop("bytes"),
            "prev_signature_empty_dict":
                lambda d: prev(d).update(signature={}),
            "prev_location_int":
                lambda d: prev(d).update(location=123),
            "prev_location_arbitrary":
                lambda d: prev(d).update(location="somewhere else"),
            "prev_verification_arbitrary":
                lambda d: prev(d).update(verification="trust me"),
            "prev_pinned_deleted":
                lambda d: prev(d).pop("pinned_public_key_hex"),
            "prev_signature_present_deleted":
                lambda d: prev(d).pop("signature_present"),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                result = self._verify(self._resigned_digest(mutate))
                self.assertFalse(result["passed"], (name, result))

    def test_statement_whitespace_variants_rejected(self):
        # Two spaces / a tab inside a claimed pattern is the
        # same claim: "signature  valid: true" must not evade
        # the statement binding by whitespace alone.
        lies = (
            "signature  valid: true",
            "signature\tvalid: true",
            "signature   present: true",
            "the previous digest does  not  reproduce",
            "reproducible_from  published_files: false",
        )
        for lie in lies:
            with self.subTest(lie=lie):
                def mutate(digest, lie=lie):
                    digest["historical_declaration"][
                        "statement"] = lie
                result = self._verify(self._resigned_digest(mutate))
                self.assertFalse(result["passed"], (lie, result))

    def test_statement_true_claim_shapes_still_pass(self):
        # The same shapes stating the computed truth must not
        # be rejected (no overreach breaking the honest bundle).
        def mutate(digest):
            digest["historical_declaration"]["statement"] = (
                "signature valid: false; signature present: "
                "false; reproducibility: true; the previous "
                "3320 records reproduce; this digest covers "
                "6320 records")
        result = self._verify(self._resigned_digest(mutate))
        self.assertTrue(result["passed"], result)

    def test_unpinned_call_rejects_self_key_signature(self):
        # HF-02 residual: the default pinned_public_key_hex=None
        # verified the outer signature against the container's
        # OWN key, so a direct caller who passed no pin accepted
        # any self-signed digest.  The default must be the code
        # constant PINNED_TRAINING_PUBLIC_KEY_HEX, and an
        # explicit None must resolve to it too -- never to the
        # container's key.  The digest below is honest in every
        # recomputed field (digest_matches stays True); only the
        # signer is a throwaway key, so the pin is the sole
        # possible cause of rejection.
        digest = self._resigned(lambda prev: None)
        for kwargs in ({}, {"pinned_public_key_hex": None}):
            with self.subTest(kwargs=kwargs):
                result = verify_published_dataset_digest(
                    DATASET, digest, **kwargs)
                self.assertTrue(
                    result["digest_matches_recomputed"], result)
                self.assertFalse(result["signature_valid"], result)
                self.assertTrue(result["pinned_key_checked"],
                                result)
                self.assertFalse(result["passed"], result)
        # Positive control: the real published digest, signed by
        # the code-pinned key, passes with no pin argument --
        # the default is that constant, not an always-reject.
        result = verify_published_dataset_digest(
            DATASET, copy.deepcopy(self.digest))
        self.assertTrue(result["signature_valid"], result)
        self.assertTrue(result["passed"], result)


# R5-1/R7-16: isolate config/state and declare dev mode for
# throwaway fixture keys.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
