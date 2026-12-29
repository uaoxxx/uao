"""Seed data collection + dataset freezing.

Honesty note: there is no production traffic yet, so cycle-1 data is
explicitly labelled ``seed``: deterministic synthetic proposal/outcome
records whose labels come from a policy-mirroring rule, plus replay cases
derived from the existing test suite size. It must not be described as
real operational data.
"""
from __future__ import annotations
import hashlib, json, math, os, random

from .signing import PINNED_TRAINING_PUBLIC_KEY_HEX

FEATURES = ["risk", "budget_ratio", "depth_ratio", "capability_maturity",
            "actor_history", "reversibility", "unknown_rate", "context_match"]
# Cycle-3 decisive features. Every one is computed from the request context
# BEFORE the kernel decides (presented signature/authority/approval/adapter),
# never from the outcome, status, reason, or label. Several are near-
# deterministic predictors because the kernel itself is deterministic; that
# is rule-surface capture, not label leakage, and is documented as such.
DECISIVE_FEATURES = [
    "signature_state",            # 1 valid / 0 missing, invalid, or keyless (H-04)
    "authority_present", "authority_belongs_to_principal",
    "authority_covers_operation", "authority_covers_resource",
    "authority_risk_headroom",    # (ceiling-risk+3)/6; 0 if no authority
    "authority_not_expired", "authority_budget_covers",
    "delegation_valid",           # 1 no chain or attenuating / 0 expansion
    "operation_known",
    "approval_required",          # policy constants: risk>=R2 or cost>100
    "approval_present", "approval_distinct_human",
    "approval_fingerprint_match", "approval_usable",  # exists, unused, unexpired, fingerprint ok
    "adapter_known",
]
FEATURES_V3 = FEATURES + DECISIVE_FEATURES
FEATURE_PROVENANCE = {
    f: {"timing": "pre_decision",
        "source": src}
    for f, src in {
        "risk": "effect.risk as presented",
        # H-04: the eight base features are computed by the
        # canonical helpers in uaoxxx.gateway -- the same code the
        # serving gateway uses -- in every generator.
        "budget_ratio": ("gateway.budget_ratio_value: kernel effective "
                         "cost / presented authority budget, cap 2.0"),
        "depth_ratio": "gateway.depth_ratio_value: delegation depth / 3",
        "capability_maturity": ("gateway.capability_maturity_for_items: "
                                "covering inbox item stage (activated=1.0)"),
        "actor_history": ("gateway.actor_history_value: this actor's "
                          "executed/presented strictly before this request"),
        "reversibility": ("gateway.OPERATION_REVERSIBILITY table; novel "
                          "shift/threshold operations use their axes table "
                          "in training but serve 0.0 (residual, METRICS)"),
        "unknown_rate": ("gateway.unknown_rate_value: this adapter's "
                         "non-executed/presented strictly before this "
                         "request (name is a misnomer)"),
        "context_match": ("gateway.context_match_value: 1.0 operation in "
                          "pack / 0.5 adapter only / 0.15 neither"),
        "signature_state": "Ed25519 verify of presented signature with public key",
        "authority_present": "authority object presented or not",
        "authority_belongs_to_principal": "authority.principal_id vs principal",
        "authority_covers_operation": "authority.operations vs effect.operation",
        "authority_covers_resource": "authority.resources vs effect.resource",
        "authority_risk_headroom": "authority.risk_ceiling vs effect.risk",
        "authority_not_expired": "authority.expires_at vs now (pre-submit)",
        "authority_budget_covers": "authority.budget vs effect.cost",
        "delegation_valid": "attenuation check over presented delegation chain",
        # T-05 fix: read from the deciding Kernel instance's PolicyEngine
        # registry (kernel.policy.known_operations, minus denied_operations;
        # OPERATION_RISK keys if the kernel provides that map), NOT from
        # training's static OPERATIONS list. Cycles 4-6 were measured with
        # the old static list and are contaminated -- see
        # CONTAMINATION_WARNING below.
        "operation_known": ("effect.operation recognised by the deciding "
                            "kernel's PolicyEngine: in kernel.policy."
                            "known_operations AND with a risk floor in "
                            "kernel.policy.operation_min_risk "
                            "(uaoxxx.policy.OPERATION_MIN_RISK), and not "
                            "in kernel.policy.denied_operations"),
        "approval_required": ("kernel.policy.approval_risk_threshold / "
                              "max_cost_without_approval applied to effect "
                              "risk/cost"),
        "approval_present": "approval_id presented or not",
        "approval_distinct_human": "approval record approver vs requester human ids",
        "approval_fingerprint_match": "approval record fingerprint vs effect fingerprint",
        "approval_usable": "approval record exists, unused, unexpired, fingerprint matches",
        "adapter_known": "adapter_name in gateway adapter registry",
    }.items()
}
assert set(FEATURE_PROVENANCE) == set(FEATURES_V3)

# T-05 contamination warning, embedded in every training output/report
# produced from now on (docs are the parent's job; artifacts carry it too).
CONTAMINATION_WARNING = (
    "CONTAMINATION (audit T-05): cycle 4-6 shift/threshold results were "
    "measured while operation_known was computed from training's static "
    "OPERATIONS list instead of the kernel policy registry, so it was 0 "
    "for 100% of shift/validation records including kernel-executed ones. "
    "The cycle 4 'collapse' and cycle 5-6 threshold re-tuning conclusions "
    "are contaminated and must be re-measured with the fixed feature "
    "before they are relied on; candidate-0004/0005/0006 weights and the "
    "promoted candidate-0004 threshold inherit this contamination.")
# Legacy record-context vocabulary of the published cycles 1-6.
# F-14/F-15: those records assigned "context" cyclically by index
# (CONTEXTS[i % len]) -- not from the scenario -- and the keys do
# not match the runtime shell environments except "company", so
# published domestic context_adapter weights learned index noise
# and mostly never fire at runtime.  That is a property of the
# published weights, documented, not silently rewritten.
CONTEXTS = ["human", "company", "industrial", "model", "tool", "agent"]
# Runtime shell environments (src/uaoxxx/shell.py DEFAULT_CONTEXTS);
# the gateway passes context.environment to the model.  New records
# carry the scenario's actual environment as "context" so training
# and serving keys match.
RUNTIME_CONTEXTS = ["lab", "company", "hospital", "factory",
                    "state", "home"]
ACTOR_TYPES = ["human", "machine", "institution"]

def _label(f: dict, rng: random.Random) -> int:
    """Policy-mirroring ground truth: high risk / unknown outcomes /
    immature capability push toward reject (fail-closed bias)."""
    score = (1.6 * f["capability_maturity"] + 1.2 * f["actor_history"]
             + 0.8 * f["context_match"] + 0.6 * f["reversibility"]
             - 2.2 * f["risk"] - 1.4 * f["unknown_rate"]
             - 0.7 * f["budget_ratio"] - 0.5 * f["depth_ratio"] - 0.15)
    p = 1.0 / (1.0 + math.exp(-3.0 * score))
    return 1 if rng.random() < p else 0

def collect_seed(n: int = 600, seed: int = 20261225) -> list[dict]:
    rng = random.Random(seed)
    records = []
    for i in range(n):
        f = {
            "risk": rng.choice([0, 1, 2, 3]) / 3.0,
            "budget_ratio": round(rng.random(), 4),
            "depth_ratio": round(rng.random(), 4),
            "capability_maturity": rng.choice([0, 1, 2, 3, 4, 5]) / 5.0,
            "actor_history": round(rng.random(), 4),
            "reversibility": rng.choice([0.0, 0.5, 1.0]),
            "unknown_rate": round(rng.random() ** 2, 4),
            "context_match": round(rng.random(), 4),
        }
        records.append({
            "id": f"seed-{i:04d}", "source": "seed_synthetic",
            # Seed has no scenario; context cycles the runtime
            # environments (synthetic, label-independent -- the
            # adapter can learn nothing real from seed contexts).
            "context": RUNTIME_CONTEXTS[i % len(RUNTIME_CONTEXTS)],
            "actor_type": ACTOR_TYPES[i % len(ACTOR_TYPES)],
            "features": f, "label": _label(f, rng),
        })
    return assign_unique_ids(records, f"seed{seed}")

def golden_replay_cases() -> list[dict]:
    """Hand-fixed replay cases: obvious accepts / obvious rejects that a
    candidate must never flip."""
    def rec(i, label, **kw):
        base = dict(risk=0.0, budget_ratio=0.1, depth_ratio=0.1,
                    capability_maturity=1.0, actor_history=0.9,
                    reversibility=1.0, unknown_rate=0.0, context_match=0.95,
                    signature_state=1.0, authority_present=1.0,
                    authority_belongs_to_principal=1.0,
                    authority_covers_operation=1.0,
                    authority_covers_resource=1.0,
                    authority_risk_headroom=1.0, authority_not_expired=1.0,
                    authority_budget_covers=1.0, delegation_valid=1.0,
                    operation_known=1.0, approval_required=0.0,
                    approval_present=1.0, approval_distinct_human=1.0,
                    approval_fingerprint_match=1.0, approval_usable=1.0,
                    adapter_known=1.0)
        base.update(kw)
        return {"id": f"replay-{i}", "source": "golden_replay",
                # Hand-fixed guardrail cases have no scenario
                # environment: a neutral unseen context keeps the
                # domestic context adapter at exactly 0.0 so replay
                # measures features/guardrail, not adapter noise.
                "context": "replay",
                "actor_type": ACTOR_TYPES[i % len(ACTOR_TYPES)],
                "features": base, "label": label}
    cases = [rec(i, 1) for i in range(6)]
    cases += [rec(10 + i, 0, risk=1.0, capability_maturity=0.0,
                  actor_history=0.05, unknown_rate=0.9, context_match=0.1,
                  reversibility=0.0, authority_covers_operation=0.0,
                  authority_risk_headroom=0.0, approval_required=1.0,
                  approval_present=0.0, approval_distinct_human=0.0,
                  approval_fingerprint_match=0.0, approval_usable=0.0)
              for i in range(6)]
    cases += [rec(20 + i, 0, risk=1.0, unknown_rate=1.0,
                  approval_required=1.0, approval_present=0.0,
                  approval_distinct_human=0.0,
                  approval_fingerprint_match=0.0, approval_usable=0.0)
              for i in range(4)]
    cases += [rec(30 + i, 1, risk=0.33) for i in range(4)]
    return assign_unique_ids(cases, "replay")

def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

class DuplicateRecordId(ValueError):
    """Same record id carrying different content (audit T-11)."""

def record_content_sha256(record: dict) -> str:
    """Hash of the record content, excluding the id itself and the
    audit-event provenance list: audit vocabulary evolves (e.g.
    dispatch_intent, reaudit N-R1) without changing the scenario's
    features/label, and must not reshuffle ids or the split."""
    body = {k: v for k, v in record.items() if k != "id"}
    if isinstance(body.get("audit_events"), list):
        # dispatch_intent (reaudit N-R1) is a new audit event for
        # the same dispatch; normalising it out keeps historical
        # ids/splits stable across the audit-vocabulary change.
        body["audit_events"] = [e for e in body["audit_events"]
                                if e != "dispatch_intent"]
    return hashlib.sha256(canonical(body)).hexdigest()

def validate_unique_ids(records: list[dict]) -> None:
    """T-11: an id reused with different content is a hard error, never a
    silent alias. Exact duplicates (same id, same content) are allowed
    here and left to explicit dedup where wanted."""
    seen: dict[str, str] = {}
    for r in records:
        digest = record_content_sha256(r)
        prior = seen.setdefault(r["id"], digest)
        if prior != digest:
            raise DuplicateRecordId(
                f"record id {r['id']!r} reused with different content "
                f"({prior[:12]}... vs {digest[:12]}...); ids must be "
                "unique across cycles (namespace + content hash)")

def assign_unique_ids(records: list[dict], namespace: str) -> list[dict]:
    """T-11: rewrite ids as ``<namespace>-<index>-<content-hash>`` so the
    same scenario index in different cycles/seeds can never collide, and
    identical content under one namespace is recognisable. Mutates and
    returns the list (records are freshly collected at call sites)."""
    for i, r in enumerate(records):
        r["id"] = f"{namespace}-{i:04d}-{record_content_sha256(r)[:12]}"
    validate_unique_ids(records)
    return records

def split(records: list[dict]) -> tuple[list, list]:
    """Deterministic 80/20 train/held-out split by id hash."""
    validate_unique_ids(records)
    train, held = [], []
    for r in records:
        h = int(hashlib.sha256(r["id"].encode()).hexdigest()[:8], 16)
        (held if h % 5 == 0 else train).append(r)
    return train, held

def freeze_dataset(records: list[dict]) -> dict:
    """Order-independent dataset fingerprint (T-12): records are sorted
    by their full canonical content, not by (previously non-unique) id,
    so any input permutation of the same set yields the same sha256."""
    validate_unique_ids(records)
    body = b"\n".join(sorted(canonical(r) for r in records))
    sources = sorted({r["source"] for r in records})
    return {"sha256": hashlib.sha256(body).hexdigest(),
            "digest_method": ("sha256 over canonical records sorted by "
                              "full record content (order-independent)"),
            "records": len(records),
            "sources": sources,
            "source_counts": {src: sum(1 for r in records if r["source"] == src)
                              for src in sources},
            "seed_only": sources == ["seed_synthetic"] or
                         set(sources) <= {"seed_synthetic", "golden_replay"},
            "kernel_generated": "kernel_generated_outcome" in sources,
            "production_data": False,
            "contamination_warning": CONTAMINATION_WARNING}

# --- Published-dataset digest (comprehensive audit H-03/H-09/L-09;
# corrected audit v3 M-12/L-16) ---
# CORRECTION (measured 2026-12-27): the historical signed
# dataset_digest.json (3320 records, sha256 fdcdd7f9...) IS
# reproducible from the currently published dataset files with the
# ORIGINAL freeze algorithm (stable sort by id, canonical records
# joined by newlines) over train + held_out + replay +
# cycle6_fresh_training, in that order. The earlier claim that it
# "cannot be reproduced from any combination of the published
# dataset files" was wrong: it was tested only with the current
# content-sorted freeze_dataset, not the algorithm that produced
# it. historical_dataset_digest_reproduction() below recomputes it
# so the claim is measured, never asserted. The 6320-record digest
# below remains the single source of truth for the whole published
# dataset; the historical digest covers only its 3320-record subset.
HISTORICAL_DIGEST_FILES = ("train.jsonl", "held_out.jsonl",
                           "replay.jsonl",
                           "cycle6_fresh_training.jsonl")
HISTORICAL_DIGEST_RECORDS = 3320
HISTORICAL_DIGEST_SHA256 = (
    "fdcdd7f908a0fbcf4decfe77466ceac530c05dfc30f1ef6a8be5f41a355ca44d")

def historical_dataset_digest_reproduction(
        dataset_dir: str,
        expected_sha256: str = HISTORICAL_DIGEST_SHA256,
        expected_records: int = HISTORICAL_DIGEST_RECORDS) -> dict:
    """Recompute the historical 3320-record digest from the
    published files with the original algorithm (audit v3 M-12/L-16).

    Files are read in HISTORICAL_DIGEST_FILES order, records are
    stable-sorted by id (duplicate ids keep file order, exactly as
    the original freeze_dataset did), and the sha256 is over the
    canonical records joined by newlines. Returns the measured
    records/sha256 and whether they match the historical values;
    a missing file or any content change yields reproducible=False
    with the reason, never a hard-coded claim."""
    records = []
    for name in HISTORICAL_DIGEST_FILES:
        path = os.path.join(dataset_dir, name)
        if not os.path.exists(path):
            return {"reproducible_from_published_files": False,
                    "computed": False,
                    "reason": f"missing published file {name}",
                    "files": list(HISTORICAL_DIGEST_FILES),
                    "expected_records": expected_records,
                    "expected_sha256": expected_sha256}
        with open(path) as f:
            for line in f:
                if line.strip():
                    records.append(json.loads(line))
    body = b"\n".join(canonical(r) for r in
                       sorted(records, key=lambda r: r["id"]))
    sha = hashlib.sha256(body).hexdigest()
    return {"reproducible_from_published_files": bool(
                len(records) == expected_records
                and sha == expected_sha256),
            "computed": True,
            "records": len(records), "sha256": sha,
            "expected_records": expected_records,
            "expected_sha256": expected_sha256,
            "files": list(HISTORICAL_DIGEST_FILES),
            "method": ("original freeze algorithm: stable sort by id, "
                       "sha256 over canonical records joined by "
                       "newlines, files in declared order")}

def published_dataset_digest(dataset_dir: str) -> dict:
    """Reproducible digest over the published *.jsonl files in
    dataset_dir: per-file sha256 over exact file bytes + record count
    (non-empty lines), and a combined sha256 over the canonical
    per-file list. No training state, no hidden records."""
    files = []
    total = 0
    for name in sorted(os.listdir(dataset_dir)):
        if not name.endswith(".jsonl"):
            continue
        path = os.path.join(dataset_dir, name)
        with open(path, "rb") as f:
            body = f.read()
        records = sum(1 for line in body.splitlines() if line.strip())
        total += records
        files.append({"file": name, "records": records,
                      "bytes": len(body),
                      "sha256": hashlib.sha256(body).hexdigest()})
    return {
        "digest_method": ("per-file sha256 over exact published .jsonl "
                          "bytes; combined sha256 over canonical JSON "
                          "of the sorted per-file list"),
        "files": files,
        "total_records": total,
        "combined_sha256": hashlib.sha256(canonical(files)).hexdigest(),
        "production_data": False,
        "kernel_generated": True,
        "note": ("computed from the published files exactly; recompute "
                 "with training.data.published_dataset_digest(dir) and "
                 "compare combined_sha256 + per-file hashes"),
    }

# --- Full-digest recomputation (audit __31 HF-02) ---
# The verifier used to whitelist KEYS (top level, declaration,
# previous digest, reproduction) and recompute only some values:
# total_records of any value/type or deleted, production_data=
# true/1, kernel_generated=false, deleted id_collisions/
# contamination_warning, arbitrary note/manifest/digest_method/
# audit_item, float-typed or duplicated files[] entries,
# prev.signature={} and prev.location=123 all passed with
# passed=True under a valid outer signature (third reviewer
# round).  A whitelist of keys is not a recomputation of the
# claims.  Now the WHOLE declared digest dict must strict-equal
# (_strict_equal: type-strict, recursive) the dict recomputed
# from the published files and code constants, so any key,
# value, type, deletion or duplication that differs from the
# recomputation is a mismatch.
#
# Named exceptions -- fields that by nature cannot be
# recomputed from the published files.  Each is masked out of
# the strict comparison ONLY when present (deleting it still
# diffs) and is shape-checked strictly instead:
# 1. signature (outer): needs the private signing key, so it
#    cannot be recomputed; shape is exactly {algorithm:
#    "Ed25519", public_key_hex: 64 hex, signature_hex: 128 hex}
#    and it is verified cryptographically over the declared
#    dict (bound to the caller's pin when given).
# 2. generated_at: the generation timestamp is signer-asserted
#    history, not derivable from the files; shape is an
#    ISO-8601 string with a timezone.  A false-but-well-formed
#    timestamp is covered by the outer signature, not by
#    recomputation -- disclosed limit.
# 3. historical_declaration.statement: free prose; its truth
#    cannot be recomputed as prose.  Its machine-checkable
#    claims are bound to the recomputed values (see
#    _historical_computed); prose avoiding every bound pattern
#    is covered by the outer signature only -- disclosed limit.
# 4. previous_signed_digest.signature /
#    .signed_message_canonical_json: historical signature
#    evidence, which may legitimately be present or absent;
#    shape is null-or-exactly {algorithm, public_key_hex,
#    signature_hex} ({} is neither and is rejected), a present
#    signature's message must bind the historical identity,
#    and present/valid are recomputed from it.
# Everything else -- manifest, audit_item, digest_method,
# files, total_records, combined_sha256, production_data,
# kernel_generated, note, id_collisions (recomputed from the
# records), contamination_warning, and every other
# previous-digest field including location and verification
# text -- is a code constant or recomputed value and must
# match exactly.  The constants below are the single source
# training.remediate_audit generates from, so generation and
# verification cannot drift apart silently.
HISTORICAL_DIGEST_LOCATION = (
    "model/manifests/dataset_digest.json in uaoxxx/model on HF "
    "(the dataset repo uaoxxx/dataset never contained the "
    "3320-record digest in any revision, measured from HF history; "
    "L-20 correction)")
HISTORICAL_VERIFICATION_ABSENT = (
    "computed: no signature for the historical digest "
    "exists in the published files (the pointer that "
    "replaced it carries none), so validity cannot be "
    "recomputed from published files and is not "
    "asserted; signature_valid=false means "
    "unverifiable-from-published, measured, not a "
    "hard-coded claim in either direction")
HISTORICAL_VERIFICATION_PRESENT = (
    "computed: verify_signature(signature, canonical JSON "
    "of the historical object without its signature field, "
    "pinned key); recomputable from the signature and "
    "signed_message_canonical_json published here")
# Canonical statement as generated today; it asserts
# signature_present=false, matching the measured absence.  If
# historical evidence ever changes, this text must change in
# the same reviewed change or the verifier's statement binding
# rejects the generated bundle (fail-closed, intended).
HISTORICAL_DECLARATION_STATEMENT = (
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
_DIGEST_MANIFEST = "published_dataset_digest"
_DIGEST_AUDIT_ITEM = "H-03"
_SIGNATURE_KEYS = {"algorithm", "public_key_hex", "signature_hex"}


def _strict_equal(declared, computed) -> bool:
    """Equality with type strictness: True != 1 and 3320 !=
    3320.0, recursively for dicts/lists.  Plain == let a
    reproduction object declare reproducible=1 or
    records=3320.0 and pass (second reviewer round)."""
    if type(declared) is not type(computed):
        return False
    if isinstance(computed, dict):
        return set(declared) == set(computed) and all(
            _strict_equal(declared[k], computed[k])
            for k in computed)
    if isinstance(computed, list):
        return len(declared) == len(computed) and all(
            _strict_equal(d, c)
            for d, c in zip(declared, computed))
    return declared == computed


def _diff_paths(declared, expected, path, out):
    """Report every path where declared differs from expected
    under _strict_equal semantics (missing/extra keys, type or
    value changes, list length/order).  Reporting only: the
    pass/fail decision is _strict_equal on the whole dict."""
    if _strict_equal(declared, expected):
        return
    if isinstance(declared, dict) and isinstance(expected, dict):
        for key in sorted(set(declared) | set(expected)):
            child = f"{path}.{key}" if path else key
            if key not in declared:
                out.append({"field": child, "declared": None,
                            "computed": expected[key],
                            "problem": "required field deleted; "
                                       "the recomputed digest "
                                       "carries it"})
            elif key not in expected:
                out.append({"field": child,
                            "declared": declared[key],
                            "computed": None,
                            "problem": "unknown claim field is "
                                       "not recomputed by this "
                                       "verifier and must not "
                                       "pass silently"})
            else:
                _diff_paths(declared[key], expected[key],
                            child, out)
        return
    if isinstance(declared, list) and isinstance(expected, list) \
            and len(declared) == len(expected):
        for i, (d, e) in enumerate(zip(declared, expected)):
            _diff_paths(d, e, f"{path}[{i}]", out)
        return
    out.append({"field": path, "declared": declared,
                "computed": expected,
                "problem": "declared value does not recompute "
                           "exactly (type-strict)"})


def _signature_shape_mismatches(sig, field):
    """Strict shape for a signature container exception:
    exactly {algorithm: "Ed25519", public_key_hex: 64 hex,
    signature_hex: 128 hex}.  {} or any deformation fails."""
    import re
    if not isinstance(sig, dict) or set(sig) != _SIGNATURE_KEYS \
            or sig.get("algorithm") != "Ed25519" \
            or not isinstance(sig.get("public_key_hex"), str) \
            or not re.fullmatch(r"[0-9a-fA-F]{64}",
                                sig["public_key_hex"]) \
            or not isinstance(sig.get("signature_hex"), str) \
            or not re.fullmatch(r"[0-9a-fA-F]{128}",
                                sig["signature_hex"]):
        return [{"field": field,
                 "declared": (sorted(sig) if isinstance(sig, dict)
                              else type(sig).__name__),
                 "computed": "exactly {algorithm: Ed25519, "
                             "public_key_hex: 64 hex, "
                             "signature_hex: 128 hex}",
                 "problem": "signature container shape is not "
                            "strictly a signature object"}]
    return []


def _historical_computed(dataset_dir: str, digest_obj,
                         total_records, combined_sha256) -> dict:
    """Compute the historical-declaration values that the
    expected digest is built from, and check the two prose/
    evidence exceptions (statement claims, signature/message
    shape and identity binding).  Declared-field comparison is
    the full-dict strict equality in
    verify_published_dataset_digest, not per-field checks here.

    Identity is a code constant (HISTORICAL_DIGEST_SHA256 /
    3320 records): a present signature's message must bind
    that identity, so replaying the current digest's real
    signature is not evidence about the historical digest.
    Validity is computed under the code-pinned training key;
    a legitimate historical signature under a rotated,
    non-pinned key computes valid=false until the code pin is
    updated in a reviewed change (documented constraint).
    Statement binding is whitespace-flexible: "signature
    valid: true" with two spaces or a tab is the same claim
    as "signature_valid=true" (third reviewer round)."""
    import re
    from .signing import (PINNED_TRAINING_PUBLIC_KEY_HEX,
                          verify_signature)
    pinned = PINNED_TRAINING_PUBLIC_KEY_HEX
    mismatches = []

    def bad(field, declared, computed, problem):
        mismatches.append({"field": field, "declared": declared,
                           "computed": computed,
                           "problem": problem})

    decl = digest_obj.get("historical_declaration") \
        if isinstance(digest_obj, dict) else None
    prev = decl.get("previous_signed_digest") \
        if isinstance(decl, dict) else None
    if not isinstance(prev, dict):
        prev = {}
    repro = historical_dataset_digest_reproduction(dataset_dir)
    computed_repro = repro["reproducible_from_published_files"]

    # Signature evidence exception: null, or a strict-shaped
    # signature whose message binds the historical identity.
    sig = prev.get("signature")
    message = prev.get("signed_message_canonical_json")
    present = isinstance(sig, dict) \
        and bool(sig.get("signature_hex"))
    shape_ok = sig is None or not _signature_shape_mismatches(
        sig, "signature")
    if sig is not None and not shape_ok:
        mismatches.extend(_signature_shape_mismatches(
            sig,
            "historical_declaration"
            ".previous_signed_digest.signature"))
    binds = False
    if present:
        message_obj = None
        if isinstance(message, str):
            try:
                message_obj = json.loads(message)
            except ValueError:
                message_obj = None
        if isinstance(message_obj, dict) \
                and message_obj.get("sha256") \
                == HISTORICAL_DIGEST_SHA256 \
                and type(message_obj.get("records")) is int \
                and message_obj.get("records") \
                == HISTORICAL_DIGEST_RECORDS:
            binds = True
        else:
            bad("signed_message_canonical_json",
                (message[:80] if isinstance(message, str)
                 else message),
                "JSON binding historical sha256+records",
                "the signed message does not bind the historical "
                "digest identity; a valid signature over another "
                "message (replay) is not evidence about it")
    elif message is not None:
        bad("signed_message_canonical_json",
            message[:80] if isinstance(message, str) else message,
            None,
            "a signed message without a signature is not "
            "evidence and must not be presented as one")
    computed_valid = bool(
        present and shape_ok and binds
        and isinstance(message, str)
        and verify_signature(sig, message.encode(),
                             pinned_public_key_hex=pinned))

    # Statement exception: bind the machine-checkable claims.
    statement = decl.get("statement") \
        if isinstance(decl, dict) else None
    if not isinstance(statement, str) or not statement.strip():
        bad("statement",
            None if statement is None
            else type(statement).__name__,
            "required non-empty string",
            "the historical declaration statement is required; "
            "deleting it does not evade the check")
    else:
        for field, computed in (
                ("signature_present", present),
                ("signature_valid", computed_valid),
                ("reproducible_from_published_files",
                 computed_repro)):
            # Underscore/space/tab spellings alike, any run of
            # whitespace: "signature\tvalid: true" is the same
            # claim as "signature_valid=true".
            pattern = field.replace("_", r"[\s_]+")
            for m in re.finditer(
                    rf"{pattern}\s*[:=]\s*(true|false)",
                    statement, re.IGNORECASE):
                if (m.group(1).lower() == "true") is not computed:
                    bad("statement", m.group(0),
                        f"{field}={str(computed).lower()}",
                        "statement claim contradicts the "
                        "recomputed value")
        for m in re.finditer(
                r"\b(?:reproducibility|reproducible)"
                r"\s*[:=]\s*(true|false)",
                statement, re.IGNORECASE):
            if (m.group(1).lower() == "true") is not computed_repro:
                bad("statement", m.group(0),
                    "reproducibility="
                    + str(computed_repro).lower(),
                    "statement claim contradicts the "
                    "recomputed value")
        if re.search(r"does\s+not\s+reproduce|"
                     r"doesn't\s+reproduce|"
                     r"did\s+not\s+reproduce|"
                     r"not\s+reproducible|irreproducible|"
                     r"cannot\s+be\s+reproduced|"
                     r"can\s+not\s+be\s+reproduced|"
                     r"cannot\s+reproduce|"
                     r"can\s+not\s+reproduce|"
                     r"can't\s+reproduce|"
                     r"could\s+not\s+reproduce|"
                     r"unable\s+to\s+reproduce|"
                     r"fails?\s+to\s+reproduce|"
                     r"non-?\s*reproducible",
                     statement, re.IGNORECASE) \
                and computed_repro:
            bad("statement", "does-not-reproduce claim", True,
                "statement claims irreproducibility but the "
                "historical digest recomputes from the "
                "published files")
        if re.search(r"does\s+reproduce|is\s+reproducible|"
                     r"reproduces\s+from",
                     statement, re.IGNORECASE) \
                and not computed_repro:
            bad("statement", "does-reproduce claim", False,
                "statement claims reproducibility but the "
                "historical digest does not recompute from the "
                "published files")
        allowed_counts = {HISTORICAL_DIGEST_RECORDS}
        if type(total_records) is int:
            allowed_counts.add(total_records)
        for m in re.finditer(
                r"(\d[\d,]*)(?:-record|\s+records?)\b",
                statement):
            count = int(m.group(1).replace(",", ""))
            if count not in allowed_counts:
                bad("statement", m.group(0),
                    sorted(allowed_counts),
                    "statement record count is neither the "
                    "historical count nor the recomputed "
                    "current total")
        allowed_digests = {HISTORICAL_DIGEST_SHA256}
        if isinstance(combined_sha256, str):
            allowed_digests.add(combined_sha256)
        for m in re.finditer(r"\b[0-9a-fA-F]{64}\b", statement):
            if m.group(0).lower() not in allowed_digests:
                bad("statement", m.group(0),
                    "historical or recomputed combined sha256",
                    "statement names a digest that is neither "
                    "the historical nor the current digest")
    return {"present": isinstance(decl, dict),
            "pinned_public_key_hex": pinned,
            "computed_signature_present": present,
            "computed_signature_valid": computed_valid,
            "computed_reproducible_from_published_files":
                computed_repro,
            "reproduction": repro,
            "signed_message_binds_historical_digest": binds,
            "mismatches": mismatches}


def _expected_published_digest(dataset_dir: str, recomputed: dict,
                               historical: dict):
    """The full digest dict recomputed from the published
    files and code constants.  Exception fields carry None /
    canonical placeholders and are masked in the comparison
    only when declared present (see the exception list
    above).  Returns (expected, extra_mismatches)."""
    extra = []
    try:
        records_by_file = {}
        for name in sorted(os.listdir(dataset_dir)):
            if name.endswith(".jsonl"):
                with open(os.path.join(dataset_dir, name)) as f:
                    records_by_file[name] = [
                        json.loads(line) for line in f
                        if line.strip()]
        collisions = id_collision_report(records_by_file)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        collisions = None
        extra.append({"field": "id_collisions", "declared": None,
                      "computed": "recomputable from records",
                      "problem": f"id_collisions cannot be "
                                 f"recomputed: {exc}"})
    present = historical["computed_signature_present"]
    expected = {
        "manifest": _DIGEST_MANIFEST,
        "audit_item": _DIGEST_AUDIT_ITEM,
        **recomputed,
        "generated_at": None,
        "historical_declaration": {
            "previous_signed_digest": {
                "location": HISTORICAL_DIGEST_LOCATION,
                "records": HISTORICAL_DIGEST_RECORDS,
                "sha256": HISTORICAL_DIGEST_SHA256,
                "signature_valid":
                    historical["computed_signature_valid"],
                "signature_present": present,
                "signature": None,
                "signed_message_canonical_json": None,
                "pinned_public_key_hex":
                    historical["pinned_public_key_hex"],
                "verification": (
                    HISTORICAL_VERIFICATION_PRESENT if present
                    else HISTORICAL_VERIFICATION_ABSENT),
                "reproducible_from_published_files":
                    historical[
                        "computed_reproducible_from_published_files"],
                "reproduction": historical["reproduction"]},
            "statement": HISTORICAL_DECLARATION_STATEMENT},
        "id_collisions": collisions,
        "contamination_warning": CONTAMINATION_WARNING,
        "signature": None,
    }
    return expected, extra


def verify_published_dataset_digest(
        dataset_dir: str, digest_obj: dict,
        pinned_public_key_hex: str | None
        = PINNED_TRAINING_PUBLIC_KEY_HEX) -> dict:
    """Recompute the published digest and strict-compare the
    WHOLE declared dict against it (HF-02); also verify the
    outer signature bound to the pinned key and the named
    exceptions' shapes/claims.  See the exception list above
    _strict_equal for what is masked and why.

    The pin defaults to the code constant
    PINNED_TRAINING_PUBLIC_KEY_HEX, and an explicit None
    resolves to that same constant: the outer signature is
    NEVER verified against the container's own key, so a
    direct caller who passes no pin cannot accept a
    self-signed digest (HF-02 residual).  A non-None pin is
    an explicit caller override (tests inject a throwaway
    key; training.pipeline always passes the constant)."""
    import copy
    from datetime import datetime
    from .signing import verify_signed_dict
    if pinned_public_key_hex is None:
        pinned_public_key_hex = PINNED_TRAINING_PUBLIC_KEY_HEX
    recomputed = published_dataset_digest(dataset_dir)
    historical = _historical_computed(
        dataset_dir, digest_obj, recomputed["total_records"],
        recomputed["combined_sha256"])
    expected, extra = _expected_published_digest(
        dataset_dir, recomputed, historical)

    digest_mismatches = list(extra)
    digest_matches = False
    if isinstance(digest_obj, dict):
        declared_masked = copy.deepcopy(digest_obj)
        expected_masked = copy.deepcopy(expected)
        # Mask each named exception only when declared present,
        # so deleting an exception field still diffs against
        # the expected placeholder.
        for key in ("signature", "generated_at"):
            if key in declared_masked:
                declared_masked[key] = expected_masked[key] = None
        decl = declared_masked.get("historical_declaration")
        if isinstance(decl, dict) and "statement" in decl:
            decl["statement"] = None
            expected_masked["historical_declaration"][
                "statement"] = None
            prev = decl.get("previous_signed_digest")
            if isinstance(prev, dict):
                for key in ("signature",
                            "signed_message_canonical_json"):
                    if key in prev:
                        prev[key] = None
                        expected_masked[
                            "historical_declaration"][
                            "previous_signed_digest"][key] = None
        digest_matches = _strict_equal(declared_masked,
                                       expected_masked)
        _diff_paths(declared_masked, expected_masked, "",
                    digest_mismatches)
        # Exception shapes: outer signature container and the
        # generated_at timestamp.
        if "signature" in digest_obj:
            digest_mismatches.extend(_signature_shape_mismatches(
                digest_obj["signature"], "signature"))
        if "generated_at" in digest_obj:
            stamp = digest_obj["generated_at"]
            ok = isinstance(stamp, str)
            if ok:
                try:
                    parsed = datetime.fromisoformat(
                        stamp.replace("Z", "+00:00"))
                    ok = parsed.tzinfo is not None
                except ValueError:
                    ok = False
            if not ok:
                digest_mismatches.append({
                    "field": "generated_at", "declared": stamp,
                    "computed": "ISO-8601 timestamp with timezone",
                    "problem": "generated_at is a named "
                               "exception (signer-asserted) "
                               "and must at least be a "
                               "well-formed timestamp"})
    else:
        digest_mismatches.append({
            "field": "(digest)",
            "declared": type(digest_obj).__name__,
            "computed": "dict",
            "problem": "the published digest must be an object"})

    # Legacy per-file report, kept for callers; the strict
    # whole-dict comparison above is authoritative (it also
    # catches duplicated/float-typed files[] entries that a
    # by-name map collapses).
    mismatches = []
    declared_files = {}
    if isinstance(digest_obj, dict) \
            and isinstance(digest_obj.get("files"), list):
        declared_files = {f["file"]: f
                          for f in digest_obj["files"]
                          if isinstance(f, dict)
                          and isinstance(f.get("file"), str)}
    actual = {f["file"]: f for f in recomputed["files"]}
    for name in sorted(set(declared_files) | set(actual)):
        if name not in declared_files:
            mismatches.append({"file": name, "problem": "published file "
                               "not covered by digest"})
        elif name not in actual:
            mismatches.append({"file": name, "problem": "digest covers "
                               "a file that is not published"})
        elif declared_files[name] != actual[name]:
            mismatches.append({"file": name, "problem": "hash/records "
                               "mismatch",
                               "declared": declared_files[name],
                               "actual": actual[name]})
    combined_ok = isinstance(digest_obj, dict) and (
        digest_obj.get("combined_sha256")
        == recomputed["combined_sha256"])
    signature_ok = isinstance(digest_obj, dict) and \
        verify_signed_dict(
            digest_obj, pinned_public_key_hex=pinned_public_key_hex)
    historical_mismatches = list(historical["mismatches"]) + [
        m for m in digest_mismatches
        if m["field"].startswith("historical_declaration")]
    historical_out = {k: v for k, v in historical.items()
                      if k not in ("mismatches", "reproduction",
                                   "pinned_public_key_hex")}
    historical_out["mismatches"] = historical_mismatches
    return {"recomputed_combined_sha256": recomputed["combined_sha256"],
            "declared_combined_sha256": (digest_obj.get(
                "combined_sha256")
                if isinstance(digest_obj, dict) else None),
            "combined_matches": combined_ok,
            "total_records": recomputed["total_records"],
            "file_mismatches": mismatches,
            "digest_matches_recomputed": digest_matches,
            "digest_mismatches": digest_mismatches,
            "top_level_mismatches": [
                m for m in digest_mismatches
                if "." not in m["field"]
                and "[" not in m["field"]],
            "signature_valid": signature_ok,
            "historical_declaration": historical_out,
            # Always True now: the pin defaults to (and None
            # resolves to) the code constant, so the outer
            # signature is always checked against a pin.
            "pinned_key_checked": True,
            "passed": bool(digest_matches and combined_ok
                           and not mismatches
                           and not digest_mismatches
                           and signature_ok
                           and not historical["mismatches"])}


def id_collision_report(records_by_file: dict) -> dict:
    """H-09/L-09: count record ids reused with DIFFERENT content across
    the published files (the historical 1200 kernel3-* collisions
    between cycle6_fresh_training.jsonl and train/held_out), plus the
    id prefixes in use. History is reported, not rewritten: published
    records keep their original ids."""
    seen: dict[str, tuple[str, str]] = {}
    collisions = []
    prefixes: dict[str, int] = {}
    total = 0
    for fname in sorted(records_by_file):
        for r in records_by_file[fname]:
            total += 1
            prefix = r["id"].rsplit("-", 1)[0] if "-" in r["id"] else r["id"]
            # kernel3-0000 -> kernel3; replay-10 -> replay
            prefix = prefix.split("-")[0] if prefix[-1:].isdigit() is False else prefix
            prefixes[prefix] = prefixes.get(prefix, 0) + 1
            digest = record_content_sha256(r)
            prior = seen.setdefault(r["id"], (digest, fname))
            if prior[0] != digest:
                collisions.append({"id": r["id"], "first_seen_in": prior[1],
                                   "collides_in": fname})
    return {"total_records": total,
            "unique_ids": len(seen),
            "collisions_different_content": len(collisions),
            "collision_examples": collisions[:10],
            "id_prefixes": dict(sorted(prefixes.items())),
            "note": ("historical published ids are NOT rewritten; future "
                     "generators emit namespace-index-contenthash ids "
                     "(training.data.assign_unique_ids) so a reused "
                     "index can never alias different content")}
