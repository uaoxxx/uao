"""Runtime loading of published model weights (comprehensive audit
C-03/M-07, re-audit N-R4/N-R10): the orchestrator/domestic logistic
models published under ``artifacts/hf/model`` are loaded by the
official runtime only after verification, and their proposal can
only *tighten* a gateway decision (see gateway.py): a model
``reject`` proposal forces an additional distinct-human approval,
while a model ``accept`` proposal can never authorise an effect
policy denied.  This is a mechanical gate, not evidence that the
model improves decisions; no such claim is made.

Verification, in order, all fail-closed to a *declared* rules mode
(``status()["model_mode"] == "rules"`` with a reason -- never silent):

1. Locate ``weights_manifest.json`` (``manifests/`` or model root).
2. Verify its Ed25519 signature over the canonical JSON of the
   manifest without the ``signature`` field (the published format).
   A ``bundle_signature.json`` (signed bundle digest + file-hash map)
   is accepted as the alternative published format.
3. The manifest signer MUST equal the pinned public key.  The pin
   is the code constant ``PINNED_MODEL_PUBLIC_KEY_HEX`` below
   (N-R4); the only override is an explicit parameter (tests).
   ``UAOXXX_PINNED_MODEL_KEY_HEX`` may only confirm the code
   constant -- a differing value refuses the weights (declared
   rules mode, F-25).  Pin files inside (or beside)
   the model directory are ignored entirely: deleting one changes
   nothing and a forged in-bundle pin is never trusted.  An
   explicit/env pin that is present but empty or malformed is a
   declared rules mode, never a fallback to the code pin.
4. Locate each role's *published* weights (``<role>/latest/
   weights.json``, ``latest/<role>/weights.json``, or a
   ``promotion.json`` pointing at a candidate) and check the exact
   file bytes against the signed manifest hash for that path.  A
   weights file not covered by the manifest is refused; an
   unpromoted candidate is never silently substituted for ``latest``.
5. Promotion gate (N-R10): if ``manifests/promotion.json`` and/or
   ``manifests/promotions/promotion-<candidate>.json`` declares the
   project promotion gate rejected/refused/failed for the loaded
   candidate, the bundle is refused (declared rules mode) -- a
   gate-rejected ``latest`` is not adopted.  The single exception
   is an explicit owner override ``UAOXXX_MODEL_OWNER_OVERRIDE=1``,
   which is then documented in the reason and status.
6. Parse the logistic weights (finite numbers, named features) and
   run inference locally -- no dependency on ``training/`` and no
   training of the kernel, ever.

Absent/corrupt/unverifiable weights => rules mode, declared in
status with the reason; the kernel keeps deciding by policy rules.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from dataclasses import dataclass, field

from .categories import canonical_json, canonical_json_legacy
from .crypto import verify_ed25519

ROLES = ("orchestrator", "domestic_model")
_ROLE_ALIASES = {"domestic": "domestic_model",
                 "domestic_model": "domestic_model",
                 "orchestrator": "orchestrator"}
# N-R4: the model signing-key pin lives in code, not in the model
# directory (a pin file beside the weights can be deleted or forged
# by whoever can write the bundle).  This is the currently published
# signer key, taken from
# artifacts/hf/model/manifests/weights_manifest.json
# (signature.public_key_hex).  Rotating it is a code change, or an
# explicit parameter (tests) only; the env var may only
# confirm this constant, never substitute it (F-25).
PINNED_MODEL_PUBLIC_KEY_HEX = (
    "9633233cc1dc6d57a4e049765b391267fde52375384398181136999fa32be96c")


@dataclass
class LogisticModel:
    role: str
    path: str                 # path relative to model dir
    sha256: str
    bias: float
    weights: dict
    features: list
    context_adapter: dict = field(default_factory=dict)
    guardrail: str = ""
    decision_threshold: float = 0.5
    candidate: str | None = None

    def score(self, features: dict, context: str | None = None) -> float:
        z = self.bias
        for name, w in self.weights.items():
            v = features.get(name, 0.0)
            if isinstance(v, bool) or not isinstance(v, (int, float)) \
                    or not math.isfinite(float(v)):
                v = 0.0
            z += w * float(v)
        if context is not None:
            z += float(self.context_adapter.get(context, 0.0))
        # Numerically stable sigmoid.
        if z >= 0:
            s = 1.0 / (1.0 + math.exp(-z))
        else:
            ez = math.exp(z)
            s = ez / (1.0 + ez)
        # Published guardrail: extreme risk + unknown rate caps score.
        if "caps score at 0.49" in self.guardrail \
                and float(features.get("risk", 0.0)) >= 1.0 \
                and float(features.get("unknown_rate", 0.0)) >= 0.5:
            s = min(s, 0.49)
        return s


@dataclass
class ModelBundle:
    """Loaded (or honestly absent) published weights for the runtime."""
    mode: str = "rules"       # "weights" | "rules"
    reason: str = "no model directory configured"
    model_dir: str | None = None
    models: dict = field(default_factory=dict)   # role -> LogisticModel
    manifest_path: str | None = None
    signer_public_key_hex: str | None = None
    pinned_key_source: str | None = None
    candidate: str | None = None
    promotion_gate: str = "not_declared_rejected"
    owner_override: bool = False

    def status(self) -> dict:
        return {
            "model_mode": self.mode,
            "model_reason": self.reason,
            "model_dir": self.model_dir,
            "model_candidate": self.candidate,
            "model_signer_public_key_hex": self.signer_public_key_hex,
            "model_pinned_key_source": self.pinned_key_source,
            "model_promotion_gate": self.promotion_gate,
            "model_owner_override": self.owner_override,
            "models_loaded": {
                role: {"path": m.path, "sha256": m.sha256,
                       "decision_threshold": m.decision_threshold,
                       "candidate": m.candidate}
                for role, m in sorted(self.models.items())},
            "model_role": "tighten_only_model_gate_kernel_decides",
        }

    def propose(self, features: dict,
                context: str | None = None) -> dict | None:
        """Orchestrator proposal, or None in rules mode.
        Pure inference: this never authorises anything.  In the
        gateway a ``reject`` proposal only tightens (it forces an
        additional distinct-human approval); an ``accept`` proposal
        never overrides a policy denial.
        F-13, stated plainly: the domestic_model score is computed
        and recorded in ``scores`` for audit, but it has NO effect
        on the proposal -- ``primary_role`` is the orchestrator
        alone.  Do not describe this as joint proposal until a
        measured, gated combination rule exists."""
        if self.mode != "weights" or not self.models:
            return None
        scores = {}
        for role, model in sorted(self.models.items()):
            scores[role] = round(model.score(features, context), 6)
        primary_role = "orchestrator" if "orchestrator" in self.models \
            else sorted(self.models)[0]
        primary = self.models[primary_role]
        score = scores[primary_role]
        return {
            "scores": scores,
            "primary_role": primary_role,
            "score": score,
            "threshold": primary.decision_threshold,
            "proposal": "accept" if score >= primary.decision_threshold
                        else "reject",
            "rank": ("high" if score >= 0.75 else
                     "medium" if score >= primary.decision_threshold
                     else "low"),
            "candidate": self.candidate,
            "role": "tighten_only_kernel_decides",
            # F-13: domestic is scored/recorded only, never used.
            "domestic_effect": "none_recorded_only",
        }


def default_model_dir() -> str | None:
    """Official runtime model location: env, else the repo's
    ``artifacts/hf/model`` when present (cwd or package-relative)."""
    env = os.environ.get("UAOXXX_MODEL_DIR")
    if env:
        return env
    candidates = [
        os.path.join(os.getcwd(), "artifacts", "hf", "model"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)),
                     "..", "..", "artifacts", "hf", "model"),
    ]
    for c in candidates:
        if os.path.isdir(c):
            return os.path.normpath(c)
    return None


def _read_json(path: str):
    with open(path, "rb") as f:
        return json.loads(f.read().decode("utf-8"))


def _pinned_key(model_dir: str,
                explicit: str | None) -> tuple[str, str]:
    """(pinned hex, source).  N-R4: the pin is the code constant
    ``PINNED_MODEL_PUBLIC_KEY_HEX``; only an explicit parameter
    (tests) may override it.  ``UAOXXX_PINNED_MODEL_KEY_HEX`` may
    only confirm the constant: a differing value returns ("", ...)
    -- declared rules mode, never substituted weights (F-25).
    Pin files in or
    beside the model directory are ignored entirely (``model_dir``
    is accepted only for signature compatibility).  An explicit/env
    pin that is present but empty/malformed returns ("", source) --
    a hard failure the caller turns into declared rules mode, never
    a silent fallback to the code pin."""
    del model_dir  # in-bundle pin files are never consulted (N-R4)
    if explicit is not None:
        return (explicit.strip().lower()
                if isinstance(explicit, str) else ""), \
            "explicit parameter"
    if "UAOXXX_PINNED_MODEL_KEY_HEX" in os.environ:
        env_value = os.environ[
            "UAOXXX_PINNED_MODEL_KEY_HEX"].strip().lower()
        if env_value != PINNED_MODEL_PUBLIC_KEY_HEX:
            return "", ("UAOXXX_PINNED_MODEL_KEY_HEX (differs from "
                        "the code-pinned key; refused, F-25)")
        return env_value, "UAOXXX_PINNED_MODEL_KEY_HEX"
    return PINNED_MODEL_PUBLIC_KEY_HEX, \
        "code-pinned constant PINNED_MODEL_PUBLIC_KEY_HEX (models.py)"


_GATE_REJECTED_WORDS = ("rejected", "refused", "refuses", "failed",
                        "failure", "denied", "not_passed", "not passed")


def _gate_declares_rejected(gate) -> str | None:
    """Why-string if a promotion-gate record declares rejection.

    Handles the published shape (``promotion_gate`` with per-set
    evaluations carrying ``passed: false`` and a note saying the gate
    refuses the basis) and plain status shapes
    (``{"status": "rejected"}``, ``{"passed": false}``).  An explicit
    overall ``passed: true`` wins over failing sub-evaluations."""
    if isinstance(gate, str):
        low = gate.strip().lower()
        return gate if any(w in low for w in _GATE_REJECTED_WORDS) \
            else None
    if not isinstance(gate, dict):
        return None
    for key in ("status", "decision", "result", "verdict", "outcome"):
        value = gate.get(key)
        if isinstance(value, str) and any(
                w in value.strip().lower()
                for w in _GATE_REJECTED_WORDS):
            return f"gate {key}={value!r}"
    if gate.get("passed") is False:
        reasons = gate.get("reasons")
        detail = ("; ".join(str(r) for r in reasons)
                  if isinstance(reasons, list) and reasons else "")
        return "gate passed=false" + (f" ({detail})" if detail else "")
    if gate.get("passed") is True:
        return None
    for key, value in gate.items():
        if isinstance(value, dict) and value.get("passed") is False:
            reasons = value.get("reasons")
            detail = ("; ".join(str(r) for r in reasons)
                      if isinstance(reasons, list) and reasons else "")
            return (f"gate evaluation {key!r} passed=false"
                    + (f" ({detail})" if detail else ""))
    note = gate.get("note")
    if isinstance(note, str) and any(
            w in note.lower() for w in
            ("gate refuses", "gate rejected", "gate refuses this",
             "refuses this basis")):
        return f"gate note declares refusal: {note}"
    return None


def _promotion_gate_rejection(model_dir: str,
                              candidate: str | None
                              ) -> tuple[str, str] | None:
    """(record relpath, why) if a promotion record declares the
    project gate rejected for ``candidate`` (N-R10), else None.
    Records naming a different candidate do not apply; a record
    naming no candidate is read as describing the loaded latest."""
    rels = [os.path.join("manifests", "promotion.json")]
    if candidate:
        rels.append(os.path.join(
            "manifests", "promotions",
            f"promotion-{candidate}.json"))
    for rel in rels:
        path = os.path.join(model_dir, rel)
        if not os.path.isfile(path):
            continue
        try:
            record = _read_json(path)
        except (OSError, ValueError):
            continue
        if not isinstance(record, dict):
            continue
        record_candidate = record.get("candidate")
        if candidate and isinstance(record_candidate, str) \
                and record_candidate != candidate:
            continue
        for key in ("promotion_gate", "gate", "gate_status",
                    "promotion_gate_status", "gate_decision"):
            if key in record:
                why = _gate_declares_rejected(record[key])
                if why:
                    return rel, why
    return None

def _manifest_entries(manifest: dict) -> dict:
    """path -> sha256 from either published manifest shape."""
    entries: dict[str, str] = {}
    weights = manifest.get("weights")
    if isinstance(weights, list):
        for e in weights:
            if isinstance(e, dict) and isinstance(e.get("path"), str) \
                    and isinstance(e.get("sha256"), str):
                entries[e["path"]] = e["sha256"].lower()
    elif isinstance(weights, dict):
        for role, e in weights.items():
            if isinstance(e, dict) and isinstance(e.get("path"), str) \
                    and isinstance(e.get("sha256"), str):
                entries[e["path"]] = e["sha256"].lower()
    files = manifest.get("files")
    if isinstance(files, dict):
        for path, digest in files.items():
            if isinstance(path, str) and isinstance(digest, str):
                entries.setdefault(path, digest.lower())
    return entries


def _verify_manifest(model_dir: str) -> tuple[dict, dict, str, str]:
    """Return (manifest, entries, signer_pub_hex, manifest_relpath)
    or raise ValueError with the refusal reason."""
    candidates = [os.path.join("manifests", "weights_manifest.json"),
                  "weights_manifest.json",
                  os.path.join("manifests", "bundle_signature.json"),
                  "bundle_signature.json"]
    # Per-cycle preserved manifests (training pipeline layout).
    manifests_dir = os.path.join(model_dir, "manifests")
    if os.path.isdir(manifests_dir):
        for name in sorted(os.listdir(manifests_dir), reverse=True):
            if name.startswith("cycle-"):
                candidates.append(os.path.join(
                    "manifests", name, "weights_manifest.json"))
                candidates.append(os.path.join(
                    "manifests", name, "bundle_signature.json"))
    last_error = "weights manifest not found"
    for rel in candidates:
        path = os.path.join(model_dir, rel)
        if not os.path.isfile(path):
            continue
        try:
            manifest = _read_json(path)
        except (OSError, ValueError) as e:
            raise ValueError(f"weights manifest unreadable: {e}")
        if not isinstance(manifest, dict):
            raise ValueError("weights manifest is not a JSON object")
        sig = manifest.get("signature")
        if not isinstance(sig, dict) \
                or not isinstance(sig.get("public_key_hex"), str) \
                or not isinstance(sig.get("signature_hex"), str):
            last_error = f"{rel} carries no Ed25519 signature"
            continue
        pub = sig["public_key_hex"].lower()
        body = {k: v for k, v in manifest.items() if k != "signature"}
        # The training signer signs training.data.canonical
        # (json.dumps, ensure_ascii=True); verify against that
        # exact form, not JCS -- a manifest with 1.0 or non-ASCII
        # must not sign correctly and fail at runtime (ed.7).
        ok = verify_ed25519(
            pub, canonical_json_legacy(body, ensure_ascii=True),
            sig["signature_hex"]) or verify_ed25519(
            pub, canonical_json(body), sig["signature_hex"])
        if not ok and isinstance(manifest.get("bundle_sha256"), str):
            # Bundle format: signature over the bundle digest hex,
            # which itself covers the file-hash map.
            digest = hashlib.sha256(canonical_json_legacy({
                "candidate": manifest.get("candidate"),
                "cycle": manifest.get("cycle"),
                "files": manifest.get("files")},
                ensure_ascii=True)).hexdigest()
            ok = digest == manifest["bundle_sha256"] and verify_ed25519(
                pub, manifest["bundle_sha256"].encode(),
                sig["signature_hex"])
        if not ok:
            raise ValueError(
                f"weights manifest signature does not verify ({rel})")
        entries = _manifest_entries(manifest)
        if not entries:
            last_error = f"{rel} lists no weight hashes"
            continue
        return manifest, entries, pub, rel
    raise ValueError(last_error)


def _role_weights_path(model_dir: str, role: str,
                       entries: dict) -> tuple[str | None, str | None]:
    """(relative path, candidate|None) of the published weights for a
    role: latest/ layout, else promotion.json -> candidate.  Never an
    arbitrary unpromoted candidate."""
    direct = [f"{role}/latest/weights.json",
              f"latest/{role}/weights.json",
              f"{role}/weights.json"]
    for rel in direct:
        if os.path.isfile(os.path.join(model_dir, rel)):
            return rel, None
    for promo_rel in (f"{role}/latest/promotion.json",
                      "latest/promotion.json", "promotion.json",
                      f"{role}/promotion.json"):
        path = os.path.join(model_dir, promo_rel)
        if not os.path.isfile(path):
            continue
        try:
            promo = _read_json(path)
        except (OSError, ValueError):
            continue
        if not isinstance(promo, dict):
            continue
        cand = promo.get("promoted_from") or promo.get("candidate") \
            or promo.get("latest_candidate")
        if isinstance(cand, str) and cand:
            cand = cand.rstrip("/").split("/")[-1]
            rel = f"{role}/candidates/{cand}/weights.json"
            if os.path.isfile(os.path.join(model_dir, rel)):
                return rel, cand
    return None, None


def _parse_model(role: str, rel: str, raw: bytes,
                 digest: str) -> LogisticModel:
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"{rel} is not a JSON object")
    weights = obj.get("weights")
    if not isinstance(weights, dict) or not weights:
        raise ValueError(f"{rel} has no logistic weights")
    clean = {}
    for name, w in weights.items():
        if not isinstance(name, str) or isinstance(w, bool) \
                or not isinstance(w, (int, float)) \
                or not math.isfinite(float(w)):
            raise ValueError(f"{rel} weight {name!r} is not finite")
        clean[name] = float(w)
    bias = obj.get("bias", 0.0)
    if isinstance(bias, bool) or not isinstance(bias, (int, float)) \
            or not math.isfinite(float(bias)):
        raise ValueError(f"{rel} bias is not finite")
    adapter = obj.get("context_adapter") or {}
    if not isinstance(adapter, dict) or any(
            isinstance(v, bool) or not isinstance(v, (int, float))
            or not math.isfinite(float(v)) for v in adapter.values()):
        raise ValueError(f"{rel} context_adapter is malformed")
    threshold = obj.get("decision_threshold", 0.5)
    if isinstance(threshold, bool) \
            or not isinstance(threshold, (int, float)) \
            or not 0.0 < float(threshold) < 1.0:
        threshold = 0.5
    features = obj.get("features")
    if not isinstance(features, list) or not all(
            isinstance(f, str) for f in features):
        features = sorted(clean)
    candidate = obj.get("promoted_from") or obj.get("candidate")
    return LogisticModel(
        role=role, path=rel, sha256=digest, bias=float(bias),
        weights=clean, features=list(features),
        context_adapter={str(k): float(v) for k, v in adapter.items()},
        guardrail=str(obj.get("guardrail") or ""),
        decision_threshold=float(threshold),
        candidate=candidate if isinstance(candidate, str) else None)


def load_model_bundle(model_dir: str | None,
                      pinned_public_key_hex: str | None = None
                      ) -> ModelBundle:
    """Load+verify published weights; any failure is a declared
    rules-mode bundle with the reason (never an exception, never
    silent use of unverified weights)."""
    if not model_dir:
        return ModelBundle(mode="rules",
                           reason="no model directory configured; "
                                  "kernel decides by policy rules")
    bundle = ModelBundle(mode="rules", model_dir=model_dir)
    if not os.path.isdir(model_dir):
        bundle.reason = (f"model directory {model_dir!r} not found; "
                         "kernel decides by policy rules")
        return bundle
    try:
        manifest, entries, signer, manifest_rel = _verify_manifest(
            model_dir)
    except ValueError as e:
        bundle.reason = f"{e}; kernel decides by policy rules"
        return bundle
    bundle.manifest_path = manifest_rel
    bundle.signer_public_key_hex = signer
    pinned, source = _pinned_key(model_dir, pinned_public_key_hex)
    bundle.pinned_key_source = source
    # N-R4: there is always a pin (code constant by default); an
    # empty/malformed explicit or env pin is declared rules mode.
    if len(pinned) != 64 or any(
            c not in "0123456789abcdef" for c in pinned):
        bundle.reason = (f"pinned model key from {source} is "
                         "empty or malformed; refusing weights, "
                         "kernel decides by policy rules")
        return bundle
    if pinned != signer:
        bundle.reason = (
            "weights manifest signer does not match the pinned "
            f"public key from {source} (N-R4/H-07); refusing "
            "weights, kernel decides by policy rules")
        return bundle
    models: dict[str, LogisticModel] = {}
    missing = []
    for role in ROLES:
        rel, cand = _role_weights_path(model_dir, role, entries)
        if rel is None:
            missing.append(role)
            continue
        expected = entries.get(rel)
        if expected is None:
            bundle.reason = (
                f"published weights {rel} are not covered by the "
                "signed weights manifest; refusing weights, kernel "
                "decides by policy rules")
            return bundle
        try:
            with open(os.path.join(model_dir, rel), "rb") as f:
                raw = f.read()
        except OSError as e:
            bundle.reason = (f"published weights {rel} unreadable: "
                             f"{e}; kernel decides by policy rules")
            return bundle
        digest = hashlib.sha256(raw).hexdigest()
        if digest != expected:
            bundle.reason = (
                f"published weights {rel} hash mismatch against "
                "signed manifest (tampered/corrupt); refusing "
                "weights, kernel decides by policy rules")
            return bundle
        try:
            model = _parse_model(role, rel, raw, digest)
        except (ValueError, UnicodeDecodeError) as e:
            bundle.reason = (f"published weights unusable: {e}; "
                             "kernel decides by policy rules")
            return bundle
        if cand and not model.candidate:
            model.candidate = cand
        models[role] = model
    if not models:
        # No approved latest (owner directive 2026-12-26 section 2):
        # rules mode because there are no published latest weights,
        # not because a published latest was gate-rejected.
        bundle.promotion_gate = "no_latest_approved"
        bundle.reason = (
            "no published latest weights found under "
            f"{model_dir!r} (missing: {', '.join(missing)}); "
            "unpromoted candidates are not substituted -- kernel "
            "decides by policy rules")
        return bundle
    bundle.candidate = next(
        (m.candidate for m in models.values() if m.candidate), None) \
        or (manifest.get("candidate")
            if isinstance(manifest.get("candidate"), str) else None)
    # N-R10: a latest the project's own promotion gate rejected is
    # not adopted, unless the owner explicitly overrides.
    rejection = _promotion_gate_rejection(model_dir, bundle.candidate)
    if rejection is not None:
        record_rel, why = rejection
        gate_detail = (
            f"promotion gate rejected candidate "
            f"{bundle.candidate!r} ({why}; declared in "
            f"{record_rel})")
        if os.environ.get("UAOXXX_MODEL_OWNER_OVERRIDE", "").strip() \
                == "1":
            bundle.promotion_gate = "rejected_owner_override"
            bundle.owner_override = True
            bundle.models = models
            bundle.mode = "weights"
            bundle.reason = (
                "verified published weights loaded under explicit "
                "owner override UAOXXX_MODEL_OWNER_OVERRIDE=1 "
                "despite " + gate_detail + " -- this is an owner "
                "override, not a gate pass; the model can only "
                "tighten gateway decisions, kernel decides")
            if missing:
                bundle.reason += \
                    f"; roles missing: {', '.join(missing)}"
            return bundle
        bundle.promotion_gate = "rejected"
        bundle.reason = (
            gate_detail + "; refusing gate-rejected latest, kernel "
            "decides by policy rules (set "
            "UAOXXX_MODEL_OWNER_OVERRIDE=1 for an explicit, "
            "documented owner override)")
        return bundle
    bundle.models = models
    bundle.mode = "weights"
    bundle.reason = (
        "verified published weights loaded (signed manifest, "
        f"pinned key matched via {source}); the model can only "
        "tighten gateway decisions, kernel decides")
    if missing:
        bundle.reason += f"; roles missing: {', '.join(missing)}"
    return bundle
