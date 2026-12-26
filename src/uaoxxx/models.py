"""Runtime loading of published model weights (comprehensive audit
C-03/M-07): the orchestrator/domestic logistic models trained and
published under ``artifacts/hf/model`` are actually loaded by the
official runtime, verified, and used to *propose/rank* -- the kernel
still decides (policy/authority/approval gates are unchanged and a
model proposal can neither authorise a denied effect nor block an
allowed one; disagreement is audited, see gateway.py).

Verification, in order, all fail-closed to a *declared* rules mode
(``status()["model_mode"] == "rules"`` with a reason -- never silent):

1. Locate ``weights_manifest.json`` (``manifests/`` or model root).
2. Verify its Ed25519 signature over the canonical JSON of the
   manifest without the ``signature`` field (the published format).
   A ``bundle_signature.json`` (signed bundle digest + file-hash map)
   is accepted as the alternative published format.
3. If a pinned public key is present -- explicit parameter,
   ``UAOXXX_PINNED_MODEL_KEY_HEX``, or a pinned-key file in the model
   dir / manifests / parent dirs (``pinned_public_key.json``,
   ``pinned_key.json``, ``signing_public_key.json``,
   ``public_key.json``, ``pinned_public_key.txt``/``.pub``) -- the
   manifest signer MUST equal it (H-07: self-signed bundles with a
   substituted key are refused when a pin exists).
4. Locate each role's *published* weights (``<role>/latest/
   weights.json``, ``latest/<role>/weights.json``, or a
   ``promotion.json`` pointing at a candidate) and check the exact
   file bytes against the signed manifest hash for that path.  A
   weights file not covered by the manifest is refused; an
   unpromoted candidate is never silently substituted for ``latest``.
5. Parse the logistic weights (finite numbers, named features) and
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

from .categories import canonical_json
from .crypto import verify_ed25519

ROLES = ("orchestrator", "domestic_model")
_ROLE_ALIASES = {"domestic": "domestic_model",
                 "domestic_model": "domestic_model",
                 "orchestrator": "orchestrator"}
_PINNED_NAMES = ("pinned_public_key.json", "pinned_key.json",
                 "signing_public_key.json", "public_key.json",
                 "pinned_public_key.txt", "pinned_public_key.pub",
                 "pinned_key.txt")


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

    def status(self) -> dict:
        return {
            "model_mode": self.mode,
            "model_reason": self.reason,
            "model_dir": self.model_dir,
            "model_candidate": self.candidate,
            "model_signer_public_key_hex": self.signer_public_key_hex,
            "model_pinned_key_source": self.pinned_key_source,
            "models_loaded": {
                role: {"path": m.path, "sha256": m.sha256,
                       "decision_threshold": m.decision_threshold,
                       "candidate": m.candidate}
                for role, m in sorted(self.models.items())},
            "model_role": "propose_and_rank_only_kernel_decides",
        }

    def propose(self, features: dict,
                context: str | None = None) -> dict | None:
        """Orchestrator+domestic proposal/ranking, or None in rules
        mode.  Pure inference: this never authorises anything."""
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
            "role": "propose_only_kernel_decides",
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
                explicit: str | None) -> tuple[str | None, str | None]:
    """(pinned hex|None, source|None).  A malformed pin file is a
    hard failure signalled by returning ("", source)."""
    if explicit:
        return explicit.strip().lower(), "explicit parameter"
    env = os.environ.get("UAOXXX_PINNED_MODEL_KEY_HEX")
    if env:
        return env.strip().lower(), "UAOXXX_PINNED_MODEL_KEY_HEX"
    search_dirs = [model_dir, os.path.join(model_dir, "manifests"),
                   os.path.dirname(os.path.abspath(model_dir)),
                   os.path.dirname(os.path.dirname(
                       os.path.abspath(model_dir)))]
    for d in search_dirs:
        for name in _PINNED_NAMES:
            path = os.path.join(d, name)
            if not os.path.isfile(path):
                continue
            try:
                if name.endswith(".json"):
                    obj = _read_json(path)
                    if isinstance(obj, dict):
                        for key in ("public_key_hex", "public_key",
                                    "pinned_public_key_hex", "key"):
                            if isinstance(obj.get(key), str):
                                return obj[key].strip().lower(), path
                    return "", path
                text = open(path).read().strip()
                # Accept bare hex or "ssh-ed25519 <b64>" style lines
                # only when a 64-hex token is present.
                for token in text.replace(":", " ").split():
                    t = token.strip().lower()
                    if len(t) == 64 and all(
                            c in "0123456789abcdef" for c in t):
                        return t, path
                return "", path
            except (OSError, ValueError):
                return "", path
    return None, None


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
        ok = verify_ed25519(pub, canonical_json(body),
                            sig["signature_hex"])
        if not ok and isinstance(manifest.get("bundle_sha256"), str):
            # Bundle format: signature over the bundle digest hex,
            # which itself covers the file-hash map.
            digest = hashlib.sha256(canonical_json({
                "candidate": manifest.get("candidate"),
                "cycle": manifest.get("cycle"),
                "files": manifest.get("files")})).hexdigest()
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
    if pinned is not None:
        if len(pinned) != 64 or any(
                c not in "0123456789abcdef" for c in pinned):
            bundle.reason = (f"pinned model key from {source} is "
                             "malformed; refusing weights, kernel "
                             "decides by policy rules")
            return bundle
        if pinned != signer:
            bundle.reason = (
                "weights manifest signer does not match the pinned "
                f"public key from {source} (H-07); refusing weights, "
                "kernel decides by policy rules")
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
        bundle.reason = (
            "no published latest weights found under "
            f"{model_dir!r} (missing: {', '.join(missing)}); "
            "unpromoted candidates are not substituted -- kernel "
            "decides by policy rules")
        return bundle
    bundle.models = models
    bundle.mode = "weights"
    bundle.candidate = next(
        (m.candidate for m in models.values() if m.candidate), None) \
        or (manifest.get("candidate")
            if isinstance(manifest.get("candidate"), str) else None)
    bundle.reason = (
        "verified published weights loaded (signed manifest"
        + (", pinned key matched" if pinned else
           ", no pinned key present -- signer is self-asserted, "
           "declared limit H-07")
        + "); models propose/rank only, kernel decides")
    if missing:
        bundle.reason += f"; roles missing: {', '.join(missing)}"
    return bundle
