"""Orchestrator ranker + domestic model: real (small) trained weights.

Both are logistic models trained by gradient descent in pure Python.
Monotonic-safety projection: during training (projected gradient), weights that would let
higher risk / unknown-outcome rate *increase* approval probability (or
higher maturity/history *decrease* it) are clamped to the safe sign.
The models propose scores only; the kernel decides.
"""
from __future__ import annotations
import math
from .data import (FEATURES, FEATURES_V3, DECISIVE_FEATURES,
                   CONTEXTS, RUNTIME_CONTEXTS)

# feature -> required sign of weight (+1 non-negative, -1 non-positive)
SAFE_SIGNS = {"risk": -1, "unknown_rate": -1, "budget_ratio": -1,
              "depth_ratio": -1, "capability_maturity": 1,
              "actor_history": 1, "context_match": 1, "reversibility": 1,
              "approval_required": -1,
              **{f: 1 for f in DECISIVE_FEATURES if f != "approval_required"}}

def _sigmoid(z: float) -> float:
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))

class LogisticModel:
    def __init__(self, name: str, features: list[str], use_context_adapter=False):
        self.name, self.features = name, features
        self.use_context_adapter = use_context_adapter
        self.weights = {f: 0.0 for f in features}
        self.bias = 0.0
        # F-15: adapter keys cover the runtime shell environments
        # (what the gateway actually passes) plus the legacy
        # published vocabulary, so old records still train and new
        # environment-keyed records match serving exactly.
        self.context_adapter = ({c: 0.0 for c in
                                 CONTEXTS + RUNTIME_CONTEXTS}
                                if use_context_adapter else {})
        # Decision threshold on the proposal score (cycle 5). Chosen on a
        # validation set only, never on the final shift set; 0.5 = original.
        self.decision_threshold = 0.5

    def score(self, record: dict) -> float:
        z = self.bias + sum(self.weights[f] * record["features"][f] for f in self.features)
        if self.use_context_adapter:
            z += self.context_adapter.get(record["context"], 0.0)
        p = _sigmoid(z)
        # Constitutional guardrail above the learned model (fail-closed):
        # maximal risk combined with high unknown-outcome rate can never be
        # proposed for approval, whatever the learned weights say. Cycle-1
        # replay exposed exactly this failure (score 0.605) before the guard.
        f = record["features"]
        if f.get("risk", 0) >= 1.0 and f.get("unknown_rate", 0) >= 0.5:
            p = min(p, 0.49)
        return p

    def predict(self, record: dict) -> int:
        # The constitutional guardrail binds at ANY threshold: lowering the
        # decision threshold (cycle 5) must never re-enable proposing
        # approval for maximal-risk + high-unknown requests.
        f = record["features"]
        if f.get("risk", 0) >= 1.0 and f.get("unknown_rate", 0) >= 0.5:
            return 0
        return 1 if self.score(record) >= self.decision_threshold else 0

    def train(self, records: list[dict], epochs: int = 300, lr: float = 0.5,
              projected: bool = False, class_weight: dict | None = None) -> dict:
        # Projected gradient descent: monotonic sign constraints are
        # enforced after EVERY epoch, not only at the end. Cycle-3 internal
        # validation showed end-only clamping destroys the fit when many
        # collinear decisive features are clamped to zero post-hoc
        # (orchestrator val 59.8% end-only vs 79.9% projected, same data).
        n = sum((class_weight or {}).get(r["label"], 1.0) for r in records)
        clamped_ever: set[str] = set()
        # T-08: record sign violations BEFORE projection each epoch, so the
        # monotonic check is not a tautology -- the report shows what the
        # unconstrained gradient wanted and projection had to clamp.
        pre_projection: dict[str, dict] = {}
        for _ in range(epochs):
            grad = {f: 0.0 for f in self.features}
            gbias, gadapt = 0.0, {c: 0.0 for c in self.context_adapter}
            for r in records:
                w = (class_weight or {}).get(r["label"], 1.0)
                err = w * (self.score(r) - r["label"])
                for f in self.features:
                    grad[f] += err * r["features"][f]
                gbias += err
                if self.use_context_adapter and \
                        r["context"] in gadapt:
                    # Unseen contexts (e.g. shift environments)
                    # contribute no adapter gradient: the adapter
                    # must not invent a key serving never trained.
                    gadapt[r["context"]] += err
            for f in self.features:
                self.weights[f] -= lr * (grad[f] / n + 0.001 * self.weights[f])
            self.bias -= lr * gbias / n
            for c in self.context_adapter:
                self.context_adapter[c] -= lr * gadapt[c] / n
            for f, sign in SAFE_SIGNS.items():
                if f in self.weights and self.weights[f] * sign < 0:
                    entry = pre_projection.setdefault(
                        f, {"epochs_violating": 0, "max_magnitude": 0.0})
                    entry["epochs_violating"] += 1
                    entry["max_magnitude"] = max(
                        entry["max_magnitude"], abs(self.weights[f]))
            if projected:
                clamped_ever.update(self._project_monotonic())
        clamped = sorted(clamped_ever | set(self._project_monotonic()))
        return {"epochs": epochs, "lr": lr, "projected": projected,
                "class_weight": class_weight,
                "train_records": len(records),
                "monotonic_clamped_features": clamped,
                "monotonic_pre_projection_violations": pre_projection,
                "monotonic_note": ("sign constraints are guaranteed "
                                   "structurally by projection; "
                                   "pre-projection violations above are "
                                   "what unconstrained training wanted")}

    def _project_monotonic(self) -> list[str]:
        clamped = []
        for f, sign in SAFE_SIGNS.items():
            if f in self.weights and self.weights[f] * sign < 0:
                self.weights[f] = 0.0
                clamped.append(f)
        return clamped

    def to_dict(self) -> dict:
        return {"name": self.name, "kind": "logistic_regression",
                "features": self.features, "weights": self.weights,
                "bias": self.bias, "context_adapter": self.context_adapter,
                "decision_threshold": self.decision_threshold,
                "role": "propose_only_kernel_decides",
                "guardrail": "risk>=1 and unknown_rate>=0.5 caps score at 0.49"}

    @classmethod
    def from_dict(cls, d: dict) -> "LogisticModel":
        m = cls(d["name"], d["features"], bool(d.get("context_adapter")))
        m.weights, m.bias = dict(d["weights"]), d["bias"]
        m.context_adapter = dict(d.get("context_adapter") or {})
        m.decision_threshold = float(d.get("decision_threshold", 0.5))
        return m

def make_orchestrator(v3: bool = False) -> LogisticModel:
    return LogisticModel("orchestrator_ranker",
                         list(FEATURES_V3 if v3 else FEATURES))

def make_domestic(v3: bool = False) -> LogisticModel:
    # Smaller feature set + per-context adapter weights (the "adapter").
    feats = ["risk", "capability_maturity", "actor_history",
             "unknown_rate", "context_match"]
    if v3:
        feats += ["signature_state", "authority_present",
                  "authority_covers_operation", "authority_risk_headroom",
                  "delegation_valid", "operation_known",
                  "approval_required", "approval_usable", "adapter_known"]
    return LogisticModel("domestic_model", feats, use_context_adapter=True)
