"""Shell: adapters, context/domain packs, shell learning, shell mutation.

Adapters are honest local/mock implementations of each contract — they do
not claim a live external provider. Mutation reshapes the shell for an
environment while proving the kernel fingerprint is unchanged; a new
environment requires a distinct-human signature (v3 fixture
shell-mutation.invalid_new_env_no_human_sig).
"""
from __future__ import annotations
import json, time, urllib.request, uuid
from dataclasses import dataclass, field
from .categories import Effect, Principal
from .errors import MutationError, UnknownOutcomeError
from .kernel_lock import kernel_fingerprint

class Adapter:
    name = "base"
    def execute(self, effect: Effect) -> dict:
        raise NotImplementedError

class MockAdapter(Adapter):
    """Deterministic local adapter; can simulate ambiguous dispatch."""
    name = "mock"
    def __init__(self, fail_mode: str | None = None):
        self.fail_mode = fail_mode  # None|'error'|'ambiguous'
        self.executed: list[str] = []
    def execute(self, effect: Effect) -> dict:
        if self.fail_mode == "error":
            raise RuntimeError("adapter error before dispatch")
        self.executed.append(effect.effect_id)
        if self.fail_mode == "ambiguous":
            raise UnknownOutcomeError("dispatched but outcome unknown (simulated timeout)")
        return {"status": "executed", "effect_id": effect.effect_id,
                "operation": effect.operation, "adapter": self.name}

class HttpAdapter(Adapter):
    """Real HTTP via stdlib; only to an explicitly configured base URL."""
    name = "http"
    def __init__(self, base_url: str, timeout: float = 5.0):
        self.base_url = base_url.rstrip("/"); self.timeout = timeout
    def execute(self, effect: Effect) -> dict:
        body = json.dumps({"operation": effect.operation,
                           "parameters": effect.parameters,
                           "idempotency_key": effect.idempotency_key}).encode()
        req = urllib.request.Request(self.base_url + "/execute", data=body,
                                     headers={"Content-Type": "application/json",
                                              "Idempotency-Key": effect.idempotency_key})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read().decode())
        except TimeoutError as e:
            raise UnknownOutcomeError("HTTP timeout after dispatch") from e

class McpAdapter(MockAdapter):
    """MCP-shaped local adapter (tools/call envelope); no live MCP server claimed."""
    name = "mcp"
    def execute(self, effect: Effect) -> dict:
        result = super().execute(effect)
        return {"jsonrpc": "2.0", "result": {"content": [result]}, "id": effect.effect_id}

class OpenAICompatibleAdapter(MockAdapter):
    """OpenAI-compatible chat-completions shape, local mock unless base_url set."""
    name = "openai_compatible"
    def __init__(self, base_url: str | None = None, model: str = "mock-model"):
        super().__init__(); self.base_url = base_url; self.model = model
    def execute(self, effect: Effect) -> dict:
        if self.base_url:
            return HttpAdapter(self.base_url).execute(effect)
        super().execute(effect)
        return {"id": effect.effect_id, "model": self.model,
                "choices": [{"message": {"role": "assistant",
                              "content": f"mock completion for {effect.operation}"}}],
                "mock": True}

class WebhookAdapter(HttpAdapter):
    name = "webhook"

class HumanAdapter(Adapter):
    """Routes an effect to a human queue; completion is attested, not assumed."""
    name = "human"
    def __init__(self): self.queue: list[Effect] = []
    def execute(self, effect: Effect) -> dict:
        self.queue.append(effect)
        raise UnknownOutcomeError("awaiting human completion; outcome unknown until attested")

class CompanyAdapter(MockAdapter):
    """Institutional workflow adapter (local mock of an approval-chain API)."""
    name = "company"

ADAPTERS = {c.name: c for c in [MockAdapter, HttpAdapter, McpAdapter,
             OpenAICompatibleAdapter, WebhookAdapter, HumanAdapter, CompanyAdapter]}

@dataclass
class ContextPack:
    name: str
    environment: str          # factory|company|state|hospital|army|lab|home|...
    adapters: list[str]
    operations: list[str]
    config: dict = field(default_factory=dict)

@dataclass
class DomainPack:
    name: str
    domain: str               # human|institutional|industrial|models|tools|agents
    capabilities: list[str]
    risk_ceiling: str = "R2"

DEFAULT_CONTEXTS = [
    ContextPack("lab", "lab", ["mock", "mcp"], ["echo", "read", "write"]),
    ContextPack("company", "company", ["company", "http", "webhook"], ["echo", "approve", "pay"]),
    ContextPack("hospital", "hospital", ["human", "http"], ["echo", "read"]),
    ContextPack("factory", "factory", ["http", "mcp"], ["echo", "actuate"]),
    ContextPack("state", "state", ["human", "company"], ["echo", "issue"]),
    ContextPack("home", "home", ["mock", "webhook"], ["echo", "notify"]),
]
DEFAULT_DOMAINS = [
    DomainPack("human", "human", ["notify", "approve"]),
    DomainPack("institutional", "institutional", ["approve", "pay", "issue"]),
    DomainPack("industrial", "industrial", ["actuate", "read"]),
    DomainPack("models", "models", ["complete", "embed"]),
    DomainPack("tools", "tools", ["echo", "read", "write"]),
    DomainPack("agents", "agents", ["delegate", "echo"]),
]

class ShellLearning:
    """Learns per-adapter/per-environment success rates from real outcomes."""
    def __init__(self):
        self.stats: dict[str, dict[str, int]] = {}
    def observe(self, adapter: str, environment: str, success: bool) -> None:
        s = self.stats.setdefault(f"{adapter}@{environment}", {"ok": 0, "fail": 0})
        s["ok" if success else "fail"] += 1
    def success_rate(self, adapter: str, environment: str) -> float | None:
        s = self.stats.get(f"{adapter}@{environment}")
        if not s or (s["ok"] + s["fail"]) == 0: return None
        return s["ok"] / (s["ok"] + s["fail"])
    def best_adapter(self, environment: str, candidates: list[str]) -> str | None:
        rated = [(self.success_rate(c, environment), c) for c in candidates]
        rated = [(r, c) for r, c in rated if r is not None]
        return max(rated)[1] if rated else None

@dataclass
class ShellMutation:
    mutation_id: str
    from_context: str
    to_context: str
    kernel_fingerprint_before: str
    kernel_fingerprint_after: str
    status: str = "proposed"  # proposed|active|rejected
    human_signatures: list[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    switch_seconds: float | None = None

class Shell:
    """Mutable shell around an immutable kernel fingerprint."""
    def __init__(self, context: ContextPack | None = None, src_dir: str | None = None):
        self.context = context or DEFAULT_CONTEXTS[0]
        self.learning = ShellLearning()
        self.mutations: list[ShellMutation] = []
        self._src_dir = src_dir
        self.kernel_fingerprint = kernel_fingerprint(src_dir)
    def mutate(self, to_context: ContextPack, actor: Principal | None = None,
               known_environments: set[str] | None = None) -> ShellMutation:
        start = time.time()
        before = kernel_fingerprint(self._src_dir)
        if before != self.kernel_fingerprint:
            raise MutationError("kernel fingerprint changed; mutation forbidden")
        known = known_environments if known_environments is not None else {c.environment for c in DEFAULT_CONTEXTS}
        signatures: list[str] = []
        if to_context.environment not in known:
            if actor is None or actor.kind != "human" or not actor.human_identity_id:
                raise MutationError("new environment requires distinct-human signature")
            signatures.append(actor.human_identity_id)
        self.context = to_context
        after = kernel_fingerprint(self._src_dir)
        if after != before:
            raise MutationError("kernel fingerprint changed during mutation")
        m = ShellMutation(uuid.uuid4().hex, self.mutations[-1].to_context if self.mutations else "lab",
                          to_context.name, before, after, "active", signatures,
                          switch_seconds=time.time() - start)
        self.mutations.append(m)
        return m
