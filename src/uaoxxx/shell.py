"""Shell: adapters, context/domain packs, shell learning, shell mutation.

Adapters are honest local/mock implementations of each contract unless an
explicit base URL is configured -- they do not claim a live external
provider. Mutation reshapes the shell for an environment while proving
the kernel fingerprint still matches a *pinned reference* fingerprint
(A-03); entering a new environment requires a cryptographically verified
human signature (A-05), not merely a Principal object.

HTTP outcome classification (H-01): after a request may have been sent,
any ambiguity -- 5xx, 3xx (redirects are never followed/resent), timeout,
connection drop/reset, unreadable body -- raises UnknownOutcomeError, so
the gateway parks the effect in unknown_outcome and never retries it.
Only a 4xx response is treated as a pre-execution rejection
(AdapterRejectedError -> gateway "denied"); that is the documented
contract a configured endpoint must honour (4xx = not executed).
No adapter ever retries or resends automatically.
"""
from __future__ import annotations
import http.client, json, os, socket, time, urllib.error, urllib.request, uuid
from dataclasses import dataclass, field
from .categories import Effect, Principal, canonical_json
from .crypto import verify_ed25519
from .errors import MutationError, UnknownOutcomeError
from .kernel_lock import kernel_fingerprint

class AdapterRejectedError(RuntimeError):
    """Endpoint answered 4xx: rejected before execution (safe denial)."""
    def __init__(self, status_code: int, detail: str = ""):
        self.status_code = status_code
        super().__init__(f"endpoint rejected before execution: HTTP {status_code}"
                         + (f": {detail}" if detail else ""))

class Adapter:
    name = "base"
    def execute(self, effect: Effect) -> dict:
        raise NotImplementedError

class MockAdapter(Adapter):
    """Deterministic local adapter; can simulate ambiguous dispatch."""
    name = "mock"
    def __init__(self, fail_mode: str | None = None):
        if fail_mode not in (None, "error", "ambiguous"):
            # L-08: an unknown fail_mode must not silently execute.
            raise ValueError(
                f"unknown MockAdapter fail_mode {fail_mode!r} "
                "(expected None|'error'|'ambiguous')")
        self.fail_mode = fail_mode  # None|'error'|'ambiguous'
        self.executed: list[str] = []
    def execute(self, effect: Effect) -> dict:
        if self.fail_mode == "error":
            raise RuntimeError("adapter error before dispatch")
        self.executed.append(effect.effect_id)
        if len(self.executed) > 10_000:  # M-06 bounded diagnostic log
            del self.executed[:len(self.executed) - 10_000]
        if self.fail_mode == "ambiguous":
            raise UnknownOutcomeError("dispatched but outcome unknown (simulated timeout)")
        return {"status": "executed", "effect_id": effect.effect_id,
                "operation": effect.operation, "adapter": self.name}

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # A redirect would resend the request; never follow one automatically.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def _post_json_once(url: str, payload: dict, timeout: float,
                    headers: dict | None = None) -> dict:
    """POST JSON exactly once; classify the outcome per H-01 (module docstring)."""
    if not (url.startswith("http://") or url.startswith("https://")):
        raise AdapterRejectedError(0, f"refusing non-http(s) adapter URL {url!r}")
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json", **(headers or {})})
    # L-09 R7: no env proxy -- http(s)_proxy must not reroute dispatch.
    opener = urllib.request.build_opener(
        _NoRedirect, urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as r:
            status = r.status
            raw = r.read()
    except urllib.error.HTTPError as e:
        try:
            detail = e.read().decode("utf-8", "replace")[:200]
        except Exception:
            detail = ""
        if 400 <= e.code < 500:
            raise AdapterRejectedError(e.code, detail) from e
        # 5xx / 3xx / anything else: the request may have been executed.
        raise UnknownOutcomeError(
            f"HTTP {e.code} after dispatch; outcome unknown, no automatic resend") from e
    except (TimeoutError, socket.timeout) as e:
        raise UnknownOutcomeError("HTTP timeout after dispatch; outcome unknown") from e
    except (urllib.error.URLError, ConnectionError, http.client.HTTPException,
            OSError) as e:
        # Disconnect/reset/DNS/TLS failure around dispatch: cannot prove the
        # endpoint did not execute, so this is unknown, never "denied".
        raise UnknownOutcomeError(
            f"HTTP transport failure around dispatch ({e}); outcome unknown") from e
    if not raw.strip():
        return {"status": "executed", "http_status": status}
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as e:
        raise UnknownOutcomeError(
            f"HTTP {status} with unreadable body; outcome unknown") from e
    if isinstance(data, dict):
        return data
    return {"status": "executed", "http_status": status, "response": data}

class HttpAdapter(Adapter):
    """Real HTTP via stdlib; only to an explicitly configured base URL.

    POSTs {operation, resource, parameters, idempotency_key} to
    ``base_url + /execute`` (R6 H-02: the authority-checked resource
    travels with the request; parameters may not name another target)
    exactly once. See module docstring for outcome classification (H-01).
    """
    name = "http"
    def __init__(self, base_url: str, timeout: float = 5.0):
        self.base_url = base_url.rstrip("/"); self.timeout = timeout
    def _endpoint(self) -> str:
        return self.base_url + "/execute"
    def execute(self, effect: Effect) -> dict:
        return _post_json_once(
            self._endpoint(),
            {"operation": effect.operation, "resource": effect.resource,
             "parameters": effect.parameters,
             "idempotency_key": effect.idempotency_key},
            timeout=self.timeout,
            headers={"Idempotency-Key": effect.idempotency_key})

class WebhookAdapter(HttpAdapter):
    """POSTs the effect envelope to the configured webhook URL itself
    (the URL is the endpoint; no ``/execute`` suffix is appended)."""
    name = "webhook"
    def _endpoint(self) -> str:
        return self.base_url

class McpAdapter(MockAdapter):
    """MCP-shaped local mock (tools/call envelope only).

    R6 L-13: this does NOT implement the Model Context Protocol and
    talks to no MCP server; the name is kept for adapter-name
    compatibility and must not be read as an MCP integration."""
    name = "mcp"
    def execute(self, effect: Effect) -> dict:
        result = super().execute(effect)
        return {"jsonrpc": "2.0", "result": {"content": [result]}, "id": effect.effect_id}

class OpenAIChatCompletionsAdapter(MockAdapter):
    """OpenAI Chat Completions adapter (H-02: actually speaks the protocol).

    With ``base_url`` set (e.g. ``https://api.openai.com/v1``) it POSTs
    ``{model, messages, ...}`` to ``base_url + /chat/completions`` exactly
    once, with ``Authorization: Bearer <api_key>`` when a key is given
    (explicit parameter, else ``OPENAI_API_KEY`` env), and returns the
    parsed completion ``{id, model, choices, usage, mock: False}``.
    Messages come from ``effect.parameters["messages"]`` if a valid list,
    else a single user message from parameters prompt/content/message.
    Outcome classification follows H-01 (5xx/timeout/drop = unknown).

    Without ``base_url`` it is an honest local mock: the response carries
    ``"mock": True`` and no network call is made.
    """
    name = "openai_compatible"
    def __init__(self, base_url: str | None = None, model: str = "mock-model",
                 api_key: str | None = None, timeout: float = 30.0):
        super().__init__()
        self.base_url = base_url.rstrip("/") if base_url else None
        self.model = model
        self.api_key = api_key if api_key is not None else os.environ.get("OPENAI_API_KEY")
        self.timeout = timeout
    def _endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return self.base_url + "/chat/completions"
    def _messages(self, effect: Effect) -> list:
        msgs = effect.parameters.get("messages")
        if isinstance(msgs, list) and msgs and all(
                isinstance(m, dict) and "role" in m and "content" in m for m in msgs):
            return msgs
        content = None
        for k in ("prompt", "content", "message"):
            if isinstance(effect.parameters.get(k), str):
                content = effect.parameters[k]
                break
        if content is None:
            content = json.dumps({"operation": effect.operation,
                                  "parameters": effect.parameters})
        return [{"role": "user", "content": content}]
    def execute(self, effect: Effect) -> dict:
        if not self.base_url:
            super().execute(effect)
            return {"id": effect.effect_id, "model": self.model,
                    "choices": [{"message": {"role": "assistant",
                                  "content": f"mock completion for {effect.operation}"}}],
                    "mock": True}
        model = effect.parameters.get("model")
        payload: dict = {"model": model if isinstance(model, str) and model else self.model,
                         "messages": self._messages(effect)}
        for k in ("temperature", "top_p", "max_tokens"):
            v = effect.parameters.get(k)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                payload[k] = v
        headers = {"Idempotency-Key": effect.idempotency_key}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        data = _post_json_once(self._endpoint(), payload,
                               timeout=self.timeout, headers=headers)
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise UnknownOutcomeError(
                "chat/completions 2xx without choices; request consumed, "
                "outcome unknown")
        return {"id": data.get("id", effect.effect_id),
                "model": data.get("model", payload["model"]),
                "choices": choices, "usage": data.get("usage"),
                "adapter": self.name, "mock": False}

# Deprecated alias (H-02): the class now really implements
# /chat/completions; keep the old name importable for compatibility.
OpenAICompatibleAdapter = OpenAIChatCompletionsAdapter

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
             OpenAIChatCompletionsAdapter, WebhookAdapter, HumanAdapter, CompanyAdapter]}

def default_adapters(http_base_url: str | None = None,
                     webhook_url: str | None = None,
                     openai_base_url: str | None = None,
                     openai_model: str = "mock-model",
                     openai_api_key: str | None = None) -> dict[str, Adapter]:
    """Adapter registry for Kernel.adapters (H-03).

    http/webhook adapters exist only when explicitly configured with a
    URL; an unconfigured name is absent so the gateway denies it
    (fail closed) instead of dispatching nowhere. Kernel assembly should
    use this (or register_shell_adapters) so context packs that name
    http/webhook are actually wired when configured.
    """
    adapters: dict[str, Adapter] = {
        "mock": MockAdapter(), "mcp": McpAdapter(),
        "openai_compatible": OpenAIChatCompletionsAdapter(
            base_url=openai_base_url, model=openai_model, api_key=openai_api_key),
        "human": HumanAdapter(), "company": CompanyAdapter(),
    }
    if http_base_url:
        adapters["http"] = HttpAdapter(http_base_url)
    if webhook_url:
        adapters["webhook"] = WebhookAdapter(webhook_url)
    return adapters

def register_shell_adapters(kernel, **config) -> dict[str, Adapter]:
    """Wire default_adapters(**config) into ``kernel.adapters`` in place
    (H-03). Returns the kernel's adapter dict. Callers that assemble a
    Kernel outside kernel.py (CLI serve, IPC server) use this; kernel.py
    itself should call default_adapters(...) with operator config."""
    adapters = getattr(kernel, "adapters", None)
    if not isinstance(adapters, dict):
        kernel.adapters = {}
        adapters = kernel.adapters
    adapters.update(default_adapters(**config))
    # Keep the gateway's view in sync if it holds its own reference.
    gateway = getattr(kernel, "gateway", None)
    if gateway is not None and getattr(gateway, "adapters", None) is not adapters:
        try:
            gateway.adapters = adapters
        except Exception:
            pass
    return adapters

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
    # For a new environment: ["<human_identity_id>:<ed25519 signature hex>"]
    # with the signature verified in mutate() (A-05). Empty otherwise.
    human_signatures: list[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    switch_seconds: float | None = None

def mutation_signing_payload(from_context: str, to_context: ContextPack,
                             reference_kernel_fingerprint: str) -> dict:
    """Canonical payload a human signs to authorise a new environment (A-05).
    Sign ``canonical_json(payload)`` with the human's ActorKey and pass the
    hex signature as ``human_signature=`` to Shell.mutate."""
    return {"action": "shell_mutate_new_environment",
            "from_context": from_context,
            "to_context": to_context.name,
            "environment": to_context.environment,
            "kernel_fingerprint": reference_kernel_fingerprint}

class Shell:
    """Mutable shell around an immutable, pinned kernel fingerprint.

    ``expected_kernel_fingerprint`` pins the reference fingerprint (e.g.
    from kernel.lock at boot); by default the fingerprint computed at
    construction is pinned. mutate() compares the *current* on-disk
    fingerprint against that pinned reference -- before and after the
    switch -- so tampering with kernel files after boot is detected
    (A-03), instead of hashing the same files twice microseconds apart.
    """
    def __init__(self, context: ContextPack | None = None, src_dir: str | None = None,
                 expected_kernel_fingerprint: str | None = None):
        self.context = context or DEFAULT_CONTEXTS[0]
        self.learning = ShellLearning()
        self.mutations: list[ShellMutation] = []
        self._src_dir = src_dir
        self.kernel_fingerprint = (expected_kernel_fingerprint
                                   or kernel_fingerprint(src_dir))
    def mutate(self, to_context: ContextPack, actor: Principal | None = None,
               known_environments: set[str] | None = None,
               human_signature: str | None = None) -> ShellMutation:
        start = time.time()
        from_context = self.context.name  # A-04: actual previous context
        before = kernel_fingerprint(self._src_dir)
        if before != self.kernel_fingerprint:
            raise MutationError(
                "kernel fingerprint differs from pinned reference; mutation forbidden")
        known = known_environments if known_environments is not None else {c.environment for c in DEFAULT_CONTEXTS}
        signatures: list[str] = []
        if to_context.environment not in known:
            # A-05: a Principal object is not a signature. Require a human
            # with a registered public key and a valid Ed25519 signature
            # over this exact mutation; anything else is refused.
            if actor is None or actor.kind != "human" or not actor.human_identity_id:
                raise MutationError("new environment requires distinct-human signature")
            if not actor.public_key_ed25519:
                raise MutationError(
                    "new environment requires a human with a public key; "
                    "unverifiable identity refused (fail closed)")
            payload = mutation_signing_payload(from_context, to_context,
                                               self.kernel_fingerprint)
            if not human_signature or not verify_ed25519(
                    actor.public_key_ed25519, canonical_json(payload), human_signature):
                raise MutationError(
                    "new environment human signature missing or invalid")
            signatures.append(f"{actor.human_identity_id}:{human_signature}")
        previous = self.context
        self.context = to_context
        after = kernel_fingerprint(self._src_dir)
        if after != self.kernel_fingerprint:
            self.context = previous  # roll back; do not stay mutated
            raise MutationError("kernel fingerprint changed during mutation")
        m = ShellMutation(uuid.uuid4().hex, from_context,
                          to_context.name, before, after, "active", signatures,
                          switch_seconds=time.time() - start)
        self.mutations.append(m)
        return m
