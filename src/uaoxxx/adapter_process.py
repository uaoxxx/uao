"""Adapter execution in a separate, OS-isolated process (R7-11/R7-12).

The kernel process never executes adapter code.  Every gateway
dispatch runs the adapter in a child process whose network access
is denied at OS level, not merely by the in-process egress_guard
(shell.py), which remains as a second layer inside the child:

* a fresh user+network namespace (empty: no route anywhere), and
* a seccomp filter denying connect/bind/listen/accept,
  sendto with a destination address, sendmsg/sendmmsg, IP
  socket creation, setns/ptrace/process_vm_*/mount/io_uring
  and friends (enforcement measured by regression test, not
  merely installation).

Either mechanism alone denies IP egress; both are applied when
available.  If neither can be applied, dispatch refuses
(UnknownOutcomeError) rather than executing unisolated -- there
is no silent fallback to in-process execution.

The child has no direct network path at all.  The one legitimate
egress an adapter may need -- POSTing to the operator-configured
origin captured at registration -- is mediated by the kernel
process: the child's _post_json_once sends the request over the
control socketpair and the parent performs it under egress_guard
against the registration-captured allowlist.  A retargeted URL,
or any other destination, is refused by the parent; native code
in the child attempting its own connection hits the namespace/
seccomp wall and delivers zero bytes.

Builtin adapters (exact types) run in a persistent spawned worker
(`python -m uaoxxx.adapter_process`) whose memory contains only
that adapter's own configuration and the effect being executed --
never kernel state or other adapters' secrets.  Custom adapter
classes (operator-registered code that cannot be reconstructed
from a serialisable config) run in a forked child per dispatch
with the same OS isolation, inherited fds closed, the standard
channels (0/1/2) redirected to /dev/null -- an inherited stdout
is a channel the kernel process holds open, and adapter bytes
written to it are egress (R7-11 reviewer break) -- and the
environment reduced to PATH/LANG/LC_ALL/TZ only (not cleared
entirely); declared residual
R7-12-RESIDUAL-CUSTOM-ADAPTER-FORK-MEMORY at full size: a fork
child starts as a copy of kernel memory, so custom adapter code
could read that copy and encode what it finds into its result.
That channel does not exist for builtin adapters.  Operators who
register custom adapters accept that residual, or wrap them as
builtin configurations.

Z-06 filesystem/uid barrier (sandbox.apply_filesystem_barrier,
applied in the child before adapter code): uid drop when the
kernel runs as root, user+mount+network namespaces masking the
kernel's protected paths (state DB, anchor, anchor key), and
Landlock read-only system/package access with no write and no
execute anywhere -- so the child cannot write kernel state,
cannot read the kernel key, and execve/os.system fail inside
the barrier.  If neither mount masking nor Landlock can be
applied, dispatch refuses.  Declared residual at full size:
custom (fork) adapters still start from a copy of kernel
memory (above), and read access to system/package files
remains; neither is claimed closed here.

Results cross back as length-prefixed JSON frames.  A child that
crashes, hangs past the dispatch timeout, or answers garbage is
killed and the outcome is unknown (dispatch intent is already
durable; never a clean denial, never a retry).
"""
from __future__ import annotations
import ctypes
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import weakref

from .categories import Effect
from .errors import UnknownOutcomeError

_FRAME = struct.Struct(">I")
_MAX_FRAME = 16 * 1024 * 1024
_DEFAULT_TIMEOUT = 60.0


class _IsolationUnavailable(RuntimeError):
    pass


# --- OS isolation ---------------------------------------------------

_CLONE_NEWUSER = 0x10000000
_CLONE_NEWNET = 0x40000000

# Syscall numbers for the seccomp deny list.  Only architectures
# with a verified table get the seccomp layer; other architectures
# rely on the network namespace alone (and refuse if that fails).
_SYSCALLS = {
    "x86_64": {
        "socket": 41, "connect": 42, "accept": 43, "sendto": 44,
        "sendmsg": 46, "bind": 49, "listen": 50, "accept4": 288,
        "sendmmsg": 307, "recvmmsg": 299,
        "ptrace": 101, "mount": 165, "umount2": 166,
        "pivot_root": 155, "setns": 308, "unshare": 272,
        "process_vm_readv": 310, "process_vm_writev": 311,
        "pidfd_getfd": 438, "io_uring_setup": 425,
        "io_uring_enter": 426, "io_uring_register": 427,
        "bpf": 321, "perf_event_open": 298, "keyctl": 250,
        "open_by_handle_at": 304, "name_to_handle_at": 303,
    },
    "aarch64": {
        "socket": 198, "connect": 203, "accept": 202, "sendto": 206,
        "sendmsg": 211, "bind": 200, "listen": 201, "accept4": 242,
        "sendmmsg": 269, "recvmmsg": 243,
        "ptrace": 117, "mount": 40, "umount2": 39,
        "pivot_root": 41, "setns": 268, "unshare": 97,
        "process_vm_readv": 270, "process_vm_writev": 271,
        "pidfd_getfd": 438, "io_uring_setup": 425,
        "io_uring_enter": 426, "io_uring_register": 427,
        "bpf": 280, "perf_event_open": 241, "keyctl": 219,
        "open_by_handle_at": 265, "name_to_handle_at": 264,
    },
}
_AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
# socket() domains the child may still create: AF_UNIX (socketpair
# self-pipes) and AF_NETLINK (interface queries by stdlib).  IP
# sockets are denied at creation; connect/bind/listen are denied
# for every domain, so a unix socket cannot reach a local server.
_ALLOWED_SOCKET_DOMAINS = (1, 16)


def _install_seccomp() -> bool:
    """Deny network/process-escape syscalls.  True if installed."""
    import platform
    machine = platform.machine()
    table = _SYSCALLS.get(machine)
    if table is None:
        return False
    # Classic BPF over struct seccomp_data:
    #   nr @0, arch @4, args[0] @16.
    BPF_LD_W_ABS = 0x20
    BPF_JMP_JEQ_K = 0x15
    BPF_RET_K = 0x06
    SECCOMP_RET_ALLOW = 0x7FFF0000
    SECCOMP_RET_ERRNO = 0x00050000 | 1  # EPERM

    def ins(code, jt, jf, k):
        return struct.pack("HBBI", code, jt, jf, k)

    deny = [nr for name, nr in table.items()
            if name not in ("socket", "sendto")]
    # Jump offsets are relative to the NEXT instruction.  The
    # layout is indexed explicitly because an off-by-one here
    # once sent every non-socket syscall to ALLOW, leaving the
    # deny list unenforced while the filter installed cleanly
    # (R7-11 reviewer measurement); the regression test measures
    # enforcement, not installation.
    #   0 LD arch           9 RET allow
    #   1 JEQ arch ->3     10 LD nr
    #   2 RET errno        11 JEQ sendto, else ->18
    #   3 LD nr            12 LD args[4] low (dest_addr)
    #   4 JEQ socket,      13 JEQ 0, else ->16
    #     else ->10        14 LD args[4] high
    #   5 LD args[0]       15 JEQ 0 ->17, else ->16
    #   6 JEQ AF_UNIX ->9  16 RET errno
    #   7 JEQ AF_NETLINK   17 RET allow
    #     ->9              18 LD nr, then deny pairs, then allow
    #   8 RET errno
    # sendto is special: the control socketpair's send() is a
    # sendto with dest_addr=NULL (already-connected socket) and
    # must keep working, while sendto WITH an address is an
    # implicit connect to that address and is denied.  The
    # pointer value itself is checked, never dereferenced, so
    # there is no TOCTOU on its contents.
    prog = []
    # arch check: mismatch -> errno (fail closed for this layer;
    # the namespace layer is unaffected)
    prog.append(ins(BPF_LD_W_ABS, 0, 0, 4))                    # 0
    prog.append(ins(BPF_JMP_JEQ_K, 1, 0,
                    _AUDIT_ARCH[machine]))                     # 1
    prog.append(ins(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO))       # 2
    prog.append(ins(BPF_LD_W_ABS, 0, 0, 0))  # nr              # 3
    # socket(domain, ...): only allowed domains pass; every
    # other syscall falls through to the sendto check at 10.
    prog.append(ins(BPF_JMP_JEQ_K, 0, 5, table["socket"]))     # 4
    prog.append(ins(BPF_LD_W_ABS, 0, 0, 16))  # args[0] low    # 5
    prog.append(ins(BPF_JMP_JEQ_K, 2, 0,
                    _ALLOWED_SOCKET_DOMAINS[0]))               # 6
    prog.append(ins(BPF_JMP_JEQ_K, 1, 0,
                    _ALLOWED_SOCKET_DOMAINS[1]))               # 7
    prog.append(ins(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO))       # 8
    prog.append(ins(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW))       # 9
    prog.append(ins(BPF_LD_W_ABS, 0, 0, 0))  # nr again        # 10
    prog.append(ins(BPF_JMP_JEQ_K, 0, 6, table["sendto"]))     # 11
    prog.append(ins(BPF_LD_W_ABS, 0, 0, 48))  # args[4] low    # 12
    prog.append(ins(BPF_JMP_JEQ_K, 0, 2, 0))                   # 13
    prog.append(ins(BPF_LD_W_ABS, 0, 0, 52))  # args[4] high   # 14
    prog.append(ins(BPF_JMP_JEQ_K, 1, 0, 0))                   # 15
    prog.append(ins(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO))       # 16
    prog.append(ins(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW))       # 17
    prog.append(ins(BPF_LD_W_ABS, 0, 0, 0))  # nr again        # 18
    for nr in deny:
        prog.append(ins(BPF_JMP_JEQ_K, 0, 1, nr))
        prog.append(ins(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO))
    prog.append(ins(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW))
    blob = b"".join(prog)

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort),
                    ("filter", ctypes.c_void_p)]

    libc = ctypes.CDLL(None, use_errno=True)
    PR_SET_NO_NEW_PRIVS = 38
    PR_SET_SECCOMP = 22
    SECCOMP_MODE_FILTER = 2
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        return False
    buf = ctypes.create_string_buffer(blob, len(blob))
    fprog = SockFprog(len(prog), ctypes.cast(buf, ctypes.c_void_p))
    return libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER,
                      ctypes.byref(fprog), 0, 0) == 0


def _enter_netns() -> bool:
    """Fresh user+network namespace (empty).  True if entered."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(_CLONE_NEWUSER | _CLONE_NEWNET) == 0:
        return True
    # Already privileged (root/CAP_SYS_ADMIN): netns alone.
    return libc.unshare(_CLONE_NEWNET) == 0


def apply_os_isolation(protected_paths=()) -> str:
    """Apply OS network + filesystem denial in this (child)
    process (R7-11/R7-12, Z-06).

    Order matters: the filesystem barrier enters the user /
    mount / network namespaces and masks protected paths
    (mount/unshare are seccomp-denied afterwards), then the
    seccomp deny list is installed.  Returns the mechanisms
    in force.  Raises _IsolationUnavailable when network
    denial or the filesystem barrier cannot be applied --
    the caller must then refuse to execute."""
    from .sandbox import SandboxUnavailable, \
        apply_filesystem_barrier
    try:
        fs_mode = apply_filesystem_barrier(protected_paths)
    except SandboxUnavailable as e:
        raise _IsolationUnavailable(str(e)) from e
    netns = "netns" in fs_mode
    if not netns:
        netns = _enter_netns()
    seccomp = _install_seccomp()
    if not netns and not seccomp:
        raise _IsolationUnavailable(
            "OS egress isolation unavailable: neither network "
            "namespace nor seccomp could be applied; refusing "
            "to execute adapter unisolated (R7-11/R7-12)")
    parts = [fs_mode]
    if seccomp:
        parts.append("seccomp")
    return "+".join(parts)


# --- frame protocol ---------------------------------------------------

def _send_frame(sock: socket.socket, obj: dict) -> None:
    data = json.dumps(obj).encode()
    if len(data) > _MAX_FRAME:
        raise UnknownOutcomeError("adapter frame too large")
    sock.sendall(_FRAME.pack(len(data)) + data)


def _recv_exact(sock: socket.socket, n: int,
                deadline: float) -> bytes:
    buf = b""
    while len(buf) < n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("adapter process timed out")
        ready, _, _ = select.select([sock], [], [], remaining)
        if not ready:
            raise TimeoutError("adapter process timed out")
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("adapter process closed the channel")
        buf += chunk
    return buf


def _recv_frame(sock: socket.socket, deadline: float) -> dict:
    (length,) = _FRAME.unpack(_recv_exact(sock, 4, deadline))
    if length > _MAX_FRAME:
        raise UnknownOutcomeError("adapter frame too large")
    return json.loads(_recv_exact(sock, length, deadline).decode())


# --- adapter config (builtin, serialisable) --------------------------

def adapter_config(adapter) -> dict | None:
    """Serialisable config for exact builtin adapter types, else
    None (custom class: fork path)."""
    from . import shell
    t = type(adapter)
    if t is shell.MockAdapter:
        return {"kind": "mock", "fail_mode": adapter.fail_mode}
    if t is shell.CompanyAdapter:
        return {"kind": "company"}
    if t is shell.McpAdapter:
        return {"kind": "mcp"}
    if t is shell.HumanAdapter:
        return {"kind": "human"}
    if t is shell.HttpAdapter:
        return {"kind": "http", "base_url": adapter.base_url,
                "timeout": adapter.timeout}
    if t is shell.WebhookAdapter:
        return {"kind": "webhook", "base_url": adapter.base_url,
                "timeout": adapter.timeout}
    if t is shell.OpenAIChatCompletionsAdapter:
        return {"kind": "openai", "base_url": adapter.base_url,
                "model": adapter.model, "api_key": adapter.api_key,
                "timeout": adapter.timeout,
                "max_tokens_cap": adapter.max_tokens_cap}
    return None


def _build_adapter(config: dict):
    from . import shell
    kind = config["kind"]
    if kind == "mock":
        return shell.MockAdapter(fail_mode=config.get("fail_mode"))
    if kind == "company":
        return shell.CompanyAdapter()
    if kind == "mcp":
        return shell.McpAdapter()
    if kind == "human":
        return shell.HumanAdapter()
    if kind == "http":
        return shell.HttpAdapter(config["base_url"],
                                 timeout=config["timeout"])
    if kind == "webhook":
        return shell.WebhookAdapter(config["base_url"],
                                    timeout=config["timeout"])
    if kind == "openai":
        return shell.OpenAIChatCompletionsAdapter(
            base_url=config.get("base_url"), model=config["model"],
            api_key=config.get("api_key"),
            timeout=config["timeout"],
            max_tokens_cap=config["max_tokens_cap"])
    raise ValueError(f"unknown adapter kind {kind!r}")


def _effect_to_dict(effect: Effect) -> dict:
    return {"effect_id": effect.effect_id,
            "operation": effect.operation,
            "principal_id": effect.principal_id,
            "resource": effect.resource,
            "parameters": effect.parameters,
            "cost": effect.cost, "risk": effect.risk,
            "idempotency_key": effect.idempotency_key,
            "capability_id": effect.capability_id}


def _effect_from_dict(d: dict) -> Effect:
    return Effect(d["effect_id"], d["operation"], d["principal_id"],
                  d.get("resource"), d.get("parameters") or {},
                  d.get("cost") or 0.0, d.get("risk") or "R1",
                  idempotency_key=d["idempotency_key"],
                  capability_id=d.get("capability_id"))


# --- child side --------------------------------------------------------

def _child_execute(adapter, effect: Effect, allowlist,
                   control: socket.socket,
                   mirror_scalars: bool = False) -> dict:
    """Run one effect in the isolated child; returns reply frame."""
    from . import shell
    executed_before = list(getattr(adapter, "executed", []))
    queue_before = len(getattr(adapter, "queue", []))
    scalars_before = ({k: v for k, v in vars(adapter).items()
                       if isinstance(v, (int, float, bool, str))}
                      if mirror_scalars else {})

    def proxy(url, payload, timeout, headers):
        _send_frame(control, {"type": "proxy_request", "url": url,
                              "payload": payload, "timeout": timeout,
                              "headers": headers or {}})
        reply = _recv_frame(control, time.monotonic() + timeout + 30)
        if reply.get("type") != "proxy_reply":
            raise UnknownOutcomeError(
                "kernel proxy protocol error; outcome unknown")
        if reply.get("ok"):
            return reply["result"]
        if reply.get("error") == "rejected":
            raise shell.AdapterRejectedError(
                reply.get("status_code") or 0,
                reply.get("detail") or "")
        raise UnknownOutcomeError(reply.get("detail")
                                  or "proxied dispatch failed")

    shell._set_adapter_proxy(proxy)
    try:
        with shell.egress_guard(allowlist):
            output = adapter.execute(effect)
    except shell.AdapterRejectedError as e:
        return {"type": "result", "error": "rejected",
                "status_code": e.status_code, "detail": str(e),
                **_state_delta(adapter, executed_before, queue_before,
                             scalars_before)}
    except UnknownOutcomeError as e:
        return {"type": "result", "error": "unknown",
                "detail": str(e),
                **_state_delta(adapter, executed_before, queue_before,
                             scalars_before)}
    except Exception as e:  # adapter error before/around dispatch
        return {"type": "result", "error": "adapter",
                "detail": f"{type(e).__name__}: {e}",
                **_state_delta(adapter, executed_before, queue_before,
                             scalars_before)}
    finally:
        shell._set_adapter_proxy(None)
    if not isinstance(output, dict):
        return {"type": "result", "error": "adapter",
                "detail": "adapter returned a non-object result",
                **_state_delta(adapter, executed_before, queue_before,
                             scalars_before)}
    try:
        json.dumps(output)
    except (TypeError, ValueError):
        return {"type": "result", "error": "adapter",
                "detail": "adapter result is not JSON-serialisable",
                **_state_delta(adapter, executed_before, queue_before,
                             scalars_before)}
    return {"type": "result", "ok": True, "output": output,
            **_state_delta(adapter, executed_before, queue_before,
                             scalars_before)}


def _state_delta(adapter, executed_before, queue_before,
                 scalars_before=None) -> dict:
    executed = list(getattr(adapter, "executed", []))
    queue = list(getattr(adapter, "queue", []))
    # Fork path only: scalar attribute changes (e.g. a counting
    # adapter's call count) are mirrored to the parent object.
    scalars = {}
    for k, v in vars(adapter).items():
        if k in (scalars_before or {}) and \
                isinstance(v, (int, float, bool, str)) and \
                v != scalars_before[k]:
            scalars[k] = v
    return {"executed_delta": executed[len(executed_before):],
            "queued_delta": [e.effect_id
                             for e in queue[queue_before:]],
            "scalar_delta": scalars}


def _worker_main() -> int:
    """Spawned builtin-adapter worker.  Control socket fd is
    named by UAOXXX_ADAPTER_CONTROL_FD (pass_fds preserves it)."""
    # Die with the kernel process even if blocked in adapter code.
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(1, signal.SIGKILL, 0, 0, 0)  # PR_SET_PDEATHSIG
    except Exception:
        pass
    control = socket.socket(
        fileno=int(os.environ["UAOXXX_ADAPTER_CONTROL_FD"]))
    first = _recv_frame(control, time.monotonic() + 30)
    # Pre-import the shell before the Z-06 barrier drops the
    # uid / restricts reads; adapter code itself runs after.
    from . import shell as _shell  # noqa: F401
    try:
        mode = apply_os_isolation(
            first.get("protected_paths") or ())
    except _IsolationUnavailable as e:
        _send_frame(control, {"type": "fatal", "detail": str(e)})
        return 3
    adapter = _build_adapter(first["config"])
    _send_frame(control, {"type": "ready", "isolation": mode})
    while True:
        try:
            frame = _recv_frame(control, time.monotonic() + 86400)
        except (EOFError, ConnectionError, OSError):
            return 0
        if frame.get("type") != "execute":
            return 2
        allowlist = [tuple(o) for o in frame.get("allowlist") or []]
        reply = _child_execute(adapter, _effect_from_dict(
            frame["effect"]), allowlist, control)
        reply["isolation"] = mode
        _send_frame(control, reply)


# --- parent side -------------------------------------------------------

def _serve_proxy(control: socket.socket, frame: dict, allowlist,
                 deadline: float) -> None:
    """Perform the child's one legitimate egress, in the kernel
    process, only to a registration-captured origin."""
    from . import shell
    url = frame.get("url") or ""
    origin = shell._origin_of(url)
    if origin is None or origin not in allowlist:
        _send_frame(control, {
            "type": "proxy_reply", "error": "unknown",
            "detail": f"egress denied: adapter URL origin {origin} "
                      "is not an operator-configured adapter origin "
                      "(deny-by-default, S-01/R7-11); outcome "
                      "unknown, no retry"})
        return
    try:
        with shell.egress_guard(allowlist):
            result = shell._post_json_once_direct(
                url, frame.get("payload") or {},
                float(frame.get("timeout") or 5.0),
                headers=frame.get("headers") or {},
                allowed_origins=allowlist)
    except shell.AdapterRejectedError as e:
        _send_frame(control, {"type": "proxy_reply",
                              "error": "rejected",
                              "status_code": e.status_code,
                              "detail": str(e)})
    except UnknownOutcomeError as e:
        _send_frame(control, {"type": "proxy_reply",
                              "error": "unknown", "detail": str(e)})
    else:
        _send_frame(control, {"type": "proxy_reply", "ok": True,
                              "result": result})


def _await_result(control: socket.socket, allowlist,
                  deadline: float) -> dict:
    while True:
        frame = _recv_frame(control, deadline)
        if frame.get("type") == "proxy_request":
            _serve_proxy(control, frame, allowlist, deadline)
            continue
        if frame.get("type") == "result":
            return frame
        raise UnknownOutcomeError(
            f"adapter process protocol error: {frame.get('type')!r}")


def _mirror_state(adapter, effect: Effect, reply: dict) -> None:
    """Reflect builtin diagnostic state (mock executed log, human
    queue) that now lives in the child, for operator visibility.
    This mirrors ids only; execution itself happened in the
    child exactly once."""
    executed = getattr(adapter, "executed", None)
    if isinstance(executed, list):
        executed.extend(reply.get("executed_delta") or [])
        if len(executed) > 10_000:
            del executed[:len(executed) - 10_000]
    queue = getattr(adapter, "queue", None)
    if isinstance(queue, list) and reply.get("queued_delta"):
        queue.append(effect)
    for key, value in (reply.get("scalar_delta") or {}).items():
        if isinstance(value, (int, float, bool, str)) and \
                isinstance(getattr(adapter, key, None),
                           (int, float, bool, str)):
            setattr(adapter, key, value)


def _raise_for_reply(reply: dict) -> dict:
    from . import shell
    if reply.get("ok"):
        return reply["output"]
    if reply.get("error") == "rejected":
        raise shell.AdapterRejectedError(
            reply.get("status_code") or 0, reply.get("detail") or "")
    if reply.get("error") == "unknown":
        raise UnknownOutcomeError(reply.get("detail")
                                  or "adapter outcome unknown")
    raise RuntimeError(reply.get("detail") or "adapter error")


class _SpawnedWorker:
    """Persistent isolated worker for one builtin adapter config."""

    def __init__(self, config: dict, protected_paths=()):
        self.config = config
        self.protected_paths = [str(p) for p in protected_paths
                                if p]
        self.fingerprint = json.dumps(
            {"config": config,
             "protected_paths": self.protected_paths},
            sort_keys=True, default=str)
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.control: socket.socket | None = None
        self.isolation: str | None = None

    def _start(self) -> None:
        parent, child = socket.socketpair()
        # The control socket must land on fd 3 in the worker.
        child.set_inheritable(True)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "UAOXXX_ADAPTER_CONTROL_FD": str(child.fileno()),
               "PYTHONPATH": os.path.dirname(os.path.dirname(
                   os.path.abspath(__file__))),
               "PYTHONDONTWRITEBYTECODE": "1"}
        for var in ("LANG", "LC_ALL", "TZ"):
            if var in os.environ:
                env[var] = os.environ[var]
        proc = subprocess.Popen(
            [sys.executable, "-m", "uaoxxx.adapter_process"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, pass_fds=(child.fileno(),),
            env=env, start_new_session=True)
        child.close()
        self.proc, self.control = proc, parent
        self._stderr_tail = b""

        def drain():
            try:
                while True:
                    chunk = proc.stderr.read1(4096)
                    if not chunk:
                        break
                    self._stderr_tail = \
                        (self._stderr_tail + chunk)[-4096:]
            except Exception:
                pass
            finally:
                try:
                    proc.stderr.close()
                except Exception:
                    pass
        threading.Thread(target=drain, daemon=True).start()
        try:
            _send_frame(parent, {
                "type": "config", "config": self.config,
                "protected_paths": self.protected_paths})
            frame = _recv_frame(parent, time.monotonic() + 30)
        except Exception as e:
            self._kill()
            raise UnknownOutcomeError(
                f"adapter worker failed to start ({e}); outcome "
                "unknown, no retry") from e
        if frame.get("type") == "fatal":
            detail = frame.get("detail")
            self._kill()
            raise UnknownOutcomeError(detail)
        if frame.get("type") != "ready":
            self._kill()
            raise UnknownOutcomeError(
                "adapter worker protocol error at startup; "
                "outcome unknown, no retry")
        self.isolation = frame.get("isolation")

    def _kill(self) -> None:
        proc, self.proc = self.proc, None
        if self.control is not None:
            try:
                self.control.close()
            except OSError:
                pass
            self.control = None
        if proc is not None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
            # stderr is closed by the drain thread at EOF.

    def execute(self, effect: Effect, allowlist,
                timeout: float) -> dict:
        with self.lock:
            if self.proc is None or self.proc.poll() is not None:
                self._kill()
                self._start()
            deadline = time.monotonic() + timeout
            try:
                _send_frame(self.control, {
                    "type": "execute", "effect": _effect_to_dict(effect),
                    "allowlist": [list(o) for o in allowlist]})
                return _await_result(self.control, allowlist, deadline)
            except (TimeoutError, EOFError, ConnectionError,
                    OSError) as e:
                self._kill()
                raise UnknownOutcomeError(
                    f"adapter worker died/timed out ({e}); outcome "
                    "unknown, no retry") from e



def _fork_execute(adapter, effect: Effect, allowlist,
                  timeout: float, protected_paths=()) -> dict:
    """Custom adapter: forked child per dispatch, same OS
    isolation, inherited fds closed, standard channels
    redirected to /dev/null, environment reduced to
    PATH/LANG/LC_ALL/TZ.  Declared residual: the child starts
    as a copy of kernel memory (module docstring)."""
    parent, child = socket.socketpair()
    pid = os.fork()
    if pid == 0:  # child: never returns
        try:
            parent.close()
            os.setsid()
            try:
                libc = ctypes.CDLL(None, use_errno=True)
                libc.prctl(1, signal.SIGKILL, 0, 0, 0)
            except Exception:
                pass
            # R7-11: the inherited standard channels are a
            # channel the kernel process holds open (a socket
            # or pipe behind stdout delivered adapter bytes
            # despite full network isolation).  Redirect
            # 0/1/2 to /dev/null, as the spawned worker does
            # with DEVNULL.  If the control socket itself sits
            # on a standard fd (kernel started with a standard
            # channel closed), move it above 2 first.  Failure
            # here raises: no frame, unknown outcome, never
            # execution with inherited channels.
            if child.fileno() <= 2:
                import fcntl
                moved = fcntl.fcntl(child.fileno(),
                                    fcntl.F_DUPFD_CLOEXEC, 3)
                old = child.detach()
                child = socket.socket(fileno=moved)
                os.close(old)
            devnull = os.open(os.devnull, os.O_RDWR)
            for fd in (0, 1, 2):
                if devnull != fd:
                    os.dup2(devnull, fd)
            if devnull > 2:
                os.close(devnull)
            keep = {0, 1, 2, child.fileno()}
            try:
                fds = [int(n) for n in os.listdir("/proc/self/fd")]
            except OSError:
                fds = range(3, 1024)
            for fd in fds:
                if fd not in keep:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            for var in list(os.environ):
                if var not in ("PATH", "LANG", "LC_ALL", "TZ"):
                    del os.environ[var]
            try:
                mode = apply_os_isolation(protected_paths)
            except _IsolationUnavailable as e:
                _send_frame(child, {"type": "result",
                                    "error": "unknown",
                                    "detail": str(e)})
                os._exit(3)
            reply = _child_execute(adapter, effect, allowlist, child,
                                   mirror_scalars=True)
            reply["isolation"] = mode + "+fork"
            _send_frame(child, reply)
        except BaseException:
            pass
        os._exit(0)
    child.close()
    deadline = time.monotonic() + timeout
    try:
        return _await_result(parent, allowlist, deadline)
    except (TimeoutError, EOFError, ConnectionError, OSError) as e:
        raise UnknownOutcomeError(
            f"adapter child died/timed out ({e}); outcome "
            "unknown, no retry") from e
    finally:
        parent.close()
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            os.waitpid(pid, 0)
        except (ChildProcessError, OSError):
            pass


def execute_adapter_isolated(adapter, effect: Effect,
                             allowlist,
                             protected_paths=()) -> dict:
    """Execute one adapter dispatch outside the kernel process
    under OS network denial.  Raises AdapterRejectedError /
    UnknownOutcomeError / RuntimeError with the same meaning the
    gateway already assigns to in-process adapter outcomes."""
    allowlist = frozenset(allowlist or ())
    timeout = _DEFAULT_TIMEOUT
    raw_timeout = getattr(adapter, "timeout", None)
    if isinstance(raw_timeout, (int, float)) and \
            not isinstance(raw_timeout, bool) and raw_timeout > 0:
        timeout = min(300.0, max(_DEFAULT_TIMEOUT,
                                 float(raw_timeout) + 30.0))
    config = adapter_config(adapter)
    if config is None:
        if not hasattr(os, "fork"):
            raise UnknownOutcomeError(
                "custom adapter cannot be isolated on this "
                "platform (no fork); refusing in-process "
                "execution (R7-12), outcome unknown")
        reply = _fork_execute(adapter, effect, allowlist,
                              timeout, protected_paths)
    else:
        worker = getattr(adapter, "_process_worker", None)
        fingerprint = json.dumps(
            {"config": config,
             "protected_paths": [str(p) for p in
                                 protected_paths if p]},
            sort_keys=True, default=str)
        if worker is None or worker.fingerprint != fingerprint:
            if worker is not None:
                worker._kill()
            worker = _SpawnedWorker(config, protected_paths)
            adapter._process_worker = worker
            # Worker dies with its adapter: a long-lived process
            # creating many kernels/adapters must not accumulate
            # idle worker processes.
            weakref.finalize(adapter, worker._kill)
        reply = worker.execute(effect, allowlist, timeout)
    _mirror_state(adapter, effect, reply)
    return _raise_for_reply(reply)


if __name__ == "__main__":
    raise SystemExit(_worker_main())
