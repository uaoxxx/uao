"""Shell: adapters, context/domain packs, shell learning, shell mutation.

Egress is deny-by-default (stage 2 S-01): see egress_guard below.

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
import _socket, _thread
import atexit, contextlib, gc, http.client, json, os, signal, socket
import subprocess, sys, threading, weakref
import time, urllib.error, urllib.parse, urllib.request, uuid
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

# --- Egress deny-by-default (directive stage 2, S-01; N-01) -------
# An adapter may open outbound connections ONLY to the exact origin
# the operator configured for it (scheme+host+port captured at
# construction).  Other destinations reached through the Python
# socket API -- a retargeted base_url, urllib, socket.socket, the
# C base class _socket.socket (whose connect/connect_ex/sendto/
# sendmsg bypass patches on the Python subclass, N-01), DNS for
# another host/port, a spawned subprocess, opening an inbound
# listener (bind/listen/accept -- no adapter path needs one,
# audit ed.9 R-03), wrapping an existing fd
# (socket.socket(fileno=os.dup(...)) -- peer-checked, review
# break), or registering a deferred callback that would execute
# after the guard exits (weakref.finalize, weakref.ref callbacks,
# gc.callbacks, atexit, signal handlers/timers, os.register_at_fork,
# sys.addaudithook -- R-04) -- are cut at the guard, or (finalize/
# ref callbacks, which stdlib facilities register internally) made
# to inherit the captured guard, and surface as
# UnknownOutcomeError (the dispatch intent is
# already durable, so the outcome is unknown, never a clean denial
# and never a retry).  Two layers, neither claimed absolute (see
# the residual limit below):
#   1. A CPython audit hook (sys.addaudithook, installed once)
#      fired from C, so it sees _socket-level calls the Python
#      patches cannot: socket.connect (incl. connect_ex),
#      socket.sendto, socket.sendmsg, socket.bind (R-03: cuts
#      _socket-level bind too), socket.getaddrinfo,
#      socket.gethostbyname, socket.gethostbyaddr,
#      socket.getnameinfo, and the process-creation events
#      subprocess.Popen / os.system / os.posix_spawn / os.fork /
#      os.forkpty / os.exec.  Its gate is NOT purely thread-local:
#      while any guard window is active, a thread carrying no
#      state, and a thread carrying state from an ENDED window
#      (stale, reviewer break), are both denied whole; it is
#      inert only when no window is active at all.
#   2. Python-level patches (connect/connect_ex/sendto/sendmsg,
#      bind/listen/accept/create_server, create_connection,
#      getaddrinfo -- which also records the resolved set --
#      gethostbyname*/gethostbyaddr/getnameinfo, socket.fromfd,
#      socket.__init__ fileno wrapping (peer-checked: a connected
#      or listening fd is denied unless its peer is the captured
#      allowed origin, which is what ssl.SSLSocket._create wraps
#      on the official HTTPS path; the sole exception is the
#      one-time thread-local registration the patched
#      socket.socketpair makes for the two AF_UNIX ends it has
#      just created inside the guard -- both peers internal, so
#      an asyncio loop's self-pipe works, audit __26 N25-01 --
#      while wrapping any pre-existing fd, including a later
#      dup() of a pair end, stays peer-checked/denied),
#      Thread.start, Popen and the
#      os.spawn*/exec*/fork family, signal.signal/
#      signal.setitimer/sys.addaudithook registration denied
#      whole, weakref.finalize/weakref.ref/os.register_at_fork/
#      atexit callbacks wrapped to run under the captured guard
#      -- the denial form broke TemporaryDirectory/
#      ThreadPoolExecutor/weak containers and first import of
#      concurrent.futures.thread inside the guard, which register
#      such callbacks internally, review break) as defence in
#      depth; each deny message names the layer that fired so
#      tests can prove each layer alone.
#      weakref.ref is replaced by a real subclass of the C type
#      (never a function: that broke WeakValueDictionary,
#      isinstance and subclassing process-wide), whose metaclass
#      delegates isinstance/issubclass to the C type so pre-existing
#      subclasses (WeakMethod, KeyedRef) still test as refs.
#      gc.callbacks is a plain list no patch can intercept
#      (reassigning it is ignored by CPython's gc, measured), so
#      egress_guard snapshots it on entry and restores it on exit:
#      a callback appended inside the guard is removed at exit so
#      it cannot fire after the window, but during the window it
#      may fire on ANY thread that triggers a collection; its
#      audit-mediated egress is then denied (guarded, stateless
#      or stale, per that thread), while the unmediated channels
#      in the residual limit below (pre-connected send/sendall,
#      native code, a prebound fork_exec) are not cut by this
#      (R-04).  Collateral: a gc
#      callback another thread appends during the guard window is
#      likewise removed at exit; the list is process-global.
# The gateway executes every adapter in a separate OS-isolated
# process (adapter_process, R7-11/R7-12) under egress_guard()
# with the allowlist CAPTURED AT REGISTRATION (AdapterRegistry),
# never queried from the adapter at execute time: an adapter that
# widens its answer after registration (mutated config, a timer, a
# prior call) gains nothing (stage 4 reviewer attack 3).  DNS is
# bound to the origin PORT, not just the host (attack 1): a lookup
# for an allowed host on any other port -- or with no port -- is
# cut, and only answers for the exact allowed port enter the
# resolved set.  The guard is thread-local and inherited by
# threads the adapter starts while it runs; every state copy
# (thread, pool worker, wrapped deferred callback) is bound to
# its window's token, registered at entry and cancelled at
# exit.  State whose window has ended, used while another
# window is active, is rejected whole in the audit hook and in
# the destination/DNS checks, and cannot resurrect its captured
# allowlist by opening a fresh egress_guard.  After every
# window closes, captured state remains restricted to its
# original allowlist -- neither unguarded nor dead.
# Declared residual limit, at capability level (not a list of
# tricks): this guard constrains code that stays inside the
# Python socket/subprocess API of this process on a guarded
# thread.  It does NOT cut egress by code that can (a) call
# native code directly -- ctypes, a C extension, a raw syscall --
# which neither audit hooks nor patches mediate; (b) replace
# modules, undo the patches, or control the process environment /
# interpreter (the settled in-process limit, SECURITY.md); (c)
# write with send/sendall on a socket that was already connected
# before the guard was entered, or listen/accept on a socket that
# was already BOUND before the guard was entered via the C base
# class _socket.socket (CPython fires no audit event for
# send/sendall, listen or accept, and _socket.socket is immutable
# so its methods cannot be patched; the Python socket.socket
# spellings ARE patched -- including socket.__init__(fileno=...)
# peer-checking -- bind at any level is audit-cut, and
# sendmsg/sendto with no address ARE peer-checked, but a pre-held
# connected or pre-bound _socket object, the C spelling
# _socket.socket(fileno=os.dup(...)), and a socket subclass that
# calls _socket.socket.__init__ directly are not: the
# socket.__new__ audit event carries family/type/proto only, no
# fileno, so it cannot distinguish fd wrapping from plain
# construction, measured); (d) run deferred code through a
# channel with no registration point the patches mediate, at
# FULL size -- this channel is not cut at all: a class defined
# by the adapter with __del__ that connects/sends to ANY
# destination, kept alive in a reference cycle or by a reference
# dropped after the guard exits, executes unguarded whenever
# refcounting or GC finalizes it, including a gc.collect() or an
# allocation-triggered collection on a pre-existing/other thread
# during or after the guard (measured: bytes reached a listener
# under egress_guard(())); the same holds for a C tp_finalize,
# a weakref/finalize/signal/atexit callback registered before
# the guard was entered, one registered through the C spelling
# _weakref.ref, and registration functions captured before the
# guard was entered -- those execute whenever they fire, guarded
# or not; (e) act from another process under the same uid, or
# defer execution until after every guard window closes (a
# stateless thread, pool task or callback that waits out the
# window then connects unguarded, pinned by
# test_deferred_thread_after_guard_is_declared_residual; state
# captured under a window instead stays restricted to that
# window's allowlist), or finalize via __del__/gc on another
# thread; or (f) SYNCHRONOUSLY, during a guard window, spawn a
# child through a process-creation function reference captured
# BEFORE the guard was installed where CPython fires NO audit
# event for that function -- at full size: _posixsubprocess.
# fork_exec, under either spelling (_posixsubprocess.fork_exec
# or subprocess._fork_exec, the reference subprocess captured
# at import), saved before installation, launches a child
# process during an empty guard window and that child connects
# to ANY destination; patching both module names cannot reach
# a reference already saved, and no audit event mediates the
# call, so this path is NOT closed in-process and H-01 is not
# closed while it remains.  By contrast, captured references
# to os.posix_spawn/os.fork/os.forkpty/os.exec/os.system and
# subprocess.Popen DO fire audit events and are cut during a
# window, as is synchronous audit-mediated egress from a
# stateless thread (start function captured before install,
# pre-existing pool work) and from stale state of an ended
# window.  Collateral, stated exactly: during a window,
# stateless and stale-state threads in this process are denied
# the audit-mediated operations above (fail closed) -- that is
# not a claim that every thread is cut: the unmediated
# channels (a)-(f) remain open at the sizes stated.
# R7-11/R7-12: gateway dispatch now supplies that process
# separation + OS-level egress policy (adapter_process: network
# namespace + seccomp in the child, kernel-mediated proxy to
# captured origins only), so on the dispatch path the channels
# above deliver zero bytes.  This guard alone, for direct
# in-process callers of adapter.execute/egress_guard, still has
# exactly the residual limit stated above -- it is the second
# layer, not the guarantee.
_egress_local = threading.local()
_egress_installed = False
_egress_install_lock = threading.Lock()
# Audit __25 H-01 + reviewer break: tokens of the egress_guard
# windows currently active in this process.  Every guard state
# (the window's own, thread-inherited copies, pool workers,
# wrapped deferred callbacks) carries its window's token, which
# is registered on entry and removed on exit.  The audit hook
# consults the set when the calling thread carries no state of
# its own, and _egress_check_stale consults it to reject state
# whose window has ended while another window is active.
_egress_active_tokens = set()
_egress_active_lock = threading.Lock()


def _origin_of(url: str):
    """(scheme, host, port) for an http(s) URL, else None."""
    try:
        parts = urllib.parse.urlparse(url)
        port = parts.port
    except Exception:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    return (parts.scheme, parts.hostname.lower(),
            port or (443 if parts.scheme == "https" else 80))


def _egress_state():
    return getattr(_egress_local, "state", None)


def _egress_deny(what: str, via: str = ""):
    # ``via`` names the layer that fired (" (audit hook)" vs a
    # named Python patch) so a test can prove each layer alone
    # even where the other layer would also have denied (N-01).
    raise UnknownOutcomeError(
        f"egress denied by guard{via}: {what} is not an "
        "operator-configured adapter origin (deny-by-default, "
        "S-01); outcome unknown, no retry")


def _egress_is_stale(state) -> bool:
    """True iff state's window has ended while another is active.

    Reviewer break of the __25 H-01 fix: state captured under an
    allowing window (a thread, pool worker or wrapped finalize
    created there) stayed usable during a later empty window,
    because only stateless threads were denied.  Binding state
    to its window token closes that: ended window + any other
    window active = stale, denied whole (fail closed), whatever
    its captured allowlist says.  Once NO window is active the
    captured state is not stale: it stays restricted to its
    original allowlist (deferred callbacks keep working against
    exactly the origins captured at registration, never
    unguarded).  A state with no token at all is stale whenever
    any window is active (fail closed)."""
    with _egress_active_lock:
        active = _egress_active_tokens
        return bool(active) and state.get("token") not in active


def _egress_check_stale(state, via: str = ""):
    if state is not None and _egress_is_stale(state):
        _egress_deny(
            "stale egress-guard state from an ended window used "
            "while another guard window is active (thread/pool/"
            "deferred callback captured under a previous window, "
            "audit __25 H-01 reviewer break)", via)


def _copy_egress_state(state):
    return {"allowed": set(state["allowed"]),
            "resolved": state["resolved"],
            "token": state.get("token")}


def _norm_host(host) -> str:
    if isinstance(host, bytes):
        host = host.decode("utf-8", "replace")
    return str(host).lower().strip("[]")


def _check_destination(address, family=None, via: str = ""):
    state = _egress_state()
    if state is None:
        return
    _egress_check_stale(state, via)
    if family == socket.AF_UNIX or isinstance(address, (str, bytes)):
        _egress_deny(f"unix socket {address!r}", via)
    try:
        host, port = address[0], address[1]
    except Exception:
        _egress_deny(f"destination {address!r}", via)
    host = _norm_host(host)
    if (host, port) in state["allowed"] or \
            (host, port) in state["resolved"]:
        return
    _egress_deny(f"{host}:{port}", via)


def _check_socket_destination(sock, address, via: str = ""):
    """Destination check for connect/sendto/sendmsg (N-01).

    ``address=None`` (sendmsg/sendto on a connected socket) is
    checked against the actual peer; a socket with no peer, an
    AF_UNIX socket, or a non-tuple destination is denied."""
    state = _egress_state()
    if state is None:
        return
    _egress_check_stale(state, via)
    if address is None:
        try:
            address = sock.getpeername()
        except Exception:
            _egress_deny("send on a socket with no peer", via)
    family = getattr(sock, "family", None)
    if family == socket.AF_UNIX or not isinstance(address, tuple):
        _egress_deny(f"non-IP destination {address!r}", via)
    _check_destination(address, family, via)


def _wrap_deferred(fn, state):
    """Run a deferred callback under the guard captured at
    registration (R-04 review break), exactly as threads started
    under the guard inherit it: whenever/wherever it fires --
    after the guard, on a GC thread -- its egress is checked
    against the captured allowlist, never unguarded.  Denying
    registration instead broke stdlib facilities that register
    finalize/ref callbacks internally (TemporaryDirectory,
    ThreadPoolExecutor, weak containers)."""
    allowed = set(state["allowed"])
    resolved = state["resolved"]
    token = state.get("token")

    def run(*a, **kw):
        outer = _egress_state()
        _egress_local.state = {"allowed": set(allowed),
                               "resolved": resolved,
                               "token": token}
        try:
            return fn(*a, **kw)
        finally:
            _egress_local.state = outer

    return run


def _check_fileno_socket(fileno, via: str = ""):
    """Peer-check socket.__init__(fileno=...) under the guard.

    Review break: socket.socket(fileno=os.dup(connected_fd))
    wrapped a pre-connected socket whose send/sendall no audit
    event or patch mediates, and socket.fromfd being cut did not
    cover it.  A blanket denial would break the official HTTPS
    path (ssl.SSLSocket._create wraps the connected socket via
    super().__init__(fileno=sock.fileno())), so the fd is peeked
    through a dup: a listening fd is denied whole, a connected
    fd only if its peer is not the captured allowed/resolved
    origin, an AF_UNIX connected fd always.  An unconnected fd
    may be wrapped; its connect/sendto stay destination-checked.
    Audit __26 N25-01: socket.socketpair() inside the guard
    constructs its two connected AF_UNIX ends this way, which
    denied every asyncio event loop created under the guard
    (its self-pipe), even with an allowed destination.  The
    patched socketpair() below therefore registers the two fds
    it has just created -- both ends born inside the guard, each
    peer being the other end -- in a thread-local one-time set
    before wrapping them; this check consumes an fd from that
    set and allows exactly that construction.  No other fd is
    in the set: wrapping a pre-existing AF_UNIX fd whose peer
    is outside, a dup of a connected or listening socket, and
    even a later dup() of an internal pair end (which carries
    no proof its peer is internal) all stay denied here, and a
    socketpair reference captured before installation reaches
    this check unregistered and is denied (fail closed)."""
    _egress_check_stale(_egress_state(), via)
    pending = getattr(_egress_local, "pending_pair_fds", None)
    if pending is not None and fileno in pending:
        pending.discard(fileno)
        return
    try:
        peek = _socket.socket(fileno=os.dup(fileno))
    except Exception:
        _egress_deny(f"socket fileno {fileno!r} wrapping", via)
    try:
        if peek.getsockopt(socket.SOL_SOCKET,
                           socket.SO_ACCEPTCONN):
            _egress_deny("socket fileno wrapping of a listening "
                         "socket (inbound listener)", via)
        try:
            peer = peek.getpeername()
        except OSError:
            return  # unconnected: connect/sendto still checked
        if peek.family == socket.AF_UNIX or \
                not isinstance(peer, tuple):
            _egress_deny(f"socket fileno wrapping of a connected "
                         f"non-IP socket {peer!r}", via)
        _check_destination(peer, peek.family, via)
    finally:
        peek.close()


def _dns_bound_port(host, port, state, via: str = "") -> int:
    """Validate a getaddrinfo (host, port) against the guard.

    Stage 4 attack 1: DNS is bound to the origin port.  Host-only
    matching let an adapter allowed example:443 resolve
    example:22, record the answer in "resolved", and connect to
    the other port.  Returns the bound integer port."""
    _egress_check_stale(state, via)
    if host is None:
        _egress_deny("DNS lookup with no host", via)
    h = _norm_host(host)
    if isinstance(port, bool) or port is None:
        _egress_deny(
            f"DNS lookup for {h} with no port (cannot "
            "bind to an origin port)", via)
    if isinstance(port, int):
        bound_port = port
    elif isinstance(port, str) and port.isdigit():
        bound_port = int(port)
    elif isinstance(port, str):
        try:
            bound_port = socket.getservbyname(port)
        except OSError:
            _egress_deny(f"DNS lookup for {h} service {port!r}", via)
    else:
        _egress_deny(f"DNS lookup for {h}:{port!r}", via)
    if (h, bound_port) not in state["allowed"] and \
            (h, bound_port) not in state["resolved"]:
        _egress_deny(f"DNS lookup for {h}:{bound_port}", via)
    return bound_port


# Audit events the hook mediates (measured on CPython 3.12):
# socket.connect also fires for connect_ex and for the C base
# class _socket.socket; socket.bind fires for both spellings
# too (R-03), which is what cuts _socket-level listener creation
# -- no adapter path binds, so bind is denied whole under guard;
# socket.gethostbyname also for gethostbyname_ex.  There is no
# event for send/sendall on an already-connected socket, nor for
# listen/accept, and fromfd/socketpair/fileno wrapping surface
# only as socket.__new__ with no fileno argument -- see the
# residual limit above.  Process
# creation: subprocess.Popen, os.system and os.posix_spawn fire
# their own events; the os.spawn* family fires os.fork;
# os.exec* fires os.exec; os.forkpty fires os.forkpty (added
# after the reviewer break -- it was missing, so a prebound
# os.forkpty reference forked under guard).  fork_exec fires
# NO event: residual (f) in the module comment.
_EGRESS_AUDIT_EVENTS = frozenset({
    "socket.connect", "socket.sendto", "socket.sendmsg",
    "socket.bind",
    "socket.getaddrinfo", "socket.gethostbyname",
    "socket.gethostbyaddr", "socket.getnameinfo",
    "subprocess.Popen", "os.system", "os.posix_spawn",
    "os.fork", "os.forkpty", "os.exec",
})


def _egress_audit_hook(event, args):
    """C-level egress gate (N-01); inert when no guard is active.

    Audit __25 H-01: a thread created through a start function
    captured before the guard was installed carries no thread-
    local state, so a purely thread-local gate never saw its
    connect.  While ANY guard window is active in this process,
    a thread with no state of its own is denied whole (fail
    closed; it cannot prove an allowlist), and so is a thread
    carrying stale state from an ended window (reviewer break:
    thread/pool/finalize captured under an allowing window used
    during a later empty one).  Threads of a currently active
    window are checked against that window's allowlist.
    Deferred execution after every window closes, and a
    prebound fork_exec reference (no audit event), are declared
    residuals in the module comment, not closed here."""
    if event not in _EGRESS_AUDIT_EVENTS:
        return
    state = _egress_state()
    if state is None:
        with _egress_active_lock:
            active = len(_egress_active_tokens)
        if active:
            _egress_deny(
                f"{event} from a thread carrying no egress-guard "
                "state while a guard is active (prebound thread "
                "creation, audit __25 H-01)",
                " (audit hook)")
        return
    via = " (audit hook)"
    # Reviewer break: state from an ended window is denied whole
    # while another window is active, before any allowlist check.
    _egress_check_stale(state, via)
    if event == "socket.bind":
        # R-03: no adapter path binds (outbound-only); a bind is
        # listener creation, denied whole whatever the allowlist.
        _egress_deny("socket.bind (inbound listener)", via)
    elif event in ("socket.connect", "socket.sendto",
                   "socket.sendmsg"):
        _check_socket_destination(
            args[0], args[1] if len(args) > 1 else None, via)
    elif event == "socket.getaddrinfo":
        _dns_bound_port(args[0], args[1], state, via)
    elif event in ("socket.gethostbyname", "socket.gethostbyaddr",
                   "socket.getnameinfo"):
        # No origin port can be bound to these lookups: cut whole.
        _egress_deny(f"{event} DNS lookup", via)
    else:  # process creation
        _egress_deny(f"{event} process creation from adapter", via)


def _install_egress_guard() -> None:
    global _egress_installed
    with _egress_install_lock:
        if _egress_installed:
            return
        _egress_installed = True
        orig_connect = socket.socket.connect
        orig_connect_ex = socket.socket.connect_ex
        orig_sendto = socket.socket.sendto
        orig_sendmsg = getattr(socket.socket, "sendmsg", None)
        orig_create = socket.create_connection
        orig_create_server = socket.create_server
        orig_bind = socket.socket.bind
        orig_listen = socket.socket.listen
        orig_accept = socket.socket.accept
        orig_getaddrinfo = socket.getaddrinfo
        orig_fromfd = socket.fromfd
        orig_socketpair = getattr(socket, "socketpair", None)
        orig_socket_init = socket.socket.__init__
        orig_finalize_init = weakref.finalize.__init__
        orig_weakref_ref = weakref.ref
        orig_atexit_register = atexit.register
        orig_atexit_unregister = atexit.unregister
        orig_signal_signal = signal.signal
        orig_setitimer = getattr(signal, "setitimer", None)
        orig_register_at_fork = getattr(
            os, "register_at_fork", None)
        orig_addaudithook = sys.addaudithook
        orig_thread_start = threading.Thread.start
        orig_popen = subprocess.Popen.__init__

        def connect(self, address):
            _check_destination(address, self.family)
            return orig_connect(self, address)

        def connect_ex(self, address):
            _check_destination(address, self.family)
            return orig_connect_ex(self, address)

        def sendto(self, data, *args):
            if args and isinstance(args[-1], tuple):
                _check_destination(args[-1], self.family)
            return orig_sendto(self, data, *args)

        def sendmsg(self, *args, **kw):
            # N-01: sendmsg(buffers[, ancdata[, flags[, address]]])
            # was unpatched; address=None means the connected peer.
            address = kw.get(
                "address", args[3] if len(args) > 3 else None)
            _check_socket_destination(
                self, address, " (sendmsg patch)")
            return orig_sendmsg(self, *args, **kw)

        def create_connection(address, *a, **kw):
            _check_destination(address)
            return orig_create(address, *a, **kw)

        # Audit ed.9 R-03: bind/listen/accept under the guard let
        # an adapter open an inbound listener and sendall to
        # whoever connected, under a deny-all allowlist.  No
        # official adapter path binds or accepts (outbound HTTP
        # only), so all three are denied whole under guard; the
        # socket.bind audit event above also cuts the _socket
        # spelling of bind, and socketserver/http.server listener
        # creation reaches these same methods.
        def bind(self, address):
            if _egress_state() is not None:
                _egress_deny("socket.bind (inbound listener)",
                             " (bind patch)")
            return orig_bind(self, address)

        def listen(self, *a, **kw):
            if _egress_state() is not None:
                _egress_deny("socket.listen (inbound listener)",
                             " (listen patch)")
            return orig_listen(self, *a, **kw)

        def accept(self):
            if _egress_state() is not None:
                _egress_deny("socket.accept (inbound listener)",
                             " (accept patch)")
            return orig_accept(self)

        def create_server(*a, **kw):
            if _egress_state() is not None:
                _egress_deny("socket.create_server (inbound "
                             "listener)", " (create_server patch)")
            return orig_create_server(*a, **kw)

        # Audit ed.9 R-04 + review breaks: deferred callbacks
        # registered inside the guard execute after it.  Where
        # registration has no legitimate in-guard stdlib use and
        # process-global side effects (signal handler/timer,
        # audit hook), deny it whole; collateral: first import
        # inside the guard of a module that registers one of
        # those at import time fails.  finalize/ref/at-fork/
        # atexit callbacks are registered internally by stdlib
        # facilities an adapter may legitimately use or import
        # inside the guard (TemporaryDirectory,
        # ThreadPoolExecutor, weak containers,
        # concurrent.futures.thread), so those are wrapped to
        # inherit the captured guard instead of denied.
        # gc.callbacks cannot be patched (plain list);
        # egress_guard snapshots/restores it.
        def finalize_init(self, *a, **kw):
            state = _egress_state()
            if state is not None:
                if len(a) >= 2:
                    a = (a[0], _wrap_deferred(a[1], state)) + a[2:]
                elif "func" in kw:
                    kw = dict(kw, func=_wrap_deferred(
                        kw["func"], state))
            return orig_finalize_init(self, *a, **kw)

        # weakref.ref replacement MUST stay a type (review
        # break): the function form broke WeakValueDictionary
        # (KeyedRef.__new__ calls ref.__new__), isinstance(x,
        # weakref.ref) and subclassing, process-wide and outside
        # the guard.  A subclass of the C type keeps all three;
        # its metaclass delegates isinstance/issubclass to the C
        # type so instances of pre-existing subclasses (WeakMethod,
        # KeyedRef) still test as refs, and internal callers of
        # ref.__new__(cls, obj, callback) with such a cls work.
        class _RefMeta(type):
            def __instancecheck__(cls, inst):
                return isinstance(inst, orig_weakref_ref)

            def __subclasscheck__(cls, sub):
                return isinstance(sub, type) and \
                    issubclass(sub, orig_weakref_ref)

        class ref(orig_weakref_ref, metaclass=_RefMeta):
            __slots__ = ()

            def __new__(cls, obj, callback=None):
                state = _egress_state()
                if callback is not None and state is not None:
                    callback = _wrap_deferred(callback, state)
                if callback is None:
                    return orig_weakref_ref.__new__(cls, obj)
                return orig_weakref_ref.__new__(
                    cls, obj, callback)

        # atexit is wrapped, not denied: weakref.finalize itself
        # registers its exit function through atexit on first use,
        # so denying broke TemporaryDirectory/finalize first used
        # inside the guard (measured).  Registration returns the
        # original callable (decorator form); unregister is
        # patched to resolve it back to the wrapped registration.
        atexit_wrapped = []

        def atexit_register(fn, *a, **kw):
            state = _egress_state()
            if state is None:
                return orig_atexit_register(fn, *a, **kw)
            wrapped = _wrap_deferred(fn, state)
            atexit_wrapped.append((fn, wrapped))
            orig_atexit_register(wrapped, *a, **kw)
            return fn

        def atexit_unregister(fn):
            matched = [w for orig, w in atexit_wrapped
                       if orig is fn]
            if not matched:
                return orig_atexit_unregister(fn)
            atexit_wrapped[:] = [(o, w) for o, w in atexit_wrapped
                                 if o is not fn]
            for wrapped in matched:
                orig_atexit_unregister(wrapped)

        def signal_signal(signum, handler):
            if _egress_state() is not None:
                _egress_deny("signal.signal handler registration "
                             "(deferred callback)",
                             " (signal.signal patch)")
            return orig_signal_signal(signum, handler)

        def signal_setitimer(which, seconds, interval=0.0):
            if _egress_state() is not None:
                _egress_deny("signal.setitimer (deferred "
                             "callback)",
                             " (signal.setitimer patch)")
            return orig_setitimer(which, seconds, interval)

        def register_at_fork(*a, **kw):
            # Wrapped, not denied: stdlib modules register
            # at-fork callbacks at import time
            # (concurrent.futures.thread, logging), so denying
            # broke first import inside the guard -- measured via
            # ThreadPoolExecutor.  The callbacks inherit the
            # captured guard in whichever process they fire.
            state = _egress_state()
            if state is not None:
                kw = {k: (_wrap_deferred(v, state)
                          if v is not None else v)
                      for k, v in kw.items()}
            return orig_register_at_fork(*a, **kw)

        def addaudithook(hook):
            if _egress_state() is not None:
                _egress_deny("sys.addaudithook (deferred "
                             "callback)", " (addaudithook patch)")
            return orig_addaudithook(hook)

        def socket_init(self, family=-1, type=-1, proto=-1,
                        fileno=None):
            # Review break: socket.socket(fileno=os.dup(...))
            # under the guard; peer-checked in
            # _check_fileno_socket (ssl wrap of an allowed peer
            # stays working).  Also covers socket.dup() and
            # socketpair() construction spellings, which build
            # through this __init__.
            if fileno is not None and fileno != -1 and \
                    _egress_state() is not None:
                _check_fileno_socket(
                    fileno, " (socket fileno patch)")
            return orig_socket_init(
                self, family, type, proto, fileno)

        def getaddrinfo(host, port, *a, **kw):
            state = _egress_state()
            bound_port = None
            if state is not None:
                bound_port = _dns_bound_port(host, port, state)
            result = orig_getaddrinfo(host, port, *a, **kw)
            if state is not None:
                for entry in result:
                    sockaddr = entry[4]
                    if isinstance(sockaddr, tuple) and \
                            len(sockaddr) >= 2 and \
                            sockaddr[1] == bound_port:
                        state["resolved"].add(
                            (str(sockaddr[0]).lower(), sockaddr[1]))
            return result

        def fromfd(*a, **kw):
            # N-01: fromfd wraps an existing fd -- possibly an
            # already-connected socket whose send/sendall no
            # audit event mediates.  No adapter needs it: cut.
            if _egress_state() is not None:
                _egress_deny("socket.fromfd", " (fromfd patch)")
            return orig_fromfd(*a, **kw)

        def socketpair(family=None, type=socket.SOCK_STREAM,
                       proto=0):
            # Audit __26 N25-01: an AF_UNIX pair created inside
            # the guard is local IPC (asyncio's self-pipe), not
            # egress -- both ends are born here and each peer is
            # the other end.  Create the raw pair at C level,
            # register exactly those two fds thread-locally, and
            # let _check_fileno_socket consume each registration
            # once while wrapping.  No user code runs between
            # registration and wrapping on this thread, and the
            # set is thread-local, so no other fd -- a dup of an
            # external connected/listening/AF_UNIX socket, or of
            # a pair end afterwards -- can ride the allowance.
            # The resulting sockets' connect/sendto/sendmsg stay
            # destination-checked (AF_UNIX destinations denied),
            # so the pair cannot be retargeted outside.  A
            # non-AF_UNIX request falls through to the original,
            # whose construction the fileno peer check judges.
            state = _egress_state()
            if state is None:
                return orig_socketpair(family, type, proto)
            _egress_check_stale(state, " (socketpair patch)")
            if family is None:
                family = getattr(socket, "AF_UNIX",
                                 socket.AF_INET)
            if family != getattr(socket, "AF_UNIX", None):
                return orig_socketpair(family, type, proto)
            raw_a, raw_b = _socket.socketpair(family, type, proto)
            pending = getattr(
                _egress_local, "pending_pair_fds", None)
            if pending is None:
                pending = _egress_local.pending_pair_fds = set()
            fds = (raw_a.fileno(), raw_b.fileno())
            pending.update(fds)
            made = []
            try:
                for raw in (raw_a, raw_b):
                    made.append(socket.socket(
                        family, type, proto, raw.detach()))
            except BaseException:
                for sock in made:
                    sock.close()
                for raw in (raw_a, raw_b):
                    raw.close()
                raise
            finally:
                pending.difference_update(fds)
            return made[0], made[1]

        def thread_start(self):
            state = _egress_state()
            if state is not None and not getattr(
                    self, "_uaoxxx_egress_wrapped", False):
                self._uaoxxx_egress_wrapped = True
                orig_run = self.run

                def run():
                    _egress_local.state = _copy_egress_state(state)
                    try:
                        orig_run()
                    finally:
                        _egress_local.state = None

                self.run = run
            return orig_thread_start(self)

        def popen_init(self, *a, **kw):
            if _egress_state() is not None:
                _egress_deny("subprocess spawn from adapter")
            return orig_popen(self, *a, **kw)

        # Audit ed.7 R-02: Thread.start is not the only way to
        # start a thread.  _thread.start_new_thread and
        # threading._start_joinable_thread created threads with
        # NO guard state, which then connected freely -- the
        # documented "inherited by threads the adapter starts"
        # was false for those paths.  Wrap the target so the new
        # thread carries a copy of the guard state, exactly as
        # thread_start does.
        def _wrap_target(fn, state):
            def run(*a, **kw):
                _egress_local.state = _copy_egress_state(state)
                try:
                    return fn(*a, **kw)
                finally:
                    _egress_local.state = None
            return run

        orig_start_new_thread = _thread.start_new_thread

        def start_new_thread(fn, args=(), kwargs=None):
            state = _egress_state()
            if state is not None:
                fn = _wrap_target(fn, state)
            if kwargs is None:
                return orig_start_new_thread(fn, args)
            return orig_start_new_thread(fn, args, kwargs)

        orig_joinable = getattr(
            threading, "_start_joinable_thread", None)

        def start_joinable_thread(fn, *a, **kw):
            state = _egress_state()
            if state is not None:
                fn = _wrap_target(fn, state)
            return orig_joinable(fn, *a, **kw)

        _thread.start_new_thread = start_new_thread
        # Ed.7 review break: _thread.start_new is an alias spelling
        # of the same C function and threading._start_new_thread is
        # the reference the threading module captured at import;
        # patching only start_new_thread/_start_joinable_thread left
        # both equivalent spellings unguarded (bytes reached a real
        # listener under a deny-all guard).
        if hasattr(_thread, "start_new"):
            _thread.start_new = start_new_thread
        if orig_joinable is not None:
            threading._start_joinable_thread = start_joinable_thread
        if hasattr(threading, "_start_new_thread"):
            threading._start_new_thread = start_new_thread
        # Audit __25 H-01: CPython >= 3.13 also exposes the C
        # spelling _thread.start_joinable_thread, which was not
        # patched at all.  Wrap it the same way.  A reference
        # captured BEFORE installation still bypasses this patch;
        # that synchronous path is cut by the audit hook's
        # process-wide active-guard denial, and deferred
        # execution after the window is the declared residual.
        orig_thread_joinable = getattr(
            _thread, "start_joinable_thread", None)
        if orig_thread_joinable is not None:
            def thread_joinable(fn, *a, **kw):
                state = _egress_state()
                if state is not None:
                    fn = _wrap_target(fn, state)
                return orig_thread_joinable(fn, *a, **kw)

            _thread.start_joinable_thread = thread_joinable
        # Declared residuals at capability level: stateless work
        # deferred until after every guard window runs unguarded
        # (captured state stays restricted to its allowlist);
        # synchronous audit-mediated work on a stateless or
        # stale-state thread during a window is audit-denied;
        # and a fork_exec reference captured before installation
        # spawns synchronously during a window, unmediated (see
        # residual (f) above).  Closure is process separation +
        # OS egress, not another named patch.
        # Audit ed.7 R-03: _posixsubprocess.fork_exec (the C
        # helper under subprocess) spawned a child that connected
        # freely; no audit event mediates it.  Both module names
        # are cut under guard; a pre-installation reference is
        # the declared residual (f), not cut.
        try:
            import _posixsubprocess as _pps
        except ImportError:
            _pps = None
        if _pps is not None and hasattr(_pps, "fork_exec"):
            orig_fork_exec = _pps.fork_exec

            def fork_exec(*a, **kw):
                if _egress_state() is not None:
                    _egress_deny(
                        "_posixsubprocess.fork_exec process spawn "
                        "from adapter", " (fork_exec patch)")
                return orig_fork_exec(*a, **kw)

            _pps.fork_exec = fork_exec
            # Reviewer break: subprocess captured the same C
            # function as subprocess._fork_exec at import time;
            # replacing only the _posixsubprocess module name left
            # that spelling callable under the guard.  Patch both
            # names to the same wrapper.  A reference captured
            # BEFORE installation still bypasses both names and
            # fork_exec fires no audit event: that synchronous
            # path is NOT closed in-process and is disclosed at
            # full size in the residual limit above.
            if hasattr(subprocess, "_fork_exec"):
                subprocess._fork_exec = fork_exec

        socket.socket.connect = connect
        socket.socket.connect_ex = connect_ex
        socket.socket.sendto = sendto
        if orig_sendmsg is not None:
            socket.socket.sendmsg = sendmsg
        socket.create_connection = create_connection
        socket.create_server = create_server
        socket.socket.bind = bind
        socket.socket.listen = listen
        socket.socket.accept = accept
        socket.getaddrinfo = getaddrinfo
        socket.fromfd = fromfd
        if orig_socketpair is not None:
            socket.socketpair = socketpair
        socket.socket.__init__ = socket_init
        weakref.finalize.__init__ = finalize_init
        # Both names point at the guarded subclass, preserving
        # weakref.ref is weakref.ReferenceType; the C spelling
        # _weakref.ref remains the declared residual (d).
        weakref.ref = ref
        weakref.ReferenceType = ref
        atexit.register = atexit_register
        atexit.unregister = atexit_unregister
        signal.signal = signal_signal
        if orig_setitimer is not None:
            signal.setitimer = signal_setitimer
        if orig_register_at_fork is not None:
            os.register_at_fork = register_at_fork
        # N-01 defence in depth: the port-unbindable DNS lookups
        # are also patched at module level (the audit hook cuts
        # the _socket-level spellings of the same calls).
        for _dns_name in ("gethostbyname", "gethostbyname_ex",
                          "gethostbyaddr", "getnameinfo"):
            _dns_orig = getattr(socket, _dns_name, None)
            if _dns_orig is None:
                continue

            def _dns_cut(*a, _orig=_dns_orig, _name=_dns_name, **kw):
                if _egress_state() is not None:
                    _egress_deny(
                        f"socket.{_name} DNS lookup",
                        f" ({_name} patch)")
                return _orig(*a, **kw)

            setattr(socket, _dns_name, _dns_cut)
        threading.Thread.start = thread_start
        subprocess.Popen.__init__ = popen_init
        # N-01: the C-level layer, installed exactly once for the
        # process (audit hooks cannot be removed); inert only
        # when no guard window is active -- during a window it
        # also denies stateless and stale-state threads.  Installed
        # through the captured original, then sys.addaudithook
        # itself is patched so guarded code cannot register a
        # deferred hook of its own (R-04 review break).
        orig_addaudithook(_egress_audit_hook)
        sys.addaudithook = addaudithook
        # Stage 4 attack 2: every other stdlib process-creation /
        # image-replacement path is cut too -- posix_spawn(p) and
        # spawn* bypassed Popen entirely, and fork/exec would shed
        # the thread-local guard state in the child.
        for _name in ("system", "popen", "posix_spawn",
                      "posix_spawnp", "spawnl", "spawnle", "spawnlp",
                      "spawnlpe", "spawnv", "spawnve", "spawnvp",
                      "spawnvpe", "execl", "execle", "execlp",
                      "execlpe", "execv", "execve", "execvp",
                      "execvpe", "fork", "forkpty"):
            _orig = getattr(os, _name, None)
            if _orig is None:
                continue

            def _cut(*a, _orig=_orig, _name=_name, **kw):
                if _egress_state() is not None:
                    _egress_deny(
                        f"os.{_name} process spawn from adapter")
                return _orig(*a, **kw)

            setattr(os, _name, _cut)


@contextlib.contextmanager
def egress_guard(allowed_origins=()):
    """Deny-by-default outbound guard for one adapter execution.

    ``allowed_origins`` are (scheme, host, port) triples captured
    from operator configuration; empty means no egress at all."""
    _install_egress_guard()
    allowed = {(str(o[1]).lower(), int(o[2]))
               for o in (allowed_origins or ()) if o}
    outer = _egress_state()
    if outer is not None and _egress_is_stale(outer):
        # Code carrying an ended window's state (stale thread/
        # pool/deferred callback) must not resurrect its captured
        # allowlist by opening a fresh window during another
        # adapter's window: denied whole, fail closed.
        _egress_check_stale(outer, " (egress_guard entry)")
    if outer is not None:  # nesting only narrows
        allowed &= outer["allowed"]
    # R-04: gc.callbacks is a plain process-global list; a
    # callback appended inside the guard would fire after it,
    # unguarded.  Snapshot on entry, restore exactly on exit
    # (nested guards restore to their own entry state, so the
    # outermost exit removes everything appended under it).
    gc_list = gc.callbacks
    gc_snapshot = list(gc_list)
    token = object()
    _egress_local.state = {"allowed": allowed, "resolved": set(),
                           "token": token}
    with _egress_active_lock:
        _egress_active_tokens.add(token)
    try:
        yield
    finally:
        with _egress_active_lock:
            _egress_active_tokens.discard(token)
        if gc.callbacks is not gc_list:
            gc.callbacks = gc_list
        gc_list[:] = gc_snapshot
        _egress_local.state = outer


class Adapter:
    name = "base"
    def egress_allowlist(self) -> frozenset:
        """Operator-configured origins this adapter may reach.
        Default: none (deny-by-default).  Read ONCE, at
        registration (AdapterRegistry); the gateway never queries
        it at execute time (stage 4 attack 3)."""
        return frozenset()
    def execute(self, effect: Effect) -> dict:
        raise NotImplementedError


def _capture_allowlist(adapter) -> frozenset:
    """Snapshot + validate an adapter's allowlist at registration.

    Malformed answers fail registration loudly (operator error);
    they never widen egress silently."""
    raw = adapter.egress_allowlist()
    out = set()
    for origin in raw or ():
        try:
            scheme, host, port = origin
            port = int(port)
        except Exception as e:
            raise ValueError(
                f"adapter {adapter!r} egress_allowlist entry "
                f"{origin!r} is not a (scheme, host, port) triple"
            ) from e
        if scheme not in ("http", "https") or not host or \
                not 0 < port < 65536:
            raise ValueError(
                f"adapter {adapter!r} egress origin {origin!r} "
                "is not a valid http(s) origin")
        out.add((scheme, str(host).lower(), port))
    return frozenset(out)


class AdapterRegistry(dict):
    """Adapter dict that captures each allowlist at registration.

    ``registry[name] = adapter`` (and update/setdefault/construction)
    is the registration moment: the allowlist snapshot taken then --
    bound to that exact adapter object -- is what the gateway
    enforces.  Later mutation of the adapter, its config, or its
    ``egress_allowlist`` answer changes nothing until the operator
    re-registers it.  An adapter smuggled in by bypassing
    ``__setitem__`` (``dict.__setitem__``) has no snapshot for its
    identity and gets no egress at all (fail closed)."""

    def __init__(self, mapping=None, **kw):
        self._snapshots: dict[str, tuple[int, frozenset]] = {}
        super().__init__()
        if mapping:
            self.update(mapping)
        if kw:
            self.update(kw)

    def __setitem__(self, name, adapter):
        snapshot = _capture_allowlist(adapter)
        super().__setitem__(name, adapter)
        self._snapshots[name] = (id(adapter), snapshot)

    def __delitem__(self, name):
        super().__delitem__(name)
        self._snapshots.pop(name, None)

    def update(self, mapping=None, **kw):
        items = []
        if mapping is not None:
            items.extend(mapping.items() if hasattr(mapping, "items")
                         else mapping)
        items.extend(kw.items())
        for name, adapter in items:
            self[name] = adapter

    def setdefault(self, name, adapter=None):
        if name not in self:
            self[name] = adapter
        return self[name]

    def pop(self, name, *default):
        self._snapshots.pop(name, None)
        return super().pop(name, *default)

    def popitem(self):
        name, adapter = super().popitem()
        self._snapshots.pop(name, None)
        return name, adapter

    def clear(self):
        super().clear()
        self._snapshots.clear()

    def register(self, name, adapter):
        self[name] = adapter
        return adapter

    def captured_egress(self, name) -> frozenset:
        """Registration-time allowlist for the adapter now under
        ``name``; empty if unknown or identity-mismatched."""
        adapter = self.get(name)
        snap = self._snapshots.get(name)
        if adapter is None or snap is None or snap[0] != id(adapter):
            return frozenset()
        return snap[1]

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

# R7-11/R7-12: inside an isolated adapter child process the
# child has no network path; _post_json_once delegates to the
# kernel-process proxy installed here by adapter_process, which
# performs the POST only to a registration-captured origin.
# In the kernel process (and for direct library callers) this is
# None and the POST happens directly under egress_guard.
_adapter_proxy = None


def _set_adapter_proxy(proxy) -> None:
    global _adapter_proxy
    _adapter_proxy = proxy


def _post_json_once(url: str, payload: dict, timeout: float,
                    headers: dict | None = None,
                    allowed_origins=None) -> dict:
    """POST JSON exactly once; classify the outcome per H-01 (module docstring).

    In an isolated adapter child this routes through the kernel
    proxy (R7-11/R7-12); the origin check below still applies
    first, and the parent re-checks against the captured
    allowlist before any byte leaves the kernel process."""
    if _origin_of(url) not in (allowed_origins or frozenset()):
        _egress_deny(f"adapter URL origin {_origin_of(url)}")
    if _adapter_proxy is not None:
        return _adapter_proxy(url, payload, timeout, headers)
    return _post_json_once_direct(url, payload, timeout,
                                  headers=headers,
                                  allowed_origins=allowed_origins)


def _post_json_once_direct(url: str, payload: dict, timeout: float,
                           headers: dict | None = None,
                           allowed_origins=None) -> dict:
    """The direct POST.  Kernel process / direct callers only;
    adapter children reach it solely via the kernel proxy."""
    if not (url.startswith("http://") or url.startswith("https://")):
        raise AdapterRejectedError(0, f"refusing non-http(s) adapter URL {url!r}")
    # Egress deny-by-default (S-01): the exact origin must be on
    # the operator-configured allowlist the adapter captured at
    # construction; a retargeted URL is cut here as unknown.
    if _origin_of(url) not in (allowed_origins or frozenset()):
        _egress_deny(f"adapter URL origin {_origin_of(url)}")
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json", **(headers or {})})
    # L-09 R7: no env proxy -- http(s)_proxy must not reroute dispatch.
    opener = urllib.request.build_opener(
        _NoRedirect, urllib.request.ProxyHandler({}))
    try:
        # Self-guard even for direct callers: DNS answers are
        # recorded and the connect destination must be one of
        # them for the allowed origin (rebinding cut, S-01).
        with egress_guard(allowed_origins), \
                opener.open(req, timeout=timeout) as r:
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
        # Captured once from operator configuration; mutating
        # base_url later does not widen the allowlist (S-01).
        self._configured_origin = _origin_of(self.base_url)
    def egress_allowlist(self) -> frozenset:
        return frozenset({self._configured_origin}) \
            if self._configured_origin else frozenset()
    def _endpoint(self) -> str:
        return self.base_url + "/execute"
    def execute(self, effect: Effect) -> dict:
        with egress_guard(self.egress_allowlist()):
            return self._execute_guarded(effect)
    def _execute_guarded(self, effect: Effect) -> dict:
        return _post_json_once(
            self._endpoint(),
            {"operation": effect.operation, "resource": effect.resource,
             "parameters": effect.parameters,
             "idempotency_key": effect.idempotency_key},
            timeout=self.timeout,
            headers={"Idempotency-Key": effect.idempotency_key},
            allowed_origins=self.egress_allowlist())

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
                 api_key: str | None = None, max_tokens_cap: int = 8192, timeout: float = 30.0):
        super().__init__()
        self.base_url = base_url.rstrip("/") if base_url else None
        self._configured_origin = _origin_of(self.base_url) \
            if self.base_url else None
        self.model = model
        # M-07: operator cap on requester-chosen max_tokens.
        if isinstance(max_tokens_cap, bool) or \
                not isinstance(max_tokens_cap, int) or max_tokens_cap <= 0:
            raise ValueError("max_tokens_cap must be a positive int")
        self.max_tokens_cap = max_tokens_cap
        self.api_key = api_key if api_key is not None else os.environ.get("OPENAI_API_KEY")
        self.timeout = timeout
    def egress_allowlist(self) -> frozenset:
        return frozenset({self._configured_origin}) \
            if self._configured_origin else frozenset()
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
        # M-07: the model is the operator's, never the
        # requester's; max_tokens is bounded by the operator cap.
        # Refused BEFORE dispatch (AdapterRejectedError), in mock
        # mode too, so the bound cannot be probed around.
        req_model = effect.parameters.get("model")
        if req_model is not None and req_model != self.model:
            raise AdapterRejectedError(
                0, f"requester-chosen model {req_model!r} refused; "
                   f"operator model is {self.model!r} (M-07)")
        req_tokens = effect.parameters.get("max_tokens")
        if req_tokens is not None and (
                isinstance(req_tokens, bool)
                or not isinstance(req_tokens, int)
                or req_tokens <= 0
                or req_tokens > self.max_tokens_cap):
            raise AdapterRejectedError(
                0, f"max_tokens {req_tokens!r} refused; operator "
                   f"cap is {self.max_tokens_cap} (M-07)")
        if not self.base_url:
            super().execute(effect)
            return {"id": effect.effect_id, "model": self.model,
                    "choices": [{"message": {"role": "assistant",
                                  "content": f"mock completion for {effect.operation}"}}],
                    "mock": True}
        payload: dict = {"model": self.model,
                         "messages": self._messages(effect)}
        for k in ("temperature", "top_p"):
            v = effect.parameters.get(k)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                payload[k] = v
        if req_tokens is not None:
            payload["max_tokens"] = req_tokens
        headers = {"Idempotency-Key": effect.idempotency_key}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        with egress_guard(self.egress_allowlist()):
            data = _post_json_once(
                self._endpoint(), payload, timeout=self.timeout,
                headers=headers,
                allowed_origins=self.egress_allowlist())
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
    # AdapterRegistry: allowlists captured at registration (stage 4).
    adapters: AdapterRegistry = AdapterRegistry({
        "mock": MockAdapter(), "mcp": McpAdapter(),
        "openai_compatible": OpenAIChatCompletionsAdapter(
            base_url=openai_base_url, model=openai_model, api_key=openai_api_key),
        "human": HumanAdapter(), "company": CompanyAdapter(),
    })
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
    if not isinstance(adapters, AdapterRegistry):
        # Convert (capturing allowlists now) so the gateway always
        # enforces a registration snapshot, never a live query.
        adapters = AdapterRegistry(adapters or {})
        kernel.adapters = adapters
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
