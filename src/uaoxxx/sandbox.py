"""OS sandbox barriers for adapter / quarantined-capability code.

Z-06 (uid/filesystem separation): ``apply_filesystem_barrier`` is
called inside the adapter child before any adapter code runs.  It
layers, as available:

* uid drop: a root kernel process drops the child to ``nobody``
  before anything else, so filesystem checks run as nobody;
* user+mount+network namespaces with the kernel's protected
  paths (state DB, anchor, anchor key) masked by a read-only
  bind of /dev/null -- reading them yields nothing, writing
  fails;
* Landlock: read-only access to system/package directories
  only, no write access anywhere, and no execute access
  anywhere, so ``execve``/``os.system`` fail inside the barrier.

At least one of the mount-mask / Landlock layers must apply, or
the barrier raises and dispatch refuses (fail closed).  Which
layers applied is returned and reported, never assumed.

Z-03 (gVisor L3): ``run_quarantined_probe`` runs a probe program
inside a gVisor (``runsc``) sandbox with no network, a read-only
root filesystem and no host mounts beyond read-only system
directories.  When ``runsc`` is absent it raises
``SandboxUnavailable`` -- callers must declare that absence, not
claim the probe ran.  Installing gVisor is an operator/CI step.
"""
from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import uuid


class SandboxUnavailable(RuntimeError):
    """The requested OS sandbox cannot be applied here."""


_CLONE_NEWNS = 0x00020000
_CLONE_NEWUSER = 0x10000000
_CLONE_NEWNET = 0x40000000
_MS_BIND = 4096
_MS_REMOUNT = 32
_MS_RDONLY = 1
_MS_PRIVATE = 1 << 18
_MS_REC = 1 << 14


def _libc():
    return ctypes.CDLL(None, use_errno=True)


def _drop_uid() -> bool:
    """Root -> nobody.  True when the child no longer runs as
    the kernel's uid (already unprivileged counts: the mount /
    Landlock layers below still separate it)."""
    if os.geteuid() != 0:
        return False
    try:
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)
    except OSError:
        return False
    return os.geteuid() == 65534


def _mask_protected_paths(protected_paths) -> bool:
    """User+mount+network namespaces; mask protected paths.

    Returns True when the namespaces were entered (network is
    then empty as well).  Masking each existing protected file
    is best-effort per path -- Landlock is the layer that makes
    reads/writes fail even where a mask could not be placed --
    but entering the namespaces is the measured result."""
    libc = _libc()
    if libc.unshare(_CLONE_NEWUSER | _CLONE_NEWNS
                    | _CLONE_NEWNET) != 0:
        if libc.unshare(_CLONE_NEWNS | _CLONE_NEWNET) != 0:
            return False
    # Mounts must not propagate back to the kernel's namespace.
    libc.mount(None, b"/", None, _MS_REC | _MS_PRIVATE, None)
    for path in protected_paths or ():
        if not path:
            continue
        target = os.path.abspath(str(path))
        if os.path.isdir(target):
            # Empty tmpfs over the directory, read-only.
            if libc.mount(b"tmpfs", target.encode(), b"tmpfs",
                          0, b"mode=000") == 0:
                libc.mount(None, target.encode(), None,
                           _MS_REMOUNT | _MS_BIND | _MS_RDONLY,
                           None)
        elif os.path.exists(target):
            if libc.mount(b"/dev/null", target.encode(), None,
                          _MS_BIND, None) == 0:
                libc.mount(None, target.encode(), None,
                           _MS_REMOUNT | _MS_BIND | _MS_RDONLY,
                           None)
    return True


# Landlock ABI (linux/landlock.h).  Access rights are handled
# for every ABI version the kernel reports; rules grant only
# read access to the directories below.  No rule grants write
# or execute access anywhere.
_LANDLOCK_CREATE_RULESET_VERSION = 1
_LANDLOCK_RULE_PATH_BENEATH = 1
_FS_EXECUTE = 1 << 0
_FS_WRITE_FILE = 1 << 1
_FS_READ_FILE = 1 << 2
_FS_READ_DIR = 1 << 3
_FS_REMOVE_DIR = 1 << 4
_FS_REMOVE_FILE = 1 << 5
_FS_MAKE_CHAR = 1 << 6
_FS_MAKE_DIR = 1 << 7
_FS_MAKE_REG = 1 << 8
_FS_MAKE_SOCK = 1 << 9
_FS_MAKE_FIFO = 1 << 10
_FS_MAKE_BLOCK = 1 << 11
_FS_MAKE_SYM = 1 << 12
_FS_REFER = 1 << 13          # ABI 2
_FS_TRUNCATE = 1 << 14       # ABI 3
_FS_IOCTL_DEV = 1 << 15      # ABI 5
_FS_ALL_BY_ABI = [
    _FS_EXECUTE | _FS_WRITE_FILE | _FS_READ_FILE | _FS_READ_DIR
    | _FS_REMOVE_DIR | _FS_REMOVE_FILE | _FS_MAKE_CHAR
    | _FS_MAKE_DIR | _FS_MAKE_REG | _FS_MAKE_SOCK | _FS_MAKE_FIFO
    | _FS_MAKE_BLOCK | _FS_MAKE_SYM,
    _FS_REFER,
    _FS_TRUNCATE,
    0,                       # ABI 4: network rights, not FS
    _FS_IOCTL_DEV,
]
_SYSCALLS_LANDLOCK = {
    "x86_64": (444, 445, 446),
    "aarch64": (444, 445, 446),
}


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64),
                ("handled_access_net", ctypes.c_uint64),
                ("scoped", ctypes.c_uint64)]


class _LandlockPathBeneathAttr(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64),
                ("parent_fd", ctypes.c_int)]


def _landlock_read_only() -> bool:
    """Restrict this process: read-only system/package dirs,
    no write, no execute.  True when enforced."""
    import platform
    numbers = _SYSCALLS_LANDLOCK.get(platform.machine())
    if numbers is None:
        return False
    create, add_rule, restrict = numbers
    libc = _libc()
    abi = libc.syscall(create, None, 0,
                       _LANDLOCK_CREATE_RULESET_VERSION)
    if abi < 1:
        return False
    handled = 0
    for version_bits in _FS_ALL_BY_ABI[:min(abi, len(_FS_ALL_BY_ABI))]:
        handled |= version_bits
    attr = _LandlockRulesetAttr(handled, 0, 0)
    # Struct size grew with ABI; pass only the fields this
    # kernel knows (8 bytes per ABI step: fs, +net at 4,
    # +scoped at 6).
    size = 8 if abi < 4 else (16 if abi < 6 else 24)
    ruleset_fd = libc.syscall(create, ctypes.byref(attr), size, 0)
    if ruleset_fd < 0:
        return False
    try:
        read_dirs = ["/usr", "/lib", "/lib64", "/bin", "/sbin",
                     "/etc"]
        for key in ("stdlib", "platlib", "purelib"):
            path = sysconfig.get_path(key)
            if path:
                read_dirs.append(path)
        read_dirs.append(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))))
        seen = set()
        for path in read_dirs:
            real = os.path.realpath(path)
            if real in seen or not os.path.isdir(real):
                continue
            seen.add(real)
            fd = os.open(real, os.O_RDONLY | os.O_DIRECTORY)
            try:
                rule = _LandlockPathBeneathAttr(
                    _FS_READ_FILE | _FS_READ_DIR, fd)
                if libc.syscall(add_rule, ruleset_fd,
                                _LANDLOCK_RULE_PATH_BENEATH,
                                ctypes.byref(rule), 0) != 0:
                    return False
            finally:
                os.close(fd)
        for path in ("/dev/null", "/dev/zero", "/dev/urandom"):
            if not os.path.exists(path):
                continue
            fd = os.open(path, os.O_RDONLY)
            try:
                rule = _LandlockPathBeneathAttr(_FS_READ_FILE, fd)
                if libc.syscall(add_rule, ruleset_fd,
                                _LANDLOCK_RULE_PATH_BENEATH,
                                ctypes.byref(rule), 0) != 0:
                    return False
            finally:
                os.close(fd)
        # No new privileges, then restrict.  From here write
        # and execve fail with EACCES everywhere.
        if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
            return False
        return libc.syscall(restrict, ruleset_fd, 0) == 0
    finally:
        os.close(ruleset_fd)


def apply_filesystem_barrier(protected_paths=()) -> str:
    """Apply the Z-06 barrier in this (child) process.

    Returns the layers in force, e.g. ``uid+mountns+landlock``.
    Raises SandboxUnavailable when neither the mount-mask nor
    Landlock layer could be applied -- the caller must refuse
    to execute adapter code in that case."""
    layers = []
    if _drop_uid():
        layers.append("uid")
    masked = _mask_protected_paths(protected_paths)
    if masked:
        layers.append("mountns+netns")
    if _landlock_read_only():
        layers.append("landlock")
    if not masked and "landlock" not in layers:
        raise SandboxUnavailable(
            "filesystem barrier unavailable: neither mount "
            "namespace masking nor Landlock could be applied; "
            "refusing to execute adapter code (Z-06)")
    return "+".join(layers)


# --- Z-03: gVisor ------------------------------------------------

def runsc_path() -> str | None:
    return shutil.which("runsc")


def run_quarantined_probe(probe_code: str,
                          timeout: float = 60.0) -> dict:
    """Run ``probe_code`` (Python) inside gVisor, no network,
    read-only rootfs, system directories mounted read-only.

    The probe must print one JSON object as its last stdout
    line; that object is returned with ``sandbox: gvisor``.
    Raises SandboxUnavailable when runsc is absent or the
    sandbox fails to start -- never a silent host run."""
    runsc = runsc_path()
    if runsc is None:
        raise SandboxUnavailable(
            "gVisor runsc not found on PATH; quarantined "
            "capability probe cannot run in the L3 barrier "
            "here (Z-03) -- install gVisor in CI/operations, "
            "absence declared, no host fallback")
    with tempfile.TemporaryDirectory(
            prefix="uaoxxx-gvisor-") as bundle:
        rootfs = os.path.join(bundle, "rootfs")
        os.makedirs(rootfs)
        mounts = [{"destination": "/proc", "type": "proc",
                   "source": "proc"}]
        for path in ("/usr", "/lib", "/lib64", "/bin", "/sbin"):
            if os.path.isdir(path):
                mounts.append({
                    "destination": path, "type": "bind",
                    "source": path,
                    "options": ["rbind", "ro", "nosuid",
                                "nodev"]})
        config = {
            "ociVersion": "1.0.0",
            "process": {
                "terminal": False,
                "user": {"uid": 65534, "gid": 65534},
                "args": [sys.executable, "-c", probe_code],
                "env": ["PATH=/usr/bin:/bin",
                        "PYTHONDONTWRITEBYTECODE=1"],
                "cwd": "/",
                "noNewPrivileges": True,
                "capabilities": {
                    "bounding": [], "effective": [],
                    "permitted": [], "inheritable": [],
                    "ambient": []},
            },
            "root": {"path": rootfs, "readonly": True},
            "mounts": mounts,
            "linux": {
                "namespaces": [
                    {"type": "pid"}, {"type": "network"},
                    {"type": "mount"}, {"type": "ipc"},
                    {"type": "uts"}],
            },
        }
        with open(os.path.join(bundle, "config.json"), "w") as f:
            json.dump(config, f)
        container_id = "uaoxxx-probe-" + uuid.uuid4().hex[:12]
        try:
            result = subprocess.run(
                [runsc, "--network=none",
                 "--root", os.path.join(bundle, "runsc-root"),
                 "run", "--bundle", bundle, container_id],
                capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise SandboxUnavailable(
                f"gVisor probe failed to run ({e}); "
                "quarantined capability not tested in the "
                "barrier (Z-03)") from e
        lines = [ln for ln in result.stdout.splitlines()
                 if ln.strip()]
        if result.returncode != 0 or not lines:
            raise SandboxUnavailable(
                "gVisor probe exited "
                f"rc={result.returncode}: "
                f"{result.stderr.strip()[-300:]} (Z-03)")
        try:
            report = json.loads(lines[-1])
        except ValueError as e:
            raise SandboxUnavailable(
                "gVisor probe printed no JSON report "
                f"(Z-03): {lines[-1][-200:]}") from e
        if not isinstance(report, dict):
            raise SandboxUnavailable(
                "gVisor probe report is not an object (Z-03)")
        report["sandbox"] = "gvisor"
        return report
