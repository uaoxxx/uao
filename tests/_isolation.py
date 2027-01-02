"""Test isolation from the real HOME (reaudit R5-1).

Every test module imports ``setUpModule``/``tearDownModule`` from
here.  Before a module's tests run, the config/state locations the
kernel derives from the environment are redirected into a fresh
per-module temporary directory:

- ``XDG_CONFIG_HOME`` -> <tmp>/config  (anchor key + high-water
  marks live under <tmp>/config/uaoxxx, never ~/.config/uaoxxx)
- ``XDG_STATE_HOME``  -> <tmp>/state   (default durable state path)
- ``UAOXXX_ANCHOR_KEY_FILE`` / ``UAOXXX_STATE_PATH`` /
  ``UAOXXX_DEPLOYMENT_ID`` / migration opt-ins / kernel-lock
  variables (``UAOXXX_KERNEL_LOCK``, ``UAOXXX_SKIP_KERNEL_LOCK``,
  ``UAOXXX_PINNED_KERNEL_KEY_HEX``) are removed, so a
  developer/CI environment cannot leak a real key, state file,
  deployment identity, or a lock bypass/pin into the suite.

Without this, one suite run wrote 37 ``anchor-hwm-*.json`` files
plus ``anchor.key`` into the real ``~/.config/uaoxxx`` and the
second run in the same HOME failed (reaudit R5-1; CI runs
release-check then coverage, i.e. the suite twice).  Tests that
need their own config location still override ``XDG_CONFIG_HOME``
locally with ``mock.patch.dict`` inside their own tmp dir, which
restores to this isolated value afterwards.
"""
import os
import shutil
import tempfile

_KEYS = ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "UAOXXX_DEV_MODE",
         "UAOXXX_TRAINING_KEY_PASSPHRASE",
         "UAOXXX_ANCHOR_KEY_FILE", "UAOXXX_STATE_PATH",
         "UAOXXX_DEPLOYMENT_ID", "UAOXXX_HWM_MIGRATE",
         "UAOXXX_ANCHOR_MIGRATE_UNSIGNED", "UAOXXX_KERNEL_LOCK",
         "UAOXXX_SKIP_KERNEL_LOCK", "UAOXXX_PINNED_KERNEL_KEY_HEX")

_saved = None
_tmp = None


def setUpModule():
    global _saved, _tmp
    _saved = {k: os.environ.get(k) for k in _KEYS}
    _tmp = tempfile.mkdtemp(prefix="uaoxxx-test-home-")
    os.environ["XDG_CONFIG_HOME"] = os.path.join(_tmp, "config")
    os.environ["XDG_STATE_HOME"] = os.path.join(_tmp, "state")
    # R7-16: the suite is development mode -- throwaway fixture
    # keys are unencrypted.  Production absence of the secret is
    # fatal; the R7-16 regression test clears this explicitly.
    os.environ["UAOXXX_DEV_MODE"] = "1"
    os.environ.pop("UAOXXX_TRAINING_KEY_PASSPHRASE", None)
    for key in _KEYS[4:]:
        os.environ.pop(key, None)


def tearDownModule():
    global _saved, _tmp
    if _saved is not None:
        for key, value in _saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        _saved = None
    if _tmp is not None:
        shutil.rmtree(_tmp, ignore_errors=True)
        _tmp = None
