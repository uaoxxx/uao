"""Adversarial tests for the signed kernel.lock (kernel.lock.sig).

Every key here is a temporary key created inside the test and passed
as an explicit ``pinned_hex`` (or via the env var); the owner's key
is never used, requested, or needed, and the ``sign-lock`` command
itself is never executed — only its pure helpers are exercised with
a temporary encrypted PEM in a tmp dir.  No ``kernel.lock.sig`` is
created in the repository: all locks/signatures live in tmp dirs.

The seven required attacks: (1) a correct signature passes;
(2) deleting the signature refuses official boot; (3) modifying a
byte of the lock after signing refuses; (4) modifying a kernel file
and regenerating the lock without signing refuses; (5) a signature
by another key, with that key declared in the sig file, refuses;
(6) a public-key file planted beside the lock is ignored;
(7) a different key in the environment refuses.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from uaoxxx.client import ActorKey
from uaoxxx.errors import MutationError
from uaoxxx.kernel import official_kernel
from uaoxxx.kernel_lock import (
    ENV_KERNEL_LOCK_KEY, KERNEL_FILES,
    PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX, canonical_lock_bytes,
    resolve_pinned_kernel_lock_key, verify_lock,
    verify_lock_signature, write_lock)


def sign_lock(lock_path, lock, key):
    sig = {"alg": "ed25519", "public_key_hex": key.public_key_hex,
           "signature_hex": key.sign(canonical_lock_bytes(lock)),
           "kernel_fingerprint": lock["kernel_fingerprint"]}
    with open(lock_path + ".sig", "w") as f:
        json.dump(sig, f, indent=2, sort_keys=True)
    return sig


def make_signed_lock(d, key=None):
    key = key or ActorKey()
    lock_path = os.path.join(d, "kernel.lock")
    lock = write_lock(lock_path)
    sign_lock(lock_path, lock, key)
    return lock_path, lock, key


def boot(lock_path, pinned=None):
    return official_kernel(ephemeral=True, model_dir="",
                           kernel_lock_path=lock_path,
                           pinned_kernel_lock_key_hex=pinned)


class TestKernelLockSigning(unittest.TestCase):
    def test_1_correct_signature_passes_and_source_is_arg(self):
        with tempfile.TemporaryDirectory() as d:
            lock_path, lock, key = make_signed_lock(d)
            self.assertTrue(verify_lock(lock_path))
            self.assertEqual(
                verify_lock_signature(
                    lock_path, pinned_hex=key.public_key_hex),
                "arg")
            k = boot(lock_path, pinned=key.public_key_hex)
            try:
                st = k.status()
                self.assertTrue(st["kernel_lock_verified"])
                self.assertTrue(st["kernel_lock_signature_verified"])
                self.assertEqual(st["kernel_lock_key_source"], "arg")
                self.assertFalse(st["kernel_lock_skipped"])
            finally:
                k.close()

    def test_2_deleted_signature_refuses_official_boot(self):
        with tempfile.TemporaryDirectory() as d:
            lock_path, _lock, key = make_signed_lock(d)
            os.unlink(lock_path + ".sig")
            with self.assertRaises(MutationError) as ctx:
                verify_lock_signature(
                    lock_path, pinned_hex=key.public_key_hex)
            self.assertIn("signature missing", str(ctx.exception))
            with self.assertRaises(MutationError):
                boot(lock_path, pinned=key.public_key_hex)
            # Never-signed lock (the repo state until the owner
            # signs) refuses against the code-pinned key too.
            unsigned = os.path.join(d, "unsigned.lock")
            write_lock(unsigned)
            with self.assertRaises(MutationError):
                boot(unsigned)

    def test_3_modified_lock_byte_after_signing_refused(self):
        with tempfile.TemporaryDirectory() as d:
            lock_path, lock, key = make_signed_lock(d)
            # Flip one hex character of the fingerprint in the file.
            tampered = dict(lock)
            fp = lock["kernel_fingerprint"]
            tampered["kernel_fingerprint"] = (
                ("0" if fp[0] != "0" else "1") + fp[1:])
            with open(lock_path, "w") as f:
                json.dump(tampered, f, indent=2, sort_keys=True)
            with self.assertRaises(MutationError):
                verify_lock_signature(
                    lock_path, pinned_hex=key.public_key_hex)
            with self.assertRaises(MutationError):
                boot(lock_path, pinned=key.public_key_hex)
            # An added field (fingerprint untouched) changes the
            # canonical signed bytes and also refuses.
            lock_path, lock, key = make_signed_lock(d)
            tampered = dict(lock, extra="planted")
            with open(lock_path, "w") as f:
                json.dump(tampered, f, indent=2, sort_keys=True)
            with self.assertRaises(MutationError) as ctx:
                verify_lock_signature(
                    lock_path, pinned_hex=key.public_key_hex)
            self.assertIn("does not verify", str(ctx.exception))

    def test_4_tampered_kernel_file_relock_without_signing_refused(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "src")
            os.makedirs(src)
            for name in KERNEL_FILES:
                os.makedirs(os.path.dirname(os.path.join(src, name)), exist_ok=True)
                with open(os.path.join(src, name), "w") as f:
                    f.write(f"# {name}\n")
            lock_path = os.path.join(d, "kernel.lock")
            lock = write_lock(lock_path, src_dir=src)
            key = ActorKey()
            sign_lock(lock_path, lock, key)
            self.assertTrue(verify_lock(lock_path, src_dir=src))
            self.assertEqual(
                verify_lock_signature(
                    lock_path, pinned_hex=key.public_key_hex),
                "arg")
            # Tamper with a kernel file, then regenerate the lock
            # (kernel-lock) without signing: the fingerprint now
            # matches the tampered tree, but the stale signature is
            # bound to the old fingerprint and refuses...
            with open(os.path.join(src, "kernel.py"), "a") as f:
                f.write("# tampered\n")
            write_lock(lock_path, src_dir=src)
            self.assertTrue(verify_lock(lock_path, src_dir=src))
            with self.assertRaises(MutationError):
                verify_lock_signature(
                    lock_path, pinned_hex=key.public_key_hex)
            # ...and with no signature at all it refuses as unsigned.
            os.unlink(lock_path + ".sig")
            with self.assertRaises(MutationError) as ctx:
                verify_lock_signature(
                    lock_path, pinned_hex=key.public_key_hex)
            self.assertIn("signature missing", str(ctx.exception))

    def test_5_other_key_signature_with_its_key_in_sig_refused(self):
        with tempfile.TemporaryDirectory() as d:
            owner, attacker = ActorKey(), ActorKey()
            lock_path = os.path.join(d, "kernel.lock")
            lock = write_lock(lock_path)
            # Self-consistent attacker signature, attacker key
            # declared inside the sig file.
            sign_lock(lock_path, lock, attacker)
            with self.assertRaises(MutationError) as ctx:
                verify_lock_signature(
                    lock_path, pinned_hex=owner.public_key_hex)
            self.assertIn("does not match the trusted pinned",
                          str(ctx.exception))
            with self.assertRaises(MutationError):
                boot(lock_path, pinned=owner.public_key_hex)

    def test_6_planted_public_key_file_beside_lock_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            owner, attacker = ActorKey(), ActorKey()
            lock_path = os.path.join(d, "kernel.lock")
            lock = write_lock(lock_path)
            sign_lock(lock_path, lock, attacker)
            # Plant the attacker's public key beside the lock under
            # every plausible name; none may be consulted.
            for name in ("kernel.lock.pub", "pinned_key.txt",
                         "public_key_hex", "kernel_lock_public_key.hex"):
                with open(os.path.join(d, name), "w") as f:
                    f.write(attacker.public_key_hex + "\n")
            with self.assertRaises(MutationError):
                verify_lock_signature(
                    lock_path, pinned_hex=owner.public_key_hex)
            with self.assertRaises(MutationError):
                boot(lock_path, pinned=owner.public_key_hex)
            # Conversely, a planted file cannot disturb a genuine
            # signature either: it is simply never read.
            sign_lock(lock_path, lock, owner)
            self.assertEqual(
                verify_lock_signature(
                    lock_path, pinned_hex=owner.public_key_hex),
                "arg")

    def test_7_env_with_different_key_refused(self):
        with tempfile.TemporaryDirectory() as d:
            lock_path, _lock, key = make_signed_lock(d)
            other = ActorKey()
            with mock.patch.dict(
                    os.environ,
                    {ENV_KERNEL_LOCK_KEY: other.public_key_hex}):
                with self.assertRaises(MutationError) as ctx:
                    verify_lock_signature(lock_path)
                # F-06: env may only confirm the code pin.
                self.assertIn("differs from the code-pinned",
                              str(ctx.exception))
                with self.assertRaises(MutationError):
                    boot(lock_path)
                # An explicit argument outranks the env var.
                self.assertEqual(
                    verify_lock_signature(
                        lock_path, pinned_hex=key.public_key_hex),
                    "arg")
            # F-06: even the SIGNER's key via env is refused when
            # it differs from the code pin -- the environment must
            # not substitute the trust root.  Only an explicit
            # argument (tests) may pin a temporary key.
            with mock.patch.dict(
                    os.environ,
                    {ENV_KERNEL_LOCK_KEY: key.public_key_hex}):
                with self.assertRaises(MutationError):
                    verify_lock_signature(lock_path)
                with self.assertRaises(MutationError):
                    boot(lock_path)

    def test_code_pinned_fallback_and_malformed_keys_refuse(self):
        with tempfile.TemporaryDirectory() as d:
            lock_path, _lock, _key = make_signed_lock(d)
            # No arg, no env (isolation strips it): the code
            # constant is the trusted key, so a temporary-key
            # signature refuses and names the code source.
            self.assertNotIn(ENV_KERNEL_LOCK_KEY, os.environ)
            pinned, source = resolve_pinned_kernel_lock_key()
            self.assertEqual(pinned,
                             PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX)
            self.assertEqual(source, "code")
            self.assertEqual(len(pinned), 64)
            with self.assertRaises(MutationError) as ctx:
                verify_lock_signature(lock_path)
            self.assertIn("source: code", str(ctx.exception))
            # Malformed/empty explicit values refuse; no fallback.
            for bad in ("", "xyz", "ab" * 10):
                with self.assertRaises(MutationError):
                    verify_lock_signature(lock_path, pinned_hex=bad)
            with mock.patch.dict(os.environ,
                                 {ENV_KERNEL_LOCK_KEY: ""}):
                with self.assertRaises(MutationError):
                    verify_lock_signature(lock_path)

    def test_malformed_signature_documents_refuse(self):
        with tempfile.TemporaryDirectory() as d:
            lock_path, lock, key = make_signed_lock(d)
            with open(lock_path + ".sig") as f:
                good = json.load(f)
            for mutate in (
                    lambda s: s.update(alg="rsa"),
                    lambda s: s.update(signature_hex="00" * 64),
                    lambda s: s.update(
                        kernel_fingerprint="0" * 64),
                    lambda s: s.update(extra="field"),
                    lambda s: s.pop("signature_hex")):
                sig = dict(good)
                mutate(sig)
                with open(lock_path + ".sig", "w") as f:
                    json.dump(sig, f)
                with self.assertRaises(MutationError, msg=str(sig)):
                    verify_lock_signature(
                        lock_path, pinned_hex=key.public_key_hex)

    def test_skip_is_declared_in_status(self):
        k = official_kernel(ephemeral=True, model_dir="",
                            skip_kernel_lock=True)
        try:
            st = k.status()
            self.assertFalse(st["kernel_lock_verified"])
            self.assertFalse(st["kernel_lock_signature_verified"])
            self.assertTrue(st["kernel_lock_skipped"])
            self.assertIsNone(st["kernel_lock_key_source"])
            self.assertIn("kernel_lock_warning", st)
            self.assertIn("skipped", st["kernel_lock_warning"])
        finally:
            k.close()


class TestKernelLockCli(unittest.TestCase):
    def test_kernel_lock_warns_unsigned_in_arabic(self):
        from uaoxxx.cli import main
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "kernel.lock")
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(err):
                self.assertEqual(main(["kernel-lock", path]), 0)
            self.assertIn(
                "القفل الجديد غير موقّع؛ الإقلاع الرسمي سيرفض "
                "حتى يوقّعه المالك", err.getvalue())
            self.assertFalse(os.path.exists(path + ".sig"))

    def test_verify_lock_exit_1_unsigned_and_env_substitute(self):
        from uaoxxx.cli import main
        with tempfile.TemporaryDirectory() as d:
            lock_path = os.path.join(d, "kernel.lock")
            lock = write_lock(lock_path)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = main(["verify-lock", lock_path])
            self.assertEqual(rc, 1)
            body = json.loads(out.getvalue())
            self.assertFalse(body["lock_valid"])
            self.assertTrue(body["fingerprint_valid"])
            self.assertFalse(body["signature_valid"])
            # Signed by a temporary key: F-06 -- pinning it via the
            # environment no longer makes the CLI trust it; the env
            # may only confirm the code-pinned owner key.
            key = ActorKey()
            sign_lock(lock_path, lock, key)
            out = io.StringIO()
            with mock.patch.dict(
                    os.environ,
                    {ENV_KERNEL_LOCK_KEY: key.public_key_hex}), \
                    contextlib.redirect_stdout(out):
                rc = main(["verify-lock", lock_path])
            self.assertEqual(rc, 1)
            body = json.loads(out.getvalue())
            self.assertFalse(body["lock_valid"])
            self.assertTrue(body["fingerprint_valid"])
            self.assertFalse(body["signature_valid"])
            # Fingerprint failure also exits 1 even with a sig file.
            tampered = dict(lock, kernel_fingerprint="0" * 64)
            with open(lock_path, "w") as f:
                json.dump(tampered, f)
            with mock.patch.dict(
                    os.environ,
                    {ENV_KERNEL_LOCK_KEY: key.public_key_hex}), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["verify-lock", lock_path]), 1)

    def test_sign_lock_help_has_no_password_option(self):
        # Help only: the sign-lock command itself is not executed
        # in this suite (owner-only, real key).  The passphrase
        # must come from getpass, so no --password may exist.
        from uaoxxx.cli import main
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                main(["sign-lock", "--help"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("--key", out.getvalue())
        self.assertIn("getpass", out.getvalue())
        self.assertNotIn("--password", out.getvalue())

    def test_signing_helpers_with_temporary_encrypted_pem(self):
        # Pure helpers only, temporary key in a tmp dir: the exact
        # sig document shape and canonical bytes the owner command
        # writes, plus PEM passphrase handling.
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey)
        from uaoxxx.cli import _build_lock_signature, _load_signing_key
        with tempfile.TemporaryDirectory() as d:
            key = Ed25519PrivateKey.generate()
            pem_path = os.path.join(d, "temp-key.pem")
            with open(pem_path, "wb") as f:
                f.write(key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.BestAvailableEncryption(
                        b"temp-passphrase")))
            loaded = _load_signing_key(pem_path, "temp-passphrase")
            with self.assertRaises(Exception):
                _load_signing_key(pem_path, "wrong-passphrase")
            lock_path = os.path.join(d, "kernel.lock")
            lock = write_lock(lock_path)
            self.assertEqual(
                canonical_lock_bytes(lock),
                json.dumps(lock, sort_keys=True,
                           separators=(",", ":")).encode())
            sig = _build_lock_signature(lock, loaded)
            self.assertEqual(
                set(sig), {"alg", "public_key_hex", "signature_hex",
                           "kernel_fingerprint"})
            self.assertEqual(sig["alg"], "ed25519")
            self.assertEqual(len(sig["public_key_hex"]), 64)
            self.assertEqual(len(sig["signature_hex"]), 128)
            self.assertEqual(sig["kernel_fingerprint"],
                             lock["kernel_fingerprint"])
            with open(lock_path + ".sig", "w") as f:
                json.dump(sig, f, indent=2, sort_keys=True)
            self.assertEqual(
                verify_lock_signature(
                    lock_path, pinned_hex=sig["public_key_hex"]),
                "arg")

    def test_r7_16_cli_second_plain_pem_block_refused(self):
        # R7-16 (round 2): the cli signing-key loader enforces
        # the same exactly-one-PEM-block rule as
        # training/signing.py.  A plain second block beside an
        # encrypted first block refuses, never loads-and-ignores
        # while the plain copy exposes the key.  Temporary key
        # only.  Mutation: dropping the block count in
        # _load_signing_key loads this.
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey)
        from uaoxxx.cli import _load_signing_key
        with tempfile.TemporaryDirectory() as d:
            key = Ed25519PrivateKey.generate()
            encrypted = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(
                    b"temp-passphrase"))
            plain = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption())
            pem_path = os.path.join(d, "temp-key.pem")
            with open(pem_path, "wb") as f:
                f.write(encrypted)
            _load_signing_key(pem_path, "temp-passphrase")
            with open(pem_path, "wb") as f:
                f.write(encrypted + plain)
            with self.assertRaises(ValueError):
                _load_signing_key(pem_path, "temp-passphrase")
            with open(pem_path, "wb") as f:
                f.write(plain + encrypted)
            with self.assertRaises(ValueError):
                _load_signing_key(pem_path, "temp-passphrase")

    def test_r7_16_cli_comment_carried_plain_key_refused(self):
        # R7-16 (round 3): the plain key beside the encrypted
        # block need not carry PEM headers -- headerless base64
        # or raw hex in '#' comment lines exposed it while the
        # loader signed.  Any non-blank line outside the single
        # block refuses, comments included.  Temporary key
        # only.  Mutation: re-allowing
        # comment lines outside the block loads this.
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey)
        from uaoxxx.cli import _load_signing_key
        with tempfile.TemporaryDirectory() as d:
            key = Ed25519PrivateKey.generate()
            encrypted = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(
                    b"temp-passphrase"))
            plain = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption())
            body = b"".join(plain.splitlines()[1:-1])
            raw = key.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption())
            pem_path = os.path.join(d, "temp-key.pem")
            # Round 4: blank lines around the block no longer
            # load -- their count is a carrier, so only the
            # canonical block loads (see the header-line test
            # below).  The canonical block itself loads.
            with open(pem_path, "wb") as f:
                f.write(encrypted)
            _load_signing_key(pem_path, "temp-passphrase")
            with open(pem_path, "wb") as f:
                f.write(b"\n\n" + encrypted + b"\n")
            with self.assertRaises(ValueError):
                _load_signing_key(pem_path, "temp-passphrase")
            for label, carried in (
                    ("base64 comment after",
                     encrypted + b"# " + body + b"\n"),
                    ("hex comment after",
                     encrypted + b"# " + raw.hex().encode() + b"\n"),
                    ("base64 comment before",
                     b"# " + body + b"\n" + encrypted)):
                with open(pem_path, "wb") as f:
                    f.write(carried)
                with self.assertRaises(ValueError, msg=label):
                    _load_signing_key(pem_path, "temp-passphrase")


    def test_r7_16_cli_header_line_inside_block_and_equivalents_refused(self):
        # R7-16 (round 4): same canonical-block rule as
        # training/signing.py.  A PEM header line inside the
        # single block carrying the plain key signed here before
        # the fix, as did the equivalent carriers named below
        # (several header lines, whitespace in the base64 body,
        # mixed line endings, blank-line counts around the
        # block, variable re-wrapping).  All refuse now; the
        # canonical block and its uniform-CRLF form still load.
        # Temporary key only.  Mutation: removing the canonical
        # check in _load_signing_key loads the header cases.
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey)
        from uaoxxx.cli import _load_signing_key
        with tempfile.TemporaryDirectory() as d:
            key = Ed25519PrivateKey.generate()
            encrypted = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(
                    b"temp-passphrase"))
            plain = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption())
            plain_body = b"".join(plain.splitlines()[1:-1])
            lines = encrypted.splitlines()
            begin, body_lines, end = lines[0], lines[1:-1], lines[-1]

            def join(parts):
                return b"\n".join(parts) + b"\n"

            half = len(plain_body) // 2
            whitespace_body = [
                line[:1] + (b" " if i % 2 else b"\t") + line[1:]
                for i, line in enumerate(body_lines)]
            mixed = b"".join(
                line + (b"\r\n" if i % 2 else b"\n")
                for i, line in enumerate(lines))
            joined_body = b"".join(body_lines)
            rewrapped = [joined_body[i:i + 17] for i in
                         range(0, len(joined_body), 17)]
            pem_path = os.path.join(d, "temp-key.pem")
            for label, legit in (
                    ("canonical", encrypted),
                    ("uniform CRLF",
                     encrypted.replace(b"\n", b"\r\n"))):
                with open(pem_path, "wb") as f:
                    f.write(legit)
                loaded = _load_signing_key(
                    pem_path, "temp-passphrase")
                self.assertEqual(len(loaded.sign(b"msg")), 64, label)
            for label, carried in (
                    ("header_line_inside_block_carrying_plain_key",
                     join([begin, b"Comment: " + plain_body, b""]
                          + body_lines + [end])),
                    ("multiple_header_lines_inside_block_"
                     "splitting_plain_key",
                     join([begin,
                           b"Comment: " + plain_body[:half],
                           b"X-Info: " + plain_body[half:], b""]
                          + body_lines + [end])),
                    ("whitespace_inserted_in_base64_body_lines",
                     join([begin] + whitespace_body + [end])),
                    ("mixed_line_endings", mixed),
                    ("blank_line_count_around_block",
                     b"\n" * 8 + encrypted + b"\n" * 8),
                    ("variable_base64_rewrapping",
                     join([begin] + rewrapped + [end]))):
                with open(pem_path, "wb") as f:
                    f.write(carried)
                with self.assertRaises(ValueError, msg=label):
                    _load_signing_key(pem_path, "temp-passphrase")


# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
