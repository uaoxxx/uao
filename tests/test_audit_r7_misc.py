"""R7 low findings: L-08 evolution scope, L-09 proxy, L-12 status key."""
import os
import unittest
from unittest import mock

from tests._isolation import setUpModule, tearDownModule  # noqa: F401

from uaoxxx.evolution import EvolutionEngine
from uaoxxx.kernel import Kernel
from uaoxxx.kernel_lock import PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX
from uaoxxx.learning import KernelLearning
from uaoxxx.shell import _post_json_once


class TestR7Misc(unittest.TestCase):
    def test_l08_no_operation_no_unscoped_proposal(self):
        learning = KernelLearning()
        for _ in range(3):
            learning.outcomes.append(
                {"correct": False, "context": "", "decision": "accept"})
        engine = EvolutionEngine(learning)
        self.assertIsNone(engine.propose_from_failures(min_failures=3))
        self.assertEqual(engine.steps, [])

    def test_l09_env_proxy_not_used(self):
        seen = {}

        class FakeResp:
            status = 200
            def read(self):
                return b'{"status": "executed"}'
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        real_build = __import__("urllib.request", fromlist=["x"]).build_opener

        def spy(*handlers):
            seen["handlers"] = handlers
            opener = real_build(*handlers)
            opener.open = lambda req, timeout=None: FakeResp()
            return opener

        with mock.patch.dict(os.environ,
                             {"http_proxy": "http://127.0.0.1:9",
                              "https_proxy": "http://127.0.0.1:9"}), \
                mock.patch("uaoxxx.shell.urllib.request.build_opener", spy):
            # S-01 egress deny-by-default: direct callers must
            # name the operator-configured origin explicitly.
            out = _post_json_once(
                "http://example.invalid/execute", {}, 1.0,
                allowed_origins={("http", "example.invalid", 80)})
        self.assertEqual(out["status"], "executed")
        proxies = [h for h in seen["handlers"]
                   if h.__class__.__name__ == "ProxyHandler"]
        self.assertTrue(proxies)
        self.assertEqual(proxies[0].proxies, {})

    def test_l12_status_exposes_pinned_key(self):
        status = Kernel().status()
        self.assertEqual(status["kernel_lock_pinned_public_key_hex"],
                         PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX)


if __name__ == "__main__":
    unittest.main()
