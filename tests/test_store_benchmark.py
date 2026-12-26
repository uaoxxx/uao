import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.audit import AuditChain
from uaoxxx.store import AuditStore

class TestStore(unittest.TestCase):
    def test_sqlite_roundtrip_and_tamper_detection(self):
        chain = AuditChain()
        for i in range(10): chain.append("ev", "alice", {"i": i})
        with tempfile.TemporaryDirectory() as d:
            store = AuditStore(os.path.join(d, "audit.db"))
            self.assertEqual(store.save(chain), 10)
            loaded = store.load()
            self.assertTrue(loaded.verify()[0])
            self.assertEqual(loaded.head_hash, chain.head_hash)
            # tamper in DB directly
            store.conn.execute("UPDATE audit SET entry = replace(entry, '\"i\": 3', '\"i\": 99') WHERE idx=3")
            store.conn.commit()
            with self.assertRaises(Exception): store.load()  # K-21: tamper fails closed at load
            store.close()

# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
