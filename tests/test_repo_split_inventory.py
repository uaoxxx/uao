"""R-10 (review break): repo-split inventory readers by full path.

Must FAIL on dd03d4b: readers() grepped the basename only, so every
same-named file (root/infra/training README) inherited one reader
list including model/dataset writers and 00_-prefixed names, and the
inventory in the plan was stale at head (4 sha256 mismatches).
Candidate path literals are built dynamically so this file does not
itself become a reader of the files it checks.
"""
import importlib.util
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "repo_split_inventory.py")
MD = ".md"
README = "README" + MD


def load_inventory():
    spec = importlib.util.spec_from_file_location(
        "repo_split_inventory", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RepoSplitInventoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inv = load_inventory()

    def test_root_readme_readers_exclude_same_basename(self):
        self.assertEqual(
            self.inv.readers(README),
            "scripts/repo_split_inventory.py,"
            "tests/test_audit_comprehensive_runtime.py,"
            "tests/test_audit_ed8.py,"
            "tests/test_audit_section9.py,"
            "tests/test_directive_stage3.py,"
            "tests/test_reaudit_r6.py")

    def test_nested_readme_readers_by_full_path(self):
        self.assertEqual(self.inv.readers("infra/" + README),
                         "tests/test_reaudit_r6.py")
        self.assertEqual(
            self.inv.readers("infra/ha/" + README),
            "tests/test_docs_measurement_sec11.py")
        self.assertEqual(self.inv.readers("training/" + README), "-")

    def test_prefixed_name_is_not_a_reader(self):
        self.assertEqual(
            self.inv.readers("CHANGELOG" + MD),
            "tests/test_directive_stage1.py,"
            "tests/test_docs_measurement_sec11.py")

    def test_inventory_matches_tree(self):
        result = subprocess.run(
            [sys.executable, SCRIPT, "--verify"],
            cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("0 mismatches", result.stdout)


if __name__ == "__main__":
    unittest.main()
