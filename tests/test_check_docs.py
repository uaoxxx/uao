"""Audit __31 SP-06 reviewer breaks: docs/repo-split-ci/check_docs.py
missed three broken shapes -- a reference-style link
([x][1] with its definition), an inline link with a title
([x](missing.md "t")), and a stale sha256 table row written
in uppercase hex.  Each must redden (rc=1) on a synthetic
tree; a clean tree using all three shapes correctly
(including an uppercase-but-correct digest) must pass rc=0.
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKER = os.path.join(ROOT, "docs", "repo-split-ci", "check_docs.py")


class CheckDocsTest(unittest.TestCase):
    def _tree(self, files):
        tmp = tempfile.mkdtemp(prefix="check-docs-")
        self.addCleanup(shutil.rmtree, tmp, True)
        for rel, text in files.items():
            path = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
        return tmp

    def _run(self, tmp):
        return subprocess.run([sys.executable, CHECKER, tmp],
                              capture_output=True, text=True)

    def test_clean_tree_all_shapes_rc0(self):
        digest = hashlib.sha256(b"target\n").hexdigest()
        tmp = self._tree({
            "README.md": (
                "# root\n\n"
                "[inline](target.md) "
                '[titled](target.md "a title") '
                "[ref][1] [collapsed][]\n\n"
                "[1]: target.md\n"
                "[collapsed]: target.md\n\n"
                f"| `target.md` | {digest.upper()} |\n"),
            "target.md": "target\n",
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)

    def test_reference_style_broken_link_rc1(self):
        tmp = self._tree({
            "README.md": "# root\n\n[x][1]\n\n[1]: missing.md\n",
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("missing.md", result.stdout)

    def test_undefined_reference_rc1(self):
        # Deleting the definition must not evade the check.
        tmp = self._tree({
            "README.md": "# root\n\n[x][1]\n",
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 1, result.stdout)

    def test_titled_broken_link_rc1(self):
        tmp = self._tree({
            "README.md": '# root\n\n[x](missing.md "t")\n',
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("missing.md", result.stdout)

    def test_uppercase_stale_sha_row_rc1(self):
        tmp = self._tree({
            "README.md": ("# root\n\n| `target.md` | "
                          + "AB" * 32 + " |\n"),
            "target.md": "target\n",
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("target.md", result.stdout)


    # --- Second reviewer round ---

    def test_shortcut_reference_to_missing_rc1(self):
        # [missing] with a definition is a link (shortcut
        # reference); its target must exist.
        tmp = self._tree({
            "README.md": "# root\n\n[missing]\n\n"
                         "[missing]: missing.md\n",
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("missing.md", result.stdout)

    def test_shortcut_reference_defined_ok_and_undefined_literal(self):
        # Defined shortcut to an existing file passes; an
        # undefined [bracket] is literal text in CommonMark,
        # not a link, and must not redden.
        tmp = self._tree({
            "README.md": "# root\n\n[target] and [not a link]\n"
                         "\n[target]: target.md\n",
            "target.md": "target\n",
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)

    def test_duplicate_definition_first_wins(self):
        # CommonMark: the first definition wins, both ways.
        tmp = self._tree({
            "README.md": "# root\n\n[x][1]\n\n"
                         "[1]: missing.md\n[1]: target.md\n",
            "target.md": "target\n",
        })
        self.assertEqual(self._run(tmp).returncode, 1)
        tmp = self._tree({
            "README.md": "# root\n\n[x][1]\n\n"
                         "[1]: target.md\n[1]: missing.md\n",
            "target.md": "target\n",
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)

    def test_nested_bracket_link_text_rc1_and_clean_rc0(self):
        tmp = self._tree({
            "README.md": "# root\n\n[a [b] c](missing.md)\n",
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("missing.md", result.stdout)
        tmp = self._tree({
            "README.md": "# root\n\n[a [b] c](target.md)\n",
            "target.md": "target\n",
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)

    def test_absolute_and_escaping_targets_rejected(self):
        # An absolute target is rejected even when it exists
        # inside the tree; a ../ target escaping the root is
        # rejected even when the outside file exists; a ../
        # that stays inside the root passes.
        tmp = self._tree({"target.md": "target\n"})
        with open(os.path.join(tmp, "README.md"), "w",
                  encoding="utf-8") as fh:
            fh.write("# root\n\n[abs](" + tmp + "/target.md)\n")
        self.assertEqual(self._run(tmp).returncode, 1)

        tmp = self._tree({
            "README.md": "# root\n\n[esc](../outside-probe.md)\n",
            "docs/a.md": "[up](../target.md)\n",
            "target.md": "target\n",
        })
        outside = os.path.join(os.path.dirname(tmp),
                               "outside-probe.md")
        with open(outside, "w", encoding="utf-8") as fh:
            fh.write("outside\n")
        self.addCleanup(lambda: os.path.exists(outside)
                        and os.unlink(outside))
        result = self._run(tmp)
        self.assertEqual(result.returncode, 1, result.stdout)

        tmp = self._tree({
            "README.md": "# root\n",
            "docs/a.md": "[up](../target.md)\n",
            "target.md": "target\n",
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)

    # --- Third reviewer round ---

    def test_angle_target_with_space_checked(self):
        # CommonMark angle-bracket destinations may contain
        # spaces: [x](<no such.md>) is a link to "no such.md"
        # and must redden when absent, pass when present
        # (inline, titled, and reference-definition forms).
        tmp = self._tree({
            "README.md": "# root\n\n[x](<no such.md>)\n",
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("no such.md", result.stdout)

        tmp = self._tree({
            "README.md": '# root\n\n[x](<no such.md> "t")\n',
        })
        self.assertEqual(self._run(tmp).returncode, 1)

        tmp = self._tree({
            "README.md": "# root\n\n[x][1]\n\n[1]: <no such.md>\n",
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("no such.md", result.stdout)

        tmp = self._tree({
            "README.md": ("# root\n\n[x](<no such.md>) [y][1]\n\n"
                          "[1]: <no such.md>\n"),
            "no such.md": "here\n",
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)

    def test_file_url_absolute_target_rejected(self):
        # file:///etc/hostname names a local absolute path,
        # not a web resource: the scheme skip must not let it
        # bypass the absolute-target rejection, in any case
        # or authority spelling.  Real web/mail schemes still
        # pass, and a relative file: target resolves like a
        # relative link.
        for target in ("file:///etc/hostname",
                       "FILE:///etc/hostname",
                       "file:/etc/hostname",
                       "file://localhost/etc/hostname",
                       "file://otherhost/etc/hostname",
                       "C:/etc/hostname"):
            with self.subTest(target=target):
                tmp = self._tree({
                    "README.md": f"# root\n\n[x]({target})\n",
                })
                result = self._run(tmp)
                self.assertEqual(result.returncode, 1,
                                 (target, result.stdout))
        tmp = self._tree({
            "README.md": ("# root\n\n[a](https://example.com/x) "
                          "[b](mailto:a@example.com) "
                          "[c](file:target.md)\n"),
            "target.md": "target\n",
        })
        result = self._run(tmp)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)
        tmp = self._tree({
            "README.md": "# root\n\n[c](file:missing.md)\n",
        })
        self.assertEqual(self._run(tmp).returncode, 1)

    def test_sha_row_shapes(self):
        # Space-grouped digest, row without backticks, and
        # digest inside backticks: stale must redden and the
        # correct digest in each shape must pass.
        digest = hashlib.sha256(b"target\n").hexdigest()
        stale = "ab" * 32
        grouped = " ".join(
            stale[i:i + 8] for i in range(0, 64, 8))
        grouped_ok = " ".join(
            digest[i:i + 8] for i in range(0, 64, 8))
        shapes = (
            ("grouped", grouped, grouped_ok),
            ("no_backticks", stale, digest),
            ("digest_backticks", stale, digest),
        )
        for name, bad, good in shapes:
            for digest_text, want in ((bad, 1), (good, 0)):
                if name == "grouped":
                    row = f"| `target.md` | {digest_text} |"
                elif name == "no_backticks":
                    row = f"| target.md | {digest_text} |"
                else:
                    row = f"| `target.md` | `{digest_text}` |"
                tmp = self._tree({
                    "README.md": "# root\n\n" + row + "\n",
                    "target.md": "target\n",
                })
                result = self._run(tmp)
                self.assertEqual(
                    result.returncode, want,
                    (name, digest_text, result.stdout))


if __name__ == "__main__":
    unittest.main()
