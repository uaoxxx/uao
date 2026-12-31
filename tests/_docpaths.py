"""Single path unit for documents owned by uao-doc / uao-map (S-FINAL).

Source of truth is ownership.json at the repo root (path, owner,
sha256 at the split source commit, owner_path inside the owner
repo).  docpath("docs/GATES.md") returns
ext/uao-map/project/docs/GATES.md.  A path not in the ownership
list is a uao-owned path and resolves under the repo root
(README.md, src/..., artifacts/...).

If the submodule or the owned file is absent, docpath raises
FileNotFoundError naming the fix -- never a silent skip:
    git submodule update --init
"""
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_OWNERSHIP = json.loads((ROOT / "ownership.json").read_text(encoding="utf-8"))
_BY_PATH = {e["path"]: e for e in _OWNERSHIP["files"]}


def owner_of(rel):
    entry = _BY_PATH.get(str(rel).replace(os.sep, "/"))
    return entry["owner"] if entry else None


def docpath(rel):
    rel = str(rel).replace(os.sep, "/")
    entry = _BY_PATH.get(rel)
    if entry is None:
        return ROOT / rel
    path = ROOT / "ext" / entry["owner"] / entry["owner_path"]
    if not path.exists():
        raise FileNotFoundError(
            f"{rel} is owned by {entry['owner']} and expected at "
            f"{path}; initialise the pinned submodules: "
            f"git submodule update --init")
    return path


def doc_text(rel, encoding="utf-8"):
    return docpath(rel).read_text(encoding=encoding)


def owned_paths(owner=None):
    return sorted(e["path"] for e in _OWNERSHIP["files"]
                  if owner is None or e["owner"] == owner)


def assert_in(case, needle, haystack, msg=None):
    """assertIn without printing the haystack (S-FINAL 4.5-b).

    unittest's assertIn prints the whole haystack on failure;
    when the haystack is a private uao-doc/uao-map document and
    CI logs are public, that leaks the document.  This failure
    message names only the needle (public test code) and the
    haystack length -- never its content.
    """
    if needle not in haystack:
        case.fail(msg or f"expected text not found: {needle!r} "
                         f"(haystack length {len(haystack)}, "
                         f"content not printed)")


def assert_not_in(case, needle, haystack, msg=None):
    """assertNotIn without printing the haystack (see assert_in)."""
    if needle in haystack:
        case.fail(msg or f"forbidden text found: {needle!r} "
                         f"(haystack length {len(haystack)}, "
                         f"content not printed)")
