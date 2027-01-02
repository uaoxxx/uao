"""Single path unit for documents owned by uao-doc / uao-map (S-FINAL).

Source of truth is ownership.json at the repo root (path, owner,
sha256 at the split source commit, owner_path inside the owner
repo).  docpath("docs/GATES.md") returns
ext/uao-map/project/docs/GATES.md.  A path not in the ownership
list is a uao-owned path and resolves under the repo root
(README.md, src/..., artifacts/...).

Spellings are normalised before routing (round 9):
"./docs/GATES.md", "docs//GATES.md", "docs/./GATES.md" and
"docs\\GATES.md" name the same owned file as "docs/GATES.md",
and the owner-repo spellings "project/docs/GATES.md" and
"ext/uao-map/project/docs/GATES.md" route to the same place
(a mismatched owner in the ext/ spelling is refused).
Absolute paths and any ".." component are refused with
ValueError, never resolved outside the tree.  A wrong
spelling of an owned file fails explicitly instead of
resolving to a nonexistent uao path (round 10): a
case variant (status.md, Docs/GATES.md), an ext/
spelling without project/ (ext/uao-doc/STATUS.md), a
~/ spelling, a percent-encoded spelling
(docs%2FGATES.md), and an ext/<owner>/ or project/
spelling naming no owned file (ext/uao-doc/README.md)
are all refused with ValueError naming the owned path
where one matches.  Round 11: a case variant of the
ext/ or project/ component itself
(EXT/uao-doc/project/STATUS.md, Ext/...,
ext/UAO-DOC/..., ext/uao-doc/PROJECT/...) fails the
same way, never resolving to a nonexistent uao path.
Round 15: an owner-repo spelling without ext/
(uao-doc/project/STATUS.md, uao-map/docs/GATES.md),
a trailing space or dot on a component
(STATUS.md , STATUS.md.), and a URL fragment/query
spelling (STATUS.md#frag, STATUS.md?x) fail the
same way, never resolving to a nonexistent uao path.
Round 16: a %20 spelling, a leading space/tab, an
NBSP/ZWSP, a fullwidth dot, a file: URL, an NTFS
::$DATA or :<line> suffix, a $HOME/%USERPROFILE%
prefix, an embedded newline, and a /.hidden
component fail the same way.  Round 17: a %5C
(encoded backslash) or doubly percent-encoded
spelling, an https/git/ssh or scp-like git@ URL
spelling, any NTFS alternate-data-stream colon
suffix (STATUS.md:stream, :$DATA), an invisible
character (ZWJ/ZWNJ, word joiner, soft hyphen,
bidi controls, variation selector, control
characters), and fullwidth letters/slash/backslash
fail the same way, naming the owned path when the
cleaned spelling is one.  Round 18: a percent
encoding decoding to a structural character
(STATUS.md%3Astream, %23, %3F, %09, %0A) or to
any character of an owned spelling, a ;param
suffix, further invisible characters
(U+E0000-U+E007F tags, U+E0100-U+E01EF variation
selectors, U+17B4/U+180F/U+2065 and kin),
slash/dot lookalikes (U+2044, U+29F8, U+2024),
Cyrillic/Greek homoglyphs and combining marks
folding to an owned spelling, and a scp-like
git@host/ spelling fail the same way.  Round
19: a percent encoding decoding to a control
character (STATUS.md%00, %01, %1F, %7F), a
blank/filler character after an owned spelling
(U+1680, U+FFFC, U+115F, U+2800, U+3164,
U+FFA0), a dot-operator spelling
(STATUS\u22c5md), and a Cyrillic Dze homoglyph
(\u0405TATUS.md) fail the same way, naming
the owned path; the same characters on a
spelling naming no owned file still resolve
as uao paths.  Round 20: a multi-byte percent
encoding is judged on its fully UTF-8-decoded
text with the same blank/dot/homoglyph/control
folding (STATUS.md%E1%9A%80 decoding to a
U+1680 blank, STATUS%E2%8B%85md to the
U+22C5 dot operator, %D0%85TATUS.md to the
U+0405 Dze, STATUS.md%C2%85 / %C2%9F to C1
controls, STATUS.md%E2%80%8B to a ZWSP), and
further slash/dot/m lookalikes
(docs\u29f7GATES.md, docs\u2572GATES.md,
STATUS\u16ebmd, STATUS\u0701md,
STATUS.\u043cmd, STATUS.\u03bcd) fail the
same way naming the owned path; a narrow
NBSP (notes\u202f.md) and a combining mark
(cafe\u0301.md) on a spelling naming no
owned file still resolve as uao paths.  Round 21:
    further m homoglyphs (STATUS.\u1d0dd,
    STATUS.\uab51d) fold to m, and a
    percent-UTF8 spelling is judged exactly as
    its raw spelling for every dot lookalike
    (STATUS%E3%80%82md decoding to the U+3002
    ideographic full stop and STATUS%CD%87md
    fail as the raw dot spellings do); a narrow
    NBSP and a combining mark on a spelling
    naming no owned file still resolve.  Round
    22: further dot lookalikes U+2022 / U+066B /
    U+2E33 (STATUS\u2022md, STATUS\u066bmd,
    STATUS\u2e33md) fold to the dot, raw and
    percent-UTF8 alike; the same characters on
    a spelling naming no owned file still
    resolve.  Round 23: further dot lookalikes
    U+2E3C (stenographic full stop) and
    U+10A50 (Kharoshthi punctuation dot)
    (STATUS\u2e3cmd, STATUS\U00010a50md) fold
    to the dot, raw and percent-UTF8 alike
    (STATUS%E2%B8%BCmd, STATUS%F0%90%A9%90md).
    U+A789 (modifier letter colon, the weaker
    candidate the auditor named) is folded to
    the dot as well, declared here: it is a
    colon lookalike, not a full stop, but
    standing where the dot belongs
    (STATUS\ua789md, STATUS%EA%9E%89md) it
    names the owned file no census sees, and
    the fold only ever refuses a spelling
    whose folded form is an owned path, so a
    non-owned spelling carrying it still
    resolves.  Round 24: further dot
    lookalikes U+1803 (Mongolian full stop),
    U+A60E (Vai full stop), U+1362 (Ethiopic
    full stop), U+166E (Canadian syllabics
    full stop), U+02F8 (modifier letter
    raised colon) and U+FE55 (small colon)
    fold to the dot, raw and percent-UTF8
    alike; and the five further candidates
    the auditor named are decided explicitly
    here, all folded to the dot, none left
    as a declared remainder: U+104B (Myanmar
    sign section), U+1735 (Philippine single
    punctuation), U+205A (two dot
    punctuation), U+16EC (runic multiple
    punctuation) and U+0702 (Syriac
    sublinear full stop).  Each is a
    full-stop/colon lookalike standing where
    the dot belongs it names the owned file
    no census sees, and the fold only ever
    refuses a spelling whose folded form is
    an owned path, so a non-owned spelling
    carrying any of the eleven still
    resolves.  Round 25: further dot
    lookalikes U+1804 (Mongolian colon),
    U+0703 (Syriac supralinear colon),
    U+0705 (Syriac horizontal colon),
    U+205D (tricolon), U+2059 (five dot
    punctuation), U+2E31 (word separator
    middle dot), U+2E30 (ring point) and
    U+FE13 (presentation form for vertical
    colon, folded before NFKD because NFKD
    decomposes it to an ASCII colon) fold
    to the dot, raw and percent-UTF8 alike;
    a non-owned spelling carrying any of
    the eight still resolves.  A percent
    encoding decoding to U+FF1A (fullwidth
    colon, STATUS%EF%BC%9Amd) is refused
    exactly as the raw fullwidth colon is
    (round 17), naming the owned path when
    the folded spelling is one; the raw
    form is refused on a non-owned spelling
    too, so the percent form is as well.

If the submodule or the owned file is absent, docpath raises
FileNotFoundError naming the fix -- never a silent skip:
    git submodule update --init
"""
import json
import posixpath
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_OWNERSHIP = json.loads((ROOT / "ownership.json").read_text(encoding="utf-8"))
_BY_PATH = {e["path"]: e for e in _OWNERSHIP["files"]}
_BY_OWNER_PATH = {e["owner_path"]: e for e in _OWNERSHIP["files"]}


def _normalize(rel):
    """Canonical repo-relative spelling, or ValueError.

    Backslashes, duplicate slashes and "." components are
    spelling only; an absolute path, a drive path, an empty
    path, a NUL, or any ".." component is refused outright
    (round 9: docpath("/etc/passwd") and
    docpath("../secret") must not resolve outside uao, and
    docpath("docs/../STATUS.md") must not silently become
    the owned STATUS.md under a spelling no census sees).
    """
    text = str(rel).replace("\\", "/")
    if not text or "\x00" in text or text.startswith("/") \
            or text.startswith("~") \
            or re.match(r"^[A-Za-z]:", text):
        raise ValueError(
            f"docpath refuses absolute or empty path: {rel!r}")
    parts = [part for part in text.split("/")
             if part not in ("", ".")]
    if not parts or ".." in parts:
        raise ValueError(
            f"docpath refuses '..' or empty path: {rel!r}")
    return posixpath.normpath("/".join(parts))


def _entry_for(rel):
    """Ownership entry for any equivalent spelling."""
    normalized = _normalize(rel)
    entry = _BY_PATH.get(normalized)
    if entry is not None:
        return entry, normalized
    # Owner-repo spelling: project/docs/GATES.md.
    entry = _BY_OWNER_PATH.get(normalized)
    if entry is not None:
        return entry, entry["path"]
    # Submodule spelling: ext/<owner>/project/docs/GATES.md.
    # The owner named must be the file's owner; naming the
    # other repo is refused, not silently rerouted.
    parts = normalized.split("/")
    if len(parts) > 2 and parts[0] == "ext":
        entry = _BY_OWNER_PATH.get("/".join(parts[2:]))
        if entry is not None:
            if entry["owner"] != parts[1]:
                raise ValueError(
                    f"docpath: {rel!r} names owner "
                    f"{parts[1]!r} but owned "
                    f"{entry['path']!r} is owned "
                    f"by {entry['owner']!r}; spell it "
                    f"exactly")
            return entry, entry["path"]
    # Wrong spellings of an owned file fail explicitly
    # (round 10), never resolve to a nonexistent uao
    # path a reader then opens or skips: a case
    # variant, a percent-encoded spelling, an ext/
    # spelling without project/, and any ext/<owner>/
    # or project/ spelling naming no owned file.
    from urllib.parse import unquote
    decoded = unquote(normalized)
    for candidate in (normalized, decoded):
        lowered = candidate.lower()
        for entry in _OWNERSHIP["files"]:
            if lowered in (entry["path"].lower(),
                           entry["owner_path"].lower()):
                raise ValueError(
                    f"docpath: {rel!r} is a wrong "
                    f"spelling of owned "
                    f"{entry['path']!r} (owned by "
                    f"{entry['owner']}); spell it "
                    f"exactly")
    if parts[0].lower() in ("ext", "project"):
        # ext/uao-doc/STATUS.md (no project/) and
        # ext/uao-doc/README.md / project/README.md
        # (no such owned file) are refused, naming
        # the owned path when the tail matches one.
        # A case variant of ext/project/owner itself
        # (EXT/uao-doc/project/STATUS.md, round 11)
        # is refused the same way: the tail is
        # matched case-insensitively so the message
        # names the owned path.
        is_ext = parts[0].lower() == "ext"
        tail = "/".join(parts[2:]) if is_ext \
            and len(parts) > 2 else \
            "/".join(parts[1:])
        entry = _BY_PATH.get(tail) or _BY_PATH.get(
            "project/" + tail) or _BY_OWNER_PATH.get(
                "project/" + tail) or \
            _BY_OWNER_PATH.get(tail)
        if entry is None:
            candidates = {tail.lower(),
                          ("project/" + tail).lower(),
                          normalized.lower()}
            for candidate_entry in _OWNERSHIP["files"]:
                if candidates & {
                        candidate_entry["path"].lower(),
                        candidate_entry["owner_path"]
                        .lower()}:
                    entry = candidate_entry
                    break
        if entry is not None:
            raise ValueError(
                f"docpath: {rel!r} is a wrong spelling "
                f"of owned {entry['path']!r} (owned by "
                f"{entry['owner']}); use "
                f"ext/{entry['owner']}/"
                f"{entry['owner_path']}")
        raise ValueError(
            f"docpath: {rel!r} names no owned file "
            f"under ext/ or project/; refusing to "
            f"resolve it as a uao path")
    # Round 15: uao-doc/project/... (owner repo
    # named without ext/), a trailing space/dot,
    # and a #/? URL spelling are wrong spellings
    # of an owned file, never a uao path.
    owners = {e["owner"] for e in _OWNERSHIP["files"]}
    if parts[0].lower() in owners:
        tail = "/".join(parts[1:])
        entry = _BY_PATH.get(tail) or \
            _BY_OWNER_PATH.get(tail) or \
            _BY_OWNER_PATH.get("project/" + tail)
        if entry is None:
            for candidate_entry in _OWNERSHIP["files"]:
                if tail.lower() in (
                        candidate_entry["path"].lower(),
                        candidate_entry["owner_path"]
                        .lower()) or \
                        ("project/" + tail).lower() == \
                        candidate_entry["owner_path"] \
                        .lower():
                    entry = candidate_entry
                    break
        if entry is not None:
            raise ValueError(
                f"docpath: {rel!r} is a wrong spelling "
                f"of owned {entry['path']!r} (owned by "
                f"{entry['owner']}); use "
                f"ext/{entry['owner']}/"
                f"{entry['owner_path']}")
        raise ValueError(
            f"docpath: {rel!r} names no owned file "
            f"under an owner repo; refusing to "
            f"resolve it as a uao path")
    stripped = normalized.split("#", 1)[0] \
        .split("?", 1)[0]
    stripped = "/".join(
        part.rstrip(" .")
        for part in stripped.split("/"))
    if stripped != normalized:
        entry = _BY_PATH.get(stripped) or \
            _BY_OWNER_PATH.get(stripped)
        if entry is not None:
            raise ValueError(
                f"docpath: {rel!r} is a wrong spelling "
                f"of owned {entry['path']!r} (owned by "
                f"{entry['owner']}); spell it exactly")
        raise ValueError(
            f"docpath: {rel!r} carries a trailing "
            f"space/dot or a #/? URL spelling; "
            f"spell the path exactly")
    # Round 16 wrong spellings: %20, leading
    # space/tab, NBSP/ZWSP, fullwidth dot, file:
    # URL, ::$DATA / :<line> suffix, $HOME or
    # %USERPROFILE% prefix, embedded newline, and
    # a /.hidden component.  Each is refused, naming
    # the owned path when the cleaned spelling is
    # one; none resolves to a nonexistent uao path.
    raw = str(rel)
    cleaned = normalized
    cleaned = re.sub(r"(?i)^file:/{0,3}", "", cleaned)
    cleaned = re.sub(
        r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|"
        r"%[A-Za-z_][A-Za-z0-9_]*%)/", "", cleaned)
    cleaned = cleaned.replace("%20", "")
    cleaned = re.sub(r"[\u00a0\u200b\ufeff\t\r\n]",
                     "", cleaned)
    cleaned = cleaned.strip(" ")
    cleaned = re.sub(r"[。．｡]", ".", cleaned)
    import unicodedata as _unicodedata
    cleaned = _unicodedata.normalize(
        "NFKC", cleaned).replace("\\", "/")
    cleaned = re.sub(r"(?i)::\$DATA$", "", cleaned)
    cleaned = re.sub(r":\d+(?::\d+)?$", "", cleaned)
    cleaned = "/".join(
        part for part in cleaned.split("/")
        if part != ".hidden")
    wrong = (
        "%20" in raw.lower()
        or raw[:1] in (" ", "\t")
        or any(char in raw for char in
               "\u00a0\u200b\ufeff\t\r\n。．｡")
        or re.match(r"(?i)^file:", raw)
        or re.search(r"(?i)::\$DATA$", normalized)
        or re.search(r":\d+(?::\d+)?$", normalized)
        or re.match(
            r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|"
            r"%[A-Za-z_][A-Za-z0-9_]*%)/", normalized)
        or ".hidden" in normalized.split("/"))
    if wrong:
        entry = _BY_PATH.get(cleaned) or \
            _BY_OWNER_PATH.get(cleaned)
        if entry is None and cleaned.startswith("ext/"):
            tail = "/".join(cleaned.split("/")[2:])
            entry = _BY_OWNER_PATH.get(tail)
        if entry is not None:
            raise ValueError(
                f"docpath: {rel!r} is a wrong spelling "
                f"of owned {entry['path']!r} (owned by "
                f"{entry['owner']}); spell it exactly")
        raise ValueError(
            f"docpath: {rel!r} carries a wrong "
            f"spelling (%20, leading space/tab, "
            f"NBSP/ZWSP, fullwidth dot, file:, "
            f"::$DATA/:line, $HOME/%USERPROFILE%, "
            f"newline, or /.hidden); spell the "
            f"path exactly")
    # Round 17 wrong spellings: %5C, double percent
    # encoding, https/git/ssh/scp-like URL spellings,
    # an ADS colon suffix, invisible characters, and
    # fullwidth letters/slash/backslash.
    raw17 = str(rel)
    invisible = (
        "\u00ad\u034f\u061c\u180e"
        "\u200b\u200c\u200d\u200e\u200f"
        "\u202a\u202b\u202c\u202d\u202e"
        "\u2060\u2061\u2062\u2063\u2064"
        "\u2066\u2067\u2068\u2069\u206a\u206b"
        "\u206c\u206d\u206e\u206f\ufeff"
        "\ufff9\ufffa\ufffb")
    wrong17 = (
        re.search(r"(?i)%5c", raw17)
        or re.search(r"(?i)%25[0-9a-f]{2}", raw17)
        or re.match(
            r"(?i)[a-z][a-z0-9+.-]*://", raw17)
        or re.match(r"[^/@\s]+@[^/:\s]+:", raw17)
        or ":" in normalized
        or any(char in raw17 for char in invisible)
        or any("\ufe00" <= char <= "\ufe0f"
               or ord(char) < 0x20
               or ord(char) == 0x7f
               for char in raw17)
        or any("\uff01" <= char <= "\uff5e"
               or char == "\u3000"
               or "\uffe0" <= char <= "\uffe6"
               for char in raw17)
        or (len(parts) > 1
            and re.fullmatch(
                r"[A-Za-z0-9-]+(\.[A-Za-z]{2,})+",
                parts[0])
            and parts[1].lower() in owners | {"uaoxxx"}))
    if wrong17:
        import unicodedata
        cleaned17 = unicodedata.normalize(
            "NFKC", normalized)
        cleaned17 = "".join(
            char for char in cleaned17
            if char not in invisible
            and not "\ufe00" <= char <= "\ufe0f"
            and ord(char) >= 0x20
            and ord(char) != 0x7f)
        for _ in range(3):
            decoded17 = unquote(cleaned17)
            if decoded17 == cleaned17:
                break
            cleaned17 = decoded17
        cleaned17 = cleaned17.replace("\\", "/")
        cleaned17 = re.sub(
            r"(?i)^[a-z][a-z0-9+.-]*://[^/]*/",
            "", cleaned17)
        cleaned17 = re.sub(
            r"^[^/@\s]+@[^/:\s]+:", "", cleaned17)
        cleaned17 = cleaned17.split(":", 1)[0] \
            if ":" in cleaned17.rsplit("/", 1)[-1] \
            else cleaned17
        entry = None
        segments = [part for part in
                    cleaned17.split("/") if part]
        for start in range(len(segments)):
            candidate = "/".join(segments[start:])
            entry = _BY_PATH.get(candidate) or \
                _BY_OWNER_PATH.get(candidate)
            if entry is not None:
                break
        if entry is not None:
            raise ValueError(
                f"docpath: {rel!r} is a wrong spelling "
                f"of owned {entry['path']!r} (owned by "
                f"{entry['owner']}); spell it exactly")
        raise ValueError(
            f"docpath: {rel!r} carries a wrong "
            f"spelling (%5C, double percent-encoding, "
            f"https/git URL, ADS colon suffix, "
            f"invisible character, or fullwidth "
            f"letters); spell the path exactly")
    # Round 18 wrong spellings: percent-encoding
    # decoding to a structural character or to an
    # owned spelling (judged on the decoded text
    # whether or not it contains a slash -- a root
    # owned file has none), a ;param suffix,
    # further invisible characters, slash/dot
    # lookalikes, homoglyphs and combining marks
    # folding to an owned spelling, and a scp-like
    # git@host/ spelling.
    raw18 = str(rel)
    invisible18 = (
        "\u17b4\u17b5\u180b\u180c\u180d\u180f"
        "\u2065")
    has_invisible18 = any(
        char in invisible18
        or "\U000e0000" <= char <= "\U000e007f"
        or "\U000e0100" <= char <= "\U000e01ef"
        for char in raw18)
    percent_chars = [
        chr(int(match, 16)) for match in
        re.findall(r"%([0-9a-fA-F]{2})", raw18)]
    structural = any(
        char in ":#?; \t\r\n/\\.~@"
        or ord(char) < 0x20 or ord(char) == 0x7f
        for char in percent_chars)
    scp_slash = bool(re.match(
        r"[^/@\s]+@[^/:\s]+/", raw18))
    # Fold lookalikes for comparison with the owned
    # spellings only: slash/dot alternatives,
    # Cyrillic/Greek homoglyphs, combining marks
    # stripped, invisible characters removed.  A
    # folded spelling that names no owned file
    # (cafe\u0301.md) still resolves as a uao path.
    fold_map = {
        "\u2044": "/", "\u29f8": "/", "\u2215": "/",
        "\u29f5": "/", "\u2571": "/", "\u29f6": "/",
        # Round 20 slash lookalikes:
        # docs\u29f7GATES.md, docs\u2572GATES.md.
        "\u29f7": "/", "\u2572": "/",
        "\u2024": ".", "\u2027": ".", "\u00b7": ".",
        "\u30fb": ".", "\u22c5": ".",
        "\u2219": ".",
        # Round 20 dot lookalikes:
        # STATUS\u16ebmd, STATUS\u0701md.
        "\u16eb": ".", "\u0701": ".",
        # Round 21 dot lookalikes, so the
        # percent-UTF8 spelling is judged as
        # the raw one for every dot lookalike
        # (STATUS%E3%80%82md, and the halfwidth
        # U+FF61 folding to U+3002 under NFKD):
        "\u3002": ".", "\uff0e": ".",
        "\uff61": ".", "\u0387": ".",
        # Round 22 dot lookalikes:
        # STATUS\u2022md, STATUS\u066bmd,
        # STATUS\u2e33md, raw and percent-UTF8.
        "\u2022": ".", "\u066b": ".",
        "\u2e33": ".",
        # Round 23 dot lookalikes:
        # STATUS\u2e3cmd, STATUS\U00010a50md,
        # raw and percent-UTF8; and U+A789, the
        # weaker modifier-letter-colon
        # candidate, folded to the dot as
        # declared in the module docstring
        # (STATUS\ua789md).
        "\u2e3c": ".", "\U00010a50": ".",
        "\ua789": ".",
        # Round 24 dot lookalikes, raw and
        # percent-UTF8: U+1803, U+A60E,
        # U+1362, U+166E, U+02F8 and U+FE55
        # (the small colon, folded before
        # NFKD in _fold below because NFKD
        # decomposes it to an ASCII colon);
        # and the five further candidates,
        # decided folded, none left as a
        # remainder: U+104B, U+1735, U+205A,
        # U+16EC, U+0702.
        "\u1803": ".", "\ua60e": ".",
        "\u1362": ".", "\u166e": ".",
        "\u02f8": ".", "\ufe55": ".",
        "\u104b": ".", "\u1735": ".",
        "\u205a": ".", "\u16ec": ".",
        "\u0702": ".",
        # Round 25 dot lookalikes, raw and
        # percent-UTF8: U+1804, U+0703,
        # U+0705, U+205D, U+2059, U+2E31,
        # U+2E30 and U+FE13 (the vertical
        # colon, folded before NFKD in _fold
        # below because NFKD decomposes it
        # to an ASCII colon, as U+FE55 is).
        "\u1804": ".", "\u0703": ".",
        "\u0705": ".", "\u205d": ".",
        "\u2059": ".", "\u2e31": ".",
        "\u2e30": ".", "\ufe13": ".",
        # Round 20 m homoglyphs:
        # STATUS.\u043cmd, STATUS.\u03bcd;
        # round 21: STATUS.\u1d0dd,
        # STATUS.\uab51d.
        "\u043c": "m", "\u03bc": "m",
        "\u00b5": "m", "\u1d0d": "m",
        "\uab51": "m",
        "\u0405": "S", "\u0455": "s",
        "\u0430": "a", "\u0441": "c", "\u0435": "e",
        "\u043e": "o", "\u0440": "p", "\u0445": "x",
        "\u0443": "y", "\u0410": "A", "\u0412": "B",
        "\u0421": "C", "\u0415": "E", "\u041d": "H",
        "\u041a": "K", "\u041c": "M", "\u041e": "O",
        "\u0420": "P", "\u0422": "T", "\u0425": "X",
        "\u0391": "A", "\u0392": "B", "\u0395": "E",
        "\u0397": "H", "\u0399": "I", "\u039a": "K",
        "\u039c": "M", "\u039d": "N", "\u039f": "O",
        "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
        "\u0396": "Z", "\u03bf": "o", "\u03b1": "a",
        "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
        "\u03bd": "v", "\u03c1": "p", "\u03c4": "t",
        "\u03c7": "x", "\u03c5": "u", "\u03c9": "w"}
    import unicodedata as _ud18
    # Round 19 blank/filler characters (U+3164
    # and U+FFA0 fold to U+1160 under NFKD):
    # removed for the owned-spelling comparison
    # only, so a non-owned spelling carrying
    # one still resolves as a uao path.
    blank19 = ("\u1680\ufffc\u115f\u1160"
               "\u2800\u3164\uffa0")

    def _fold(text, drop_m=False,
              mark_as_dot=False):
        """Owned-spelling comparison fold: slash/
        dot/m lookalikes and homoglyphs mapped,
        blank/filler/invisible/control/format
        characters and combining marks removed.
        An m homoglyph is tried both mapped to m
        (STATUS.\u03bcd, the replacement
        spelling) and dropped (STATUS.\u043cmd,
        the insertion spelling before md), so
        either names the owned file.  A combining
        mark is also tried as the dot it stands
        in for (round 21: STATUS%CD%87md, whose
        percent-UTF8 decoding carries a combining
        mark where the dot belongs, judged as
        the raw dot spelling is).  A folded
        spelling naming no owned file
        (notes\u202f.md, cafe\u0301.md) still
        resolves as a uao path."""
        folded_chars = []
        # Round 24: U+FE55 (small colon) folds
        # to the dot before NFKD, which would
        # decompose it to an ASCII colon the
        # fold map no longer sees.  Round 25:
        # U+FE13 (vertical colon) and U+FF1A
        # (fullwidth colon) likewise.
        text = text.replace("\ufe55", ".") \
            .replace("\ufe13", ".") \
            .replace("\uff1a", ".")
        for char in _ud18.normalize("NFKD", text):
            if char in invisible18 \
                    or char in blank19 \
                    or (drop_m and char in (
                        "\u043c", "\u03bc", "\u00b5",
                        "\u1d0d", "\uab51")) \
                    or "\U000e0000" <= char \
                    <= "\U000e007f" \
                    or "\U000e0100" <= char \
                    <= "\U000e01ef" \
                    or _ud18.category(char) in (
                        "Cc", "Cf", "Zs"):
                continue
            if _ud18.category(char).startswith("M"):
                if mark_as_dot:
                    folded_chars.append(".")
                continue
            folded_chars.append(
                fold_map.get(char, char))
        return "".join(folded_chars).replace(
            "\\", "/")

    folded = _fold(normalized)

    def _owned_match(candidate):
        """Owned entry a cleaned candidate names, by
        exact or trailing-segment spelling."""
        candidate = candidate.strip(" \t\r\n")
        segments = [part for part in
                    candidate.split("/") if part]
        for start in range(len(segments)):
            tail = "/".join(segments[start:])
            entry = _BY_PATH.get(tail) or \
                _BY_OWNER_PATH.get(tail)
            if entry is not None:
                return entry
            for candidate_entry in _OWNERSHIP["files"]:
                if tail.lower() in (
                        candidate_entry["path"].lower(),
                        candidate_entry["owner_path"]
                        .lower()):
                    return candidate_entry
        return None

    decoded18 = normalized
    for _ in range(3):
        step = unquote(decoded18)
        if step == decoded18:
            break
        decoded18 = step
    decoded18 = decoded18.replace("\\", "/")
    decoded18 = re.sub(
        r"^[^/@\s]+@[^/:\s]+[/:]", "", decoded18)
    bases18 = [decoded18]
    bases18.append(re.split(
        r"[:#?;\x00-\x1f\x7f]", decoded18,
        maxsplit=1)[0])
    entry18 = None
    for base18 in bases18:
        entry18 = _owned_match(base18)
        if entry18 is not None:
            break
    fold_entry = _owned_match(folded) \
        if folded != normalized else None
    if fold_entry is None:
        folded_drop = _fold(normalized, drop_m=True)
        if folded_drop != normalized:
            fold_entry = _owned_match(folded_drop)
    if fold_entry is None:
        # Round 21: a combining mark standing in
        # for the dot (raw or percent-decoded).
        folded_mark = _fold(
            normalized, mark_as_dot=True)
        if folded_mark != normalized:
            fold_entry = _owned_match(folded_mark)
    # Round 20: judge the fully percent-decoded
    # UTF-8 text with the same fold.  A multi-byte
    # encoding decoding to a blank (U+1680), a dot
    # operator (U+22C5) or a homoglyph (U+0405)
    # folds to the owned spelling it names; a
    # decoded C1 control (U+0085/U+009F) or ZWSP
    # is a wrong spelling as its raw spelling is.
    # A percent encoding decoding to a letter on
    # a non-owned spelling still resolves.
    decoded_fold_entry = None
    decoded_control = False
    # Round 25: a percent encoding decoding to
    # U+FF1A (fullwidth colon) is refused as
    # the raw fullwidth colon is (round 17,
    # unconditional), so the percent spelling
    # cannot resolve where the raw one cannot;
    # the fold above names the owned path when
    # the folded spelling is one.
    decoded_fullwidth_colon = bool(
        percent_chars and "\uff1a" in decoded18)
    if percent_chars and decoded18 != normalized:
        decoded_fold_entry = _owned_match(
            _fold(decoded18)) or _owned_match(
                _fold(decoded18, drop_m=True)) or \
            _owned_match(_fold(
                decoded18, mark_as_dot=True))
        decoded_control = any(
            _ud18.category(char) in ("Cc", "Cf")
            for char in decoded18)
    wrong18 = (
        has_invisible18 or structural or scp_slash
        or ";" in normalized
        or (percent_chars and entry18 is not None)
        or fold_entry is not None
        or decoded_fold_entry is not None
        or decoded_control
        or decoded_fullwidth_colon)
    if wrong18:
        entry = entry18 or fold_entry or \
            decoded_fold_entry or \
            _owned_match(
                normalized.split(";", 1)[0]) or \
            _owned_match(folded)
        if entry is not None:
            raise ValueError(
                f"docpath: {rel!r} is a wrong spelling "
                f"of owned {entry['path']!r} (owned by "
                f"{entry['owner']}); spell it exactly")
        raise ValueError(
            f"docpath: {rel!r} carries a wrong "
            f"spelling (percent-encoded structural "
            f"or control character, ;param suffix, "
            f"invisible or blank/filler character, "
            f"lookalike/homoglyph/combining-mark "
            f"spelling, or git@host/); "
            f"spell the path exactly")
    if decoded != normalized and (
            "/" in decoded or "\\" in str(rel)):
        # docs%2FGATES.md: percent-encoding a path
        # separator is a spelling no census sees.
        raise ValueError(
            f"docpath: {rel!r} is percent-encoded; "
            f"spell the path exactly")
    return None, normalized


def owner_of(rel):
    entry, _normalized = _entry_for(rel)
    return entry["owner"] if entry else None


def docpath(rel):
    entry, normalized = _entry_for(rel)
    if entry is None:
        return ROOT / normalized
    path = ROOT / "ext" / entry["owner"] / entry["owner_path"]
    if not path.exists():
        raise FileNotFoundError(
            f"{entry['path']} is owned by {entry['owner']} and "
            f"expected at {path}; initialise the pinned "
            f"submodules: git submodule update --init")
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
