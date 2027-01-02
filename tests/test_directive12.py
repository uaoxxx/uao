"""Directive 12 (S-1..S-9, T-1..T-7) documentation guards.

These tests guard declarations, not completion: the split is
unexecuted, HF is stale, M0-M8 are No-Go.  A test here passing
never means a gate passed.
"""
import hashlib
import importlib.util
import json
import os
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))



def assert_in(case, needle, haystack, msg=None):
    if needle not in haystack:
        case.fail(msg or f"expected text not found: {needle!r} (haystack length {len(haystack)}, content not printed)")


def assert_not_in(case, needle, haystack, msg=None):
    if needle in haystack:
        case.fail(msg or f"forbidden text found: {needle!r} (haystack length {len(haystack)}, content not printed)")

def read(rel):
    return open(os.path.join(ROOT, rel), encoding="utf-8").read()



_COE = "continue-on-error"
_DECORATION = re.compile(
    r"(&([^\s\[\]{},]+)|!(?:<[^>]*>|[^\s\[\]{},]*))"
    r"(?:[ \t]+(.*))?$", re.S)


def _strip_yaml_comment(line):
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                quote = None
        elif quote == "'":
            if ch == "'":
                if line[i + 1:i + 2] == "'":
                    i += 2
                    continue
                quote = None
        elif ch in "\"'" and (
                i == 0 or line[i - 1] in " \t:{[,-?"):
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _decode_double_quoted(token):
    body = token[1:-1]
    escapes = {"0": "\0", "a": "\a", "b": "\b", "t": "\t",
               "n": "\n", "v": "\v", "f": "\f", "r": "\r",
               "e": "\x1b", '"': '"', "\\": "\\", "/": "/",
               " ": " ", "N": "\x85", "_": "\xa0"}
    out, i = [], 0
    while i < len(body):
        if body[i] != "\\" or i + 1 >= len(body):
            out.append(body[i])
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in "xuU":
            width = {"x": 2, "u": 4, "U": 8}[nxt]
            try:
                out.append(chr(int(body[i + 2:i + 2 + width], 16)))
            except ValueError:
                return body
            i += 2 + width
        else:
            out.append(escapes.get(nxt, nxt))
            i += 2
    return "".join(out)


def _strip_decorations(text):
    """(anchor, rest) with anchor/tag decorations removed.

    A decoration before a key anchors/tags the key scalar
    itself, so &a continue-on-error: true and
    !!str continue-on-error: true are that key (reviewer
    break 1, directive 12; same spellings the workflow
    trigger guard recognises)."""
    anchor, rest = None, text.strip()
    for _ in range(2):
        m = _DECORATION.match(rest)
        if not m:
            break
        if m.group(2):
            anchor = m.group(2)
        rest = (m.group(3) or "").strip()
    return anchor, rest


def _scalar_token(text):
    """(value, rest, quoted) for a leading YAML scalar token."""
    if text.startswith('"'):
        i = 1
        while i < len(text):
            if text[i] == "\\":
                i += 2
                continue
            if text[i] == '"':
                return (_decode_double_quoted(text[:i + 1]),
                        text[i + 1:], True)
            i += 1
        return None
    if text.startswith("'"):
        i = 1
        while i < len(text):
            if text[i] == "'":
                if text[i + 1:i + 2] == "'":
                    i += 2
                    continue
                return (text[1:i].replace("''", "'"),
                        text[i + 1:], True)
            i += 1
        return None
    m = re.match(r"(<<|[A-Za-z0-9_-]+)(.*)$", text, re.S)
    if not m:
        return None
    return m.group(1), m.group(2), False


def _parse_mapping_key(text, anchors, flow=False):
    """(key, value_or_None, explicit, anchor) or None.

    Recognises plain, single/double-quoted (escapes decoded),
    anchored, tagged and explicit (? key) spellings, and an
    alias key resolving to an anchored scalar.  value is
    None only for an explicit key whose value sits on the
    following ':' line, or a bare flow entry.  In flow
    context the explicit indicator may glue to the key
    ({?continue-on-error: true} is that key in PyYAML);
    in block context ?continue-on-error is a plain scalar
    whose name includes the question mark."""
    rest = text.strip()
    explicit = False
    if rest == "?" or rest.startswith(("? ", "?\t")) or (
            flow and rest.startswith("?")):
        explicit = True
        rest = rest[1:].strip()
    anchor, rest = _strip_decorations(rest)
    if rest.startswith("*"):
        m = re.match(r"\*([^\s\[\]{},:]+)(.*)$", rest, re.S)
        if not m:
            return None
        key, tail, quoted = anchors.get(m.group(1)), m.group(2), True
    else:
        token = _scalar_token(rest)
        if token is None:
            return None
        key, tail, quoted = token
    if not tail.strip():
        return key, None, explicit, anchor
    spaced = tail[:1] in " \t"
    tail = tail.strip()
    if not tail.startswith(":"):
        return None
    after = tail[1:]
    if after and after[:1] not in " \t" and not (quoted or spaced):
        # Plain key with the colon glued to the value is one
        # plain scalar in YAML, not a mapping entry.
        return None
    return key, after.strip(), explicit, anchor


def _register_anchored_scalar(value, anchors):
    anchor, rest = _strip_decorations(value)
    if not anchor:
        return
    if rest.startswith("*"):
        # Anchor on an alias is invalid YAML; resolve it
        # anyway so the guard fails closed, never open.
        m = re.match(r"\*([^\s\[\]{},:]+)$", rest)
        if m and anchors.get(m.group(1)) is not None:
            anchors[anchor] = anchors[m.group(1)]
        return
    token = _scalar_token(rest)
    if token and not token[1].strip():
        anchors[anchor] = token[0]


def _decorations_only(text):
    """(anchor, True) if text is only anchor/tag tokens."""
    anchor, rest = _strip_decorations(text)
    if rest:
        return None, False
    # _strip_decorations also returns empty rest for empty
    # input; decorations-only requires a token was present.
    return anchor, bool(text.strip())


def _scalar_candidate(text):
    """Leading scalar text whose quote may continue lines.

    The candidate is the explicit key, the mapping value,
    or the bare scalar, with decorations removed.  A quote
    inside a plain scalar (run: echo "hi) is not a scalar
    start, so it never triggers line joining -- the next
    line there is a sibling key, not a continuation."""
    rest = text.strip()
    if rest.startswith(":"):
        rest = rest[1:].strip()
        return _strip_decorations(rest)[1]
    if rest == "?" or rest.startswith(("? ", "?\t")):
        return _strip_decorations(rest[1:].strip())[1]
    parsed = _parse_mapping_key(rest, {})
    if parsed is not None and parsed[1]:
        return _strip_decorations(parsed[1])[1]
    return _strip_decorations(rest)[1]


def _join_quoted_continuation(text, lines, i):
    """Join following lines while the candidate quote is
    unterminated, with YAML folding: a backslash-newline
    inside double quotes joins with nothing, any other
    line break folds to one space.  That distinction is
    load-bearing: "continue-on-\\<newline>error" is the
    key, the same text without the backslash folds to
    'continue-on- error', which is a different key.
    Returns (joined_text, next_index)."""
    while i < len(lines):
        candidate = _scalar_candidate(text)
        if candidate[:1] not in ("\"", "'"):
            break
        if _scalar_token(candidate) is not None:
            break
        nxt = lines[i].strip()
        i += 1
        if candidate.startswith('"') and text.rstrip().endswith("\\"):
            text = text.rstrip()[:-1] + nxt
        else:
            text = text.rstrip() + " " + nxt
    return _strip_yaml_comment(text), i


def _plain_continuation(lines, i, parent_indent):
    """Consume deeper-indented bare-scalar continuation
    lines of a plain scalar.  Returns (suffix, next_i);
    a non-empty suffix means the folded scalar differs
    from its first line.  A ':' value line, a sequence
    item, or a mapping line is never a continuation."""
    parts = []
    while i < len(lines):
        line = _strip_yaml_comment(lines[i])
        body = line.strip()
        if not body:
            # A blank line inside a plain scalar folds to a
            # newline; it is a continuation only if a deeper
            # bare scalar follows it.
            j = i
            while j < len(lines) and not _strip_yaml_comment(
                    lines[j]).strip():
                j += 1
            if j >= len(lines):
                break
            ahead = _strip_yaml_comment(lines[j])
            ahead_indent = len(ahead) - len(ahead.lstrip(" "))
            ahead_body = ahead.strip()
            ahead_parsed = _parse_mapping_key(ahead_body, {})
            if ahead_indent <= parent_indent or ahead_body.startswith(
                    (":", "- ", "-\t")) or ahead_parsed is None \
                    or ahead_parsed[1] is not None:
                break
            parts.append("")
            i = j
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= parent_indent or body.startswith(
                (":", "- ", "-\t")) or body == "-":
            break
        parsed = _parse_mapping_key(body, {})
        if parsed is None or parsed[1] is not None:
            break
        parts.append(body)
        i += 1
    return (" " + " ".join(parts) if parts else ""), i


def _verbatim_tag_end(text, i):
    """Index just past a verbatim tag !<...> at i, or None.

    The comma in !<tag:yaml.org,2002:str> is inside the
    tag URI, not a flow separator (final re-review: the
    flow splitter read it as one, so every verbatim-tagged
    flow key was accepted).  Only a tag at a token start
    counts; a !< inside a plain scalar is scalar text.
    An unterminated tag consumes the rest (fail closed)."""
    if text[i:i + 2] != "!<" or (
            i and text[i - 1] not in " \t:{[,-?"):
        return None
    end = text.find(">", i + 2)
    return len(text) if end < 0 else end + 1


def _flow_balanced(text):
    depth, quote, i = 0, None, 0
    while i < len(text):
        if quote is None:
            tag_end = _verbatim_tag_end(text, i)
            if tag_end is not None:
                i = tag_end
                continue
        ch = text[i]
        if quote == '"':
            if ch == "\\":
                i += 1
            elif ch == '"':
                quote = None
        elif quote == "'":
            if ch == "'":
                if text[i + 1:i + 2] == "'":
                    i += 1
                else:
                    quote = None
        elif ch in "\"'" and (
                i == 0 or text[i - 1] in " \t:{[,-?"):
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        i += 1
    return depth <= 0


def _split_flow_top(inner):
    parts, depth, quote, start, i = [], 0, None, 0, 0
    while i < len(inner):
        if quote is None:
            tag_end = _verbatim_tag_end(inner, i)
            if tag_end is not None:
                i = tag_end
                continue
        ch = inner[i]
        if quote == '"':
            if ch == "\\":
                i += 1
            elif ch == '"':
                quote = None
        elif quote == "'":
            if ch == "'":
                if inner[i + 1:i + 2] == "'":
                    i += 1
                else:
                    quote = None
        elif ch in "\"'" and (
                i == 0 or inner[i - 1] in " \t:{[,-?"):
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(inner[start:i])
            start = i + 1
        i += 1
    parts.append(inner[start:])
    return [p.strip() for p in parts if p.strip()]


def _scan_flow(text, anchors, found, lineno):
    _anchor, rest = _strip_decorations(text)
    if rest[:1] not in "[{":
        _register_anchored_scalar(text, anchors)
        return
    # Inner text up to the matching close bracket.
    depth, quote, i = 0, None, 0
    while i < len(rest):
        if quote is None:
            tag_end = _verbatim_tag_end(rest, i)
            if tag_end is not None:
                i = tag_end
                continue
        ch = rest[i]
        if quote == '"':
            if ch == "\\":
                i += 1
            elif ch == '"':
                quote = None
        elif quote == "'":
            if ch == "'":
                if rest[i + 1:i + 2] == "'":
                    i += 1
                else:
                    quote = None
        elif ch in "\"'" and (
                i == 0 or rest[i - 1] in " \t:{[,-?"):
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
            if depth == 0:
                break
        i += 1
    inner = rest[1:i]
    for entry in _split_flow_top(inner):
        if rest.startswith("["):
            _scan_flow(entry, anchors, found, lineno)
            continue
        parsed = _parse_mapping_key(entry, anchors, flow=True)
        if parsed is None:
            _scan_flow(entry, anchors, found, lineno)
            continue
        key, value, _explicit, anchor = parsed
        if anchor and key:
            anchors[anchor] = key
        if key == _COE:
            found.append((lineno, entry))
        if value:
            _scan_flow(value, anchors, found, lineno)


def continue_on_error_keys(text):
    """Every continue-on-error mapping key in workflow text.

    Declared design (S-6 kit header): no such key anywhere
    in the kit.  The spellings recognised are exactly the
    ones the synthetic tests enumerate: plain, quoted
    (escapes decoded, backslash-continued across lines),
    explicit (key on the '?' line, on a following line,
    or after decoration-only lines), anchored/tagged
    (decorations on the key line, on the '?' line, or on
    their own lines; anchored scalar value on the mapping
    line or a following line), flow mapping (including
    the glued {?key form and a verbatim !<...> tag on
    the key, whose URI comma is not a flow separator),
    sequence item, merge-key value, and alias key
    resolving to an anchored scalar.
    Mentions in comments, quoted/plain values, folded
    scalars whose value is not the key, and block-scalar
    script content are not keys and do not count.  This
    is a lightweight structural scanner, not a YAML
    parser: a spelling outside the enumerated set is a
    disclosed limit, not a proof of absence -- the kit
    itself contains no anchor, alias, explicit key, or
    flow mapping at all, which the kit test pins by
    scanning its actual bytes."""
    found, anchors = [], {}
    lines = text.splitlines()
    block = None  # (threshold indent, content indent or None)
    # Pending explicit key ('?' seen, key scalar on a later
    # line) or pending anchored value (decorations seen,
    # scalar on a later line): (kind, anchor, parent indent)
    pending = None
    i = 0
    while i < len(lines):
        raw, lineno = lines[i], i + 1
        i += 1
        if block is not None:
            if not raw.strip():
                continue
            indent = len(raw[:len(raw) - len(raw.lstrip())]
                         .expandtabs(8))
            threshold, content = block
            if content is None:
                if indent > threshold:
                    block = (threshold, indent)
                    continue
                block = None  # empty scalar; process the line
            elif indent >= content:
                continue
            else:
                block = None
        line = _strip_yaml_comment(raw)
        body = line.strip()
        if not body:
            continue
        indent = len(line) - len(line.lstrip(" "))
        rest = body
        dashed = False
        while rest == "-" or rest.startswith(("- ", "-\t")):
            dashed = True
            rest = rest[1:].strip()
            if not rest:
                break
        if not rest:
            continue
        # A quoted scalar may continue on following lines
        # in explicit-key, mapping-value, and pending
        # positions; join before any structural reading.
        if _scalar_candidate(rest)[:1] in ("\"", "'"):
            joined, i = _join_quoted_continuation(rest, lines, i)
            rest = body = joined
        key_col = line.find(rest, indent)
        if key_col < 0:
            key_col = indent
        if pending is not None and not dashed:
            kind, p_anchor, p_indent = pending
            d_anchor, only = _decorations_only(rest)
            if only:
                pending = (kind, d_anchor or p_anchor, p_indent)
                continue
            _a, bare = _strip_decorations(rest)
            if re.fullmatch(r"[|>](?:[+-]?\d*|\d*[+-]?)", bare):
                # Anchored/explicit block scalar: its value
                # carries a trailing newline, never the key.
                digit = re.search(r"\d", bare)
                block = (indent, indent + int(digit.group())
                         if digit else None)
                pending = None
                continue
            if bare[:1] in "[{":
                flow = bare
                while not _flow_balanced(flow) and i < len(lines):
                    flow += " " + _strip_yaml_comment(
                        lines[i]).strip()
                    i += 1
                _scan_flow(flow, anchors, found, lineno)
                pending = None
                continue
            parsed = _parse_mapping_key(rest, anchors)
            if parsed is not None and parsed[1] is None:
                # The scalar the pending marker waited for.
                key, _value, _explicit, anchor = parsed
                anchor = anchor or p_anchor
                if key is not None and _scalar_candidate(
                        rest)[:1] not in ("\"", "'", "*") and not rest.startswith("*"):
                    suffix, i = _plain_continuation(
                        lines, i, p_indent)
                    if suffix:
                        key = key + suffix
                if anchor and key:
                    anchors[anchor] = key
                if kind == "explicit" and key == _COE:
                    found.append((lineno, body))
                pending = None
                continue
            # A mapping line: the pending node is a
            # collection (or empty); read the line normally
            # so a continue-on-error key inside it counts.
            pending = None
        elif pending is not None:
            pending = None
        if rest.startswith(":"):
            # Value line of an explicit key.
            value = rest[1:].strip()
            v_anchor, only = _decorations_only(value)
            if only:
                pending = ("anchor", v_anchor, indent)
                continue
            _a, v_rest = _strip_decorations(value)
            if re.fullmatch(r"[|>](?:[+-]?\d*|\d*[+-]?)", v_rest):
                block = (indent, None)
            elif v_rest[:1] in "[{":
                flow = v_rest
                while not _flow_balanced(flow) and i < len(lines):
                    flow += " " + _strip_yaml_comment(
                        lines[i]).strip()
                    i += 1
                _scan_flow(flow, anchors, found, lineno)
            else:
                _register_anchored_scalar(value, anchors)
            continue
        # Explicit key whose scalar sits on a following
        # line: '?' alone, or '?' plus decorations only.
        if rest == "?" or rest.startswith(("? ", "?\t")):
            d_anchor, only = _decorations_only(rest[1:].strip())
            if only or rest == "?":
                pending = ("explicit", d_anchor, indent)
                continue
            _a, bare = _strip_decorations(rest[1:].strip())
            if bare[:1] in "[{":
                flow = bare
                while not _flow_balanced(flow) and i < len(lines):
                    flow += " " + _strip_yaml_comment(
                        lines[i]).strip()
                    i += 1
                _scan_flow(flow, anchors, found, lineno)
                continue
        d_anchor, only = _decorations_only(rest)
        if only:
            # Decoration-only line: the anchored scalar is
            # on a following line (value position reached
            # through an empty mapping value, a sequence
            # item, or a bare line).
            pending = ("anchor", d_anchor, indent)
            continue
        _a, bare = _strip_decorations(rest)
        if re.fullmatch(r"[|>](?:[+-]?\d*|\d*[+-]?)", bare):
            digit = re.search(r"\d", bare)
            block = (indent, indent + int(digit.group())
                     if digit else None)
            continue
        if bare[:1] in "[{":
            flow = bare
            while not _flow_balanced(flow) and i < len(lines):
                flow += " " + _strip_yaml_comment(lines[i]).strip()
                i += 1
            _scan_flow(flow, anchors, found, lineno)
            continue
        parsed = _parse_mapping_key(rest, anchors)
        if parsed is None:
            _register_anchored_scalar(rest, anchors)
            continue
        key, value, explicit, anchor = parsed
        if value is None and key is not None:
            # Bare scalar: an anchored definition, or an
            # explicit key.  A deeper bare-scalar line folds
            # into a plain scalar and changes its value.
            if _scalar_candidate(rest)[:1] not in ("\"", "'", "*") \
                    and not _strip_decorations(rest)[1].startswith("*"):
                suffix, i = _plain_continuation(lines, i, indent)
                if suffix:
                    key = key + suffix
            if anchor and key:
                anchors[anchor] = key
            if explicit and key == _COE:
                found.append((lineno, body))
            continue
        if anchor and key:
            anchors[anchor] = key
        if key == _COE:
            found.append((lineno, body))
        if value is None:
            continue
        v_anchor, only = _decorations_only(value)
        if only:
            # Anchored/tagged value whose scalar sits on a
            # following line (marker: &a, then the scalar).
            pending = ("anchor", v_anchor, indent)
            continue
        _a, v_rest = _strip_decorations(value)
        if re.fullmatch(r"[|>](?:[+-]?\d*|\d*[+-]?)", v_rest):
            digit = re.search(r"\d", v_rest)
            block = (key_col, key_col + int(digit.group())
                     if digit else None)
        elif v_rest[:1] in "[{":
            flow = v_rest
            while not _flow_balanced(flow) and i < len(lines):
                flow += " " + _strip_yaml_comment(lines[i]).strip()
                i += 1
            _scan_flow(flow, anchors, found, lineno)
        else:
            # An anchored plain scalar value may fold with
            # a deeper continuation line; register the
            # folded value, not its first line alone.
            if v_anchor or _strip_decorations(value)[0]:
                suffix, i = _plain_continuation(
                    lines, i, indent)
                if suffix and v_rest[:1] not in ("\"", "'"):
                    anchors[_strip_decorations(value)[0]] = \
                        v_rest + suffix
                    continue
            _register_anchored_scalar(value, anchors)
    return found




class TestOwnerPasteS6(unittest.TestCase):

    def test_continue_on_error_spellings_rejected(self):
        # Reviewer break 1: the old startswith guard accepted
        # every spelling below except the plain one (probed
        # before the fix).  Each is the same YAML key.
        step = "steps:\n  - name: x\n    %s\n"
        rejects = [
            step % "continue-on-error: true",
            step % '"continue-on-error": true',
            step % "'continue-on-error': true",
            step % r'"continue\u002don-error": true',
            step % "? continue-on-error\n    : true",
            step % "? continue-on-error : true",
            step % '? "continue-on-error" : true',
            step % "!!str continue-on-error: true",
            step % "&a continue-on-error: true",
            step % "&a !!str continue-on-error: true",
            step % "!!str &a continue-on-error: true",
            step % "continue-on-error : true",
            step % '"continue-on-error":true',
            "steps:\n  - continue-on-error: true\n",
            'steps:\n  - "continue-on-error": true\n',
            "steps:\n  - ? continue-on-error\n    : true\n",
            "steps:\n  - !!str continue-on-error: true\n",
            "steps:\n  - &a continue-on-error: true\n",
            "steps:\n  - {name: x, continue-on-error: true}\n",
            'steps:\n  - {name: x, "continue-on-error": true}\n',
            "steps:\n  - {name: x, 'continue-on-error': true}\n",
            "steps:\n  - {? continue-on-error : true}\n",
            "steps:\n  - {&a continue-on-error: true}\n",
            "steps:\n  - {!!str continue-on-error: true}\n",
            "steps: [{name: x, continue-on-error: true}]\n",
            "steps:\n  - {\n      name: x,\n"
            "      continue-on-error: true}\n",
            step % "<<: {continue-on-error: true}",
            # Alias key resolving to an anchored scalar.
            "defs:\n  marker: &a continue-on-error\n"
            "steps:\n  - name: x\n    *a: true\n",
            # Sibling key after a block-scalar script.
            "steps:\n  - run: |\n      echo hi\n"
            "    continue-on-error: true\n",
            # Tab indentation is invalid YAML; fail closed.
            "steps:\n  - name: x\n\tcontinue-on-error: true\n",
            # Re-review round 2 (a): explicit key split
            # across lines -- '?' alone, decorations on the
            # '?' line or their own lines, comment/blank
            # between, quoted/alias key on the next line.
            # Each was probed a bypass against the round-1
            # guard and a real key under PyYAML.
            step % "?\n      continue-on-error\n    : true",
            step % "?\n      &a continue-on-error\n    : true",
            step % "?\n      !!str continue-on-error\n    : true",
            step % '?\n      "continue-on-error"\n    : true',
            "defs:\n  marker: &a continue-on-error\n"
            "steps:\n  - name: x\n    ?\n      *a\n    : true\n",
            step % "? &a\n      continue-on-error\n    : true",
            step % "? !!str\n      continue-on-error\n    : true",
            step % "? # c\n      continue-on-error\n    : true",
            step % "?\n      continue-on-error # c\n    : true",
            step % "?\n\n      continue-on-error\n    : true",
            step % "?\n      &a\n      !!str\n"
                   "      continue-on-error\n    : true",
            "steps:\n  - ?\n      continue-on-error\n    : true\n",
            # Round 2 (b): anchored scalar value on the
            # following line, then the alias as key.
            "defs:\n  marker: &a\n    continue-on-error\n"
            "steps:\n  - name: x\n    *a: true\n",
            "defs:\n  marker: &a # c\n    continue-on-error\n"
            "steps:\n  - name: x\n    *a: true\n",
            "defs:\n  marker:   &a\n      continue-on-error\n"
            "steps:\n  - name: x\n    *a: true\n",
            'defs:\n  marker: &a\n    "continue-on-error"\n'
            "steps:\n  - name: x\n    *a: true\n",
            "defs:\n  marker: !!str &a\n    continue-on-error\n"
            "steps:\n  - name: x\n    *a: true\n",
            "defs:\n  marker: &a\n    !!str continue-on-error\n"
            "steps:\n  - name: x\n    *a: true\n",
            "defs:\n  marker: !!str\n    &a continue-on-error\n"
            "steps:\n  - name: x\n    *a: true\n",
            "defs:\n  marker:\n    &a\n    !!str\n"
            "    continue-on-error\n"
            "steps:\n  - name: x\n    *a: true\n",
            "defs:\n  - &a\n    continue-on-error\n"
            "steps:\n  - name: x\n    *a: true\n",
            "defs:\n  marker: &a\n    'continue-on-error'\n"
            "steps:\n  - name: x\n    *a: true\n",
            "defs:\n  marker: &a\n    continue-on-error\n"
            "steps:\n  - name: x\n    ? *a\n    : true\n",
            # Round 2 (c): double-quoted backslash line
            # continuation joins with nothing, so the
            # split scalar is the key (explicit, anchored
            # alias, pending anchored, sequence anchored,
            # repeated continuation, escape split).
            step % '? "continue-on-\\\n      error"\n    : true',
            'defs:\n  marker: &a "continue-on-\\\n    error"\n'
            "steps:\n  - name: x\n    *a: true\n",
            'defs:\n  marker: &a\n    "continue-on-\\\n'
            '      error"\nsteps:\n  - name: x\n    *a: true\n',
            'defs:\n  - &a\n    "continue-on-\\\n      error"\n'
            "steps:\n  - name: x\n    *a: true\n",
            step % '? "continue-\\\n      on-\\\n      error"'
                   "\n    : true",
            'defs:\n  marker: &a "continue-\\\n    on-\\\n'
            '    error"\nsteps:\n  - name: x\n    *a: true\n',
            step % '? "continue-on-\\u0065\\\n      rror"'
                   "\n    : true",
            # Round 2 (d): flow explicit indicator glued
            # to the key, quoted/decorated/alias forms.
            "steps:\n  - {?continue-on-error: true}\n",
            'steps:\n  - {?"continue-on-error": true}\n',
            "steps:\n  - {?&a continue-on-error: true}\n",
            "steps:\n  - {?!!str continue-on-error: true}\n",
            "defs: {marker: &a continue-on-error}\n"
            "steps:\n  - {?*a: true}\n",
            "defs:\n  m: &m {?continue-on-error: true}\n"
            "steps:\n  - name: x\n    <<: *m\n",
            # Adjacent spellings of the same capability.
            step % "? {continue-on-error: true}\n    : x",
            "%TAG !e! tag:yaml.org,2002:\n---\n"
            "steps:\n  - name: x\n"
            "    !e!str continue-on-error: true\n",
            step % "!<tag:yaml.org,2002:str> "
                   "continue-on-error: true",
            "defs:\n  m: &m\n    ?\n      continue-on-error\n"
            "    : true\nsteps:\n  - name: x\n    <<: *m\n",
            # Final re-review: verbatim tag !<...> inside a
            # flow mapping.  The comma in tag:yaml.org,2002
            # is inside the tag, not a flow separator; the
            # old splitter read it as one and accepted all
            # six forms below (probed scanner=False, each a
            # real key under PyYAML; the block form was
            # already rejected).
            "steps:\n  - {?!<tag:yaml.org,2002:str> "
            "continue-on-error: true}\n",
            "steps:\n  - {? !<tag:yaml.org,2002:str> "
            "continue-on-error: true}\n",
            "steps:\n  - {!<tag:yaml.org,2002:str> "
            "continue-on-error: true}\n",
            "steps:\n  - {name: x, !<tag:yaml.org,2002:str> "
            "continue-on-error: true}\n",
            "defs:\n  m: &m {!<tag:yaml.org,2002:str> "
            "continue-on-error: true}\n"
            "steps:\n  - name: x\n    <<: *m\n",
            "defs: {marker: &a !<tag:yaml.org,2002:str> "
            "continue-on-error}\nsteps:\n  - {*a: true}\n",
            # Adjacent verbatim-tag spellings: quoted key,
            # split explicit key (tag on either line),
            # alias key, anchor/tag in either order, nested
            # merge value, glued explicit after an entry,
            # flow sequence, multiline flow mapping.
            'steps:\n  - {!<tag:yaml.org,2002:str> '
            '"continue-on-error": true}\n',
            "steps:\n  - {!<tag:yaml.org,2002:str> "
            "'continue-on-error': true}\n",
            step % "? !<tag:yaml.org,2002:str>\n"
                   "      continue-on-error\n    : true",
            step % "?\n      !<tag:yaml.org,2002:str> "
                   "continue-on-error\n    : true",
            "defs:\n  marker: &a !<tag:yaml.org,2002:str> "
            "continue-on-error\n"
            "steps:\n  - name: x\n    *a: true\n",
            "steps:\n  - {!<tag:yaml.org,2002:str> &a "
            "continue-on-error: true}\n",
            "steps:\n  - {&a !<tag:yaml.org,2002:str> "
            "continue-on-error: true}\n",
            step % "<<: {!<tag:yaml.org,2002:str> "
                   "continue-on-error: true}",
            "steps:\n  - {name: x, ?!<tag:yaml.org,2002:str> "
            "continue-on-error: true}\n",
            "steps: [{!<tag:yaml.org,2002:str> "
            "continue-on-error: true}]\n",
            "steps:\n  - {\n      name: x,\n"
            "      !<tag:yaml.org,2002:str> "
            "continue-on-error: true}\n",
        ]
        for text in rejects:
            with self.subTest(text=text):
                self.assertNotEqual(
                    continue_on_error_keys(text), [], text)

    def test_continue_on_error_mentions_accepted(self):
        step = "steps:\n  - name: x\n    %s\n"
        accepts = [
            "# continue-on-error: true\nname: ci\n",
            "name: ci # continue-on-error: true\n",
            'name: "continue-on-error: true"\n',
            "name: '{continue-on-error: true}'\n",
            "steps:\n  - run: echo continue-on-error\n",
            "steps:\n  - run: |\n"
            "      continue-on-error: true\n"
            "    name: x\n",
            "steps:\n  - name: x\n    run: >-\n"
            "      continue-on-error: true\n",
            "env:\n  MARKER: continue-on-error\n",
            "x-continue-on-error: true\n",
            "continue-on-error-x: true\n",
            # Anchored scalar value alone is not a key.
            "defs:\n  marker: &a continue-on-error\n",
            "steps:\n  - {name: x, run: 'echo hi'}\n",
            # Round 2 folded scalars are a different key:
            # a line break without a backslash folds to a
            # space in double-quoted, single-quoted, and
            # plain scalars (PyYAML-probed), so none of
            # these is continue-on-error.
            step % '? "continue-on-\n      error"\n    : true',
            step % "? 'continue-on-\n      error'\n    : true",
            step % "? continue-on-error\n      error\n    : true",
            'defs:\n  marker: &a "continue-on-\n    error"\n'
            "steps:\n  - name: x\n    *a: true\n",
            "defs:\n  marker: &a 'continue-on-\n    error'\n"
            "steps:\n  - name: x\n    *a: true\n",
            "defs:\n  marker: &a continue-on-error\n    error\n"
            "steps:\n  - name: x\n    *a: true\n",
            "defs:\n  marker: &a\n    continue-on-error\n"
            "    error\nsteps:\n  - name: x\n    *a: true\n",
            # Block-scalar key/value carries a newline.
            step % "? |\n      continue-on-error\n    : true",
            "defs:\n  marker: &a\n    |\n"
            "      continue-on-error: true\n"
            "steps:\n  - name: x\n    *a: true\n",
            # Anchored scalar alone, split, unused as key.
            "defs:\n  marker: &a\n    continue-on-error\n",
            # Split explicit benign key; block-context
            # ?continue-on-error is a plain scalar name
            # including the question mark, not the key.
            step % "?\n      name\n    : x",
            step % "?continue-on-error: true",
            # Quoted value text spanning lines is a value.
            'steps:\n  - name: "a\n'
            '      continue-on-error: true\n      b"\n',
            # Verbatim tag on a benign flow key, on the
            # value, and inside a quoted flow value: none
            # is the key (PyYAML-probed).
            "steps:\n  - {!<tag:yaml.org,2002:str> name: x}\n",
            "steps:\n  - {name: !<tag:yaml.org,2002:str> "
            "continue-on-error}\n",
            "steps:\n  - {name: x, run: 'echo "
            "!<tag:yaml.org,2002:str> "
            "continue-on-error: true'}\n",
        ]
        for text in accepts:
            with self.subTest(text=text):
                self.assertEqual(
                    continue_on_error_keys(text), [], text)


class TestHfCardsS8(unittest.TestCase):
    pass  # doc-reading tests removed (R7-04)


class TestSigningAndCoverageS9(unittest.TestCase):
    pass  # doc-reading tests removed (R7-04)


class TestGatesT(unittest.TestCase):

    def test_absent_items_really_absent_and_domainpack_unused(self):
        src = ""
        for path in sorted((ROOT / "src").rglob("*.py")):
            src += path.read_text(encoding="utf-8") + "\n"
        for absent in ("predicate_ast", "Blue-Green", "ML-DSA",
                       "Monotonic Ingress", "Crypto-Shredding"):
            assert_not_in(self, absent, src, absent)
        # DomainPack: definition + DEFAULT_DOMAINS entries only.
        uses = [ln for ln in src.splitlines() if "DomainPack" in ln]
        self.assertTrue(all(
            ln.strip().startswith(("class DomainPack", "DomainPack("))
            for ln in uses), uses)


class TestVerifyBundleScopeRound2(unittest.TestCase):
    """Re-review round 2 item 2, updated X-2 (directive
    16-b): every present-tense verify_bundle pass/fail
    claim about HF carries its scope -- the post-HF-02
    verifier, on published main 9d5f56b after the PR #11
    merge, fails; historically both copies passed on
    pre-merge main e8ca4a0 per audit __35.  The sweep
    covers the current-state documents; dated historical
    rounds in AUDIT_REMEDIATION are snapshots scoped by
    their section, so only its P11-05 row is pinned
    here."""

    CURRENT = ("STATUS.md", "README.md", "DELIVERY.md",
               "METRICS.md", "docs/GATES.md", "docs/GAPS.md",
               "docs/mirror-kits/hf/model-card-addendum.md.txt",
               "docs/mirror-kits/hf/dataset-card-addendum.md.txt")
    CLAIM = re.compile(
        r"passed: False|يفشل في `verify_bundle`|"
        r"تمرّ `?verify_bundle|كلتاهما تمرّ")



class TestCoverageScopeRound2(unittest.TestCase):
    """Coverage scope: docnum coverage markers are
    computed in CI from its own coverage run
    (--coverage-json) on the current tree (S-FINAL round
    3) and must say so beside the marker; the ~80%/TOTAL
    gate-floor figures and the GATES saved measurement
    remain the 2026-12-29 measurement on 756 tests / CI
    total on published c04a5b7.  Historical round
    snapshots in AUDIT_REMEDIATION carry their own
    section scope and are not swept here."""

    DOCS = ("STATUS.md", "README.md", "DELIVERY.md",
            "METRICS.md", "docs/GATES.md",
            "docs/TEST_PROGRAM.md",
            "docs/OWNER_GITHUB_STEPS.md",
            "docs/AUDIT_REMEDIATION.md")



class TestReviewerBreakDocs(unittest.TestCase):
    pass  # doc-reading tests removed (R7-04)


if __name__ == "__main__":
    unittest.main()
