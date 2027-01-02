"""S-FINAL guards: ownership, no duplication, docpaths, README, CI.

Replaces the pre-split inventory tests (their subject -- the
52-row plan table and reader census in docs/REPO_SPLIT_PLAN.md --
moved to uao-doc; ownership.json is now the machine list).
"""
import hashlib
import importlib.util
import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from _docpaths import (assert_in, assert_not_in, docpath,
                       doc_text, owned_paths)  # noqa: E402


def load_check():
    spec = importlib.util.spec_from_file_location(
        "repo_split_inventory",
        ROOT / "scripts" / "repo_split_inventory.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Mirror workflow kits the owner pastes (round 8 pin):
# the exact bytes each mirror's .github/workflows/
# docs-ci.yml must carry, checked against the ext/
# working trees and inside the post-merge simulation
# against the archived HEAD trees, so a kit edited
# without updating this pin (and the PR bodies that
# quote it) reddens instead of being pasted stale.
MIRROR_WORKFLOW_SHA256 = {
    "uao-doc":
        "b2dd0385c06cf0828b524c78c115868c60d596eda0c775426ce134e49fd96235",
    "uao-map":
        "71ba0422c06f94bb2244d3dc4d135152e148c54e4a8a9f2e39583696fb845299"}

# The uao workflow kit the owner pastes, pinned the same
# way (round 9): checked against the working tree, the
# archived HEAD tree and the simulated post-merge tree,
# so a step/trigger edit without updating this pin (and
# the PR body quoting it) reddens instead of being
# pasted stale.
UAO_WORKFLOW_SHA256 = \
    "3c8775b49d7de6c858641143d86e2153cd2f7028205e8b99cc78abd80048f321"



# --- README timelessness guard (S-FINAL round 3, ح-4).
# A README claim that is true only before the owner paste /
# gitlinks / merge becomes false after them, and a guard
# requiring the pre-state phrasing then forces the false
# claim to stay.  The READMEs therefore state conditions
# ("متى وُجدت gitlinks", "غيابه يعني أن لصق المالك معلّق")
# instead of present state, and this guard bans the
# unconditional present-state spellings in either state.
# Declared limit: a phrase net -- a present-state claim in
# other wording escapes it; the auditor's reading judges.
_PRESENT_STATE_CLAIMS = (
    "الحالة الآن", "الربط غير قائم بعد",
    "مفتوحة غير مدموجة", "مفتوح غير مدموج",
    "لا يعمل بعد", "لا تقوم إلا بعد",
    "قبل ذلك ما زالت نسخ", "انحراف معلن",
    "الصياغة النهائية لهذا الملف بعد الدمج",
    "سيُربط هنا", "سيربط هذا المستودع",
    # Round 4: unconditional sole-ownership / no-copy /
    # byte-identical / branch-protection present claims.
    "هذا المستودع مالك هذا المحتوى",
    "ولا نسخ بين المستودعات",
    "نسخة مطابقة بايتيًا من النسخة في",
    "خطوة مالك بعد الدمج",
    # Round 11: the bare (خاص) tag is an
    # unconditional present-state claim; the
    # conditional (خاص ما لم يقرر المالك جعله
    # عامًا) is required instead.
    "(خاص)")


def readme_problems(text, required):
    problems = [f"present-state claim: {phrase}"
                for phrase in _PRESENT_STATE_CLAIMS
                if phrase in text]
    problems += [f"missing conditional: {phrase}"
                 for phrase in required
                 if phrase not in text]
    return problems



def workflow_leak_problems(wf):
    """Structural guard over the uao workflow (round 6).

    The v3 verifier step captures stdout/stderr; no other
    line may reference the captured variables or anything
    under ext/, except the exact allowed lines below
    (full-line patterns, not a grep -q / wc -l substring
    exemption a `cat "$err"; grep -q x` line could hide
    behind).  Renaming the capture (log="$err", cp to a
    literal file, read < "$err") taints the new name/file
    or is itself a referencing line.  Round 8: ext as a
    path component in any spelling (find ./ext, find
    $PWD/ext, ${PWD}/ext), indirect expansion through a
    chain or a readonly/declare/local/typeset name-holder
    (echo "${!x}"), a nameref declared before it is
    assigned (declare -n r; r=err; echo "$r"), and
    whole-environment dumps (declare/typeset/local -p,
    set alone, and export/declare -x of a capture name
    followed by env/printenv/export/compgen -e, which
    print the exported value).  Round 9: commands bound
    on one line by ;, &&, || or | are tracked segment by
    segment (echo x; x=err, true && export err,
    echo x; declare -p), a recursive walk of the repo
    root reaches ext/ without naming it (find .,
    grep -R .), fragmented quoting still spells ext
    (e''xt, e"x"t), and += appends are tracked through
    literal values (x=e; x+=rr; cat "${!x}").  Round
    10: a dump bound behind a keyword, parenthesis, !,
    time, command, builtin or a function definition
    (if true; then declare -p; fi, (set), ! env after
    export, f() { declare -p; }), a capture name
    assigned through an array/associative array,
    printf -v, read/mapfile, for/select, or a default
    expansion (a=(err); cat "${!a[0]}", printf -v x
    err, for x in err, x=${y:-err}), printenv naming
    an exported capture (export out err; printenv
    out), ext spelled by glob/escape or entered by cd
    (cat e?t/..., cat */uao-doc/...), a root walk by
    ls -R/tree/rg/tar/zip/cp -r/du or find/grep over
    ../~/$HOME, a walk inside command/process
    substitution (cat $(find . ...)), git submodule
    foreach (runs inside ext/), and an
    upload-artifact path naming the root or ext/.
    Round 11: a root glob naming no ext at all
    (cat */uao-*/, cat */*/STATUS.md, for/cd over
    */, grep -r */, find */, ls -R */ -- a bare
    wildcard first component reaches into ext/),
    git ls-files --recurse-submodules piped to a
    reader, an indirect chain through a value
    (x=err; y=$x; cat ${!y}), export followed by a
    bare declare/typeset -x, a bare readonly -p,
    and an upload-artifact path naming
    ${{ github.workspace }} (any spacing, with a
    trailing /** or /*).  Round 12: ext spelled by
    brace expansion ({e..g}xt, e{x}t), a POSIX glob
    class ([[:alpha:]]xt), ANSI-C quoting with hex
    or octal escapes ($'e\\x78t', $'\\145xt'), or a
    parameter transform of a literal value
    (x=EXT, cat ${x,,}/...; x=extx, ${x%?};
    x=xeext, ${x#xe}; x=aext, ${x:1}; the same
    transforms yielding a capture name for ${!y}),
    and an upload-artifact path naming
    ${{ runner.workspace }} or
    ${{ env.GITHUB_WORKSPACE }} (any spacing, alone
    or with a trailing /** or /*, inline or in a
    path block; a scoped .../src path stays clean).
    Round 13: pattern substitution and @-transforms
    of a literal (${x/a/e}, ${x//a/x}, ${x@L}) and an
    arithmetic substring offset (${x:1+0});
    declare/typeset -l/-u case attributes; a literal
    arriving through an array/subscript, for/select,
    printf -v (format included), read, a default
    expansion (${y:-EXT}), a nameref to a literal
    variable, a workflow env: value, or an echo/
    printf command substitution, then transformed;
    bare declare/typeset, a dump inside process
    substitution (cat <(declare -p)), and env/
    printenv with -0 or a /usr/bin/ path after an
    export; upload-artifact roots ./**, ./*, ./.
    workspace/./**, /**/**, $PWD and ${PWD}/**,
    inline or in a path block; and a [^...] glob
    negation and extglob e@(x)t after shopt -s
    extglob.  Round 14: mapfile/readarray/read -a
    and IFS= read channels then a transform, a cat
    herestring command substitution (x=$(cat <<<
    EXT)), positional parameters (set -- EXT then
    ${1,,}; set -- e x t then $1$2$3), an array
    joined under IFS= (a=(e x t), IFS=, ${a[*]}),
    ${a[@],,} over a=(EXT), an indirect transform
    (x=EXT; y=x; ${!y,,}), getopts OPTARG (explicit
    arguments or the positional parameters), and
    export of a computed capture name (x=err;
    export $x; env); extglob alternation e@(x|y)t,
    a variable-name expansion naming a capture
    (${!e*}), and an upload-artifact path resolving
    through .. to the root (src/../**, src/..,
    a/b/../../**), with a negated !ext/** upload
    pattern (alone, or excluding ext from a root
    pattern in the same path block) clean.  Round
    15: upload-artifact pattern order (a negation
    before a positive root/ext pattern re-includes
    ext; only a later negation excludes it) and a
    computed upload path through matrix/env values
    or a YAML anchor alias; shell channels building
    a literal in a loop (for c in e x t; y+=$c), a
    function body judged at its call with the
    literal arguments ($1, ${@,,}), set then shift,
    mapfile -O origin, read -N/-n truncation,
    printf hex/octal escapes, and rev/tr in a
    command substitution or pipeline.  Round 16: a
    single-line run: prefix does not invalidate
    literal folding (run: x=EXT then cat ${x,,}/...,
    - run: x=EXT; cat ${x,,}/...), a backslash
    continuation folds (cat e\\ / xt/...), and a
    literal base64/openssl-base64 payload decoded
    into execution (echo <b64> | base64 -d | sh,
    openssl enc -base64 -d, x=$(... | base64 -d);
    eval "$x") is judged decoded; a payload decoding
    to a scoped src command stays clean.
    Declared limit: a
    shell spelling net over this workflow file -- a step
    running a program that itself prints private content
    (a script changed to print, python -c with a computed
    path naming no ext literal, a variable whose value is
    computed at runtime rather than assigned from the
    capture or its name, eval of a computed string, a
    dump through a computed command name)
    escapes it; the leak guard over tests/scripts and
    the auditor's reading are the other nets."""
    import re as _re
    problems = []
    if "2>&1" in wf:
        problems.append("workflow merges stderr into stdout")
    if _re.search(r"\bset\s+-[a-z]*x", wf) or \
            "bash -x" in wf or "sh -x" in wf:
        problems.append("workflow traces with set -x")
    allowed = [
        _re.compile(r'^err="\$\(mktemp\)"$'),
        _re.compile(
            r'^if out="\$\(python ext/uao-map/roadmap/'
            r'v3/tools/verify_roadmap_v3\.py '
            r'2>"\$err"\)"; then$'),
        _re.compile(
            r"""^printf '%s\\n' "\$out" \| grep -q """
            r'"179 passed, 0 failed"$'),
        _re.compile(
            r'^echo "verify_roadmap_v3: 179 passed, '
            r'0 failed \(stdout/stderr not printed\)"$'),
        _re.compile(
            r'^echo "verify_roadmap_v3 FAILED rc=\$rc '
            r'stderr_lines=\$\(wc -l < "\$err"\) '
            r'\(stderr not printed: private source '
            r'lines\)"$'),
        _re.compile(
            r'^GIT_SSH_COMMAND="ssh -i \$keydir/'
            r'(uao-doc|uao-map) -o IdentitiesOnly=yes '
            r'-o StrictHostKeyChecking=accept-new" \\$'),
        _re.compile(
            r'^git submodule update --init -- '
            r'ext/(uao-doc|uao-map)$'),
        _re.compile(
            r'^- name: Roadmap v3 bundle verifier via '
            r'ext/uao-map \(exit 0, 179/179\)$'),
        # The joined form of the two allowed
        # GIT_SSH_COMMAND continuation lines above
        # (round 16 folding adds it as an extra
        # judged line; exact owner pairs only).
        _re.compile(
            r'^GIT_SSH_COMMAND="ssh -i \$keydir/'
            r'uao-doc -o IdentitiesOnly=yes '
            r'-o StrictHostKeyChecking=accept-new" '
            r'git submodule update --init -- '
            r'ext/uao-doc$'),
        _re.compile(
            r'^GIT_SSH_COMMAND="ssh -i \$keydir/'
            r'uao-map -o IdentitiesOnly=yes '
            r'-o StrictHostKeyChecking=accept-new" '
            r'git submodule update --init -- '
            r'ext/uao-map$'),
    ]
    tainted_vars = {"err", "out"}
    # Names holding the NAME of a tainted variable, for
    # indirect expansion ${!x} (round 7): x=err, then
    # cat "${!x}" reads the capture file.
    indirect_vars = set()
    tainted_files = set()
    # Round 8: namerefs declared before assignment
    # (declare -n r; r=err), and capture names exported
    # into the environment (export err / declare -x err),
    # which a later env/printenv/export dump prints.
    nameref_names = set()
    exported_tainted = set()
    # Literal values, so += can be folded (round 9):
    # x=e; x+=rr makes x name the capture variable, and
    # p=e; p+=xt/... makes p an ext/ path.
    literal_vars = {}
    # Round 13 state: declare/typeset -l/-u case
    # attributes by name, nameref targets by name
    # (declare -n r=y, so a later y=EXT is r's value),
    # and whether shopt -s extglob has run (e@(x)t is
    # a literal filename before it, a pattern after).
    case_attrs = {}
    nameref_targets = {}
    extglob_on = [False]
    # Round 14: IFS state for ${a[*]} / $* joins and
    # read splitting (IFS= joins a=(e x t) to ext);
    # a prefix IFS= on one segment is temporary.
    ifs_state = [" \t\n"]
    ifs_persistent = [" \t\n"]
    ifs_restore = [False]
    # Round 15: literal values a for/select loop
    # variable takes, in order, so a body building
    # y+=$c folds iteration by iteration.
    loop_values = {}

    def decode_ansi_c(text):
        # ANSI-C quoting spells ext with escapes
        # (round 12): $'e\x78t' (hex), $'\145xt' and
        # $'e\170t' (octal).  Decode $'...' to the
        # word it denotes; $'src' and $'e\x79t' (eyt)
        # stay clean.  An unknown escape keeps its
        # backslash, as bash does.
        escapes = {"a": "\a", "b": "\b", "e": "\x1b",
                   "E": "\x1b", "f": "\f", "n": "\n",
                   "r": "\r", "t": "\t", "v": "\v",
                   "\\": "\\", "'": "'", '"': '"',
                   "?": "?"}

        def repl(match):
            body, out, i = match.group(1), [], 0
            while i < len(body):
                if body[i] != "\\" or i + 1 >= len(body):
                    out.append(body[i])
                    i += 1
                    continue
                nxt = body[i + 1]
                if nxt == "x":
                    digits = _re.match(
                        r"[0-9a-fA-F]{1,2}",
                        body[i + 2:])
                    if digits:
                        out.append(chr(int(
                            digits.group(0), 16)))
                        i += 2 + len(digits.group(0))
                        continue
                elif nxt in "01234567":
                    digits = _re.match(
                        r"[0-7]{1,3}", body[i + 1:])
                    out.append(chr(int(
                        digits.group(0), 8) & 0xFF))
                    i += 1 + len(digits.group(0))
                    continue
                elif nxt in "uU":
                    width = 4 if nxt == "u" else 8
                    digits = body[i + 2:i + 2 + width]
                    if len(digits) == width and all(
                            char in "0123456789abcdef"
                            "ABCDEF" for char in digits):
                        out.append(chr(int(digits, 16)))
                        i += 2 + width
                        continue
                out.append(escapes.get(nxt, "\\" + nxt))
                i += 2
            return "".join(
                char if char.isprintable() else " "
                for char in out)

        return _re.sub(r"\$'((?:\\.|[^'\\])*)'",
                       repl, text)

    _POSIX_CLASSES = {
        "alpha": "A-Za-z", "digit": "0-9",
        "alnum": "A-Za-z0-9", "lower": "a-z",
        "upper": "A-Z", "xdigit": "A-Fa-f0-9",
        "space": r"\s", "blank": r" \t",
        "cntrl": r"\x00-\x1f\x7f",
        "graph": "!-~", "print": " -~",
        "punct": r"!-/:-@\[-`{-~"}

    def glob_regex(pattern):
        # Glob to regex, including POSIX classes
        # (round 12): [[:alpha:]]xt matches ext,
        # [[:digit:]]xt does not.  fnmatch has no
        # POSIX classes, so translate by hand.
        # Round 13: [^...] negates like [!...]
        # ([^[:digit:]]xt matches ext), and with
        # extglob on, @(x)/?(x)/*(x)/+(x)/!(x) are
        # pattern operators (e@(x)t matches ext,
        # e@(y)t does not); with extglob off they
        # are literal characters.
        out, i = [], 0
        while i < len(pattern):
            char = pattern[i]
            if extglob_on[0] and char in "@?*+!" and \
                    i + 1 < len(pattern) and \
                    pattern[i + 1] == "(":
                level, end = 0, None
                for j in range(i + 1, len(pattern)):
                    if pattern[j] == "(":
                        level += 1
                    elif pattern[j] == ")":
                        level -= 1
                        if level == 0:
                            end = j
                            break
                if end is not None:
                    inner = pattern[i + 2:end]
                    alternatives, level, current = \
                        [], 0, []
                    for inner_char in inner:
                        if inner_char == "(":
                            level += 1
                        elif inner_char == ")":
                            level -= 1
                        if inner_char == "|" and \
                                level == 0:
                            alternatives.append(
                                "".join(current))
                            current = []
                        else:
                            current.append(inner_char)
                    alternatives.append(
                        "".join(current))
                    group = "(?:%s)" % "|".join(
                        glob_regex(alternative)
                        for alternative in alternatives)
                    if char == "!":
                        # !(x) matches any string but
                        # x: refuse when an alternative
                        # plus the rest of the pattern
                        # would consume the remainder.
                        rest = glob_regex(
                            pattern[end + 1:])
                        out.append(
                            "(?!(?:%s)%s$).*?%s"
                            % ("|".join(
                                glob_regex(alternative)
                                for alternative
                                in alternatives),
                               rest, rest))
                        return "".join(out)
                    out.append(group + {
                        "@": "", "?": "?",
                        "*": "*", "+": "+"}[char])
                    i = end + 1
                    continue
            if char == "*":
                out.append(".*")
                i += 1
            elif char == "?":
                out.append(".")
                i += 1
            elif char == "\\" and i + 1 < len(pattern):
                out.append(_re.escape(pattern[i + 1]))
                i += 2
            elif char == "[":
                j = i + 1
                negate = j < len(pattern) and \
                    pattern[j] in ("!", "^")
                if negate:
                    j += 1
                if j < len(pattern) and pattern[j] == "]":
                    j += 1
                while j < len(pattern):
                    if pattern.startswith("[:", j):
                        end = pattern.find(":]", j)
                        if end != -1:
                            j = end + 2
                            continue
                    if pattern[j] == "]":
                        break
                    j += 1
                if j >= len(pattern):
                    out.append(_re.escape(char))
                    i += 1
                    continue
                body, k = [], i + 1 + (1 if negate else 0)
                while k < j:
                    if pattern.startswith("[:", k):
                        end = pattern.find(":]", k)
                        name = pattern[k + 2:end] \
                            if end != -1 else ""
                        if name in _POSIX_CLASSES:
                            body.append(
                                _POSIX_CLASSES[name])
                            k = end + 2
                            continue
                    body.append(
                        "\\" + pattern[k]
                        if pattern[k] in "\\]^"
                        else pattern[k])
                    k += 1
                out.append("[" + ("^" if negate else "")
                           + "".join(body) + "]")
                i = j + 1
            else:
                out.append(_re.escape(char))
                i += 1
        return "".join(out)

    def glob_match(value, pattern):
        return _re.fullmatch(
            glob_regex(pattern), value,
            flags=_re.DOTALL) is not None

    def brace_expand(part, depth=0):
        # Brace expansion (round 12): {e..g}xt
        # expands through ext, e{x}t and {ext,src}
        # name ext among their alternatives;
        # {a..c}xt and e{y}t do not.  A brace after
        # $ is a parameter/GitHub expression, not
        # brace expansion, and is left alone.
        if depth > 4:
            return [part]
        start = None
        for i, char in enumerate(part):
            if char == "{" and \
                    (i == 0 or part[i - 1] != "$"):
                start = i
                break
        if start is None:
            return [part]
        level, end = 0, None
        for i in range(start, len(part)):
            if part[i] == "{":
                level += 1
            elif part[i] == "}":
                level -= 1
                if level == 0:
                    end = i
                    break
        if end is None:
            return [part]
        inner = part[start + 1:end]
        alternatives = None
        char_range = _re.fullmatch(
            r"(.)\.\.(.)(?:\.\.(-?\d+))?", inner)
        num_range = _re.fullmatch(
            r"(-?\d+)\.\.(-?\d+)(?:\.\.(-?\d+))?",
            inner)
        if char_range and not inner[0].isdigit():
            lo, hi = ord(char_range.group(1)), \
                ord(char_range.group(2))
            step = int(char_range.group(3) or 1)
            step = abs(step) or 1
            values = range(lo, hi + 1, step) \
                if lo <= hi else range(lo, hi - 1, -step)
            alternatives = [chr(value)
                            for value in values][:64]
        elif num_range:
            lo, hi = int(num_range.group(1)), \
                int(num_range.group(2))
            step = abs(int(num_range.group(3) or 1)) or 1
            values = range(lo, hi + 1, step) \
                if lo <= hi else range(lo, hi - 1, -step)
            alternatives = [str(value)
                            for value in values][:64]
        elif "," in inner:
            alternatives, level, current = [], 0, []
            for char in inner:
                if char == "{":
                    level += 1
                elif char == "}":
                    level -= 1
                if char == "," and level == 0:
                    alternatives.append("".join(current))
                    current = []
                else:
                    current.append(char)
            alternatives.append("".join(current))
        else:
            # e{x}t: a single alternative still
            # spells the word (round 12).
            alternatives = [inner]
        expansions = []
        for alternative in alternatives[:64]:
            expansions += brace_expand(
                part[:start] + alternative
                + part[end + 1:], depth + 1)
            if len(expansions) >= 128:
                break
        return expansions[:128]

    def _arith(expr):
        # Integer arithmetic for a substring offset
        # (round 13: ${x:1+0}); names read their
        # literal numeric value, anything else is
        # unknown and returns None.
        expr = expr.strip()
        if _re.fullmatch(r"-?\d+", expr):
            return int(expr)
        tokens = _re.findall(
            r"\d+|[A-Za-z_][A-Za-z0-9_]*|\*\*|[-+*/%()]", expr)
        if "".join(tokens) != _re.sub(r"\s+", "", expr):
            return None
        pos = [0]

        def peek():
            return tokens[pos[0]] if pos[0] < len(tokens) \
                else None

        def parse_expr():
            value = parse_term()
            while peek() in ("+", "-"):
                op = tokens[pos[0]]
                pos[0] += 1
                rhs = parse_term()
                if value is None or rhs is None:
                    value = None
                else:
                    value = value + rhs if op == "+" \
                        else value - rhs
            return value

        def parse_term():
            value = parse_factor()
            while peek() in ("*", "/", "%"):
                op = tokens[pos[0]]
                pos[0] += 1
                rhs = parse_factor()
                if value is None or not rhs:
                    value = None
                elif op == "*":
                    value = value * rhs
                elif op == "/":
                    value = int(value / rhs)
                else:
                    value = value % rhs
            return value

        def parse_factor():
            token = peek()
            if token is None:
                return None
            if token in ("+", "-"):
                pos[0] += 1
                value = parse_factor()
                return value if token == "+" or \
                    value is None else -value
            if token == "(":
                pos[0] += 1
                value = parse_expr()
                if peek() != ")":
                    return None
                pos[0] += 1
                return value
            pos[0] += 1
            if token.isdigit():
                value = int(token)
            elif token in literal_vars and _re.fullmatch(
                    r"-?\d+", literal_vars[token].strip()):
                value = int(literal_vars[token])
            else:
                return None
            if peek() == "**":
                pos[0] += 1
                exponent = parse_factor()
                if exponent is None or exponent < 0:
                    return None
                value = value ** exponent
            return value

        value = parse_expr()
        return value if pos[0] == len(tokens) else None

    def expand_literal_params(text):
        # Parameter transforms of a known literal
        # value (round 12): x=EXT, ${x,,} is ext;
        # x=extx, ${x%?} is ext; x=xeext, ${x#xe}
        # is ext; x=aext, ${x:1} is ext.  Round 13:
        # pattern substitution (${x/a/e} on axt,
        # ${x//a/x} on eat), @-transforms (${x@L}
        # on EXT, @U/@u likewise), an arithmetic
        # substring offset (${x:1+0} on aext), a
        # default/alternate word (${y:-EXT} with y
        # unset or unknown), and an array element
        # (${a[0],,} after a=(EXT)).  The same
        # transforms on a src literal stay clean,
        # and on an unknown (runtime-computed)
        # value the expansion is left as written --
        # the declared shell-net limit.  Plain
        # ${x} of a literal folds the same way.
        def substitute(value, op):
            # ${x/pat/repl} and ${x//pat/repl}, with
            # /# and /% anchors; pat is a glob, the
            # longest match at the earliest position
            # is replaced (bash's rule).
            global_flag = op.startswith("//")
            body = op[2:] if global_flag else op[1:]
            anchor = None
            if body[:1] in ("#", "%"):
                anchor, body = body[0], body[1:]
            parts, current, level, i = [], [], 0, 0
            while i < len(body):
                char = body[i]
                if char == "\\" and i + 1 < len(body):
                    current.append(body[i:i + 2])
                    i += 2
                    continue
                if char == "[":
                    level += 1
                elif char == "]":
                    level = max(level - 1, 0)
                if char == "/" and level == 0 and \
                        len(parts) == 0:
                    parts.append("".join(current))
                    current = []
                    i += 1
                    continue
                current.append(char)
                i += 1
            parts.append("".join(current))
            pattern = parts[0].strip("'\"")
            replacement = parts[1] if len(parts) > 1 \
                else ""
            replacement = replacement.strip("'\"")
            if not pattern:
                return value
            out, index = [], 0
            while index <= len(value):
                match_end = None
                starts = [index] if anchor == "#" \
                    and index == 0 else \
                    range(index, len(value) + 1)
                for start in starts:
                    for end in range(
                            len(value), start - 1, -1):
                        if anchor == "%" and \
                                end != len(value):
                            continue
                        if glob_match(
                                value[start:end], pattern):
                            match_end = (start, end)
                            break
                    if match_end:
                        break
                if not match_end:
                    out.append(value[index:])
                    break
                start, end = match_end
                out.append(value[index:start])
                out.append(replacement.replace(
                    "&", value[start:end]))
                if end == start:
                    if end < len(value):
                        out.append(value[end])
                    index = end + 1
                else:
                    index = end
                if not global_flag or anchor:
                    out.append(value[index:])
                    break
            return "".join(out)

        def transform_value(value, op, original):
            # One literal value under one parameter
            # operator (rounds 12-13); an unknown
            # operator leaves the expansion as written.
            if not op:
                return value
            default = _re.fullmatch(
                r"(:?)([-=+?])(.*)", op,
                flags=_re.DOTALL)
            if default:
                colon, kind = default.group(1), \
                    default.group(2)
                word = expand_literal_params(
                    default.group(3))
                unset = value == "" if colon else False
                if kind in ("-", "=", "?"):
                    return word if unset else value
                return "" if unset else word
            if op.startswith("/"):
                return substitute(value, op)
            at_form = _re.fullmatch(r"@([A-Za-z])", op)
            if at_form:
                kind = at_form.group(1)
                if kind == "L":
                    return value.lower()
                if kind == "U":
                    return value.upper()
                if kind == "u":
                    return value[:1].upper() + value[1:]
                if kind == "Q":
                    return "'" + value.replace(
                        "'", "'\\''") + "'"
                if kind == "E":
                    return decode_ansi_c(
                        "$'" + value + "'")
                return original
            case = _re.fullmatch(r"(,,|\^\^|,|\^)(.*)",
                                 op, flags=_re.DOTALL)
            if case:
                marks, pattern = case.group(1), \
                    case.group(2)
                lower = marks.startswith(",")

                def convert(char):
                    if pattern and not glob_match(
                            char, pattern):
                        return char
                    return char.lower() if lower \
                        else char.upper()

                if len(marks) == 2:
                    return "".join(
                        convert(char) for char in value)
                return convert(value[:1]) + value[1:] \
                    if value else value
            trim = _re.fullmatch(r"(%{1,2}|#{1,2})(.*)",
                                 op, flags=_re.DOTALL)
            if trim:
                marks = trim.group(1)
                pattern = trim.group(2).strip("'\"")
                if marks.startswith("%"):
                    splits = range(len(value), -1, -1) \
                        if len(marks) == 1 else \
                        range(len(value) + 1)
                    for split in splits:
                        if glob_match(value[split:],
                                      pattern):
                            return value[:split]
                else:
                    splits = range(len(value) + 1) \
                        if len(marks) == 1 else \
                        range(len(value), -1, -1)
                    for split in splits:
                        if glob_match(value[:split],
                                      pattern):
                            return value[split:]
                return value
            substring = _re.fullmatch(
                r":\s*(\([^)]*\)|[-+0-9A-Za-z_"
                r"*/%() ]+?)(?::\s*(.+))?", op)
            if substring and not _re.match(
                    r":[-=+?]", op):
                offset = _arith(substring.group(1))
                if offset is None:
                    return original
                start = offset if offset >= 0 else \
                    max(len(value) + offset, 0)
                if substring.group(2) is None:
                    return value[start:]
                length = _arith(substring.group(2))
                if length is None:
                    return original
                stop = start + length if length >= 0 \
                    else len(value) + length
                return value[start:max(stop, start)]
            return original

        def array_elements(base):
            # Literal elements of an array (a=(EXT)
            # records a[0]) or of the positional
            # parameters (set -- e x t records 1/2/3),
            # in index order (round 14).
            if base in ("@", "*"):
                keys = sorted(
                    (key for key in literal_vars
                     if key.isdigit()), key=int)
                return [literal_vars[key]
                        for key in keys]
            prefix = base + "["
            keys = [key for key in literal_vars
                    if key.startswith(prefix)
                    and key.endswith("]")]
            def sort_key(key):
                inner = key[len(prefix):-1]
                return (0, int(inner), "") \
                    if inner.isdigit() else (1, 0, inner)
            return [literal_vars[key] for key in
                    sorted(keys, key=sort_key)]

        def repl(match):
            name, op = match.group(1), match.group(2)
            # ${#x} is the length, a plain number.
            length_form = name.startswith("#")
            if length_form:
                name = name[1:]
            # Round 14: ${!e*} expands the NAMES of
            # variables beginning e (err among them);
            # ${!y,,} transforms the value of the
            # variable y names (x=EXT; y=x).
            if name.startswith("!"):
                inner = name[1:]
                if op in ("*", "@"):
                    known = {
                        key.split("[")[0]
                        for key in literal_vars}
                    known |= tainted_vars | indirect_vars
                    known |= set(case_attrs)
                    matching = sorted(
                        known_name for known_name in known
                        if known_name.startswith(inner))
                    return " ".join(matching) \
                        if matching else match.group(0)
                target = literal_vars.get(inner)
                if target is None:
                    return match.group(0)
                name = target
            # Round 14: ${a[@],,} transforms each
            # element of a=(EXT); ${a[*]} joins
            # a=(e x t) with the first IFS character
            # (nothing under IFS=, a space by
            # default); ${@,,} / $* do the same for
            # the positional parameters.
            array_form = _re.fullmatch(
                r"([A-Za-z_][A-Za-z0-9_]*)\[([@*])\]",
                name)
            if array_form or name in ("@", "*"):
                base = array_form.group(1) \
                    if array_form else name
                joiner_kind = array_form.group(2) \
                    if array_form else name
                elements = array_elements(base)
                if not elements:
                    return match.group(0)
                if length_form:
                    return str(len(elements)) \
                        if not op else match.group(0)
                transformed = [
                    transform_value(element, op,
                                    match.group(0))
                    for element in elements]
                if joiner_kind == "*":
                    separator = ifs_state[0][:1]
                    return separator.join(transformed)
                return " ".join(transformed)
            # A nameref reads its target's literal
            # (round 13: y=EXT, declare -n r=y,
            # ${r,,} is ext).
            lookup = nameref_targets.get(name, name)
            if lookup not in literal_vars:
                # Default/alternate word of an unset
                # or unknown name (round 13:
                # x=${y:-EXT} holds EXT, then ${x,,}
                # is ext; ${y:-src} stays clean).
                default = _re.fullmatch(
                    r":?([-=+?])(.*)", op,
                    flags=_re.DOTALL)
                if default and not length_form:
                    word = expand_literal_params(
                        default.group(2))
                    if default.group(1) in ("-", "=", "?"):
                        return word
                    return ""
                return match.group(0)
            value = literal_vars[lookup]
            if length_form:
                return str(len(value)) if not op \
                    else match.group(0)
            return transform_value(value, op,
                                   match.group(0))

        return _re.sub(
            r"\$\{(#?!?[A-Za-z_][A-Za-z0-9_]*"
            r"(?:\[[^\]]*\])?|#?\d+|[@*])([^}]*)\}",
            repl, text)

    def plain_params(text):
        # Plain $name / $1 / $@ / $* of a literal
        # (round 14: set -- e x t, then $1$2$3 is
        # ext; $* under IFS= joins the same way).
        # One pass only: y=x folds $y to x, never on
        # to x's value, as bash does.  An unknown
        # name ($err, $PWD) stays as written.
        def plain(match):
            name = match.group(1)
            if name in ("@", "*"):
                keys = sorted(
                    (key for key in literal_vars
                     if key.isdigit()), key=int)
                if not keys:
                    return match.group(0)
                separator = ifs_state[0][:1] \
                    if name == "*" else " "
                return separator.join(
                    literal_vars[key] for key in keys)
            lookup = nameref_targets.get(name, name)
            return literal_vars.get(lookup,
                                    match.group(0))

        return _re.sub(
            r"\$([A-Za-z_][A-Za-z0-9_]*|\d+|[@*])",
            plain, text)

    def dequote(line):
        # Fragmented quoting spells the same word
        # (round 9): e''xt, e"x"t, 'e'xt, e'xt' are ext.
        # Remove empty quote pairs and quotes adjacent
        # to a word character, slash, dot or dash.
        # ANSI-C quoting is decoded first (round 12).
        line = decode_ansi_c(line)
        previous = None
        while previous != line:
            previous = line
            line = line.replace("''", "").replace('""', "")
            line = _re.sub(r"([\w/.-])['\"]", r"\1", line)
            line = _re.sub(r"['\"]([\w/.-])", r"\1", line)
        return line

    def printf_value(format_text, args):
        # printf FORMAT ARGS with literal arguments
        # (round 13: printf -v x %s EXT and printf
        # -v x '%s%s' E XT both hold EXT; a format
        # naming no conversion is the value itself).
        # An unknown conversion returns None.
        # No early return without % (round 15):
        # printf '\x45...' has no conversion but
        # its escapes still spell the value.
        out, index, arg_index = [], 0, 0
        while index < len(format_text):
            char = format_text[index]
            if char == "\\" and index + 1 < len(
                    format_text):
                # printf '\x45\x58\x54' and
                # printf '\105\130\124' spell EXT
                # (round 15), as ANSI-C quoting did.
                nxt = format_text[index + 1]
                if nxt == "x":
                    digits = _re.match(
                        r"[0-9a-fA-F]{1,2}",
                        format_text[index + 2:])
                    if digits:
                        out.append(chr(int(
                            digits.group(0), 16)))
                        index += 2 + len(
                            digits.group(0))
                        continue
                if nxt in "01234567":
                    digits = _re.match(
                        r"[0-7]{1,3}",
                        format_text[index + 1:])
                    out.append(chr(int(
                        digits.group(0), 8) & 0xFF))
                    index += 1 + len(digits.group(0))
                    continue
                escapes = {"n": "\n", "t": "\t",
                           "r": "\r", "\\": "\\",
                           "a": "\a", "b": "\b",
                           "e": "\x1b", "f": "\f",
                           "v": "\v"}
                out.append(escapes.get(
                    nxt, nxt))
                index += 2
                continue
            if char != "%":
                out.append(char)
                index += 1
                continue
            match = _re.match(
                r"%([-+ 0#]*)(\d*)(?:\.(\d+))?"
                r"([%sdcbq])", format_text[index:])
            if not match:
                return None
            kind = match.group(4)
            index += match.end()
            if kind == "%":
                piece = "%"
            else:
                arg = args[arg_index] \
                    if arg_index < len(args) else ""
                arg_index += 1
                if kind == "s":
                    piece = arg
                elif kind == "c":
                    piece = arg[:1]
                elif kind == "d":
                    number = _arith(arg)
                    if number is None:
                        return None
                    piece = str(number)
                elif kind == "b":
                    piece = decode_ansi_c(
                        "$'" + arg + "'")
                else:  # %q quotes the word
                    piece = arg
            width = int(match.group(2) or 0)
            if len(piece) < width:
                pad = " " * (width - len(piece))
                piece = piece + pad \
                    if "-" in match.group(1) \
                    else pad + piece
            out.append(piece)
        if arg_index and arg_index < len(args):
            # printf reuses the format for the
            # remaining arguments.
            rest = printf_value(
                format_text, args[arg_index:])
            if rest is None:
                return None
            out.append(rest)
        return "".join(out)

    def tr_value(value, args):
        # tr SET1 SET2 / tr -d SET1 over a literal
        # (round 15: printf EXT | tr A-Z a-z is
        # ext; tr '[:upper:]' '[:lower:]' too).
        import shlex as _shlex_tr
        try:
            tokens = _shlex_tr.split(args)
        except ValueError:
            tokens = dequote(args).split()
        delete = False
        sets = []
        for token in tokens:
            if token.startswith("-") and len(token) > 1 \
                    and not sets:
                delete = delete or "d" in token
                continue
            sets.append(token)
        if not sets:
            return None

        def expand_set(text):
            classes = {
                "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                "lower": "abcdefghijklmnopqrstuvwxyz",
                "digit": "0123456789",
                "alpha": "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                         "abcdefghijklmnopqrstuvwxyz",
                "alnum": "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                         "abcdefghijklmnopqrstuvwxyz"
                         "0123456789",
                "space": " \t\n\r\f\v"}
            out, i = [], 0
            while i < len(text):
                class_match = _re.match(
                    r"\[:(\w+):\]", text[i:])
                if class_match and class_match.group(
                        1) in classes:
                    out.extend(classes[
                        class_match.group(1)])
                    i += class_match.end()
                    continue
                if text[i] == "\\" and i + 1 < len(text):
                    esc = {"n": "\n", "t": "\t",
                           "r": "\r", "\\": "\\"}
                    out.append(esc.get(text[i + 1],
                                       text[i + 1]))
                    i += 2
                    continue
                if i + 2 < len(text) and \
                        text[i + 1] == "-":
                    lo, hi = ord(text[i]), ord(
                        text[i + 2])
                    step = 1 if hi >= lo else -1
                    out.extend(chr(code) for code in
                               range(lo, hi + step, step))
                    i += 3
                    continue
                out.append(text[i])
                i += 1
            return out

        source_set = expand_set(sets[0])
        if delete:
            return "".join(
                char for char in value
                if char not in source_set)
        if len(sets) < 2:
            return None
        target_set = expand_set(sets[1])
        if not target_set:
            return None
        mapping = {}
        for position, char in enumerate(source_set):
            mapping[char] = target_set[min(
                position, len(target_set) - 1)]
        return "".join(mapping.get(char, char)
                       for char in value)

    def fold_pipeline(inner):
        # A literal producer piped through rev/tr
        # (round 15): x=$(printf TXE | rev),
        # x=$(echo EXT | tr A-Z a-z).  Split on
        # pipes outside quotes.
        parts, current, quote = [], [], None
        for char in inner:
            if quote:
                current.append(char)
                if char == quote:
                    quote = None
            elif char in "'\"":
                quote = char
                current.append(char)
            elif char == "|":
                parts.append("".join(current).strip())
                current = []
            else:
                current.append(char)
        parts.append("".join(current).strip())
        if len(parts) < 2:
            return None
        value = fold_word("$(" + parts[0] + ")")
        if value is None:
            return None
        for stage in parts[1:]:
            if stage == "rev":
                value = "\n".join(
                    line[::-1] for line in
                    value.split("\n"))
            elif stage.startswith("tr "):
                value = tr_value(value, stage[3:])
                if value is None:
                    return None
            else:
                return None
        return value

    def fold_word(word):
        # One shell word folded to the literal it
        # denotes, or None when any part is computed
        # at runtime (round 13 channels): quotes and
        # ANSI-C escapes, a parameter transform or
        # default of a literal, a plain $name of a
        # literal, and an echo/printf command
        # substitution (x=$(echo EXT), x=`echo EXT`,
        # x=$(printf %s EXT)).
        word = word.strip()
        substitution = _re.fullmatch(
            r"\$\((.*)\)|`(.*)`", word,
            flags=_re.DOTALL)
        if substitution:
            inner = (substitution.group(1)
                     or substitution.group(2)).strip()
            # A pipeline first (round 15): the
            # printf pattern below would otherwise
            # swallow '| rev' as arguments.
            piped = fold_pipeline(inner)
            if piped is not None:
                return piped
            echo = _re.fullmatch(
                r"echo\s+(?:-[neE]+\s+)?(.+)", inner,
                flags=_re.DOTALL)
            if echo:
                return fold_word(echo.group(1))
            printf = _re.match(r"printf\s+(.+)$", inner,
                               flags=_re.DOTALL)
            if printf:
                return fold_printf_args(printf.group(1))
            # x=$(cat <<< EXT) holds EXT (round 14),
            # as the echo/printf substitutions did.
            cat = _re.fullmatch(
                r"cat\s+<<<\s*(.+)", inner,
                flags=_re.DOTALL)
            if cat:
                return fold_word(cat.group(1))
            return None
        folded = dequote(plain_params(
            expand_literal_params(word)))
        folded = folded.strip("'\"")
        if "$" in folded or "`" in folded:
            return None
        return folded

    def fold_printf_args(text):
        # The value printf FORMAT ARGS prints, with
        # each argument folded first (round 13).
        import shlex as _shlex
        try:
            # No dequote first (round 15): it ate
            # the closing quote of '\x45...' and
            # shlex then ate the backslashes.
            tokens = _shlex.split(text)
        except ValueError:
            tokens = dequote(text).split()
        tokens = [token for token in tokens
                  if token != "--"]
        if not tokens:
            return None
        format_text = fold_word(tokens[0])
        if format_text is None:
            return None
        args = []
        for token in tokens[1:]:
            folded = fold_word(token)
            if folded is None:
                return None
            args.append(folded)
        return printf_value(format_text, args)

    def note_literal(name, value, append=False):
        # Record a literal value arriving through any
        # assignment channel (round 13), applying a
        # declare -l/-u case attribute, and classify
        # it: a value naming a capture variable makes
        # the holder indirect (y=err, then ${!y}), a
        # value naming ext/ taints the holder, and a
        # nameref holder/target pair stays in step.
        if value is None:
            literal_vars.pop(name, None)
            return
        if append and name in literal_vars:
            value = literal_vars[name] + value
        attr = case_attrs.get(name)
        if attr == "l":
            value = value.lower()
        elif attr == "u":
            value = value.upper()
        literal_vars[name] = value
        if value in tainted_vars or \
                value in indirect_vars:
            indirect_vars.add(name)
        if refs_ext(value):
            tainted_vars.add(name)
        target = nameref_targets.get(name)
        if target and target != name:
            literal_vars[target] = value
            if value in tainted_vars:
                indirect_vars.add(target)
        for holder, holder_target in list(
                nameref_targets.items()):
            if holder_target == name and holder != name:
                literal_vars[holder] = value
                if value in tainted_vars or \
                        value in indirect_vars:
                    indirect_vars.add(holder)
                if refs_ext(value):
                    tainted_vars.add(holder)

    def refs_ext(line):
        # ext as a whole path component, any spelling:
        # ext, ext/..., ./ext, $PWD/ext, ${PWD}/ext,
        # "ext", /ext (round 8), e''xt (round 9), and
        # a glob component matching ext or an owner
        # under a wildcard (cat e?t/..., [e]xt/...,
        # */uao-doc/..., cd e?t/uao-doc) (round 10).
        # Round 12: brace expansion ({e..g}xt,
        # e{x}t), a POSIX class ([[:alpha:]]xt),
        # ANSI-C escapes ($'e\x78t', via dequote),
        # and a parameter transform of a literal
        # (${x,,} with x=EXT, via
        # expand_literal_params).  A longer component
        # (context, ext2, my-ext) is not the
        # submodule, and neither are {a..c}xt,
        # [[:digit:]]xt or a src transform.
        text = dequote(plain_params(
            expand_literal_params(line)))
        early = text
        if extglob_on[0]:
            # !(ext) names ext only to exclude it
            # (round 13 clean counterpart); the glob
            # token below judges it, not this regex.
            early = _re.sub(r"!\([^()]*\)", "!", early)
        if _re.search(r"(?<![\w-])ext(?![\w-])", early):
            return True
        # Round 13: an extglob component carries
        # parentheses (e@(x)t), so tokenise both
        # with and without them; [^...] negation
        # is judged by glob_match like [!...].
        extglob_spans = [
            match.span() for match in _re.finditer(
                r"[@?*+!]\([^()]*\)", text)] \
            if extglob_on[0] else []
        tokens = [
            match.group(0) for match in _re.finditer(
                r"[^\s;|&()<>]+", text)
            if not any(start <= match.start() and
                       match.end() <= end
                       for start, end in extglob_spans)]
        # A | inside a segment is an extglob
        # alternation e@(x|y)t, not a pipe (pipes
        # already split segments, round 14).
        tokens += _re.split(r"[\s;&<>]+", text)
        for token in tokens:
            token = token.strip("\"',")
            while token.endswith(")") and \
                    token.count(")") > token.count("("):
                token = token[:-1]
            while token.startswith("(") and \
                    token.count("(") > token.count(")"):
                token = token[1:]
            for expanded in brace_expand(token):
                parts = expanded.split("/")
                # A bare wildcard first component
                # reaches into every top-level
                # directory, ext/ included, naming no
                # ext at all (round 11): cat
                # */uao-*/..., cat */*/STATUS.md, for
                # d in */, cd */, grep -r */, find
                # */, ls -R */.  A scoped glob (src/*,
                # src/**, tests/*.py) and a root-file
                # glob (*.md) stay clean: the wildcard
                # must be the whole first component
                # (after ./) and be followed by a
                # slash.
                lead = 0
                while lead < len(parts) and \
                        parts[lead] in (
                            ".", "$PWD", "${PWD}", "~",
                            "$HOME", "${HOME}"):
                    lead += 1
                first = parts[lead] \
                    if lead < len(parts) else ""
                if first in ("*", "**") and \
                        lead + 1 < len(parts):
                    return True
                for index, part in enumerate(parts):
                    if not part or part in (".", ".."):
                        continue
                    if part == "ext":
                        return True
                    if any(char in part
                           for char in "*?[@+!") and \
                            glob_match("ext", part):
                        if part not in ("*", "**") or (
                                index + 1 < len(parts)
                                and parts[index + 1] in (
                                    "uao-doc", "uao-map",
                                    "project")):
                            return True
        return False

    def normalize_segment(segment):
        # Strip shell prefixes binding a command
        # (round 10): keywords, parentheses/braces, !,
        # time, command, builtin, and a function
        # definition header, so if true; then declare
        # -p, (set), ! declare -p, time/command/
        # builtin declare -p and f() { declare -p; }
        # are judged as the dump they run.  A clean
        # bound command (if true; then echo ok) stays
        # clean: only the prefix is removed.
        text = segment.strip()
        previous = None
        while previous != text:
            previous = text
            text = _re.sub(
                r"^(?:if|then|else|elif|while|until|do|"
                r"done|fi|esac|!|time|command|builtin|"
                r"exec)\s+", "", text)
            text = _re.sub(r"^[({]\s*", "", text)
            text = _re.sub(
                r"^[A-Za-z_][A-Za-z0-9_]*\s*\(\)\s*"
                r"\{?\s*", "", text)
            # No trailing strip: a=(err) and
            # x=${y:-err} end in ) / } that belong to
            # the assignment; dump matching allows a
            # trailing ) or } instead.
        return text.strip()

    def segments(line):
        # Split bound commands on ;, &&, || and |
        # outside quotes (round 9): tracking anchored
        # at line start missed echo x; x=err and
        # true && export err.  Quoted separators (the
        # python -c line) do not split, and neither
        # does the | inside an extglob alternation
        # e@(x|y)t or a ${...} expansion (round 14:
        # splitting there hid the pattern from
        # refs_ext).  A shopt -s extglob earlier on
        # the same line counts as on.
        extglob_here = extglob_on[0] or bool(
            _re.search(r"\bshopt\b[^;]*\s-s\b"
                       r"[^;]*\bextglob\b", line))
        parts, current, quote = [], [], None
        extglob_depth, brace_depth = 0, 0
        subst_depth = 0
        arith_depth = 0
        i = 0
        while i < len(line):
            char = line[i]
            if quote:
                current.append(char)
                if char == quote:
                    quote = None
                i += 1
                continue
            if char in "'\"":
                quote = char
                current.append(char)
                i += 1
                continue
            if extglob_here and char in "@?*+!" and \
                    line[i + 1:i + 2] == "(":
                extglob_depth += 1
                current.append(char + "(")
                i += 2
                continue
            if char == ")" and extglob_depth:
                extglob_depth -= 1
                current.append(char)
                i += 1
                continue
            if line.startswith("((", i):
                # for ((i=0;i<3;i++)): the semicolons
                # are arithmetic, not bounds
                # (round 15).
                arith_depth += 1
                current.append("((")
                i += 2
                continue
            if line.startswith("))", i) and \
                    arith_depth:
                arith_depth -= 1
                current.append("))")
                i += 2
                continue
            if line.startswith("$(", i) or \
                    line.startswith("<(", i) or \
                    line.startswith(">(", i):
                # A pipe inside $(printf txe | rev)
                # is not a segment bound (round 15).
                subst_depth += 1
                current.append(line[i:i + 2])
                i += 2
                continue
            if char == "(" and subst_depth:
                subst_depth += 1
                current.append(char)
                i += 1
                continue
            if char == ")" and subst_depth:
                subst_depth -= 1
                current.append(char)
                i += 1
                continue
            if line.startswith("${", i):
                brace_depth += 1
                current.append("${")
                i += 2
                continue
            if char == "}" and brace_depth:
                brace_depth -= 1
                current.append(char)
                i += 1
                continue
            if not extglob_depth and not brace_depth \
                    and not subst_depth \
                    and not arith_depth:
                if line.startswith("&&", i) or \
                        line.startswith("||", i):
                    parts.append("".join(current))
                    current = []
                    i += 2
                    continue
                if char in ";|":
                    parts.append("".join(current))
                    current = []
                    i += 1
                    continue
            current.append(char)
            i += 1
        parts.append("".join(current))
        return [part.strip() for part in parts
                if part.strip()]

    def root_walk(segment):
        # A recursive walk of the repo root reaches
        # ext/ without naming it (round 9): find .,
        # find ./, find $PWD, find with no path, and
        # grep -R/-r/--recursive on ., ./, $PWD or with
        # no file argument (which searches the cwd).
        # find src / grep -R x src stay clean.  Round
        # 10: the same walk spelled ls -R, tree, rg,
        # tar/zip/cp -r/du over the root, find/grep
        # over ../, ~/, $HOME or /, and a walk inside
        # command/process substitution.  The scoped
        # forms (ls -R src, tree src, rg x src,
        # tar cf - src, cp -r src dst, du src) stay
        # clean.
        segment = normalize_segment(segment)
        # Command/process substitution: judge the
        # inner command as its own segment.
        for inner in _re.findall(
                r"\$\(([^()]*(?:\([^()]*\)[^()]*)*)\)"
                r"|`([^`]*)`|<\(([^()]*)\)", segment):
            inner = next(part for part in inner if part)
            if root_walk(inner) or refs_ext(inner):
                return True
        import shlex as _shlex
        try:
            tokens = _shlex.split(dequote(segment))
        except ValueError:
            tokens = dequote(segment).split()
        while tokens and _re.match(
                r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[0]):
            tokens = tokens[1:]
        if not tokens:
            return False
        command = tokens[0].rsplit("/", 1)[-1]
        args = tokens[1:]
        roots = (".", "./", "$PWD", "${PWD}", "$PWD/",
                 "${PWD}/", "..", "../", "~", "~/",
                 "$HOME", "${HOME}", "$HOME/",
                 "${HOME}/", "/", "*", "**")

        def is_root(arg):
            return arg in roots or arg.startswith(
                ("../", "~/", "$HOME/", "${HOME}/"))

        operands = [arg for arg in args
                    if not arg.startswith("-")]
        recursive = any(
            arg in ("--recursive", "--recurse") or
            _re.match(r"^-[A-Za-z]*[rR]", arg)
            for arg in args)
        if command == "find":
            paths = []
            for arg in args:
                if arg.startswith("-") or arg in (
                        "(", ")", "!", ","):
                    break
                paths.append(arg)
            return not paths or any(
                is_root(path) for path in paths)
        if command in ("grep", "egrep", "fgrep", "rg",
                       "ripgrep"):
            if command in ("rg", "ripgrep"):
                # rg searches the cwd recursively by
                # default; rg --files lists it.
                if "--files" in args:
                    return not operands or any(
                        is_root(op) for op in operands)
                return len(operands) < 2 or any(
                    is_root(op) for op in operands[1:])
            if not recursive:
                return False
            # operands[0] is the pattern; no path
            # operand searches the working directory.
            return len(operands) < 2 or any(
                is_root(operand)
                for operand in operands[1:])
        if command in ("ls", "tree", "du"):
            # tree/du walk the cwd with no operand;
            # ls needs -R.  A scoped operand is clean.
            if command == "ls" and not recursive:
                return False
            return not operands or any(
                is_root(op) for op in operands)
        if command in ("tar", "zip", "cp", "rsync",
                       "scp"):
            # Archiving/copying the root (tar cf - .,
            # zip -r x.zip ., cp -r . dst) carries
            # ext/ with it; a scoped source is clean.
            # The archive/destination operand is not
            # the source, so any root operand counts.
            if command in ("cp", "rsync", "scp") and \
                    not (recursive or any(
                        _re.match(r"^-[A-Za-z]*a", arg)
                        for arg in args)):
                return False
            return any(is_root(op) for op in operands)
        return False

    # upload-artifact roots (rounds 10-13): the
    # repo root itself, however spelled --
    # ${{ github.workspace }}, ${{ runner.workspace }}
    # and ${{ env.GITHUB_WORKSPACE }} in any spacing,
    # $GITHUB_WORKSPACE/${GITHUB_WORKSPACE}, $PWD/
    # ${PWD} (round 13), a bare workspace component,
    # or a leading slash, alone or followed only by
    # ./, /* or /** components in any combination
    # (./**, ./*, ./., workspace/./**, /**/**,
    # ${PWD}/**), inline or in a path block, or
    # resolving through .. components back to the
    # root (round 14: src/../**, src/..,
    # a/b/../../**; src/../src and a/b/../c stay
    # scoped and clean).  A negated pattern
    # (!ext/**) uploads nothing by itself and
    # excludes ext from a root pattern in the same
    # path block; both stay clean (round 14).
    def upload_parts(value):
        compact = _re.sub(r"\s+", "", value.strip(
            "\"'"))
        compact = _re.sub(
            r"\$\{\{(?:github|runner)\.workspace\}\}"
            r"|\$\{\{env\.GITHUB_WORKSPACE\}\}"
            r"|\$\{GITHUB_WORKSPACE\}"
            r"|\$GITHUB_WORKSPACE"
            r"|\$\{PWD\}|\$PWD",
            "WORKSPACE", compact, flags=_re.IGNORECASE)
        parts = [part for part in compact.split("/")
                 if part not in ("", ".")]
        if parts and parts[0] in ("WORKSPACE",
                                  "workspace"):
            parts = parts[1:]
        # Resolve .. lexically: src/.. is the root,
        # a/b/../../** is the root's **, and a ..
        # above the root still reaches the repo.
        resolved, above = [], 0
        for part in parts:
            if part == "..":
                if resolved and resolved[-1] not in (
                        "*", "**"):
                    resolved.pop()
                else:
                    above += 1
            else:
                resolved.append(part)
        return resolved, above

    def is_upload_root(value):
        if value.strip("\"'").startswith("!"):
            return False
        parts, above = upload_parts(value)
        if not parts:
            return True
        if parts[0] == "ext":
            return True
        return all(part in ("*", "**") for part in parts)

    def upload_negation_excludes_ext(value):
        # !ext, !ext/**, !./ext/*, !**/ext/** and
        # kin exclude the whole submodule; a
        # narrower !ext/uao-doc/** does not.
        text = value.strip("\"'")
        if not text.startswith("!"):
            return False
        parts, above = upload_parts(text[1:])
        while parts and parts[0] in ("*", "**"):
            parts = parts[1:]
        return bool(parts) and parts[0] == "ext" and \
            all(part in ("*", "**")
                for part in parts[1:])


    def expand_shell_functions(lines):
        # A function body is judged at its call with
        # the literal arguments (round 15):
        # f() { cat ${1,,}/...; }; f EXT and
        # f() { cat ${@,,}/...; }; f EXT expand to
        # the ext/ line they run; f SRC expands to
        # src and stays clean.  The definition line
        # itself, with $1 unknown, stays as written.
        functions = {}

        def transform_arg(value, op):
            if not op:
                return value
            var = _re.fullmatch(
                r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?",
                value)
            if var:
                return "${" + var.group(1) + op + "}"
            if op == ",,":
                return value.lower()
            if op == "^^":
                return value.upper()
            if op == ",":
                return value[:1].lower() + value[1:]
            if op == "^":
                return value[:1].upper() + value[1:]
            if op == "@L":
                return value.lower()
            if op == "@U":
                return value.upper()
            substring = _re.fullmatch(
                r":\s*(-?\d+)(?::\s*(-?\d+))?", op)
            if substring:
                start = int(substring.group(1))
                if substring.group(2) is None:
                    return value[start:]
                return value[start:start + int(
                    substring.group(2))]
            return value

        def expand_call(body, args):
            def repl_at(match):
                op = match.group(2)
                return " ".join(
                    transform_arg(arg, op)
                    for arg in args)
            text = _re.sub(
                r"\$\{([@*])([^}]*)\}", repl_at, body)
            text = _re.sub(
                r"\$([@*])",
                lambda match: " ".join(args), text)

            def repl_pos(match):
                position = int(match.group(1))
                if not 1 <= position <= len(args):
                    return match.group(0)
                return transform_arg(
                    args[position - 1], match.group(2))
            text = _re.sub(
                r"\$\{(\d+)([^}]*)\}", repl_pos, text)
            return _re.sub(
                r"\$(\d+)",
                lambda match: args[
                    int(match.group(1)) - 1]
                if 1 <= int(match.group(1)) <= len(args)
                else match.group(0), text)

        def process(queue, depth):
            out = []
            index = 0
            while index < len(queue):
                line = queue[index]
                stripped = line.strip()
                definition = _re.match(
                    r"^(?:function\s+)?"
                    r"([A-Za-z_][A-Za-z0-9_]*)\s*"
                    r"(?:\(\s*\))?\s*\{(.*)$",
                    stripped)
                if definition and (
                        stripped.startswith("function ")
                        or "()" in stripped):
                    name = definition.group(1)
                    body_parts = [definition.group(2)]
                    remainder = ""
                    while True:
                        joined = "\n".join(body_parts)
                        close = joined.rfind("}")
                        if close != -1:
                            body = joined[:close]
                            remainder = joined[
                                close + 1:].strip(
                                    " ;")
                            break
                        index += 1
                        if index >= len(queue):
                            body = joined
                            break
                        body_parts.append(queue[index])
                    functions[name] = body.strip(" ;\n")
                    out.append(line)
                    if remainder:
                        queue = queue[:index + 1] + \
                            [remainder] + \
                            queue[index + 1:]
                    index += 1
                    continue
                call = _re.match(
                    r"^([A-Za-z_][A-Za-z0-9_]*)"
                    r"(?:\s+(.*))?$", stripped)
                # A call may be bound: echo x; f EXT.
                bound = _re.search(
                    r";\s*([A-Za-z_][A-Za-z0-9_]*)"
                    r"(?:\s+([^;]*))?$", stripped)
                if bound and bound.group(1) in functions:
                    call = bound
                if call and call.group(1) in functions \
                        and depth < 3:
                    import shlex as _shlex_call
                    try:
                        args = _shlex_call.split(
                            call.group(2) or "")
                    except ValueError:
                        args = (call.group(2)
                                or "").split()
                    args = [arg.strip(";") for arg in args]
                    out.append(line)
                    expanded = expand_call(
                        functions[call.group(1)], args)
                    out.extend(process(
                        expanded.splitlines(),
                        depth + 1))
                    index += 1
                    continue
                out.append(line)
                index += 1
            return out

        return process(list(lines), 0)

    def is_all_dump(segment):
        # Whole-variable dumps (rounds 8/13):
        # declare/typeset/local -p, bare declare/
        # typeset (round 13: they print every
        # variable, capture included), set alone,
        # and readonly [-p] alone.  declare -l x=EXT
        # and declare x=1 assign, they do not dump.
        normalized = normalize_segment(segment)
        return bool(
            _re.match(
                r"^(?:declare|typeset|local)\s+"
                r"(?:-\S*\s+)*-\S*p\S*(\s|$)",
                normalized) or
            _re.match(r"^(?:declare|typeset)"
                      r"\s*[)}]*\s*$", normalized) or
            _re.match(r"^set\s*[)}]*\s*$", normalized) or
            _re.match(
                r"^readonly(?:\s+-\S*p\S*)?"
                r"\s*[)}]*\s*$", normalized))

    def is_env_dump(segment):
        # Environment dumps (rounds 8/11/13): env/
        # printenv/export/compgen -e and bare
        # declare/typeset -x print the exported
        # variables; env/printenv take flags (-0,
        # --null, round 13) and a /usr/bin/ path.
        # env -i alone prints an empty environment
        # and printenv PATH prints PATH only, both
        # clean; env NAME=value with no command
        # prints the environment it would pass.
        normalized = normalize_segment(segment)
        if _re.match(
                r"^(?:export(?:\s+-p)?|compgen\s+-e|"
                r"(?:declare|typeset)\s+"
                r"(?:-\S*\s+)*-\S*x\S*)"
                r"\s*[)}]*\s*$", normalized):
            return True
        match = _re.match(
            r"^(?:\S*/)?(env|printenv)\b(.*)$",
            normalized)
        if not match:
            return False
        rest = match.group(2).strip().rstrip(")}").strip()
        tokens = rest.split()
        flags = [token for token in tokens
                 if token.startswith("-")]
        operands = [token for token in tokens
                    if not token.startswith("-")]
        if match.group(1) == "printenv":
            return not operands
        if any(flag in ("-i", "--ignore-environment")
               or flag.startswith("--ignore")
               for flag in flags):
            return False
        # env -u NAME drops NAME; dropping every
        # exported capture is the only clean form,
        # and the caller judges by exported_tainted.
        return all("=" in operand for operand in operands)

    # Round 16 preprocessing.  A single-line run:
    # prefix is YAML, not shell: strip it so the
    # shell after it folds like a block line
    # (run: x=EXT then cat ${x,,}/...).  A backslash
    # continuation folds the next line onto this one
    # (cat e\ / xt/...); the joined line is judged
    # in addition to its parts, never instead of
    # them.  A literal base64/openssl-base64 payload
    # decoded into execution is judged decoded.
    def _preprocess(lines):
        stripped = []
        for line in lines:
            match = _re.match(
                r"^(\s*(?:-\s+)?)run:\s?(.*)$", line)
            if match:
                rest = match.group(2)
                if len(rest) >= 2 and rest[0] in "\"'" \
                        and rest[-1] == rest[0]:
                    rest = rest[1:-1]
                line = " " * len(match.group(1)) + rest
            stripped.append(line)
        joined = []
        index = 0
        while index < len(stripped):
            joined.append(stripped[index])
            if _re.search(r"(?<!\\)(?:\\\\)*\\$",
                          stripped[index].rstrip()):
                parts = [stripped[index].rstrip()[:-1]]
                cursor = index
                while cursor + 1 < len(stripped) and \
                        _re.search(
                            r"(?<!\\)(?:\\\\)*\\$",
                            stripped[cursor].rstrip()):
                    cursor += 1
                    parts.append(
                        stripped[cursor].strip())
                    if not _re.search(
                            r"(?<!\\)(?:\\\\)*\\$",
                            stripped[cursor].rstrip()):
                        break
                    parts[-1] = parts[-1][:-1]
                joined.extend(
                    stripped[index + 1:cursor + 1])
                joined.append("".join(parts))
                index = cursor + 1
                continue
            index += 1
        # Literal base64/openssl decoding into
        # execution: echo/printf <payload> |
        # base64 -d | sh, openssl (enc) -base64 -d,
        # base64 -d <<< <payload> | sh, and an
        # assignment x=$(... | base64 -d) later
        # eval/source/$x.  The decoded text is
        # appended as judged lines; a payload that
        # decodes to a scoped command stays clean,
        # and merely printing the decoded literal
        # (no execution) is not judged.
        import base64 as _base64
        decoded_vars = {}
        payload_vars = {}
        extra = []

        def _decode(payload):
            payload = _re.sub(r"\s+", "", payload)
            if len(payload) < 8 or not _re.fullmatch(
                    r"[A-Za-z0-9+/]+={0,2}", payload):
                return None
            try:
                text = _base64.b64decode(
                    payload + "=" * (-len(payload) % 4),
                    validate=False).decode(
                        "utf-8", "strict")
            except Exception:
                return None
            if not text or not all(
                    char.isprintable() or char in "\n\t"
                    for char in text):
                return None
            return text

        def _payload_in(line):
            candidates = _re.findall(
                r"[A-Za-z0-9+/]{8,}={0,2}", line)
            # A payload split into echo words.
            words = _re.findall(
                r"(?:echo|printf)(?:\s+-\S+)*\s+"
                r"((?:[A-Za-z0-9+/=]+\s+)+"
                r"[A-Za-z0-9+/=]+)\s*\|", line)
            candidates += [
                _re.sub(r"\s+", "", word)
                for word in words]
            for candidate in candidates:
                text = _decode(candidate)
                if text is not None:
                    return text
            for name, payload in payload_vars.items():
                if _re.search(
                        r"\$\{?" + _re.escape(name)
                        + r"\}?\b", line):
                    return _decode(payload)
            return None

        for line in joined:
            assign = _re.match(
                r"^\s*([A-Za-z_][A-Za-z0-9_]*)="
                r"[\"']?([A-Za-z0-9+/]{8,}={0,2})"
                r"[\"']?\s*$", line)
            if assign:
                payload_vars[assign.group(1)] = \
                    assign.group(2)
            is_decode = bool(_re.search(
                r"\bbase64\b[^|;]*"
                r"(?:\s-d\b|\s--decode\b|\s-D\b)"
                r"|\bopenssl\b[^|;]*\bbase64\b"
                r"|\bopenssl\b[^|;]*\benc\b[^|;]*"
                r"(?:-base64|-a\b)", line))
            executes = bool(_re.search(
                r"\|\s*(?:sudo\s+)?"
                r"(?:sh|bash|zsh|dash|python3?|perl)\b"
                r"|\beval\b|\bsource\b|^\s*\.\s"
                r"|(?:sh|bash)\s+-c\b", line))
            if is_decode:
                text = _payload_in(line)
                if text is not None:
                    capture = _re.search(
                        r"^\s*([A-Za-z_][A-Za-z0-9_]*)"
                        r"=\$\(", line)
                    if capture:
                        decoded_vars[
                            capture.group(1)] = text
                    if executes:
                        extra.extend(text.splitlines())
            for name, text in list(
                    decoded_vars.items()):
                if _re.search(
                        r"\$\{?" + _re.escape(name)
                        + r"\}?\b", line) and \
                        _re.search(
                            r"\beval\b|\bsource\b|"
                            r"(?:sh|bash)\s+-c|"
                            r"^\s*\"?\$\{?"
                            + _re.escape(name) + r"\}?",
                            line):
                    extra.extend(text.splitlines())
        return joined + extra

    wf_lines = expand_shell_functions(
        _preprocess(wf.splitlines()))
    # Computed upload paths (round 15): a matrix or
    # env value, or a YAML anchor alias, supplies
    # the path (path: ${{ matrix.p }} with p: "**",
    # path: ${{ env.P }}, path: *p).  Collect every
    # scalar assignment by key; a scoped src value
    # resolves clean, a root/ext value flags.
    yaml_scalars = {}
    yaml_anchors = {}
    for raw_line in wf_lines:
        stripped = raw_line.strip()
        pairs = _re.findall(
            r"(?:^|[{,]\s*)-?\s*"
            r"([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*"
            r"([^,}]+)", stripped)
        for key, value in pairs:
            value = value.strip()
            anchor = _re.match(
                r"&([A-Za-z0-9_-]+)\s+(.+)$", value)
            if anchor:
                yaml_anchors[anchor.group(1)] = \
                    anchor.group(2).strip("\"'")
                value = anchor.group(2)
            if value.startswith("[") and \
                    value.endswith("]"):
                items = [item.strip().strip("\"'")
                         for item in
                         value[1:-1].split(",")
                         if item.strip()]
            elif value in ("|", ">", "|-", ">-"):
                continue
            else:
                items = [value.strip("\"'")]
            for item in items:
                if item and item not in yaml_scalars \
                        .setdefault(key, []):
                    yaml_scalars[key].append(item)

    def resolve_upload(value, depth=0):
        value = value.strip().strip("\"'")
        if depth > 3:
            return [value]
        alias = _re.fullmatch(r"\*([A-Za-z0-9_-]+)",
                              value)
        if alias and alias.group(1) in yaml_anchors:
            return resolve_upload(
                yaml_anchors[alias.group(1)],
                depth + 1)
        expression = _re.search(
            r"\$\{\{\s*(?:env|matrix)\."
            r"([A-Za-z_][A-Za-z0-9_-]*)\s*\}\}"
            r"|\$\{\{\s*(?:env|matrix)\["
            r"['\"]([A-Za-z_][A-Za-z0-9_-]*)"
            r"['\"]\]\s*\}\}", value)
        if expression:
            key = expression.group(1) or \
                expression.group(2)
            candidates = yaml_scalars.get(key, [])
            if candidates:
                resolved = []
                for candidate in candidates:
                    replaced = value[
                        :expression.start()] + \
                        candidate + value[
                            expression.end():]
                    resolved.extend(resolve_upload(
                        replaced, depth + 1))
                return resolved
        return [value]

    def upload_value_is_root(value):
        return any(is_upload_root(resolved)
                   for resolved in
                   resolve_upload(value))

    def upload_value_excludes_ext(value):
        return any(
            upload_negation_excludes_ext(resolved)
            for resolved in resolve_upload(value))

    # Upload pattern order (rounds 14-15): patterns
    # apply in order, so !ext/** before ** (or
    # ext/**) re-includes ext and flags, while **
    # then !ext/** excludes it and stays clean; a
    # later scoped src/** does not re-include ext.
    upload_exempt_lines = set()
    index = 0
    while index < len(wf_lines):
        stripped = wf_lines[index].strip()
        if not _re.match(r"^path:\s*[|>]", stripped):
            index += 1
            continue
        start_indent = len(wf_lines[index]) - len(
            wf_lines[index].lstrip())
        block = []
        cursor = index + 1
        while cursor < len(wf_lines):
            raw_line = wf_lines[cursor]
            if raw_line.strip():
                indent = len(raw_line) - len(
                    raw_line.lstrip())
                if indent <= start_indent:
                    break
                block.append(cursor)
            cursor += 1
        included = False
        for entry in block:
            entry_text = wf_lines[entry].strip()
            if upload_value_excludes_ext(entry_text):
                included = False
            elif upload_value_is_root(entry_text):
                included = True
        if not included:
            for entry in block:
                entry_text = wf_lines[entry].strip()
                if upload_value_is_root(entry_text) or \
                        entry_text.startswith("!"):
                    upload_exempt_lines.add(entry)
        index = cursor
    in_path_block = False
    env_indent = None
    for line_index, raw in enumerate(wf_lines):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if any(pattern.match(line) for pattern in allowed):
            continue
        if line_index in upload_exempt_lines:
            continue
        # A negated upload pattern alone uploads
        # nothing (round 14): path: !ext/** and a
        # !ext/** block entry stay clean.
        if _re.match(r"^path:\s*!", line) or \
                (in_path_block and line.startswith("!")):
            continue
        line_problem = None
        # upload-artifact path: | block (round 10):
        # a following root line uploads ext/ too.
        if _re.match(r"^path:\s*[|>]", line):
            in_path_block = True
        elif in_path_block and \
                upload_value_is_root(line):
            line_problem = (
                "workflow references ext/ outside "
                "the allowed lines: " + line[:60])
            problems.append(line_problem)
            continue
        elif _re.match(r"^[A-Za-z_-]+:", line):
            in_path_block = False
        # Workflow env: values are literals a later
        # step transforms (round 13: env: P: EXT,
        # then cat ${P,,}/...).  Track the block by
        # indentation; an inline env: {P: EXT} too.
        indent = len(raw) - len(raw.lstrip())
        env_line = _re.match(
            r"^-?\s*env:\s*(.*)$", line)
        if env_line:
            env_indent = indent
            for pair in _re.findall(
                    r"([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*"
                    r"([^,}\s]+)", env_line.group(1)):
                folded = fold_word(pair[1])
                if folded is not None:
                    note_literal(pair[0], folded)
        elif env_indent is not None and \
                indent > env_indent:
            pair = _re.match(
                r"^-?\s*([A-Za-z_][A-Za-z0-9_]*)"
                r"\s*:\s*(\S.*)$", line)
            if pair and "${{" not in pair.group(2):
                folded = fold_word(pair.group(2))
                if folded is not None:
                    note_literal(pair.group(1), folded)
        elif env_indent is not None and \
                indent <= env_indent:
            env_indent = None
        pipe_literal = None
        for segment in segments(line):
            # Bound-command prefixes (round 10) are
            # stripped for command matching; reference
            # checks below still see the whole segment.
            normalized = normalize_segment(segment)
            # Round 14: a prefix IFS=... applies to
            # this segment only (IFS= read -r x <<<
            # EXT; IFS= x="${a[*]}" joins with
            # nothing); restore the persistent IFS
            # at the next segment.
            if ifs_restore[0]:
                ifs_state[0] = ifs_persistent[0]
                ifs_restore[0] = False
            ifs_prefix = _re.match(
                r"^IFS=('[^\']*'|\"[^\"]*\"|\S*)\s+"
                r"(\S.*)$", normalized)
            if ifs_prefix and _re.match(
                    r"^(?:read|mapfile|readarray|"
                    r"[A-Za-z_][A-Za-z0-9_]*\+?=|"
                    r"cat\b|echo\b|printf\b)",
                    ifs_prefix.group(2)):
                prefix_value = fold_word(
                    ifs_prefix.group(1)) \
                    if ifs_prefix.group(1) else ""
                if prefix_value is not None:
                    ifs_state[0] = prefix_value
                    ifs_restore[0] = True
                    normalized = ifs_prefix.group(2)
            # shopt -s extglob turns e@(x)t into a
            # pattern from here on (round 13); -u
            # turns it back into a literal filename.
            if _re.search(r"\bshopt\b[^;]*\s-s\b"
                          r"[^;]*\bextglob\b",
                          normalized) or \
                    "-O extglob" in normalized or \
                    "+O extglob" in normalized:
                extglob_on[0] = True
            if _re.search(r"\bshopt\b[^;]*\s-u\b"
                          r"[^;]*\bextglob\b",
                          normalized):
                extglob_on[0] = False
            # declare/typeset/local -l/-u case
            # attributes (round 13: declare -l x=EXT
            # holds ext; declare -l x then x=EXT too;
            # +l/+u remove the attribute).  Setting
            # the attribute converts an existing
            # literal value.
            declare_match = _re.match(
                r"^(?:declare|typeset|local)\s+(.+)$",
                normalized)
            if declare_match:
                declare_tokens = declare_match.group(
                    1).split()
                declare_flags = [
                    token for token in declare_tokens
                    if token[:1] in ("-", "+")]
                declare_names = [
                    token.split("=", 1)[0]
                    for token in declare_tokens
                    if token[:1] not in ("-", "+")
                    and _re.match(
                        r"[A-Za-z_][A-Za-z0-9_]*"
                        r"(\[[^\]]*\])?$",
                        token.split("=", 1)[0])]
                for flag in declare_flags:
                    for declare_name in declare_names:
                        if flag.startswith("-") and \
                                "l" in flag:
                            case_attrs[declare_name] = "l"
                        elif flag.startswith("-") and \
                                "u" in flag:
                            case_attrs[declare_name] = "u"
                        elif flag.startswith("+") and (
                                "l" in flag or
                                "u" in flag):
                            case_attrs.pop(
                                declare_name, None)
                        if declare_name in literal_vars:
                            note_literal(
                                declare_name,
                                literal_vars[declare_name])
            # Positional parameters (round 14):
            # set -- EXT then ${1,,}, set -- e x t
            # then $1$2$3 / ${@,,}.  A clean set --
            # SRC folds to src and stays clean.
            set_match = _re.match(
                r"^set\s+(?:--\s+)?(\S.*)$", normalized)
            if set_match and not _re.match(
                    r"^set\s+[-+][^-]", normalized):
                import shlex as _shlex_set
                try:
                    set_tokens = _shlex_set.split(
                        dequote(set_match.group(1)))
                except ValueError:
                    set_tokens = set_match.group(
                        1).split()
                for old_key in [
                        key for key in literal_vars
                        if key.isdigit()]:
                    del literal_vars[old_key]
                for position, token in enumerate(
                        set_tokens, start=1):
                    folded = fold_word(token)
                    if folded is not None:
                        note_literal(str(position),
                                     folded)
            # shift (round 15): set -- x EXT; shift
            # makes EXT $1 for ${1,,}; shift 2 and a
            # clean SRC shift the same way.
            shift_match = _re.match(
                r"^shift(?:\s+(\d+))?\s*$", normalized)
            if shift_match:
                count = int(shift_match.group(1) or 1)
                shifted = {}
                for key in list(literal_vars):
                    if key.isdigit():
                        position = int(key) - count
                        if position >= 1:
                            shifted[str(position)] = \
                                literal_vars[key]
                        del literal_vars[key]
                literal_vars.update(shifted)
            # getopts OPTARG (round 14): getopts
            # "a:" opt -a EXT, or the positional
            # parameters after set -- -a EXT, hold
            # EXT in OPTARG for ${OPTARG,,}; a SRC
            # argument stays clean.
            getopts_match = _re.match(
                r"^getopts\s+(\S+)\s+"
                r"([A-Za-z_][A-Za-z0-9_]*)\b(.*)$",
                normalized)
            if getopts_match:
                import shlex as _shlex_getopts
                optstring = getopts_match.group(
                    1).strip("\"'")
                rest = getopts_match.group(3).strip()
                if rest:
                    try:
                        argv = _shlex_getopts.split(
                            dequote(rest))
                    except ValueError:
                        argv = rest.split()
                    argv = [fold_word(token) or token
                            for token in argv]
                else:
                    argv = [
                        literal_vars[key] for key in
                        sorted((key for key in
                                literal_vars
                                if key.isdigit()),
                               key=int)]
                optarg_values = []
                cursor = 0
                while cursor < len(argv):
                    token = argv[cursor]
                    cursor += 1
                    if token == "--" or \
                            not token.startswith("-") \
                            or token == "-":
                        break
                    cluster = token[1:]
                    position = 0
                    while position < len(cluster):
                        option = cluster[position]
                        position += 1
                        index = optstring.find(option)
                        if index == -1:
                            continue
                        if optstring[index + 1:
                                     index + 2] == ":":
                            if position < len(cluster):
                                optarg_values.append(
                                    cluster[position:])
                            elif cursor < len(argv):
                                optarg_values.append(
                                    argv[cursor])
                                cursor += 1
                            break
                if optarg_values:
                    note_literal(
                        "OPTARG",
                        " ".join(optarg_values))
            # Track renames/copies before judging later
            # segments/lines; the renaming segment
            # itself references the capture and is
            # judged below.
            assign = _re.match(
                r'^(?:export\s+|readonly\s+|local\s+'
                r'(?:-\S+\s+)*|declare\s+(?:-\S+\s+)*|'
                r'typeset\s+(?:-\S+\s+)*)?'
                r'([A-Za-z_][A-Za-z0-9_]*)(\+?)=(.*)$',
                normalized)
            # declare -n r=err / local -n r=err: r is a
            # nameref to the capture variable (round 7);
            # declared without a value first, assigned
            # later (round 8).
            nameref = _re.match(
                r'^(?:declare|local|typeset)\s+'
                r'(?:-\S*\s+)*-\S*n\S*\s+'
                r'([A-Za-z_][A-Za-z0-9_]*)(?:=(\S+))?',
                normalized)
            refs_tainted = any(
                _re.search(r"\$\{?" + var + r"\b", segment)
                for var in tainted_vars) or any(
                _re.search(r"\$\{!" + var + r"\b", segment)
                for var in indirect_vars | tainted_vars) \
                or any(
                    # ${!e*} names every variable
                    # beginning e, err included
                    # (round 14); ${!h*} names none of
                    # the captures and stays clean.
                    any(var.startswith(prefix)
                        for var in
                        tainted_vars | indirect_vars)
                    for prefix in _re.findall(
                        r"\$\{!([A-Za-z_][A-Za-z0-9_]*)"
                        r"[*@]\}", segment))
            refs_file = any(name in segment
                            for name in tainted_files)
            if nameref:
                nameref_names.add(nameref.group(1))
                if nameref.group(2):
                    target = nameref.group(2).strip(
                        '"\')}')
                    nameref_targets[
                        nameref.group(1)] = target
                    if target in tainted_vars:
                        tainted_vars.add(
                            nameref.group(1))
                    elif target in literal_vars:
                        # y=EXT; declare -n r=y: r
                        # reads EXT, ${r,,} is ext
                        # (round 13); y=err makes r
                        # indirect the same way.
                        note_literal(
                            nameref.group(1),
                            literal_vars[target])
            # Exporting a capture name (export err,
            # export err=..., declare/typeset -x err)
            # puts its value in the environment a later
            # dump prints (round 8).
            export_match = _re.match(
                r'^(?:export|declare\s+(?:-\S*\s+)*'
                r'-\S*x\S*|typeset\s+(?:-\S*\s+)*'
                r'-\S*x\S*)\s+(\S.*)$',
                normalized)
            if export_match:
                # export out err exports both names
                # (round 10); printenv out then prints
                # the capture.  Round 14: the exported
                # name may be computed (x=err; export
                # $x; env), so each token is folded
                # first; export $x with x=hello stays
                # clean.
                for token in export_match.group(
                        1).split():
                    token = token.strip("\"'")
                    exported_name = fold_word(token) \
                        or token.split("=", 1)[0]
                    if exported_name in \
                            tainted_vars | indirect_vars:
                        exported_tainted.add(
                            exported_name)
                    elif token in \
                            tainted_vars | indirect_vars:
                        exported_tainted.add(token)
            if assign and not (
                    nameref and nameref.group(2) and
                    assign.group(1) == nameref.group(1)):
                # declare -n r=y names a target, it
                # does not assign the literal "y"
                # (round 13); the nameref branch above
                # recorded r's value from y.
                name = assign.group(1)
                append = assign.group(2) == "+"
                # A transform of a literal folds to
                # its value (round 12: y=${x,,} with
                # x=ERR holds err, q=${p,,} with
                # p=EXT holds ext), and dequote
                # decodes ANSI-C escapes, so the
                # folded literal is tracked like a
                # plain assignment.
                rhs = dequote(expand_literal_params(
                    assign.group(3).strip())) \
                    .strip('"\'')
                # fold_word also folds an echo/printf
                # command substitution, a plain $name
                # of a literal, and a default word
                # (round 13: x=$(echo EXT),
                # x=${y:-EXT}); note_literal applies
                # a declare -l/-u attribute and keeps
                # a nameref pair in step.
                # Loop building (round 15): for c in
                # e x t; do y+=$c; done folds each
                # iteration; y=$y$c and a C-style
                # index into ${x:i:1} the same way.
                # A src loop folds to src, clean.
                literal = None
                loop_build = [
                    (var, values) for var, values in
                    loop_values.items()
                    if _re.search(
                        r"\$\{?[^}]*\b" + var + r"\b",
                        assign.group(3))]
                if loop_build and (append or _re.search(
                        r"\$\{?" + name + r"\b",
                        assign.group(3))):
                    var, values = loop_build[0]
                    current = literal_vars.get(
                        name, "") if append else ""
                    previous = literal_vars.get(var)
                    for iteration in values:
                        literal_vars[var] = iteration
                        literal_vars[name] = current
                        folded = fold_word(
                            assign.group(3))
                        if folded is None:
                            current = None
                            break
                        current = current + folded \
                            if append else folded
                    if previous is None:
                        literal_vars.pop(var, None)
                    else:
                        literal_vars[var] = previous
                    if current is not None:
                        note_literal(name, current)
                        literal = current
                if literal is None and not loop_build:
                    literal = fold_word(assign.group(3))
                if loop_build and literal is not None:
                    # Already noted by the simulation;
                    # noting again with append would
                    # double the built value.
                    pass
                elif literal is not None:
                    note_literal(name, literal,
                                 append=append)
                    literal = literal_vars[name]
                else:
                    literal_vars.pop(name, None)
                if name == "IFS":
                    # IFS= / IFS=, persists for later
                    # ${a[*]} joins and read splitting
                    # (round 14).
                    ifs_persistent[0] = literal \
                        if literal is not None \
                        else " \t\n"
                    ifs_state[0] = ifs_persistent[0]
                if name in nameref_names and \
                        rhs in tainted_vars:
                    # declare -n r; r=err: r now aliases
                    # the capture variable (round 8).
                    tainted_vars.add(name)
                elif rhs in tainted_vars or \
                        rhs in indirect_vars or \
                        literal in tainted_vars or \
                        _re.fullmatch(
                            r"\$\{?([A-Za-z_][A-Za-z0-9_]*)"
                            r"\}?", rhs) and \
                        _re.fullmatch(
                            r"\$\{?([A-Za-z_][A-Za-z0-9_]*)"
                            r"\}?", rhs).group(1) in \
                        indirect_vars:
                    # x=err names the capture variable;
                    # a later ${!x} expands it (round
                    # 7), so does a chain y=x (round 8),
                    # a folded append x=e; x+=rr
                    # (round 9), and a chain through
                    # the value x=err; y=$x (round 11:
                    # y holds "err", so ${!y} expands
                    # the capture; y=$x with x clean
                    # stays clean).
                    indirect_vars.add(name)
                elif refs_tainted or refs_file or \
                        refs_ext(segment) or \
                        (literal is not None and
                         refs_ext(literal)):
                    tainted_vars.add(name)
                if _re.match(
                        r'^(?:export|declare\s+'
                        r'(?:-\S*\s+)*-\S*x\S*|typeset\s+'
                        r'(?:-\S*\s+)*-\S*x\S*)\s',
                        normalized) and name in \
                        tainted_vars | indirect_vars:
                    exported_tainted.add(name)
            # Capture name assigned indirectly (round
            # 10): an array/associative element, printf
            # -v, read/mapfile from a herestring or
            # echo, for/select over the name, or a
            # default expansion.  The holder then names
            # the capture for ${!holder} / ${!holder[0]}.
            # Clean holders (printf -v x hello, for x
            # in src) are not tracked.
            capture_names = tainted_vars | indirect_vars
            holder = None
            array_assign = _re.match(
                r'^(?:declare\s+(?:-\S+\s+)*|local\s+'
                r'(?:-\S+\s+)*)?'
                r'([A-Za-z_][A-Za-z0-9_]*)'
                r'(?:\[[^\]]*\])?\+?=\((.*)\)\s*$',
                normalized)
            subscript_assign = _re.match(
                r'^([A-Za-z_][A-Za-z0-9_]*)'
                r'\[([^\]]*)\](\+?)=(.+)$', normalized)
            printf_assign = _re.match(
                r'^printf\s+(?:-\S+\s+)*-v\s+'
                r'([A-Za-z_][A-Za-z0-9_]*)\b(.*)$',
                normalized)
            # read/mapfile/readarray channels (round
            # 14): flags must be parsed, not skipped
            # blindly -- mapfile -t a, readarray -t a
            # and read -a a (the -a argument IS the
            # array) escaped the old regex, as did
            # IFS= read -r x (prefix stripped above).
            read_command = None
            read_names_parsed = []
            read_is_array = False
            read_flag_values = {}
            read_head = _re.match(
                r'^(read|mapfile|readarray)\b(.*)$',
                normalized)
            if read_head:
                read_command = read_head.group(1)
                import shlex as _shlex_read
                read_rest = _re.split(
                    r'<<<|<\(', read_head.group(2))[0]
                try:
                    read_tokens = _shlex_read.split(
                        dequote(read_rest))
                except ValueError:
                    read_tokens = read_rest.split()
                # Flags taking an argument, per
                # command; read -a's argument is the
                # array name itself.
                arg_flags = {
                    "read": set("pnNtd ui".replace(
                        " ", "")),
                    "mapfile": set("nOsucd"),
                    "readarray": set("nOsucd"),
                }[read_command]
                cursor = 0
                while cursor < len(read_tokens):
                    token = read_tokens[cursor]
                    cursor += 1
                    if token == "--":
                        continue
                    if token in ("<<<", "<", ">", ">>"):
                        break
                    if token.startswith("-") and \
                            len(token) > 1:
                        cluster = token[1:]
                        position = 0
                        while position < len(cluster):
                            flag = cluster[position]
                            position += 1
                            if read_command == "read" \
                                    and flag == "a":
                                read_is_array = True
                                if position < len(
                                        cluster):
                                    read_names_parsed = [
                                        cluster[position:]]
                                elif cursor < len(
                                        read_tokens):
                                    read_names_parsed = [
                                        read_tokens[
                                            cursor]]
                                    cursor += 1
                                break
                            if flag in arg_flags:
                                # mapfile -O 1 / read
                                # -N 3 (round 15): the
                                # flag argument decides
                                # the index/truncation.
                                if position < len(
                                        cluster):
                                    read_flag_values[
                                        flag] = cluster[
                                            position:]
                                elif cursor < len(
                                        read_tokens):
                                    read_flag_values[
                                        flag] = \
                                        read_tokens[cursor]
                                    cursor += 1
                                break
                        continue
                    if _re.fullmatch(
                            r"[A-Za-z_][A-Za-z0-9_]*",
                            token):
                        read_names_parsed.append(token)
                    else:
                        break
                if read_command in (
                        "mapfile", "readarray"):
                    read_is_array = True
                    if not read_names_parsed:
                        read_names_parsed = ["MAPFILE"]
                elif not read_names_parsed and \
                        not read_is_array:
                    read_names_parsed = ["REPLY"]
            read_assign = read_head if \
                read_names_parsed else None
            loop_assign = _re.match(
                r'^(?:for|select)\s+'
                r'([A-Za-z_][A-Za-z0-9_]*)\s+in\b(.*)$',
                segment.strip())
            if array_assign and capture_names & set(
                    _re.findall(
                        r"[A-Za-z_][A-Za-z0-9_]*",
                        array_assign.group(2))):
                holder = array_assign.group(1)
            elif subscript_assign and \
                    subscript_assign.group(4).strip(
                        "\"'") in capture_names:
                holder = subscript_assign.group(1)
            elif printf_assign and capture_names & set(
                    _re.findall(
                        r"[A-Za-z_][A-Za-z0-9_]*",
                        printf_assign.group(2))):
                holder = printf_assign.group(1)
            elif read_assign and capture_names & set(
                    _re.findall(
                        r"[A-Za-z_][A-Za-z0-9_]*", line)):
                # read x <<< err / echo err | read x:
                # the name fed to read is on the line.
                holder = read_names_parsed[0]
            elif loop_assign and capture_names & set(
                    _re.findall(
                        r"[A-Za-z_][A-Za-z0-9_]*",
                        loop_assign.group(2))):
                holder = loop_assign.group(1)
            elif assign and _re.search(
                    r"\$\{[^}]*[:]?[-=+?]"
                    r"([A-Za-z_][A-Za-z0-9_]*)\}",
                    assign.group(3)) and \
                    _re.search(
                        r"\$\{[^}]*[:]?[-=+?]"
                        r"([A-Za-z_][A-Za-z0-9_]*)\}",
                        assign.group(3)).group(1) in \
                    capture_names:
                # x=${y:-err}: x holds the capture
                # name when y is unset.
                holder = assign.group(1)
            if holder:
                indirect_vars.add(holder)
            # Literal values through the same channels
            # (round 13), so a later transform folds:
            # a=(EXT) / a[0]=EXT then ${a[0],,}, for x
            # in EXT then ${x,,}, printf -v x %s EXT
            # (format included), read x <<< EXT and
            # echo EXT | read x.  Clean channel values
            # (for x in SRC, printf -v x %s SRC) fold
            # to src and stay clean.
            import shlex as _shlex
            if array_assign:
                array_name = array_assign.group(1)
                try:
                    elements = _shlex.split(
                        array_assign.group(2))
                except ValueError:
                    elements = array_assign.group(
                        2).split()
                index = len([
                    key for key in literal_vars
                    if _re.fullmatch(
                        _re.escape(array_name)
                        + r"\[\d+\]", key)])
                for element in elements:
                    keyed = _re.match(
                        r"^\[([^\]]*)\]=(.*)$", element)
                    if keyed:
                        key, raw_value = keyed.groups()
                    else:
                        key, raw_value = str(index), element
                        index += 1
                    folded = fold_word(raw_value)
                    if folded is not None:
                        note_literal(
                            f"{array_name}[{key}]",
                            folded)
            if subscript_assign:
                folded = fold_word(
                    subscript_assign.group(4))
                if folded is not None:
                    note_literal(
                        "%s[%s]" % (
                            subscript_assign.group(1),
                            subscript_assign.group(2)
                            .strip("\"'")),
                        folded,
                        append=subscript_assign.group(
                            3) == "+")
            if printf_assign:
                folded = fold_printf_args(
                    printf_assign.group(2))
                if folded is not None:
                    note_literal(printf_assign.group(1),
                                 folded)
            echo_match = _re.match(
                r"^echo\s+(?:-[neE]+\s+)?(.+)$",
                normalized)
            printf_pipe = _re.match(
                r"^printf\s+(?!-v\b)(.+)$", normalized)
            if printf_pipe:
                # printf 'EXT' | read x (round 15),
                # as echo EXT | read x did.
                pipe_literal = fold_printf_args(
                    printf_pipe.group(1))
            if normalized == "rev" and \
                    pipe_literal is not None:
                pipe_literal = "\n".join(
                    line[::-1] for line in
                    pipe_literal.split("\n"))
            if normalized.startswith("tr ") and \
                    pipe_literal is not None:
                pipe_literal = tr_value(
                    pipe_literal, normalized[3:])
            if echo_match:
                pipe_literal = fold_word(
                    echo_match.group(1).split(">>")[0])
                github_env = _re.search(
                    r"([A-Za-z_][A-Za-z0-9_]*)=([^\s\"']+)"
                    r"[^>]*>>\s*\$\{?GITHUB_ENV\}?",
                    normalized)
                if github_env:
                    folded = fold_word(
                        github_env.group(2))
                    if folded is not None:
                        note_literal(
                            github_env.group(1), folded)
            if read_assign:
                read_names = read_names_parsed
                source = None
                herestring = _re.search(
                    r"<<<\s*(.+)$", normalized)
                process_sub = _re.search(
                    r"<\(\s*(?:echo\s+(?:-[neE]+\s+)?"
                    r"|printf\s+)(.+)\)\s*$",
                    normalized)
                if herestring:
                    source = fold_word(
                        herestring.group(1))
                elif process_sub:
                    source = fold_word(
                        process_sub.group(1)) or \
                        fold_printf_args(
                            process_sub.group(1))
                elif pipe_literal is not None:
                    source = pipe_literal
                if source is not None and read_names:
                    if read_command in (
                            "mapfile", "readarray"):
                        # One element per line; -t
                        # strips the newline only.
                        # -O origin shifts the first
                        # index, -n caps the count
                        # (round 15: mapfile -O 1 a
                        # holds EXT at a[1]).
                        origin = _arith(
                            read_flag_values.get(
                                "O", "0")) or 0
                        elements = source.splitlines() \
                            or [source]
                        count = _arith(
                            read_flag_values.get(
                                "n", ""))
                        if count is not None:
                            elements = elements[:count]
                        for position, element in \
                                enumerate(elements):
                            note_literal(
                                "%s[%d]" % (
                                    read_names[0],
                                    origin + position),
                                element)
                    elif read_flag_values.get("N") or \
                            read_flag_values.get("n"):
                        # read -N 3 x <<< EXTX holds
                        # EXT, no IFS split; -n stops
                        # at the delimiter too
                        # (round 15).
                        limit = _arith(
                            read_flag_values.get("N")
                            or read_flag_values.get("n"))
                        value = source
                        if read_flag_values.get("n"):
                            value = value.split(
                                "\n", 1)[0]
                        if limit is not None:
                            value = value[:limit]
                        note_literal(read_names[0], value)
                    elif read_is_array:
                        # read -a a <<< EXT: a[0] is
                        # EXT for ${a[0],,} (round 14).
                        words = _re.split(
                            "[" + _re.escape(
                                ifs_state[0]) + "]+",
                            source.strip()) \
                            if ifs_state[0] else [source]
                        for position, element in \
                                enumerate(
                                    word for word in words
                                    if word != ""):
                            note_literal(
                                "%s[%d]" % (
                                    read_names[0],
                                    position),
                                element)
                    else:
                        # IFS splitting (round 14):
                        # IFS= read x takes the whole
                        # line; IFS=, splits on commas.
                        if ifs_state[0]:
                            words = [
                                word for word in
                                _re.split(
                                    "[" + _re.escape(
                                        ifs_state[0])
                                    + "]+",
                                    source.strip())
                                if word != ""]
                        else:
                            words = [source]
                        for position, read_name in \
                                enumerate(read_names):
                            if position < len(words):
                                separator = \
                                    ifs_state[0][:1] \
                                    or " "
                                value = separator.join(
                                    words[position:]) \
                                    if position == len(
                                        read_names) - 1 \
                                    else words[position]
                                note_literal(read_name,
                                             value)
            if loop_assign:
                try:
                    loop_tokens = _shlex.split(
                        loop_assign.group(2))
                except ValueError:
                    loop_tokens = loop_assign.group(
                        2).split()
                loop_folded = []
                for token in loop_tokens:
                    if token in ("do", "done"):
                        break
                    folded = fold_word(token)
                    if folded is None:
                        loop_folded = None
                        break
                    loop_folded.append(folded)
                if loop_folded:
                    loop_values[
                        loop_assign.group(1)] = \
                        loop_folded
                    note_literal(
                        loop_assign.group(1),
                        " ".join(loop_folded))
            c_loop = _re.match(
                r"^for\s*\(\(\s*"
                r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
                r"(-?\d+)\s*;\s*\1\s*(<=|<)\s*"
                r"(-?\d+)\s*;", normalized)
            if c_loop:
                # for ((i=0;i<3;i++)): i takes
                # 0,1,2 for a y+=${x:i:1} body
                # (round 15).
                start = int(c_loop.group(2))
                stop = int(c_loop.group(4)) + (
                    1 if c_loop.group(3) == "<=" else 0)
                values = [str(number) for number in
                          range(start, stop)][:64]
                if values:
                    loop_values[c_loop.group(1)] = values
                    note_literal(c_loop.group(1),
                                 " ".join(values))
            copy = _re.match(
                r'^(?:cp|mv|ln|install|tee|dd\b[^|]*\bof=)'
                r'\s+(?:-\S+\s+)*\S+\s+(\S+)', normalized)
            if copy and (refs_tainted or
                         refs_ext(segment)):
                tainted_files.add(
                    copy.group(1).strip('"').strip("'"))
            # Whole-environment/variable dumps (round
            # 8): declare/typeset/local -p [name] and
            # set alone print every variable, capture
            # included; env/printenv/export[-p]/
            # compgen -e print the exported ones, so
            # they leak only once a capture name was
            # exported above.  Bound segments count
            # too (round 9): echo x; declare -p.
            dump_all = is_all_dump(normalized)
            dump_env = is_env_dump(normalized)
            # printenv naming an exported capture
            # (round 10): export out err; printenv out.
            # readonly -p / declare -p naming the
            # capture prints it too (round 11), and a
            # flagged or /usr/bin/ printenv naming it
            # does the same (round 13).  printenv PATH
            # stays clean.
            printenv_arg = _re.match(
                r"^(?:(?:\S*/)?printenv\s+"
                r"(?:-\S+\s+)*|readonly\s+-\S*p\S*\s+|"
                r"(?:declare|typeset|local)\s+"
                r"(?:-\S*\s+)*-\S*p\S*\s+)"
                r"([A-Za-z_][A-Za-z0-9_]*)", normalized)
            dump_named = printenv_arg and \
                printenv_arg.group(1) in \
                exported_tainted | tainted_vars
            # A dump inside command or process
            # substitution prints the same (round 13:
            # cat <(declare -p), cat <(env -0) after
            # an export, echo $(typeset)).
            subst_dump = any(
                is_all_dump(inner) or
                (is_env_dump(inner) and exported_tainted)
                for inner in _re.findall(
                    r"\$\(([^()]*)\)|`([^`]*)`"
                    r"|<\(([^()]*)\)|>\(([^()]*)\)",
                    segment)
                for inner in [next(
                    part for part in inner if part)])
            # git submodule foreach runs its command
            # inside each ext/ checkout (round 10).
            submodule_foreach = bool(_re.search(
                r"\bsubmodule\s+foreach\b", normalized))
            # git ls-files --recurse-submodules (or
            # git grep with it) lists/reads inside
            # ext/ without naming it (round 11:
            # ... | xargs cat); plain git ls-files
            # lists only this repo and stays clean.
            recurse_submodules = bool(_re.search(
                r"--recurse-submodules\b", normalized))
            # A for/select/cd over a bare root glob
            # enters ext/ among the top-level
            # directories (round 11); over named
            # directories it stays clean.
            root_glob_loop = bool(_re.match(
                r'^(?:(?:for|select)\s+'
                r'[A-Za-z_][A-Za-z0-9_]*\s+in|cd)\s+'
                r'(?:\./)?\*{1,2}(?:/|\s|$)',
                normalized))
            # upload-artifact path naming the root
            # uploads ext/ with it; a scoped path
            # stays clean.  is_upload_root above
            # normalises every spelling (rounds
            # 10-13).
            upload_path = _re.match(
                r'^path:\s*(.+?)\s*$', line)
            upload_value = upload_path.group(1) \
                .strip("\"'") if upload_path else ""
            upload_root = bool(upload_path) and \
                upload_value_is_root(upload_value)
            if line_problem is None:
                if dump_all or dump_named or subst_dump \
                        or (dump_env and
                            exported_tainted):
                    line_problem = (
                        "workflow dumps variables/"
                        "environment outside the allowed "
                        "lines: " + line[:60])
                elif refs_tainted or refs_file:
                    line_problem = (
                        "workflow references captured "
                        "verifier output outside the "
                        "allowed lines: " + line[:60])
                elif refs_ext(segment) or \
                        root_walk(segment) or \
                        submodule_foreach or \
                        recurse_submodules or \
                        root_glob_loop or upload_root:
                    # Bare ext counts too: find ext
                    # -exec cat {} \; names no ext/
                    # literal (round 7), neither do
                    # find ./ext or find $PWD/ext
                    # (round 8), e''xt (round 9), or a
                    # root walk find . / grep -R .
                    # (round 9).
                    line_problem = (
                        "workflow references ext/ "
                        "outside the allowed lines: "
                        + line[:60])
        if line_problem:
            problems.append(line_problem)
    return problems


def simulate_post_merge_problems():
    """Build the post-paste/gitlinks/merge tree for real.

    Copies come from the HEAD commits of the three repos
    (git archive), never from working trees: an
    uncommitted tracked change in any repo is a problem
    here, not silently simulated or silently skipped,
    and every file in each HEAD tree must exist in the
    simulation (no silent skip of a deleted file).
    Fresh git repos: each mirror HEAD tree (workflow kit
    in its live place) committed on main, then a fresh
    uao repo from its HEAD tree with both mirrors added
    as real submodules (gitlinks mode 160000 pointing at
    the mirror commits).  The .gitmodules entries in
    the uao HEAD tree and in the simulated tree are
    verified exactly -- the two submodules, their
    paths, and their GitHub URLs, no extra or duplicate
    entry -- and each simulated commit's file list is
    compared with its HEAD list by path, mode, and blob
    sha, so a file dropped by .gitignore on
    `git add -A`, an added file, or a lost executable
    bit reddens.  Inside the
    simulation: README guards, check_docs in each
    mirror, no-duplication, ownership byte-identity, the
    S-FINAL guard tests (except the one that runs this
    simulation, to avoid recursion -- every other guard
    test in this file runs inside, round 7), each
    mirror's own test suite, update_doc_numbers
    --check, and both roadmap verifiers (v3 via ext/,
    v2 via scripts/).  Each mirror workflow's sha256 is
    checked against the pinned kit fingerprint
    (MIRROR_WORKFLOW_SHA256) in the archived HEAD tree
    and again through ext/ in the simulated tree
    (round 8), the uao workflow's sha256 against
    UAO_WORKFLOW_SHA256 in the simulated tree (round 9;
    compare_trees binds it to the archived HEAD bytes),
    the guard tests run inside are derived from this
    module minus the simulating test, never a
    hand-written list (round 9), and each mirror suite
    runs inside its simulated tree.
    Declared limits: submodule transport is by local
    path -- the GitHub URLs are verified as strings,
    not fetched (no network/deploy keys here); the
    docnum coverage markers are skipped inside the
    simulation (no coverage run there), every other
    marker is checked; uncommitted edits are not
    simulated, they redden until committed; and the
    simulation does NOT run the full uao test suite
    in the post-merge tree (round 10 declared limit:
    it runs every S-FINAL guard test except the
    simulating one, both mirror suites, check_docs,
    no-duplication, doc_numbers and both roadmap
    verifiers there; the full suite is measured on
    the local tree separately, so a post-merge-only
    failure outside those guards is not excluded by
    this simulation).
    Returns content-free problem strings.
    """
    import io
    import shutil
    import subprocess
    import tarfile
    import tempfile
    problems = []
    expected_urls = {
        "uao-doc": "https://github.com/uaoxxx/uao-doc.git",
        "uao-map": "https://github.com/uaoxxx/uao-map.git"}

    def git(cwd, *args):
        result = subprocess.run(
            ["git", "-C", str(cwd), "-c",
             "user.email=sim@example.invalid", "-c",
             "user.name=sim", "-c",
             "protocol.file.allow=always"] + list(args),
            capture_output=True, text=True, timeout=300)
        if result.returncode != 0:
            problems.append(
                f"simulation git {args[0]} rc="
                f"{result.returncode}")
        return result

    def ls_tree(repo, ref="HEAD"):
        """{path: (mode, blob sha)} for a commit tree."""
        listing = git(repo, "ls-tree", "-r", "-z",
                      ref).stdout
        tree = {}
        for entry in listing.split("\0"):
            if not entry:
                continue
            meta, _, path = entry.partition("\t")
            parts = meta.split()
            if len(parts) == 3 and path:
                tree[path] = (parts[0], parts[2])
        return tree

    def compare_trees(label, expected, actual,
                      exclude=()):
        expected = {k: v for k, v in expected.items()
                    if k not in exclude}
        actual = {k: v for k, v in actual.items()
                  if k not in exclude}
        for path in sorted(set(expected) | set(actual)):
            if expected.get(path) != actual.get(path):
                problems.append(
                    f"simulation: {label} committed tree "
                    f"differs from HEAD at {path} "
                    f"(mode/content)")

    def check_gitmodules(directory, label):
        """Exactly the two submodule entries, paths and
        URLs, no extra/duplicate key (round 6: a third
        submodule, a renamed path, or a branch/update
        key escaped the URL-only check)."""
        expected = []
        for owner, url in expected_urls.items():
            expected.append(
                (f"submodule.ext/{owner}.path",
                 f"ext/{owner}"))
            expected.append(
                (f"submodule.ext/{owner}.url", url))
        result = git(directory, "config", "-f",
                     ".gitmodules", "--list", "-z")
        entries = []
        for item in result.stdout.split("\0"):
            if not item:
                continue
            key, _, value = item.partition("\n")
            entries.append((key, value))
        if sorted(entries) != sorted(expected):
            problems.append(
                f"simulation: {label} .gitmodules entries "
                f"are not exactly the two ext submodules "
                f"with their paths and URLs "
                f"(values not printed)")

    def archive_head(repo, dest, label):
        """Extract repo HEAD into dest; verify every
        HEAD file arrived (no silent skip)."""
        status = git(repo, "status", "--porcelain",
                     "--untracked-files=no").stdout
        dirty = [line for line in status.splitlines()
                 if line[3:] not in ("ext/uao-doc",
                                     "ext/uao-map")]
        if dirty:
            problems.append(
                f"simulation: {label} has uncommitted "
                f"tracked changes; HEAD commit only is "
                f"simulated")
        tree = ls_tree(repo)
        names = sorted(tree)
        result = subprocess.run(
            ["git", "-C", str(repo), "archive",
             "--format=tar", "HEAD"],
            capture_output=True, timeout=300)
        if result.returncode != 0:
            problems.append(
                f"simulation: git archive {label} rc="
                f"{result.returncode}")
            return tree
        dest.mkdir(parents=True, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(
                result.stdout)) as tar:
            tar.extractall(dest, filter="data")
        for name in names:
            if name in ("ext/uao-doc", "ext/uao-map"):
                continue  # gitlinks, added below
            if not os.path.lexists(dest / name):
                problems.append(
                    f"simulation: {label} HEAD file "
                    f"absent after archive: {name}")
        return tree

    def run_in_sim(argv, cwd, label, timeout=600):
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            [str(cwd / "src"), str(cwd),
             str(cwd / "tests")])
        result = subprocess.run(
            argv, cwd=str(cwd), env=env,
            capture_output=True, text=True,
            timeout=timeout)
        if result.returncode != 0:
            problems.append(
                f"simulation: {label} rc="
                f"{result.returncode} (output not "
                f"printed)")
        return result

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        mirrors = {}
        mirror_heads = {}
        for owner in ("uao-doc", "uao-map"):
            dest = base / owner
            head_tree = archive_head(
                ROOT / "ext" / owner, dest, owner)
            if not (dest / ".github" / "workflows"
                    / "docs-ci.yml").exists():
                problems.append(f"{owner}: workflow kit "
                                f"absent in simulation")
            elif hashlib.sha256(
                    (dest / ".github" / "workflows"
                     / "docs-ci.yml").read_bytes()
                    ).hexdigest() != \
                    MIRROR_WORKFLOW_SHA256[owner]:
                # Pinned kit fingerprint (round 8): the
                # archived HEAD workflow must be the kit
                # the owner is told to paste.
                problems.append(
                    f"{owner}: workflow kit sha256 "
                    f"differs from the pinned fingerprint "
                    f"(value not printed)")
            git(dest, "init", "-q", "-b", "main")
            git(dest, "add", "-A")
            git(dest, "commit", "-q", "-m", "sim merge")
            compare_trees(owner, head_tree, ls_tree(dest))
            mirrors[owner] = dest
            mirror_heads[owner] = git(
                dest, "rev-parse", "HEAD").stdout.strip()
            result = subprocess.run(
                [sys.executable,
                 str(dest / "tools" / "check_docs.py"),
                 "--owner", owner, str(dest)],
                capture_output=True, text=True, timeout=120)
            if result.returncode != 0:
                problems.append(
                    f"{owner}: check_docs rc="
                    f"{result.returncode} in simulation")
            # The mirror's own test suite inside the
            # simulated tree, not only the tool (round
            # 7): a mirror test that passes beside the
            # working tree but fails on the committed
            # tree reddens here.
            run_in_sim(
                [sys.executable, "-B", "-m", "unittest",
                 "discover", "-s", "tests"],
                dest, f"{owner} mirror tests")
        sim = base / "uao"
        uao_head_tree = archive_head(ROOT, sim, "uao")
        # Verify the .gitmodules entries as committed.
        check_gitmodules(sim, "uao HEAD")
        # .gitmodules must be a regular non-executable
        # file (mode 100644), never a symlink (100000 is
        # not a git mode; a symlink is 120000) or an
        # executable (100755), in HEAD and simulated
        # trees alike (round 7).
        if uao_head_tree.get(".gitmodules", (None,))[0] \
                != "100644":
            problems.append(
                "simulation: uao HEAD .gitmodules is not "
                "a regular non-executable file "
                "(mode 100644)")
        if os.path.islink(sim / ".gitmodules"):
            problems.append(
                "simulation: .gitmodules is a symlink "
                "in the archived HEAD tree")
        # submodule add rewrites .gitmodules; remove the
        # archived copy and the empty gitlink dirs first,
        # then restore the verified URLs below.
        (sim / ".gitmodules").unlink(missing_ok=True)
        shutil.rmtree(sim / "ext", ignore_errors=True)
        git(sim, "init", "-q", "-b", "main")
        git(sim, "add", "-A")
        git(sim, "commit", "-q", "-m", "sim uao")
        for owner in ("uao-doc", "uao-map"):
            git(sim, "submodule", "add", "-q",
                str(mirrors[owner]), f"ext/{owner}")
            git(sim, "config", "-f", ".gitmodules",
                f"submodule.ext/{owner}.url",
                expected_urls[owner])
        git(sim, "add", ".gitmodules")
        git(sim, "commit", "-q", "-m", "sim gitlinks")
        check_gitmodules(sim, "simulated")
        if ls_tree(sim).get(".gitmodules", (None,))[0] \
                != "100644":
            problems.append(
                "simulation: simulated .gitmodules is "
                "not a regular non-executable file "
                "(mode 100644)")
        # The simulated uao commit must carry exactly the
        # HEAD files (path/mode/blob), apart from the
        # gitlinks (raised to the mirror commits) and
        # .gitmodules (entries verified exactly above;
        # its bytes are rewritten by submodule add).
        compare_trees(
            "uao", uao_head_tree, ls_tree(sim),
            exclude=("ext/uao-doc", "ext/uao-map",
                     ".gitmodules"))
        staged = git(sim, "ls-files", "-s", "ext").stdout
        if staged.count("160000") != 2:
            problems.append(
                "simulation: ext gitlinks are not both "
                "mode 160000")
        for line in staged.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                owner = parts[3].rsplit("/", 1)[-1]
                if mirror_heads.get(owner) != parts[1]:
                    problems.append(
                        f"simulation: gitlink {owner} "
                        f"does not point at the mirror "
                        f"commit")
        sim_uao_workflow = (sim / ".github" / "workflows"
                            / "training.yml")
        if not sim_uao_workflow.exists():
            problems.append(
                "simulation: uao workflow absent")
        elif hashlib.sha256(
                sim_uao_workflow.read_bytes()).hexdigest() \
                != UAO_WORKFLOW_SHA256:
            # Pinned kit fingerprint (round 9), as for
            # the mirrors: the simulated post-merge uao
            # workflow must be the kit the owner is told
            # to paste, steps and triggers included.
            problems.append(
                "simulation: uao workflow sha256 differs "
                "from the pinned fingerprint "
                "(value not printed)")
        # Guards in the simulated post-merge tree.
        required_uao = ("متى وُجدت gitlinks في النسخة المقروءة",
                        "إن غابت gitlinks",
                        "لا تدّعي حالة زمنية",
                        "خاص ما لم يقرر المالك جعله عامًا")
        problems += ["uao README: " + problem for problem
                     in readme_problems(
                         (sim / "README.md").read_text(
                             encoding="utf-8"),
                         required_uao)]
        required_mirror = ("لا تدّعي حالة زمنية",
                           "متى وُجد الملف في النسخة",
                           "غيابه يعني أن لصق المالك")
        for owner in ("uao-doc", "uao-map"):
            readme = sim / "ext" / owner / "README.md"
            if not readme.exists():
                problems.append(
                    f"simulation: {owner} README absent "
                    f"via ext/ (submodule add failed?)")
                continue
            text = readme.read_text(encoding="utf-8")
            problems += [f"{owner} README: " + problem
                         for problem in readme_problems(
                             text, required_mirror)]
            ownership_copy = (sim / "ext" / owner
                              / "ownership.json")
            if not ownership_copy.exists() or \
                    ownership_copy.read_bytes() != \
                    (sim / "ownership.json").read_bytes():
                problems.append(
                    f"{owner}: ownership.json not "
                    f"byte-identical in simulation")
            sim_workflow = (sim / "ext" / owner / ".github"
                            / "workflows" / "docs-ci.yml")
            if not sim_workflow.exists() or \
                    hashlib.sha256(
                        sim_workflow.read_bytes()
                        ).hexdigest() != \
                    MIRROR_WORKFLOW_SHA256[owner]:
                problems.append(
                    f"{owner}: simulated workflow sha256 "
                    f"differs from the pinned fingerprint "
                    f"(value not printed)")
        if load_check().check(root=str(sim)) != []:
            problems.append(
                "simulation: no-duplication check failed")
        if not (sim / "ext" / "uao-map" / "project"
                / "docs" / "GATES.md").exists():
            problems.append(
                "simulation: owned doc absent via ext/")
        # S-FINAL guard tests inside the simulation:
        # every test in this module except the simulating
        # one itself, derived from the module in the
        # simulated tree (round 9: a hand-written list
        # silently omitted any guard test added later).
        code = (
            "import unittest;"
            "import test_repo_split_inventory as guard;"
            "suite = unittest.TestLoader()"
            ".loadTestsFromModule(guard);"
            "flat = [t for cls in suite for t in cls];"
            "tests = [t for t in flat if not t.id()"
            ".endswith('.test_readme_short_no_stale_"
            "numbers')];"
            "assert len(tests) == len(flat) - 1 and tests;"
            "result = unittest.TextTestRunner("
            "verbosity=0).run(unittest.TestSuite(tests));"
            "raise SystemExit(0 if "
            "result.wasSuccessful() else 1)")
        run_in_sim([sys.executable, "-B", "-c", code],
                   sim, "S-FINAL guard tests")
        # doc_numbers inside the simulation (coverage
        # markers skipped there, declared above).
        result = run_in_sim(
            [sys.executable,
             "scripts/update_doc_numbers.py", "--check"],
            sim, "update_doc_numbers --check")
        if result.returncode == 0:
            try:
                report = json.loads(result.stdout)
                if report.get("stale") or \
                        report.get("errors"):
                    problems.append(
                        "simulation: doc_numbers stale/"
                        "errors non-empty")
            except ValueError:
                problems.append(
                    "simulation: doc_numbers output "
                    "not JSON")
        # Roadmap verifiers inside the simulation.
        result = run_in_sim(
            [sys.executable,
             "ext/uao-map/roadmap/v3/tools/"
             "verify_roadmap_v3.py"],
            sim, "verify_roadmap_v3 via ext")
        if result.returncode == 0 and \
                "179 passed, 0 failed" not in result.stdout:
            problems.append(
                "simulation: verify_roadmap_v3 did not "
                "report 179 passed, 0 failed")
        run_in_sim(
            [sys.executable, "scripts/verify_roadmap.py"],
            sim, "verify_roadmap v2")
    return problems

class TestSFinalOwnership(unittest.TestCase):
    def test_no_duplication_clean_on_tree(self):
        self.assertEqual(load_check().check(), [])

    def test_planted_owned_file_fails(self):
        problems = load_check().check(
            files=["STATUS.md", "docs/GATES.md", "README.md"])
        self.assertEqual(len(problems), 2)
        assert_in(self, "uao-doc", problems[0] + problems[1])
        assert_in(self, "uao-map", problems[0] + problems[1])

    def test_planted_md_outside_allowed_fails(self):
        problems = load_check().check(files=["docs/NEW.md"])
        self.assertEqual(len(problems), 1)
        assert_in(self, "allowed list", problems[0])

    def test_allowed_md_passes(self):
        files = ["README.md", "artifacts/hf/model/README.md",
                 "training/pipeline.py", "infra/docker-compose.yml"]
        self.assertEqual(load_check().check(files=files), [])

    def test_ownership_counts_and_sha_shape(self):
        data = json.loads((ROOT / "ownership.json").read_text())
        self.assertEqual(len(data["files"]), 60)
        self.assertEqual(len(owned_paths("uao-doc")), 38)
        self.assertEqual(len(owned_paths("uao-map")), 22)
        for entry in data["files"]:
            self.assertEqual(len(entry["sha256"]), 64)
            self.assertTrue(entry["owner_path"].startswith("project/"))

    def test_ownership_copies_in_submodules_byte_identical(self):
        mine = (ROOT / "ownership.json").read_bytes()
        for owner in ("uao-doc", "uao-map"):
            copy = ROOT / "ext" / owner / "ownership.json"
            if not copy.exists():
                raise FileNotFoundError(
                    f"{copy} missing; git submodule update --init")
            self.assertTrue(copy.read_bytes() == mine, owner)

    def test_docpath_routes_to_owner_and_fails_explicitly(self):
        self.assertEqual(
            docpath("docs/GATES.md"),
            ROOT / "ext/uao-map/project/docs/GATES.md")
        self.assertEqual(docpath("README.md"), ROOT / "README.md")
        # Round 9: equivalent spellings route to the
        # same owner file; absolute/.. spellings and a
        # mismatched ext/ owner are refused.
        gates = ROOT / "ext/uao-map/project/docs/GATES.md"
        for spelling in ("./docs/GATES.md",
                         "docs//GATES.md",
                         "docs/./GATES.md",
                         "docs\\GATES.md",
                         "project/docs/GATES.md",
                         "ext/uao-map/project/docs/"
                         "GATES.md"):
            self.assertEqual(docpath(spelling), gates,
                             spelling)
        self.assertEqual(docpath("./README.md"),
                         ROOT / "README.md")
        for spelling in ("/etc/passwd", "../secret",
                         "docs/../STATUS.md",
                         "ext/uao-doc/project/docs/"
                         "GATES.md", "", "C:\\secret",
                         # Round 10: wrong spellings of
                         # an owned file fail explicitly,
                         # never resolve to a nonexistent
                         # uao path.
                         "status.md", "STATUS.MD",
                         "Docs/GATES.md", "docs/gates.md",
                         "ext/uao-doc/STATUS.md",
                         "ext/uao-map/docs/GATES.md",
                         "~/STATUS.md", "~uao/STATUS.md",
                         "docs%2FGATES.md",
                         "ext/uao-doc/README.md",
                         "ext/uao-doc/project/README.md",
                         "project/README.md",
                         # Round 11: case variant of
                         # ext/project/owner itself.
                         "EXT/uao-doc/project/STATUS.md",
                         "Ext/uao-doc/project/STATUS.md",
                         "eXt/UAO-DOC/PROJECT/status.md",
                         "ext/UAO-DOC/project/STATUS.md",
                         "ext/uao-doc/PROJECT/STATUS.md",
                         "PROJECT/STATUS.md",
                         "EXT/uao-doc/README.md",
                         # Round 15: owner repo without
                         # ext/, trailing space/dot,
                         # #/? URL spelling.
                         "uao-doc/project/STATUS.md",
                         "uao-map/project/docs/GATES.md",
                         "uao-doc/STATUS.md",
                         "STATUS.md ", "STATUS.md.",
                         "STATUS.md#frag",
                         "STATUS.md?x=1",
                         "docs/GATES.md ",
                         "docs/GATES.md#sec",
                         # Round 16: %20, leading
                         # space/tab, NBSP/ZWSP,
                         # fullwidth dot, file:,
                         # ::$DATA/:line, $HOME/
                         # %USERPROFILE%, newline,
                         # /.hidden.
                         "STATUS%20.md",
                         "%20STATUS.md",
                         " STATUS.md", "\tSTATUS.md",
                         "\u00a0STATUS.md",
                         "STATUS\u200b.md",
                         "STATUS\u3002md",
                         "STATUS\uff0emd",
                         "file:STATUS.md",
                         "file:///ext/uao-doc/project/"
                         "STATUS.md",
                         "STATUS.md::$DATA",
                         "STATUS.md:1",
                         "docs/GATES.md:12",
                         "$HOME/STATUS.md",
                         "${HOME}/STATUS.md",
                         "%USERPROFILE%/STATUS.md",
                         "STATUS.md\n",
                         "docs/.hidden/GATES.md",
                         ".hidden/STATUS.md",
                         "STATUS.md/.hidden",
                         # Round 17: %5C, double
                         # percent-encoding, https/git
                         # URL, ADS colon suffix,
                         # invisible characters, and
                         # fullwidth letters/slash/
                         # backslash.
                         "docs%5CGATES.md",
                         "docs%5cGATES.md",
                         "docs%252FGATES.md",
                         "STATUS%252Emd",
                         "https://github.com/uaoxxx/"
                         "uao-doc/blob/main/project/"
                         "STATUS.md",
                         "git://github.com/uaoxxx/"
                         "uao-doc/STATUS.md",
                         "git@github.com:uaoxxx/"
                         "uao-doc.git",
                         "ssh://git@github.com/uaoxxx/"
                         "uao-doc.git",
                         "github.com/uaoxxx/uao-doc/"
                         "project/STATUS.md",
                         "STATUS.md:stream",
                         "STATUS.md:$DATA",
                         "STATUS.md:hidden:$DATA",
                         "docs/GATES.md:ads",
                         "STA\u200dTUS.md",
                         "STA\u200cTUS.md",
                         "STA\u2060TUS.md",
                         "STA\u00adTUS.md",
                         "STA\u202eTUS.md",
                         "STATUS\ufe0f.md",
                         "STA\x01TUS.md",
                         "\uff33\uff34\uff21\uff34\uff35"
                         "\uff33\uff0e\uff4d\uff44",
                         "\uff44\uff4f\uff43\uff53\uff0f"
                         "\uff27\uff21\uff34\uff25\uff33"
                         "\uff0e\uff4d\uff44",
                         "docs\uff3cGATES.md",
                         # Round 18: percent-encoding
                         # decoding to a structural
                         # character or an owned
                         # spelling (root owned file,
                         # no slash), ;param, further
                         # invisible characters,
                         # slash/dot lookalikes,
                         # homoglyphs, a combining
                         # mark, and git@host/.
                         "STATUS.md%3Astream",
                         "STATUS.md%23frag",
                         "STATUS.md%3Fx",
                         "STATUS.md%09",
                         "STATUS.md%0A",
                         "STATUS%2Emd",
                         "ST%41TUS.md",
                         "STATUS.md;param",
                         "STA\U000e0100TUS.md",
                         "STA\U000e0041TUS.md",
                         "STA\u17b4TUS.md",
                         "STA\u17b5TUS.md",
                         "STA\u180fTUS.md",
                         "STA\u180bTUS.md",
                         "STA\u2065TUS.md",
                         "docs\u2044GATES.md",
                         "docs\u29f8GATES.md",
                         "docs\u2215GATES.md",
                         "STATUS\u2024md",
                         "ST\u0410TUS.md",
                         "d\u03bfcs/GATES.md",
                         "STA\u0301TUS.md",
                         "git@github.com/uaoxxx/"
                         "uao-doc/project/STATUS.md"):
            with self.assertRaises(ValueError, msg=spelling):
                docpath(spelling)
        # Round 18 clean counterparts: a bare
        # percent naming no encoding and a
        # combining mark folding to no owned
        # spelling still resolve as uao paths.
        self.assertEqual(docpath("100%.md"),
                         ROOT / "100%.md")
        self.assertEqual(docpath("cafe\u0301.md"),
                         ROOT / "cafe\u0301.md")
        # Round 19: percent-encoded control
        # characters, blank/filler characters
        # after an owned spelling, a dot-operator
        # spelling, and a Cyrillic Dze homoglyph
        # fail explicitly naming the owned path;
        # the same characters on a spelling
        # naming no owned file still resolve.
        for spelling in ("STATUS.md%00",
                         "STATUS.md%01",
                         "STATUS.md%1F",
                         "STATUS.md%7F",
                         "STATUS.md\u1680",
                         "STATUS.md\ufffc",
                         "STATUS.md\u115f",
                         "STATUS.md\u2800",
                         "STATUS.md\u3164",
                         "STATUS.md\uffa0",
                         "STATUS\u22c5md",
                         "\u0405TATUS.md"):
            with self.assertRaises(ValueError,
                                   msg=spelling) as ctx:
                docpath(spelling)
            assert_in(self, "STATUS.md",
                      str(ctx.exception), spelling)
            assert_in(self, "uao-doc",
                      str(ctx.exception), spelling)
        for spelling in ("notes%41.md",
                         "notes.md\u1680",
                         "notes.md\ufffc",
                         "notes.md\u115f",
                         "notes.md\u2800",
                         "notes.md\u3164",
                         "notes.md\uffa0",
                         "notes\u22c5md",
                         "\u0405notes.md"):
            self.assertEqual(docpath(spelling),
                             ROOT / spelling, spelling)
        # Round 20: a multi-byte percent encoding
        # judged on its fully UTF-8-decoded text
        # (blank U+1680, dot operator U+22C5,
        # Dze U+0405, C1 controls U+0085/U+009F,
        # ZWSP U+200B), and slash/dot/m
        # lookalikes, fail explicitly naming the
        # owned path; a narrow NBSP and a
        # combining mark on a non-owned spelling
        # still resolve.
        for spelling, owned, owner in (
                ("STATUS.md%E1%9A%80",
                 "STATUS.md", "uao-doc"),
                ("STATUS%E2%8B%85md",
                 "STATUS.md", "uao-doc"),
                ("%D0%85TATUS.md",
                 "STATUS.md", "uao-doc"),
                ("STATUS.md%C2%85",
                 "STATUS.md", "uao-doc"),
                ("STATUS.md%C2%9F",
                 "STATUS.md", "uao-doc"),
                ("STATUS.md%E2%80%8B",
                 "STATUS.md", "uao-doc"),
                ("docs\u29f7GATES.md",
                 "docs/GATES.md", "uao-map"),
                ("docs\u2572GATES.md",
                 "docs/GATES.md", "uao-map"),
                ("STATUS\u16ebmd",
                 "STATUS.md", "uao-doc"),
                ("STATUS\u0701md",
                 "STATUS.md", "uao-doc"),
                ("STATUS.\u043cmd",
                 "STATUS.md", "uao-doc"),
                ("STATUS.\u03bcd",
                 "STATUS.md", "uao-doc")):
            with self.assertRaises(ValueError,
                                   msg=spelling) as ctx:
                docpath(spelling)
            assert_in(self, owned,
                      str(ctx.exception), spelling)
            assert_in(self, owner,
                      str(ctx.exception), spelling)
        for spelling in ("notes\u202f.md",
                         "cafe\u0301.md",
                         "notes.md%E1%9A%80",
                         "notes.\u043cmd"):
            self.assertEqual(docpath(spelling),
                             ROOT / spelling, spelling)
        # Round 21: m homoglyphs U+1D0D / U+AB51
        # fold to m, and a percent-UTF8 spelling
        # is judged as its raw spelling for every
        # dot lookalike (U+3002 percent-encoded,
        # and STATUS%CD%87md); the clean
        # witnesses still resolve.
        for spelling in ("STATUS.\u1d0dd",
                         "STATUS.\uab51d",
                         "STATUS%E3%80%82md",
                         "STATUS%CD%87md"):
            with self.assertRaises(ValueError,
                                   msg=spelling) as ctx:
                docpath(spelling)
            assert_in(self, "STATUS.md",
                      str(ctx.exception), spelling)
            assert_in(self, "uao-doc",
                      str(ctx.exception), spelling)
        for spelling in ("notes\u202f.md",
                         "cafe\u0301.md",
                         "notes.\u1d0dd",
                         "notes%E3%80%82md"):
            self.assertEqual(docpath(spelling),
                             ROOT / spelling, spelling)
        # Round 22: dot lookalikes U+2022 /
        # U+066B / U+2E33 fold to the dot, raw
        # and percent-UTF8 alike; the same
        # characters on a non-owned spelling
        # still resolve.
        for spelling in ("STATUS\u2022md",
                         "STATUS\u066bmd",
                         "STATUS\u2e33md",
                         "STATUS%E2%80%A2md",
                         "STATUS%D9%ABmd",
                         "STATUS%E2%B8%B3md"):
            with self.assertRaises(ValueError,
                                   msg=spelling) as ctx:
                docpath(spelling)
            assert_in(self, "STATUS.md",
                      str(ctx.exception), spelling)
            assert_in(self, "uao-doc",
                      str(ctx.exception), spelling)
        for spelling in ("notes\u2022md",
                         "notes\u066bmd",
                         "notes\u2e33md",
                         "notes%E2%80%A2md"):
            self.assertEqual(docpath(spelling),
                             ROOT / spelling, spelling)
        # Round 23: dot lookalikes U+2E3C /
        # U+10A50 fold to the dot, raw and
        # percent-UTF8 alike; U+A789, the
        # weaker modifier-letter-colon
        # candidate, is folded as declared in
        # _docpaths (raw and percent-UTF8);
        # the same characters on a non-owned
        # spelling still resolve.
        for spelling in ("STATUS\u2e3cmd",
                         "STATUS\U00010a50md",
                         "STATUS\ua789md",
                         "STATUS%E2%B8%BCmd",
                         "STATUS%F0%90%A9%90md",
                         "STATUS%EA%9E%89md"):
            with self.assertRaises(ValueError,
                                   msg=spelling) as ctx:
                docpath(spelling)
            assert_in(self, "STATUS.md",
                      str(ctx.exception), spelling)
            assert_in(self, "uao-doc",
                      str(ctx.exception), spelling)
        for spelling in ("notes\u2e3cmd",
                         "notes\U00010a50md",
                         "notes\ua789md",
                         "notes%E2%B8%BCmd"):
            self.assertEqual(docpath(spelling),
                             ROOT / spelling, spelling)
        # Round 24: dot lookalikes U+1803 /
        # U+A60E / U+1362 / U+166E / U+02F8 /
        # U+FE55 fold to the dot, raw and
        # percent-UTF8 alike; and the five
        # further candidates U+104B / U+1735 /
        # U+205A / U+16EC / U+0702 are decided
        # folded as declared in _docpaths,
        # none left as a remainder; the same
        # characters on a non-owned spelling
        # still resolve.
        for spelling in ("STATUS\u1803md",
                         "STATUS\ua60emd",
                         "STATUS\u1362md",
                         "STATUS\u166emd",
                         "STATUS\u02f8md",
                         "STATUS\ufe55md",
                         "STATUS\u104bmd",
                         "STATUS\u1735md",
                         "STATUS\u205amd",
                         "STATUS\u16ecmd",
                         "STATUS\u0702md",
                         "STATUS%E1%A0%83md",
                         "STATUS%EA%98%8Emd",
                         "STATUS%E1%8D%A2md",
                         "STATUS%E1%99%AEmd",
                         "STATUS%CB%B8md",
                         "STATUS%EF%B9%95md",
                         "STATUS%E1%81%8Bmd",
                         "STATUS%E1%9C%B5md",
                         "STATUS%E2%81%9Amd",
                         "STATUS%E1%9B%ACmd",
                         "STATUS%DC%82md"):
            with self.assertRaises(ValueError,
                                   msg=spelling) as ctx:
                docpath(spelling)
            assert_in(self, "STATUS.md",
                      str(ctx.exception), spelling)
            assert_in(self, "uao-doc",
                      str(ctx.exception), spelling)
        for spelling in ("notes\u1803md",
                         "notes\ua60emd",
                         "notes\u1362md",
                         "notes\u166emd",
                         "notes\u02f8md",
                         "notes\ufe55md",
                         "notes\u104bmd",
                         "notes\u1735md",
                         "notes\u205amd",
                         "notes\u16ecmd",
                         "notes\u0702md"):
            self.assertEqual(docpath(spelling),
                             ROOT / spelling, spelling)
        # Round 25: dot lookalikes U+1804 /
        # U+0703 / U+0705 / U+205D / U+2059 /
        # U+2E31 / U+2E30 / U+FE13 fold to
        # the dot, raw and percent-UTF8
        # alike; the same characters on a
        # non-owned spelling still resolve,
        # raw and percent-UTF8 alike.  A
        # percent encoding decoding to
        # U+FF1A (fullwidth colon) is
        # refused as the raw fullwidth
        # colon is, naming the owned path;
        # the raw form is refused on a
        # non-owned spelling too, so the
        # percent form is as well.
        for spelling in ("STATUS\u1804md",
                         "STATUS\u0703md",
                         "STATUS\u0705md",
                         "STATUS\u205dmd",
                         "STATUS\u2059md",
                         "STATUS\u2e31md",
                         "STATUS\u2e30md",
                         "STATUS\ufe13md",
                         "STATUS%E1%A0%84md",
                         "STATUS%DC%83md",
                         "STATUS%DC%85md",
                         "STATUS%E2%81%9Dmd",
                         "STATUS%E2%81%99md",
                         "STATUS%E2%B8%B1md",
                         "STATUS%E2%B8%B0md",
                         "STATUS%EF%B8%93md",
                         "STATUS%EF%BC%9Amd"):
            with self.assertRaises(ValueError,
                                   msg=spelling) as ctx:
                docpath(spelling)
            assert_in(self, "STATUS.md",
                      str(ctx.exception), spelling)
            assert_in(self, "uao-doc",
                      str(ctx.exception), spelling)
        for spelling in ("notes\u1804md",
                         "notes\u0703md",
                         "notes\u0705md",
                         "notes\u205dmd",
                         "notes\u2059md",
                         "notes\u2e31md",
                         "notes\u2e30md",
                         "notes\ufe13md",
                         "notes%E1%A0%84md",
                         "notes%DC%83md",
                         "notes%DC%85md",
                         "notes%E2%81%9Dmd",
                         "notes%E2%81%99md",
                         "notes%E2%B8%B1md",
                         "notes%E2%B8%B0md",
                         "notes%EF%B8%93md"):
            self.assertEqual(docpath(spelling),
                             ROOT / spelling, spelling)
        for spelling in ("STATUS\uff1amd",
                         "notes\uff1amd",
                         "notes%EF%BC%9Amd"):
            with self.assertRaises(ValueError,
                                   msg=spelling):
                docpath(spelling)
        # An owned path whose submodule file is absent must fail
        # explicitly, never skip: simulate by pointing at a path
        # in the list and removing it is destructive, so check
        # the error type/message contract on a forged entry.
        import _docpaths
        _docpaths._BY_PATH["docs/FORGED.md"] = {
            "path": "docs/FORGED.md", "owner": "uao-map",
            "sha256": "0" * 64,
            "owner_path": "project/docs/FORGED.md"}
        try:
            with self.assertRaises(FileNotFoundError) as ctx:
                docpath("docs/FORGED.md")
            assert_in(self, "git submodule update --init",
                          str(ctx.exception))
        finally:
            del _docpaths._BY_PATH["docs/FORGED.md"]

    def test_readme_short_no_stale_numbers(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(readme.splitlines()), 80)
        assert_in(self, "UAO_DOC_DEPLOY_KEY", readme)
        assert_in(self, "UAO_MAP_DEPLOY_KEY", readme)
        assert_in(self, "artifacts/", readme)
        assert_not_in(self, "continue-on-error", readme)
        assert_in(self, "measurements-out/", readme)
        # G-1/G-2 (round 10): private by default, not
        # a proven owner decision.
        assert_in(self, "افتراضيًا على أنهما خاصان", readme)
        assert_in(self, "لا قرار مثبت", readme)
        assert_not_in(self, "قرارا الرؤية", readme)
        # Round 11: the (خاص) tag is conditional,
        # never the bare present-state tag.
        assert_in(self, "خاص ما لم يقرر المالك جعله عامًا",
                  readme)
        assert_not_in(self, "(خاص)", readme)
        # Timeless/conditional phrasing only (ح-4, round
        # 4): the same text must stay true before and
        # after the owner paste, gitlinks and merge, so
        # sole-ownership/no-copy/branch-protection claims
        # are conditional or dated measurements.  The
        # post-paste/gitlinks/merge tree is built for
        # real (fresh repos, real submodules) and every
        # guard must pass there, not only beside dummy
        # directories.
        required = ("متى وُجدت gitlinks في النسخة المقروءة",
                    "إن غابت gitlinks",
                    "لا تدّعي حالة زمنية",
                    "خاص ما لم يقرر المالك جعله عامًا")
        self.assertTrue(
            readme_problems(readme, required) == [],
            "uao README present-state/missing-conditional")
        problems = simulate_post_merge_problems()
        self.assertTrue(
            problems == [],
            f"post-merge simulation: {len(problems)} "
            f"problems (details not printed)")

    def test_workflow_no_continue_on_error_no_m0_expected(self):
        wf_path = ROOT / ".github/workflows/training.yml"
        wf = wf_path.read_text()
        # uao workflow kit pinned by sha256 (round 9),
        # as the mirror kits below; the simulation
        # checks the same pin in the post-merge tree.
        self.assertTrue(
            hashlib.sha256(
                wf_path.read_bytes()).hexdigest()
            == UAO_WORKFLOW_SHA256,
            "uao workflow kit fingerprint differs "
            "from the pin")
        # Mirror workflow kits pinned by sha256 (round
        # 8): the ext/ copies the owner pastes must be
        # the pinned bytes; the simulation checks the
        # same pins on the archived HEAD trees.
        for owner, pinned in \
                MIRROR_WORKFLOW_SHA256.items():
            kit = (ROOT / "ext" / owner / ".github"
                   / "workflows" / "docs-ci.yml")
            self.assertTrue(
                kit.exists()
                and hashlib.sha256(
                    kit.read_bytes()).hexdigest()
                == pinned,
                f"{owner} workflow kit fingerprint "
                f"differs from the pin")
        assert_not_in(self, "continue-on-error", wf)
        assert_not_in(self, "M0 UNMET - expected failure", wf)
        assert_in(self, "secrets.UAO_DOC_DEPLOY_KEY", wf)
        assert_in(self, "secrets.UAO_MAP_DEPLOY_KEY", wf)
        assert_in(self, 
            "ext/uao-map/roadmap/v3/tools/verify_roadmap_v3.py", wf)
        for version in ("3.11", "3.12", "3.13"):
            assert_in(self, version, wf)


# --- CI-log leak guard (S-FINAL 4.5-b), widened after the
# independent review found content-bearing failure messages
# the raw-assertIn ban did not cover, widened again
# (S-FINAL round 3) after the auditor escaped it with a
# plain assert message, a positional subTest label,
# sys.stderr.write / logging / warnings sinks, ''.join and
# str.format and an unknown transform() carrying the text,
# a path variable between docpath() and read_text(), aliased
# imports, a lambda, an assertTrue **{'msg': text}
# expansion, an aliased f = self.fail sink, and
# base = Path('ext') joined later, and widened again
# (S-FINAL round 4) after the auditor escaped it with:
# BoolOp (text or 'x', True and text), min/max of doc
# lines, a shadowed len, closure capture, a tainted
# default argument, a global assigned inside a function, a
# class attribute, a same-file helper function/method
# sinking its parameter, LOGGER.info and aliased
# logging/warnings imports and getLogger, sys.stdout.
# buffer.write, os.write, addCleanup/atexit.register
# (print, text), self.fail(**{'msg': text}), assert_in by
# keyword, box.pop after a subscript store, a tainted
# assertRegex/assertRaisesRegex pattern,
# failUnlessEqual/assert_/failIf and the other deprecated
# unittest aliases, open('ext' + '/...') and path joins,
# and vars(self)/self.__dict__, and widened again
# (S-FINAL round 5) after the auditor escaped it with:
# builtins.print, box.append then box[0], a helper
# sinking *args/**kwargs, a chain of helpers, match/case
# capture (case ... as s), out = sys.stdout then
# out.write, list(map(print, [text])), len shadowed by a
# function parameter, a helper returning a generic
# formatted string / a global / a closure variable,
# warnings.warn_explicit, os.writev/pwrite, subprocess
# cat of an ext/ path as a source, container
# extend/setdefault, logging.LoggerAdapter,
# Thread/Executor.submit(print, text), assertRaises
# msg=text, and unbound TestCase.fail(self, text), and
# widened again (S-FINAL round 6) after the auditor
# escaped it with: subprocess.run/Popen/call without
# capture on an ext/ path (cat/head/grep list, shell=True
# string, docpath(), literal command variable,
# stdout=sys.stdout, from-import), os.system/execl/
# spawnl, pty.spawn, shutil.copyfileobj to sys.stdout,
# assert* printed arguments spelled by keyword
# (first/container/expr/obj/text/expected_regex/a/b),
# warnings.showwarning, a staticmethod sink, an assigned
# lambda sink, partial(print)(text), attribute flow
# through two methods and through a property setter
# (including a setter body that sinks), and the further
# forms yield, property, __enter__, decorator wrapper,
# __str__/__repr__, descriptor __get__, and
# __getitem__/__iter__ returning doc content or a
# doc-tainted attribute, and widened again
# (S-FINAL round 7) after the auditor escaped it with:
# pprint.pprint, writing to /dev/stdout or /dev/stderr
# (open/Path/fdopen(1)/open(1)), json/pickle.dump to
# sys.stdout, os.sendfile from an ext/ fd, input(text)
# and help(text) prompts, weakref.finalize(print, text),
# sorted/filter with key=/function print,
# StreamHandler().emit(record carrying text), a bytes
# ext/ path, ext// and ext/./ spellings, os.read(
# os.open(ext/...)), subprocess stdout=open('/dev/
# stdout'), globals()/vars()/__dict__ subscript stores,
# setattr/getattr, a sink stored in a container
# (box=[print]; box[0](text)), and a helper whose sink
# arrives as a default argument (def show(v, out=print)),
# and widened again (S-FINAL round 8) after the auditor
# escaped it with: writing to /proc/self/fd/1|2,
# os.fdopen(os.dup(1)), io.TextIOWrapper/BufferedWriter
# around fdopen(1), an mmap source over an ext/ fd, a
# glob/iglob source over ext/, sink dispatch through a
# literal container ((print,)[0], [print][0],
# {'f': print}['f']), next(iter([print])),
# (print if cond else len) and (print or len),
# itertools.starmap(print, [(text,)]),
# type(self).fail(self, text), a class-body
# partialmethod(print), and a sink stored through
# globals()['show'] = print, and widened again
# (S-FINAL round 9) after the auditor escaped it with:
# operator.call(print, text), min/max/heapq/groupby
# key=print, itertools.filterfalse/takewhile/
# accumulate and functools.reduce with print, a
# generator sink fed by g.send(text), a nonlocal
# holder assigned doc content in a nested function,
# bytearray.extend(text.encode()) then print(b),
# staticmethod(print), partialmethod(helper),
# ctypes.CDLL(None).write(1, text, n),
# socket.fromfd(1, ...).send(text), and partially:
# an executor future's result(), a multiprocessing
# Queue put/get, and result.addFailure with a
# doc-derived error, and widened again (S-FINAL round
# 10) after the auditor escaped it with:
# operator.methodcaller('write', text)(sys.stdout)
# and an assigned methodcaller, operator.attrgetter
# ('write')(sys.stdout)(text), a Future fed by
# set_result(text) then result(), a socketpair whose
# peer recv() is printed, ctypes puts/printf and
# PySys_WriteStdout, pydoc.help(text),
# InteractiveConsole().write(text), and a class whose
# __format__/__bytes__ returns doc content, and
# widened again (S-FINAL round 11) after the auditor
# escaped it with: pydoc.pager(text) and
# pydoc.Helper()(text), operator.attrgetter('stdout')
# (sys).write(text), a Future fed by set_exception
# then exception() and an asyncio future awaited
# after set_result/set_exception, a socketpair
# makefile read/write, a same-file helper class whose
# __call__/__init__ sinks its parameter, traceback.
# print_exception of a doc-derived error, io.open(1)
# write, ctypes fwrite to stdout, and heapq
# heappush/heappop carrying the text, and widened
# again (S-FINAL round 13) after the auditor escaped
# it with io.FileIO(1) and its io wrappers and
# logging.FileHandler('/dev/stdout').emit, and again
# (S-FINAL round 14) after the auditor escaped it
# with Popen communicate/stdin.write, os.popen(cmd,
# 'w'), socket.socket(fileno=1) send/sendall, a
# literal path held in a variable (p='/dev/stdout';
# FileHandler(p)/open(p)), vars(builtins)['print']
# and vars(sys)['stdout'].write, and
# StreamHandler(__import__('sys').stdout); round 14
# also fixes the dup2(3, 4) false positive (os.write
# is judged by its fd: 1/2 and dup2(1, n) targets
# are the log, fd 3 and 4 after dup2(3, 4) are not),
# and widened again (S-FINAL round 15) after the
# auditor escaped it with subprocess stdin=open(ext)
# feeding a child inheriting the log, os.write/
# writev/pwrite/fdopen spelled by keyword (fd=1),
# vars(builtins).get('print') and sys.__dict__
# ['stdout']/.get, a socket makefile('w') on
# fileno=1, a sink carried by deque/queue
# (deque([print]).pop(), q.put(print); q.get()),
# a dataclass whose field default is doc content
# printed through the generated __repr__, and
# f.__defaults__/__kwdefaults__ and a closure
# cell_contents carrying the value or the sink;
# round 15 also fixes the locals()/vars() clean
# literal-key false positive (locals()['n'] is the
# variable, locals()['text'] is the doc value), and
# widened again (S-FINAL round 16) after the auditor
# escaped it with operator.attrgetter('stdout.write')
# (sys)(text) direct and through an assigned getter,
# os.open('/dev/stdout') then os.write/fdopen, a
# NamedTuple/namedtuple field default printed through
# the tuple repr or read via _field_defaults,
# inspect.signature(f).parameters['x'].default, a
# dataclass fields()/__dataclass_fields__ default,
# contextlib.ExitStack().callback(print, text), and
# a sink carried by deque([print])[0], a dict's
# values() (list/next(iter/for), and a PriorityQueue
# (q.put((0, print)); q.get()[1](text)); the clean
# counterparts (len in each carrier, a clean default,
# os.open('/dev/null'), callback(len, text)) stay
# clean, and widened again (S-FINAL round 17) after
# the auditor escaped it with operator.itemgetter
# (direct, assigned, and __call__), a sink carried
# by collections.ChainMap, types.SimpleNamespace,
# itertools.repeat and reversed, inspect
# .getfullargspec(f).defaults/kwonlydefaults/
# annotations, operator.attrgetter(...).__call__
# and an assigned getter's __call__, print.__call__
# (and self.fail.__call__), a dict's get/popitem
# (literal, assigned, default sink, unpacked), an
# Enum member value (E.F.value, E['F'].value, the
# member repr, functional Enum), and an annotation
# carrying the value or the sink
# (f.__annotations__['x'], typing.get_type_hints,
# the module __annotations__); the clean
# counterparts (len in each carrier, a clean
# Enum/annotation/default value, len.__call__)
# stay clean, and widened again (S-FINAL round 18)
# after the auditor escaped it with a sink carried
# directly by types.MappingProxyType,
# collections.UserDict, OrderedDict and
# defaultdict (the assigned spelling and the
# carried value were already flagged; the direct
# carrier was not), weakref.ref(print)()(text)
# and print(weakref.ref(text)()),
# E.__members__['F'].value and
# print(E.__members__) for a doc-valued Enum,
# operator.methodcaller('write', text)
# .__call__(sys.stdout) direct and assigned, and
# a value through inspect.getclosurevars(g)
# .nonlocals and f.__code__.co_consts; the clean
# counterparts (len in each direct carrier,
# weakref.ref(len)(), a clean Enum __members__,
# methodcaller __call__ with clean arguments or a
# non-std stream, a clean closure/code constants)
# stay clean, and widened again (S-FINAL round 19)
# after the auditor escaped it with a sink through
# a dict carrier's .data (UserDict(...).data['f'])
# or .copy() (MappingProxyType(...).copy()['f']),
# direct and assigned, weakref.ref(print)
# .__call__()(text) direct and assigned, an Enum
# member value through E._member_map_['F'].value,
# list(E)[0].value, next(iter(E)).value and
# iteration over E, a methodcaller carried as the
# callee of functools.partial / operator.call
# (partial(methodcaller('write', text),
# sys.stdout)(), operator.call(methodcaller(...),
# sys.stdout), direct and assigned), and a sink
# popped from a heap (h = [print]; heapify(h);
# heappop(h)(text), direct and assigned); the
# clean counterparts (len in each .data/.copy()
# carrier, weakref.ref(len).__call__(), a clean
# Enum member through _member_map_/list/next/for,
# a methodcaller with clean arguments or a
# non-std stream under partial/operator.call, and
# len in the heap) stay clean, and widened again
# (S-FINAL round 20) after the auditor escaped it
# with a sink through UserList([print]).data[0]
# and ChainMap({'f': print}).maps[0]['f'] (direct
# and assigned, maps index resolved),
# weakref.ref(print).__call__.__call__()(text)
# (any number of chained __call__) and
# operator.call(weakref.ref(print))(text), an
# Enum member value through [*E][0].value and
# next(E.__iter__()).value (and iteration over
# either), a methodcaller('write', text) carried
# as the deferred function of map / starmap /
# filter / sorted(key=) and of
# operator.call(partial(methodcaller(...)),
# sys.stdout) (direct, assigned and under
# partial, each function consumer judged on its
# elements), and a sink element of
# heapq.nlargest/nsmallest(1, [print])[0]
# (direct and assigned; the element carries the
# iterable's element taint); the clean
# counterparts (len in each UserList.data /
# ChainMap.maps carrier, weakref.ref(len)
# through chained __call__ / operator.call, a
# clean Enum through [*E] / E.__iter__(), a
# methodcaller with clean arguments or a
# non-std stream through each consumer, and len
# in nlargest/nsmallest) stay clean, and widened
# again (S-FINAL round 21) after the auditor
# escaped it with a slice of a UserList carrier's
# .data (UserList([print]).data[:][0](text), and
# the [0:1] / [::-1] slices), a ChainMap derived
# by new_child()/parents read through .maps with
# the index shifted (ChainMap({'f': print})
# .new_child().maps[1]['f'](text),
# ChainMap({}, {'f': print}).parents.maps[0]
# ['f'](text)) and list(...maps[0].values())[0]
# / list(...maps[0].items())[0][1] of a literal
# map, a weakref dereferenced through partial /
# operator.call (partial(operator.call,
# weakref.ref(print))()(text),
# partial(weakref.ref(print))()(text),
# operator.call(partial(weakref.ref(print)))
# (text), list(map(operator.call,
# [weakref.ref(print)]))[0](text); a weakref
# proxy dereference remains the declared round-18
# residual, not a break), an Enum member value
# through any container/generator over the Enum
# or its __members__ (set(E).pop().value(text),
# reversed(list(E)).__next__().value(text),
# next(x for x in E).value(text),
# dict(E.__members__)['F'].value(text)), and a
# methodcaller invoked on a loop/comprehension
# variable over literal elements (for s in
# [sys.stdout]: methodcaller('write', text)(s),
# and the listcomp/genexp/setcomp spellings,
# judged on the literal elements as the round-20
# function consumers are); the clean counterparts
# (len in each sliced/derived carrier, weakref
# of len through partial/operator.call/map, a
# clean Enum through each container/generator,
# and a methodcaller on a non-std stream element
# or with a clean argument in a loop/comprehension)
# stay clean, and widened again (S-FINAL round 22)
# after the auditor escaped it with a concatenated
# UserList carrier's .data ((UserList([print]).data
# + [])[0](text)), .data.__getitem__(0)(text),
# reversed(.data).__next__()(text), an assigned
# slice holder h = .data[:]; h[0](text),
# dict(ChainMap({'f': print}).maps[0].items())
# ['f'](text) and a direct ChainMap({}, {'f':
# print}).parents['f'](text); a weakref
# dereferenced through map(lambda r: r(),
# [weakref.ref(print)]), itertools.starmap
# (operator.call, [(weakref.ref(print),)]),
# methodcaller('__call__')(weakref.ref(print))
# and a literal container element
# ([weakref.ref(print)][0]()(text),
# {'r': weakref.ref(print)}['r']()(text)); an
# Enum member value through E.__members__.copy()
# ['F'], sorted(E, key=...)[0], min(E, key=...),
# deque(E).popleft() / deque(E)[0],
# {x.name: x.value for x in E}['F'] and
# heapq.nsmallest(1, list(E), key=...)[0],
# sink-valued and doc-valued; and a methodcaller
# on an unpacked stream element (s, =
# [sys.stdout]; methodcaller('write', text)(s));
# the clean counterparts (len in each carrier,
# a sink only in the dropped first parents map,
# weakref of len through each dereference, a
# clean Enum through each draw, and an unpacked
# non-std stream or clean argument) stay clean,
# and widened again (S-FINAL round 23) after the
# auditor escaped it with a UserList carrier's
# .data.__getitem__(slice(None))[0](text) (and
# an assigned slice holder read that way); a
# weakref dereferenced through a literal
# mapping's .get('r') element, operator
# .itemgetter(0) over a literal container
# (direct and an assigned getter), functools
# .partial(operator.methodcaller('__call__'),
# weakref.ref(print)) (direct and assigned),
# and itertools.starmap(lambda r: r(),
# [(weakref.ref(print),)]), sink-valued and
# (the .get/itemgetter/partial spellings)
# doc-valued; an Enum member value through
# {x.name: x for x in E}['F'].value (direct,
# sink- and doc-valued, and an assigned
# dictcomp holder); and a methodcaller on a
# starred-unpacked stream element (s, *_ =
# [sys.stdout] and *_, s = [sys.stdout]);
# the clean counterparts (len in the sliced
# carrier, weakref of len / of a clean value
# through each dereference, a clean Enum
# through the dictcomp, and a starred-unpacked
# non-std stream or clean argument) stay
# clean, and widened again (S-FINAL round 24)
# after the auditor escaped it with
# operator.getitem(UserList([print]).data,
# slice(None))[0](text); a weakref
# dereferenced through functools.partial(
# operator.methodcaller('__call__')) applied
# to it (direct and an assigned partial
# holder), itertools.starmap(lambda *a:
# a[0](), [(weakref.ref(print),)]) (and the
# map spelling), next(iter({'r': weakref.ref
# (print)}.values()))(), and an assigned
# extraction r = {'r': weakref.ref(print)}
# .get('r'); r()(text), sink-valued and
# (the next-values/assigned-get spellings)
# doc-valued; an Enum member value through
# {x.name: x for x in E}.get('F').value
# directly, dict((x.name, x) for x in
# E)['F'].value, {x.name: x for x in E if
# True}['F'].value, and {**{x.name: x for x
# in E}}['F'].value; and a methodcaller on a
# stream element bound by a starred loop
# target (for s, *_ in [[sys.stdout]]) or a
# nested unpacking ((s, *_), =
# [[sys.stdout]]); the clean counterparts
# (len in the getitem-sliced carrier, weakref
# of len / of a clean value through each
# dereference, a clean Enum through each
# mapping spelling selected by name, and a
# non-std stream element or clean argument
# through each unpacking) stay clean, and
# widened again (S-FINAL round 25) after the
# auditor escaped it with an unpacked
# getitem-slice element (h, = operator
# .getitem(UserList([print]).data, slice
# (None)); h(text)), partial(operator
# .getitem, UserList([print]).data)(slice
# (None))[0](text) and operator.itemgetter
# (slice(None))(UserList([print]).data)[0]
# (text), sink- and doc-valued; a weakref
# dereferenced through operator.call(
# partial(operator.methodcaller('__call__')),
# weakref.ref(print))(text), partial(
# partial(operator.methodcaller('__call__')))
# (weakref.ref(print))(text), itertools
# .starmap(lambda a, *rest: a(), [(weakref
# .ref(print),)]), list({'r': weakref.ref
# (print)}.values())[0](), an assigned
# extraction r = {'r': weakref.ref(print)}
# .pop('r'); r()(text), and {**{'r':
# weakref.ref(print)}}.get('r')()(text),
# sink- and doc-valued; and an Enum member
# value through {x.name: x for x in E}.pop
# ('F').value and .setdefault('F', E.X)
# .value, a mapping built over list(E) or
# E.__members__.values(), and next(iter(
# {x.name: x for x in E}.values())).value,
# sink- and doc-valued (selected by the
# literal member name, so a clean member
# stays clean beside a sink default, and a
# clean first member stays clean beside a
# later sink member); the clean
# counterparts (len in each sliced carrier,
# weakref of len / of a clean value through
# each dereference, and a clean Enum
# through each mapping spelling) stay
# clean.  An `if 1` Enum dictcomp filter
# is a declared residual, not a break (see
# the round-25 residuals below).
# Round 13
# also fixes two false positives: a parameter
# shadowing a tainted outer name is not itself
# tainted (def show(text): print(text) called with a
# clean argument), and an unconditional clean
# rebinding in a scope body clears the name for
# later sinks in that scope (text = doc_text(...);
# text = 'hello'; print(text)), while a sink before
# the rebinding still fires.
#
# Conservative taint, propagated across the scopes of one
# file (module, class, function, closure capture, default
# arguments, globals, class/instance attributes, containers):
# a value derived from a private owned document must not
# reach any sink -- plain assert messages, assert*
# arguments/messages (unittest prints them on failure,
# deprecated aliases included, regex patterns included),
# fail, subTest labels, raise messages, print,
# sys.stdout/stderr(.buffer).write, os.write,
# logging/warnings calls (module, aliased import, or
# getLogger variable), sys.exit, an aliased sink, a
# deferred sink registered with addCleanup/atexit or
# bound with functools.partial, a child process
# inheriting stdout (or stderr, for a command that can
# write doc content there) while naming an ext/ path or
# carrying a doc-derived argument, copyfileobj to the
# log stream, a same-file helper
# function/method whose parameter reaches a sink, or
# vars()/__dict__ of an object carrying doc content.
# ANY unknown call with a tainted argument returns a
# tainted value (transform(text), ''.join([text]),
# '{}'.format(text), min/max(text.splitlines())); only
# named clean derivations (len/count/find/bool/hash/
# hexdigest and other numeric/boolean methods, when the
# name is not shadowed in the file) wash taint off.
# Sources include aliased doc_text/read imports,
# _docpaths.doc_text, and read_text/read/open on a path
# expression tainted by docpath(owned), an ext/ literal,
# 'ext' + '/...' concatenation, os.path.join / str.join /
# joinpath with an ext component, or Path('ext') joined
# later.  Container/attribute stores of tainted values
# taint later loads, .pop/.get and iteration included.
#
# Declared limit, at its true size: this is a dataflow net
# over one file, not proof.  It does not track taint
# through another module's globals or helper functions
# (a sink inside an imported helper, a doc value stored
# in an imported module), a path or fd variable whose
# origin is outside the scanned file (parameter of
# unknown origin, container element built elsewhere,
# getattr; os.write to an fd of unknown origin is
# judged not-the-log, round 14), a sink
# reached through getattr/eval/exec, __builtins__ dict
# access, dynamic dispatch, a thread/executor target or
# subprocess command computed at runtime with no literal
# ext/ path or docpath() in the file, or a stored bound
# method retrieved from a container under a computed
# key or from another module, library exception
# messages built from doc content, taint round-tripped
# through a file/database/environment, or traceback
# source lines.  Match guards and pattern class checks
# are not evaluated: every capture name of a tainted
# subject is tainted.  Clean rebinding is recognised
# only for an unconditional assignment in the scope
# body (round 13); a rebinding inside a branch, loop
# or try, a container/attribute rebinding, and path
# taint remain monotonic per name, so those reuses
# can false-positive (rename the variable; none on
# the current tree).  Same-file helper
# analysis is by
# name, so a same-named method in another class can
# false-positive (none on the current tree) and a helper
# reached only through an alias/container can escape.  A
# doc-derived value washed through a named clean
# derivation is trusted to be the scalar it claims (a
# count, a boolean, a digest).  Round-6 residuals at
# full size: a spawn whose stdout is redirected only
# inside the child (preexec_fn/dup2, posix_spawn
# file_actions, shell redirection spelled through a
# computed string), a property/descriptor/dunder defined
# in another module or returning a computed attribute
# name, an instance whose class is not named in this
# file (factory/container element) printed through its
# __str__, a decorator whose wrapper is not returned by
# name from a same-file factory, and __getattr__/
# __getattribute__ synthesizing doc content.  Round-7
# residuals at full size: a sink or stream reached
# through a computed attribute/variable name (getattr
# with a non-literal name, a dict key computed at
# runtime), a /dev/stdout or fd-1 spelling built at
# runtime with no literal in the file, pprint/json/
# pickle/weakref reached through another module's
# re-export, a finalizer or key function that is a
# stored bound method from another module, and an
# emit() on a handler object whose class is not named
# in this file.  Round-8 residuals at full size: a sink
# dispatched through a container built at runtime or
# retrieved under a computed index/key, an fd number or
# /proc path computed at runtime, an mmap/glob whose
# path origin is outside the scanned file, a
# partialmethod wrapping a sink from another module,
# and a globals() store under a computed key.  Round-9
# residuals at full size: a key/predicate/accumulate
# function or generator sink defined in another
# module, a CDLL handle or fromfd descriptor computed
# at runtime or arriving from another module, and the
# partial forms at their true size -- a future, queue
# or addFailure error tuple arriving from another
# module, through a callback (add_done_callback), or
# through a child process target that puts/gets in
# another module is not tracked; only the same-file
# submit/put/addFailure spellings are.  Round-10
# residuals at full size: a methodcaller/attrgetter
# method name computed at runtime, a future or
# socketpair endpoint arriving from another module
# or a callback, a CDLL/pythonapi handle computed at
# runtime, a pydoc/console object from another
# module, and __format__/__bytes__ defined in
# another module.  Round-11 residuals at full size:
# a pydoc Helper/pager, traceback printer, heap or
# makefile object arriving from another module, an
# asyncio future awaited through a callback or
# another module's gather, a __call__/__init__ sink
# class defined in another module or reached through
# a factory, an fwrite destination computed at
# runtime naming no stdout literal, and an
# attrgetter attribute name computed at runtime.
# Round-15 residuals at full size: a dataclass,
# default, closure or deque/queue arriving from
# another module, a cell_contents index naming a
# different capture than the tracked one, and a
# scope-dict read under a computed key.  Round-16
# residuals at full size: an attrgetter attribute
# name, a default, a carrier (deque/dict-values/
# PriorityQueue/ExitStack) or an os.open path
# computed at runtime or arriving from another
# module, and a signature/fields read naming a
# function or class not defined in this file.
# Round-17 residuals at full size: an itemgetter
# key, a ChainMap/SimpleNamespace/repeat/reversed
# carrier, an Enum class or an annotation computed
# at runtime or arriving from another module, and
# a getfullargspec/get_type_hints read naming a
# function not defined in this file.  Round-18
# residuals at full size: a mapping carrier, an
# Enum class, a weakref referent or a methodcaller
# method computed at runtime or arriving from
# another module, a defaultdict factory returning
# a sink for a missing key, a weakref proxy or
# subclass dereference, and a getclosurevars/
# co_consts read naming a function not defined in
# this file; getclosurevars/co_consts are judged
# by the names the function references, so a
# function merely measuring doc content can
# false-positive there (none on the current
# tree).  Round-19 residuals at full size: a
# .data/.copy() carrier, a weakref referent, an
# Enum class, a methodcaller or a heap computed
# at runtime or arriving from another module, a
# heap whose sink element was stored by a
# mutation this file does not name (a slice
# assignment, a heap built in another module),
# and a partial/operator.call callee computed
# at runtime.  Round-20 residuals at full size:
# a UserList/ChainMap carrier, a weakref
# referent, an Enum class, a methodcaller or a
# heap iterable computed at runtime or arriving
# from another module, a methodcaller consumer
# whose stream element is computed at runtime
# or stored in a container this file does not
# name (a stream list built elsewhere), and an
# nlargest/nsmallest iterable whose sink element
# was stored by a mutation this file does not
# name.  Round-21 residuals at full size: a
# UserList/ChainMap carrier, a weakref referent
# (a weakref proxy dereference included), an
# Enum class or a methodcaller computed at
# runtime or arriving from another module, a
# sliced/derived carrier whose elements were
# stored by a mutation this file does not name,
# and a loop/comprehension stream element
# computed at runtime or stored in a container
# this file does not name.  Round-22 residuals
# at full size: a UserList/ChainMap carrier, a
# weakref referent (a weakref proxy
# dereference included), an Enum class or a
# methodcaller computed at runtime or arriving
# from another module, a concatenated/sliced/
# derived carrier or a literal container whose
# elements were stored by a mutation this file
# does not name, a map/starmap iterable or a
# sorted/min/deque/nsmallest draw over a
# container this file does not name, and an
# unpacked stream element computed at runtime
# or stored in a container this file does not
# name.  Round-23 residuals at full size: a
# UserList/ChainMap carrier, a weakref
# referent (a weakref proxy dereference
# included), an Enum class or a methodcaller
# computed at runtime or arriving from another
# module, a sliced carrier or a weakref
# element extracted from an assigned or
# computed container this file does not name
# (box = [weakref.ref(print)]; box[0]()(text)
# and d = {'r': weakref.ref(print)};
# d.get('r')()(text) included), a starmap
# iterable or a dictcomp key/value computed
# at runtime or over a container this file
# does not name, and a starred-unpacked
# stream element computed at runtime or
# stored in a container this file does not
# name.  Round-24 residuals at full size: a
# UserList/ChainMap carrier, a weakref
# referent (a weakref proxy dereference
# included), an Enum class or a methodcaller
# computed at runtime or arriving from
# another module, a sliced/getitem carrier
# or a weakref element extracted from an
# assigned or computed container this file
# does not name (box = [weakref.ref(print)];
# box[0]()(text), d = {'r': weakref.ref
# (print)}; d.get('r')()(text), r =
# d.get('r'); r()(text) and next(iter(
# d.values()))()(text) included), a
# map/starmap iterable or lambda, or an Enum
# mapping key/value/filter computed at
# runtime (a filter other than a literal
# True included) or over a container this
# file does not name, and a loop/nested
# unpacked stream element computed at
# runtime or stored in a container this
# file does not name.  Round-25 residuals
# at full size: a UserList/ChainMap
# carrier, a weakref referent (a weakref
# proxy dereference included), an Enum
# class or a methodcaller computed at
# runtime or arriving from another module,
# a sliced/getitem carrier or a weakref
# element extracted from an assigned or
# computed container this file does not
# name (box = [weakref.ref(print)];
# box[0]()(text), d = {'r': weakref.ref
# (print)}; d.get('r')()(text), r =
# d.get('r'); r()(text), next(iter(
# d.values()))()(text) and list(
# d.values())[0]()(text) included), a
# map/starmap iterable or lambda, or an
# Enum mapping key/value/filter computed
# at runtime (a filter other than a
# literal True included, an `if 1` filter
# in particular: a declared residual, not
# a break) or over a container this file
# does not name, and a loop/nested
# unpacked stream element computed at
# runtime or stored in a container this
# file does not name -- a stream element
# unpacked from a row popped inside a
# while loop (rows = [[sys.stdout]];
# while rows: s, = rows.pop();
# methodcaller('write', text)(s)) and a
# stream element drawn from a computed
# container such as tuple(enumerate(...))
# in a spelling this file does not name
# included, at that size.
# The
# auditor's reading of
# the published tree is the judge; this guard catches the
# direct and reasonably-equivalent spellings, and its
# synthetic leak forms are exercised below (each form
# must be flagged; disabling the guard reddens that test).
import ast as _ast

_MSG_INDEX = {
    "assertTrue": 1, "assertFalse": 1, "assertEqual": 2,
    "assertNotEqual": 2, "assertIn": 2, "assertNotIn": 2,
    "assertIs": 2, "assertIsNot": 2, "assertIsNone": 1,
    "assertIsNotNone": 1, "assertGreater": 2,
    "assertLess": 2, "assertGreaterEqual": 2,
    "assertLessEqual": 2, "assertRegex": 2,
    "assertNotRegex": 2, "assertAlmostEqual": 2,
    "assertCountEqual": 2, "assertListEqual": 2,
    "assertDictEqual": 2, "assertSetEqual": 2,
    "assertTupleEqual": 2, "assertSequenceEqual": 2,
    "assertMultiLineEqual": 2, "assertIsInstance": 2,
    "assertNotIsInstance": 2}
# Deprecated unittest aliases (failUnlessEqual, assert_,
# failIf, ...) print exactly what their canonical forms do.
_ASSERT_ALIASES = {
    "failUnless": "assertTrue", "assert_": "assertTrue",
    "failIf": "assertFalse",
    "failUnlessEqual": "assertEqual",
    "failIfEqual": "assertNotEqual",
    "failUnlessAlmostEqual": "assertAlmostEqual",
    "failIfAlmostEqual": "assertNotAlmostEqual",
    "failUnlessRaises": "assertRaises"}
_MSG_INDEX["assertNotAlmostEqual"] = 2
# assert* arguments unittest prints on failure (the compared
# values themselves, not only the message).
# assertTrue is absent: its failure prints only the falsy
# value (None/[]/''), never doc content; assertFalse prints
# the truthy value, so it stays.  assertRegex prints both
# the text and the pattern, so both stay.
_PRINTED_ARGS = {
    "assertFalse": 1, "assertEqual": 2,
    "assertNotEqual": 2, "assertIs": 2, "assertIsNot": 2,
    "assertIsNone": 1, "assertIsNotNone": 1,
    "assertGreater": 2, "assertLess": 2,
    "assertGreaterEqual": 2, "assertLessEqual": 2,
    "assertAlmostEqual": 2, "assertNotAlmostEqual": 2,
    "assertCountEqual": 2,
    "assertListEqual": 2, "assertDictEqual": 2,
    "assertSetEqual": 2, "assertTupleEqual": 2,
    "assertSequenceEqual": 2, "assertMultiLineEqual": 2,
    "assertIsInstance": 2, "assertNotIsInstance": 2,
    "assertRegex": 2, "assertNotRegex": 2}
# Keyword spellings of the printed arguments above
# (assertEqual(first=text, second='x'),
# assertIn(member='x', container=text),
# assertRegex(text='x', expected_regex=text),
# assertIsNone(obj=text), assertFalse(expr=text)):
# unittest prints exactly what the positional form prints.
# assertTrue(expr=...) is absent for the same reason
# assertTrue is absent from _PRINTED_ARGS.
_PRINTED_KWARGS = {
    "assertFalse": {"expr"},
    "assertEqual": {"first", "second"},
    "assertNotEqual": {"first", "second"},
    "assertIs": {"first", "second"},
    "assertIsNot": {"first", "second"},
    "assertIsNone": {"obj"}, "assertIsNotNone": {"obj"},
    "assertIn": {"member", "container"},
    "assertNotIn": {"member", "container"},
    "assertIsInstance": {"obj", "cls"},
    "assertNotIsInstance": {"obj", "cls"},
    "assertGreater": {"a", "b"}, "assertLess": {"a", "b"},
    "assertGreaterEqual": {"a", "b"},
    "assertLessEqual": {"a", "b"},
    "assertAlmostEqual": {"first", "second", "delta"},
    "assertNotAlmostEqual": {"first", "second", "delta"},
    "assertCountEqual": {"first", "second"},
    "assertListEqual": {"list1", "list2"},
    "assertDictEqual": {"d1", "d2"},
    "assertSetEqual": {"set1", "set2"},
    "assertTupleEqual": {"tuple1", "tuple2"},
    "assertSequenceEqual": {"seq1", "seq2"},
    "assertMultiLineEqual": {"first", "second"},
    "assertRegex": {"text", "expected_regex"},
    "assertNotRegex": {"text", "expected_regex"}}
_CLEAN_METHODS = {"count", "start", "end", "index", "find",
                  "rfind", "__len__", "exists", "is_file",
                  "is_dir", "hexdigest", "digest",
                  "startswith", "endswith", "__contains__",
                  "isdigit", "isalpha", "isalnum", "isspace",
                  "isupper", "islower", "bit_length"}
# min/max are NOT clean: min(text.splitlines()) is a doc
# line.  any/all/bool/len/hash return scalars only.
_CLEAN_FUNCS = {"len", "bool", "int", "float", "hash", "id",
                "type", "isinstance", "any", "all", "sum",
                "abs", "round"}
_LOG_METHODS = {"debug", "info", "warning", "warn", "error",
                "exception", "critical", "log",
                "warn_explicit", "showwarning"}
_SINK_ATTRS = set(_MSG_INDEX) | {"fail", "subTest",
                                 "assertRaisesRegex",
                                 "assertWarnsRegex",
                                 "assertRaises", "assertWarns"}
_STD_MODULES = {"logging", "warnings", "sys", "os",
                "atexit", "functools", "pathlib",
                "builtins", "subprocess", "threading",
                "multiprocessing", "shutil", "pty",
                "pprint", "json", "pickle", "weakref",
                "io", "glob", "mmap", "itertools",
                "operator", "heapq", "ctypes", "socket",
                "futures", "queue", "pydoc", "code",
                "asyncio", "concurrent", "traceback",
                "collections", "dataclasses",
                "inspect", "contextlib", "typing",
                "types", "enum"}
# Process-spawn calls whose child inherits this process's
# stdout unless capture is spelled out: running cat/head/
# grep (or any command) on an ext/ path, or echoing a
# doc-derived argument, then prints private content into
# the same public log (round 6).
_SPAWN_FUNCS = {
    "subprocess": {"run", "Popen", "call", "check_call",
                   "check_output", "getoutput",
                   "getstatusoutput"},
    "os": {"system", "execl", "execv", "execlp", "execvp",
           "execle", "execve", "execlpe", "execvpe",
           "spawnl", "spawnv", "spawnlp", "spawnvp",
           "spawnle", "spawnve", "spawnlpe", "spawnvpe",
           "posix_spawn", "posix_spawnp"},
    "pty": {"spawn"}}


def _owned_paths_set():
    data = json.loads((ROOT / "ownership.json").read_text(
        encoding="utf-8"))
    return {e["path"] for e in data["files"]}


def _const_str(node):
    if isinstance(node, _ast.Constant) and \
            isinstance(node.value, str):
        return node.value
    if isinstance(node, _ast.Constant) and \
            isinstance(node.value, bytes):
        # A bytes path names the same file (round 7):
        # open(b'ext/uao-doc/...').
        return node.value.decode("utf-8", "replace")
    return None


def _fold_str(node):
    """Constant-folded string of a literal/concatenation."""
    value = _const_str(node)
    if value is not None:
        return value
    if isinstance(node, _ast.BinOp) and \
            isinstance(node.op, _ast.Add):
        left, right = _fold_str(node.left), \
            _fold_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _unpack_pairs(target, value):
    """(name, element) pairs an unpacking target
    binds from a literal element (round 22/23:
    s, = [sys.stdout] and s, *_ = [sys.stdout];
    round 24: a starred loop target, for s, *_
    in [[sys.stdout]], and a nested unpacking,
    (s, *_), = [[sys.stdout]]).  Prefix targets
    map to the first literal elements and suffix
    targets after the starred one to the last;
    the starred name itself binds a list, never
    an element, and a target/element shape this
    file cannot resolve binds nothing."""
    if isinstance(target, _ast.Name):
        return [(target.id, value)]
    if isinstance(value, _ast.Starred):
        value = value.value
    if not isinstance(target, (_ast.Tuple,
                                _ast.List)) or \
            not isinstance(value, (_ast.Tuple,
                                   _ast.List)):
        return []
    starred = [index for index, elt
               in enumerate(target.elts)
               if isinstance(elt, _ast.Starred)]
    pairs = []
    if not starred:
        if len(target.elts) == len(value.elts):
            pairs = list(zip(target.elts,
                             value.elts))
    elif len(starred) == 1:
        cut = starred[0]
        suffix = len(target.elts) - cut - 1
        if len(value.elts) >= cut + suffix:
            pairs = list(zip(target.elts[:cut],
                             value.elts[:cut]))
            if suffix:
                pairs += list(zip(
                    target.elts[cut + 1:],
                    value.elts[len(value.elts)
                               - suffix:]))
    bound = []
    for sub_target, sub_value in pairs:
        bound += _unpack_pairs(sub_target,
                               sub_value)
    return bound


def _import_aliases(tree):
    """_docpaths aliases/modules, plus stdlib module and
    from-import aliases (logging as lg, from os import
    write as oswrite, from logging import getLogger)."""
    aliases, modules = {}, set()
    std_modules, std_names = {}, {}
    for node in _ast.walk(tree):
        if isinstance(node, _ast.ImportFrom):
            module = (node.module or "").split(".")[-1]
            if module == "_docpaths":
                for name in node.names:
                    aliases[name.asname or name.name] = name.name
            if module in _STD_MODULES:
                for name in node.names:
                    std_names[name.asname or name.name] = \
                        (module, name.name)
            for name in node.names:
                if name.name == "_docpaths":
                    modules.add(name.asname or name.name)
        elif isinstance(node, _ast.Import):
            for name in node.names:
                top = name.name.split(".")[0]
                if name.name.split(".")[-1] == "_docpaths":
                    modules.add(name.asname or top)
                if top in _STD_MODULES:
                    std_modules[name.asname or top] = top
    return aliases, modules, std_modules, std_names


class _Shared:
    """File-level taint shared across every scope."""

    def __init__(self):
        self.attrs = set()
        self.containers = set()
        self.globals = set()
        self.logger_vars = set()
        self.sink_aliases = {}
        self.sink_funcs = {}  # name -> (indices, kw names)
        # Round 6 class-flow analysis (see
        # _analyze_classes_syntax/_source): instance
        # variables and their class, __str__/__iter__/
        # __getitem__ source/attribute classes, property
        # and descriptor attribute aliases, setter
        # methods/properties storing a parameter into an
        # attribute, methods returning an attribute,
        # static/class method kinds, partial/decorator
        # aliases.
        self.instance_classes = {}
        self.class_names = set()
        self.class_methods = {}
        self.method_kinds = {}
        self.str_source_classes = set()
        self.str_attr_classes = {}
        self.iter_source_classes = set()
        self.iter_attr_classes = {}
        self.getitem_source_classes = set()
        self.getitem_attr_classes = {}
        self.enter_source_classes = set()
        self.attr_aliases = {}
        self.setter_attrs = {}
        self.sink_assignment_attrs = set()
        self.setter_methods = {}
        self.return_attrs = {}
        self.setitem_attrs = {}
        self.setitem_sink_classes = set()
        self.partial_aliases = {}
        self.deco_returns = {}
        self.decorated_by = {}
        self.descriptor_assignments = {}
        # Round 7: sink stored in a container or
        # attribute (box=[print]; box[0](text),
        # self.f = print; self.f(text)).
        self.sink_containers = {}
        self.sink_attrs = {}
        # Round 9: generator functions whose yield-received
        # value reaches a sink (g.send(text)), variables
        # holding a call result by callee name (generator
        # instances), CDLL handles, futures whose result
        # is doc-derived, and queues a doc value was put
        # into.
        self.gen_sink_funcs = set()
        self.call_instances = {}
        self.cdll_vars = set()
        self.future_tainted = set()
        self.queue_tainted = set()
        self.bytearray_vars = set()
        # Round 10: operator.methodcaller holders
        # (name -> (method, carries tainted args)),
        # socketpair endpoints and endpoints a doc
        # value was sent into (peer recv is tainted).
        self.methodcaller_vars = {}
        self.socketpair_vars = set()
        self.socket_tainted = set()
        # Round 11: makefile() objects of a socketpair
        # endpoint (write into one is a send; read
        # from the peer's is the content).
        self.socket_file_vars = set()
        self.socket_file_tainted = set()
        # Round 14: literal string/int variables (a
        # path held in a variable, p='/dev/stdout',
        # then FileHandler(p)/open(p)), and the fd
        # numbers that are the public log (1/2, plus
        # any dup2(1, n) target; dup2(3, 4) does not
        # make 4 the log).
        self.literal_strs = {}
        self.literal_ints = {}
        self.std_fds = {1, 2}
        self.std_fd_vars = set()
        # Round 15: containers holding only a clean
        # function (deque([len]).pop()(text) is a
        # scalar), function default expressions by
        # name (f.__defaults__/__kwdefaults__), and
        # closure captures of doc content / a sink
        # (outer().__closure__[0].cell_contents).
        self.clean_containers = set()
        self.func_defaults = {}
        self.func_kwdefaults = {}
        self.closure_tainted_funcs = set()
        self.closure_sink_funcs = {}
        # Round 16: parameter defaults by name
        # (inspect.signature(f).parameters['x']
        # .default), dataclass/NamedTuple/namedtuple
        # field defaults by class (fields(C)[0]
        # .default, C.__dataclass_fields__['x']
        # .default, C._field_defaults['x']), and
        # assigned attrgetter holders
        # (g = attrgetter('stdout.write'); g(sys)).
        self.func_param_defaults = {}
        self.field_defaults = {}
        self.attrgetter_vars = {}
        self.repr_default_classes = set()
        # Round 17: assigned itemgetter holders
        # (g = itemgetter(0); g((print,))(text)),
        # Enum member values by class
        # (E.F.value(text), E['X'].value), and
        # annotation expressions by function /
        # module variable (f.__annotations__['x'],
        # typing.get_type_hints(f)['x'],
        # __annotations__['x']).
        self.itemgetter_vars = {}
        self.enum_members = {}
        self.func_annotations = {}
        self.module_annotations = {}
        # Round 18: weakref.ref holders (r =
        # weakref.ref(print); r()(text), and a
        # doc-value referent), names a function
        # references (inspect.getclosurevars(g)
        # .nonlocals and f.__code__.co_consts are
        # value sources when a referenced name is
        # doc-derived), and assigned getclosurevars
        # holders (cv = getclosurevars(g);
        # cv.nonlocals['out'](text)).
        self.weakref_sink_vars = {}
        self.weakref_tainted_vars = set()
        self.func_free_vars = {}
        self.getclosurevars_vars = {}
        # Round 19: assigned partial-of-methodcaller
        # holders (p = partial(methodcaller('write',
        # text)); p(sys.stdout)), name ->
        # (method, carries tainted args, bound
        # stream is the log or None when unbound).
        self.partial_methodcaller_vars = {}
        # Round 21: assigned partial-of-weakref
        # holders (p = partial(weakref.ref(print))
        # / partial(operator.call, weakref.ref
        # (print)); p()(text) dereferences).
        self.partial_weakref_sink_vars = {}

    def copy(self):
        # Probes seed a parameter as tainted; their collect
        # must not pollute the real file-level taint (a
        # probe-tainted self.result would otherwise make
        # every later self.result doc-derived).
        other = _Shared()
        other.attrs = set(self.attrs)
        other.containers = set(self.containers)
        other.globals = set(self.globals)
        other.logger_vars = set(self.logger_vars)
        other.sink_aliases = dict(self.sink_aliases)
        other.sink_funcs = dict(self.sink_funcs)
        other.instance_classes = dict(self.instance_classes)
        other.class_names = set(self.class_names)
        other.class_methods = {
            k: set(v) for k, v in
            self.class_methods.items()}
        other.method_kinds = {
            k: set(v) for k, v in
            self.method_kinds.items()}
        other.str_source_classes = set(
            self.str_source_classes)
        other.str_attr_classes = {
            k: set(v) for k, v in
            self.str_attr_classes.items()}
        other.iter_source_classes = set(
            self.iter_source_classes)
        other.iter_attr_classes = {
            k: set(v) for k, v in
            self.iter_attr_classes.items()}
        other.getitem_source_classes = set(
            self.getitem_source_classes)
        other.getitem_attr_classes = {
            k: set(v) for k, v in
            self.getitem_attr_classes.items()}
        other.enter_source_classes = set(
            self.enter_source_classes)
        other.attr_aliases = {
            k: set(v) for k, v in
            self.attr_aliases.items()}
        other.setter_attrs = {
            k: set(v) for k, v in
            self.setter_attrs.items()}
        other.sink_assignment_attrs = set(
            self.sink_assignment_attrs)
        other.setter_methods = {
            k: set(v) for k, v in
            self.setter_methods.items()}
        other.return_attrs = {
            k: set(v) for k, v in
            self.return_attrs.items()}
        other.setitem_attrs = {
            k: set(v) for k, v in
            self.setitem_attrs.items()}
        other.setitem_sink_classes = set(
            self.setitem_sink_classes)
        other.partial_aliases = dict(self.partial_aliases)
        other.deco_returns = dict(self.deco_returns)
        other.decorated_by = dict(self.decorated_by)
        other.descriptor_assignments = {
            k: set(v) for k, v in
            self.descriptor_assignments.items()}
        other.sink_containers = dict(self.sink_containers)
        other.sink_attrs = dict(self.sink_attrs)
        other.gen_sink_funcs = set(self.gen_sink_funcs)
        other.call_instances = dict(self.call_instances)
        other.cdll_vars = set(self.cdll_vars)
        other.future_tainted = set(self.future_tainted)
        other.queue_tainted = set(self.queue_tainted)
        other.bytearray_vars = set(self.bytearray_vars)
        other.methodcaller_vars = dict(
            self.methodcaller_vars)
        other.socketpair_vars = set(self.socketpair_vars)
        other.socket_tainted = set(self.socket_tainted)
        other.socket_file_vars = set(
            self.socket_file_vars)
        other.socket_file_tainted = set(
            self.socket_file_tainted)
        other.literal_strs = dict(self.literal_strs)
        other.literal_ints = dict(self.literal_ints)
        other.std_fds = set(self.std_fds)
        other.std_fd_vars = set(self.std_fd_vars)
        other.clean_containers = set(
            self.clean_containers)
        other.func_defaults = {
            k: list(v) for k, v in
            self.func_defaults.items()}
        other.func_kwdefaults = {
            k: dict(v) for k, v in
            self.func_kwdefaults.items()}
        other.closure_tainted_funcs = set(
            self.closure_tainted_funcs)
        other.closure_sink_funcs = dict(
            self.closure_sink_funcs)
        other.func_param_defaults = {
            k: dict(v) for k, v in
            self.func_param_defaults.items()}
        other.field_defaults = {
            k: list(v) for k, v in
            self.field_defaults.items()}
        other.attrgetter_vars = dict(
            self.attrgetter_vars)
        other.repr_default_classes = set(
            self.repr_default_classes)
        other.itemgetter_vars = dict(
            self.itemgetter_vars)
        other.enum_members = {
            k: dict(v) for k, v in
            self.enum_members.items()}
        other.func_annotations = {
            k: dict(v) for k, v in
            self.func_annotations.items()}
        other.module_annotations = dict(
            self.module_annotations)
        other.weakref_sink_vars = dict(
            self.weakref_sink_vars)
        other.weakref_tainted_vars = set(
            self.weakref_tainted_vars)
        other.func_free_vars = {
            k: set(v) for k, v in
            self.func_free_vars.items()}
        other.getclosurevars_vars = dict(
            self.getclosurevars_vars)
        other.partial_methodcaller_vars = dict(
            self.partial_methodcaller_vars)
        other.partial_weakref_sink_vars = dict(
            self.partial_weakref_sink_vars)
        return other


class _Taint:
    def __init__(self, tainted_funcs, owned, imports,
                 shared, seed=()):
        self.tainted = set(seed)
        self.path_tainted = set()
        self.shadowed = set()
        self.source_funcs, self.param_funcs = tainted_funcs
        self.owned = owned
        (self.aliases, self.modules, self.std_modules,
         self.std_names) = imports
        self.shared = shared
        # Sink aliases local to this scope: a helper
        # parameter whose default is a sink
        # (def show(v, out=print): out(v), round 7).
        self.local_sink_aliases = {}
        # Probe-only: a yield expression carries the
        # sent value (round 9 generator-sink probe).
        self.yield_tainted = False
        # Names cleanly rebound by an unconditional
        # assignment earlier in this scope's body
        # (round 13); _scan_scope maintains this in
        # source order, so a sink before the
        # rebinding still sees the taint.
        self.clean_names = set()
        # Back-compat views of the shared sets.
        self.tainted_attrs = shared.attrs
        self.tainted_containers = shared.containers
        self.sink_aliases = shared.sink_aliases

    def canonical(self, node):
        func = node.func
        if isinstance(func, _ast.Name):
            return self.aliases.get(func.id, func.id)
        if isinstance(func, _ast.Attribute) and \
                isinstance(func.value, _ast.Name) and \
                func.value.id in self.modules:
            return func.attr
        return None

    def std_module_of(self, node):
        """Canonical stdlib module a receiver name denotes."""
        if isinstance(node, _ast.Name):
            return self.std_modules.get(node.id, node.id
                                        if node.id in
                                        _STD_MODULES
                                        else None)
        # __import__('sys') / import_module('sys')
        # denotes the module itself (round 14:
        # StreamHandler(__import__('sys').stdout)).
        if isinstance(node, _ast.Call) and node.args:
            fid = getattr(node.func, "id", None)
            attr = getattr(node.func, "attr", None)
            if fid == "__import__" or \
                    attr == "import_module":
                name = _const_str(node.args[0])
                if name:
                    top = name.split(".")[0]
                    return top if top in _STD_MODULES \
                        else None
        return None

    def _literal_str(self, node):
        """Literal string an expression denotes,
        through a variable holding one (round 14:
        p = '/dev/stdout'; open(p, 'w'))."""
        value = _fold_str(node)
        if value is not None:
            return value
        if isinstance(node, _ast.Name):
            return self.shared.literal_strs.get(node.id)
        if isinstance(node, _ast.BinOp) and \
                isinstance(node.op, _ast.Add):
            left = self._literal_str(node.left)
            right = self._literal_str(node.right)
            if left is not None and right is not None:
                return left + right
        return None

    def _is_std_fd(self, node):
        """Fd expression denoting the public log:
        1/2, a dup2(1, n) target, a variable holding
        os.dup(1), or sys.stdout.fileno() (round
        14).  fd 3, and 4 after dup2(3, 4), are not
        the log."""
        if isinstance(node, _ast.Constant):
            return node.value in self.shared.std_fds
        if isinstance(node, _ast.Name):
            return node.id in self.shared.std_fd_vars \
                or self.shared.literal_ints.get(
                    node.id) in self.shared.std_fds
        if isinstance(node, _ast.Call):
            attr = getattr(node.func, "attr", None)
            fid = getattr(node.func, "id", None)
            if attr == "fileno":
                return self._is_std_stream(
                    node.func.value)
            if (attr == "dup" or self.std_names.get(
                    fid) == ("os", "dup")) and node.args:
                return self._is_std_fd(node.args[0])
            # os.open('/dev/stdout', flags) is a new
            # fd for the log itself (round 16);
            # os.open('/dev/null') / a regular file
            # is not.
            if (attr == "open" and isinstance(
                    node.func, _ast.Attribute) and
                    self.std_module_of(
                        node.func.value) == "os" or
                    self.std_names.get(fid) ==
                    ("os", "open")) and node.args:
                return self._literal_str(
                    node.args[0]) in (
                        "/dev/stdout", "/dev/stderr",
                        "/dev/fd/1", "/dev/fd/2",
                        "/proc/self/fd/1",
                        "/proc/self/fd/2")
        return False

    def _vars_module(self, node):
        """Module whose dict vars(...) returns, or
        None (round 14: vars(sys)['stdout'],
        vars(builtins)['print'])."""
        if isinstance(node, _ast.Call) and \
                getattr(node.func, "id", None) == "vars" \
                and node.args:
            return self.std_module_of(node.args[0])
        return None

    def _module_dict(self, node):
        """Module whose dict an expression denotes:
        vars(sys) or sys.__dict__ (round 15)."""
        module = self._vars_module(node)
        if module is not None:
            return module
        if isinstance(node, _ast.Attribute) and \
                node.attr == "__dict__":
            return self.std_module_of(node.value)
        return None

    def _dict_entry(self, node):
        """(kind, key, default) for a dict entry
        read: vars(builtins)['print'],
        vars(builtins).get('print'),
        sys.__dict__['stdout'],
        sys.__dict__.get('stdout'), and the scope
        forms locals()['n'] / vars().get('n') /
        globals()['x'] (rounds 14-15).  kind is a
        module name, '__scope__', or None."""
        base, key, default = None, None, None
        if isinstance(node, _ast.Subscript):
            base, key = node.value, _const_str(
                node.slice)
        elif isinstance(node, _ast.Call) and \
                isinstance(node.func, _ast.Attribute) \
                and node.func.attr == "get" and \
                node.args:
            base = node.func.value
            key = _const_str(node.args[0])
            default = node.args[1] \
                if len(node.args) > 1 else None
        else:
            return None, None, None
        if key is None:
            return None, None, None
        module = self._module_dict(base)
        if module is not None:
            return module, key, default
        if isinstance(base, _ast.Call) and \
                getattr(base.func, "id", None) in (
                    "locals", "vars", "globals") and \
                not base.args and \
                getattr(base.func, "id", None) not in \
                self.shadowed:
            return "__scope__", key, default
        return None, None, None

    def _field_default(self, cls, key, factory=False):
        """(found, expr) for a dataclass/NamedTuple
        field default by name or index (round 16)."""
        fields = self.shared.field_defaults.get(cls)
        if fields is None:
            return False, None
        entry = None
        if isinstance(key, _ast.Constant) and \
                isinstance(key.value, int):
            if -len(fields) <= key.value < len(fields):
                entry = fields[key.value]
        else:
            name = _const_str(key)
            for candidate in fields:
                if candidate[0] == name:
                    entry = candidate
                    break
        if entry is None:
            return False, None
        return True, entry[2] if factory else entry[1]

    def _default_expr(self, node):
        """Default expression a defaults read denotes,
        or None: f.__defaults__/__kwdefaults__
        (round 15), inspect.signature(f).parameters
        ['x'].default, dataclass fields(C)[0].default
        / C.__dataclass_fields__['x'].default, and
        NamedTuple C._field_defaults['x'] (round 16).
        A field with only a default_factory has no
        .default (the MISSING sentinel, clean)."""
        # Attribute .default / .default_factory on a
        # parameter/field object.
        if isinstance(node, _ast.Attribute) and \
                node.attr in ("default",
                              "default_factory"):
            factory = node.attr == "default_factory"
            base = node.value
            # fields(C)[0].default / fields(c)[0]
            if isinstance(base, _ast.Subscript) and \
                    isinstance(base.value, _ast.Call) \
                    and base.value.args:
                callee = base.value.func
                if getattr(callee, "attr", None) == \
                        "fields" or self.std_names.get(
                            getattr(callee, "id", None)) \
                        == ("dataclasses", "fields"):
                    owner = base.value.args[0]
                    cls = None
                    if isinstance(owner, _ast.Name):
                        cls = owner.id if owner.id in \
                            self.shared.field_defaults \
                            else self.shared \
                            .instance_classes.get(
                                owner.id)
                    if cls is not None:
                        found, expr = \
                            self._field_default(
                                cls, base.slice,
                                factory)
                        if found:
                            return expr if expr is \
                                not None else \
                                _ast.Constant(value=None)
                # list(C.__dataclass_fields__.values())
                # [0].default and the signature form
                # list(inspect.signature(f).parameters
                # .values())[0].default fall through to
                # the mapping resolution below with an
                # index key.
                inner = base.value
                if isinstance(inner, _ast.Call) and \
                        getattr(inner.func, "id",
                                None) in ("list",
                                          "tuple") \
                        and inner.args:
                    resolved = self._mapping_default(
                        inner.args[0], base.slice,
                        factory)
                    if resolved is not None:
                        return resolved
            # C.__dataclass_fields__['x'].default,
            # signature(f).parameters['x'].default,
            # and .get('x') spellings.
            mapping, key = None, None
            if isinstance(base, _ast.Subscript):
                mapping, key = base.value, base.slice
            elif isinstance(base, _ast.Call) and \
                    isinstance(base.func,
                               _ast.Attribute) and \
                    base.func.attr == "get" and \
                    base.args:
                mapping, key = base.func.value, \
                    base.args[0]
            if mapping is not None:
                return self._mapping_default(
                    mapping, key, factory)
            return None
        base, key = None, None
        if isinstance(node, _ast.Subscript):
            base = node.value
            key = node.slice
        elif isinstance(node, _ast.Call) and \
                isinstance(node.func, _ast.Attribute) \
                and node.func.attr == "get" and \
                node.args:
            base, key = node.func.value, node.args[0]
        else:
            return None
        if isinstance(base, _ast.Attribute) and \
                isinstance(base.value, _ast.Call) and \
                base.value.args and (
                    self._is_std_call(
                        base.value, "inspect",
                        "getfullargspec") or
                    self._is_std_call(
                        base.value, "inspect",
                        "getargspec") or
                    getattr(base.value.func, "attr",
                            None) in (
                            "getfullargspec",
                            "getargspec")) and \
                isinstance(base.value.args[0],
                           _ast.Name):
            # inspect.getfullargspec(f).defaults[0] /
            # .kwonlydefaults['x'] / .annotations['x']
            # (round 17).
            owner = base.value.args[0].id
            if base.attr == "defaults":
                defaults = self.shared.func_defaults \
                    .get(owner, [])
                if isinstance(key, _ast.Constant) \
                        and isinstance(
                            key.value, int) and \
                        -len(defaults) <= key.value \
                        < len(defaults):
                    return defaults[key.value]
                return None
            if base.attr == "kwonlydefaults":
                return self.shared.func_kwdefaults \
                    .get(owner, {}).get(
                        _const_str(key))
            if base.attr == "annotations":
                return self.shared.func_annotations \
                    .get(owner, {}).get(
                        _const_str(key))
            return None
        if not isinstance(base, _ast.Attribute) or \
                not isinstance(base.value, _ast.Name):
            return None
        name = base.value.id
        if base.attr == "__defaults__":
            defaults = self.shared.func_defaults.get(
                name, [])
            if isinstance(key, _ast.Constant) and \
                    isinstance(key.value, int) and \
                    -len(defaults) <= key.value < \
                    len(defaults):
                return defaults[key.value]
        if base.attr == "__kwdefaults__":
            return self.shared.func_kwdefaults.get(
                name, {}).get(_const_str(key))
        if base.attr == "_field_defaults":
            found, expr = self._field_default(
                name, key)
            if found:
                return expr if expr is not None else \
                    _ast.Constant(value=None)
        return None

    def _mapping_default(self, mapping, key,
                         factory=False):
        """Default from a parameters/__dataclass_
        fields mapping expression (round 16)."""
        # C.__dataclass_fields__ / c.__dataclass_fields__
        if isinstance(mapping, _ast.Attribute) and \
                mapping.attr in (
                    "__dataclass_fields__",
                    "_field_defaults") and \
                isinstance(mapping.value, _ast.Name):
            owner = mapping.value.id
            cls = owner if owner in \
                self.shared.field_defaults else \
                self.shared.instance_classes.get(owner)
            if cls is not None:
                found, expr = self._field_default(
                    cls, key, factory)
                if found:
                    return expr if expr is not None \
                        else _ast.Constant(value=None)
            return None
        # <mapping>.values() with an index key.
        if isinstance(mapping, _ast.Call) and \
                isinstance(mapping.func,
                           _ast.Attribute) and \
                mapping.func.attr == "values":
            return self._mapping_default(
                mapping.func.value, key, factory)
        # inspect.signature(f).parameters
        if isinstance(mapping, _ast.Attribute) and \
                mapping.attr == "parameters" and \
                isinstance(mapping.value, _ast.Call) \
                and mapping.value.args:
            callee = mapping.value.func
            if getattr(callee, "attr", None) == \
                    "signature" or self.std_names.get(
                        getattr(callee, "id", None)) \
                    == ("inspect", "signature"):
                owner = mapping.value.args[0]
                if isinstance(owner, _ast.Name):
                    params = self.shared \
                        .func_param_defaults.get(
                            owner.id, {})
                    if isinstance(key, _ast.Constant) \
                            and isinstance(
                                key.value, int):
                        values = list(params.values())
                        if -len(values) <= \
                                key.value < len(values):
                            return values[key.value]
                        return None
                    return params.get(_const_str(key))
        return None

    def _is_std_call(self, node, module, name):
        """Call denoting module.name, spelled as an
        attribute or a from-import (round 17)."""
        if not isinstance(node, _ast.Call):
            return False
        attr = getattr(node.func, "attr", None)
        fid = getattr(node.func, "id", None)
        if attr == name and isinstance(
                node.func, _ast.Attribute):
            return self.std_module_of(
                node.func.value) == module or \
                _ast.unparse(node.func.value).rsplit(
                    ".", 1)[-1] == module
        return self.std_names.get(fid) == (module, name)

    def _enum_member_order(self, node):
        """(member value expressions in iteration
        order, unordered) for an expression
        iterating an Enum's members (round 19):
        E itself, iter/list/tuple/set/frozenset/
        reversed of it, and E.__members__ /
        E._member_map_ .values(); round 20 adds a
        starred literal ([*E], (*E,), {*E}) and
        the explicit E.__iter__() call; round 21
        adds any container/generator over the
        Enum or its __members__ (set(E),
        reversed(list(E)), (x for x in E),
        dict(E.__members__).values()).  None
        when node iterates no same-file Enum."""
        if isinstance(node, _ast.Name) and \
                node.id in self.shared.enum_members:
            return (list(self.shared.enum_members[
                node.id].values()), False)
        # Round 20: [*E][0].value and kin -- a
        # starred Enum inside a literal carries
        # its members in iteration order; a clean
        # Enum's literal carries no sink/value.
        if isinstance(node, (_ast.List, _ast.Tuple,
                             _ast.Set)) and any(
                isinstance(elt, _ast.Starred)
                for elt in node.elts):
            members = []
            unordered = isinstance(node, _ast.Set)
            starred_enum = False
            for elt in node.elts:
                if isinstance(elt, _ast.Starred):
                    inner = self._enum_member_order(
                        elt.value)
                    if inner is None:
                        return None
                    starred_enum = True
                    members += inner[0]
                    unordered = unordered or inner[1]
                else:
                    member = self._enum_member_expr(
                        elt)
                    members.append(
                        member if member is not None
                        else elt)
            if starred_enum:
                return (members, unordered)
            return None
        # Round 20: next(E.__iter__()).value --
        # the explicit dunder iteration yields
        # the members as iter(E) does.
        if isinstance(node, _ast.Call) and \
                isinstance(node.func, _ast.Attribute) \
                and node.func.attr == "__iter__" and \
                not node.args:
            return self._enum_member_order(
                node.func.value)
        if isinstance(node, _ast.Call) and \
                isinstance(node.func, _ast.Attribute) \
                and node.func.attr == "values":
            # E.__members__.values() and, round 21,
            # dict(E.__members__).values().
            receiver = node.func.value
            if isinstance(receiver, _ast.Call) and \
                    getattr(receiver.func, "id",
                            None) == "dict" and \
                    receiver.args:
                receiver = receiver.args[0]
            if isinstance(receiver, _ast.Attribute) \
                    and receiver.attr in (
                        "__members__",
                        "_member_map_") and \
                    isinstance(receiver.value,
                               _ast.Name):
                cls = receiver.value.id
                if cls in self.shared.enum_members:
                    return (list(self.shared
                                 .enum_members[cls]
                                 .values()), False)
                return None
            # Round 25: {x.name: x for x in
            # E}.values() iterates the members
            # in mapping (member) order, so
            # next(iter(...values())).value
            # is the first member's value; a
            # clean first member stays clean
            # beside a later sink member, and
            # a clean Enum yields none.
            mapping = self._enum_mapping_entries(
                receiver)
            if mapping is not None and \
                    mapping[0]:
                return (list(mapping[0].values()),
                        False)
        # Round 21: a generator/comprehension over
        # an Enum carries its members (next(x for
        # x in E).value, [x.value for x in E][0]);
        # a set comprehension is unordered.  The
        # element expression is the target itself
        # or its .value, both judged on the member
        # value expressions.
        if isinstance(node, (_ast.GeneratorExp,
                             _ast.ListComp,
                             _ast.SetComp)) and \
                len(node.generators) == 1:
            gen = node.generators[0]
            if not gen.ifs and isinstance(
                    gen.target, _ast.Name) and (
                    (isinstance(node.elt, _ast.Name)
                     and node.elt.id ==
                     gen.target.id) or
                    (isinstance(node.elt,
                                _ast.Attribute)
                     and node.elt.attr in (
                         "value", "_value_") and
                     isinstance(node.elt.value,
                                _ast.Name) and
                     node.elt.value.id ==
                     gen.target.id)):
                inner = self._enum_member_order(
                    gen.iter)
                if inner is not None:
                    return (inner[0],
                            inner[1] or isinstance(
                                node, _ast.SetComp))
            return None
        if isinstance(node, _ast.Call) and node.args \
                and getattr(node.func, "id", None) in (
                    "iter", "list", "tuple", "set",
                    "frozenset", "reversed",
                    "sorted") and \
                node.func.id not in self.shadowed:
            inner = self._enum_member_order(
                node.args[0])
            if inner is None:
                return None
            order, unordered = inner
            if node.func.id == "reversed":
                return (list(reversed(order)),
                        unordered)
            if node.func.id in ("set", "frozenset",
                                "sorted"):
                # Round 22: sorted(E, key=...)
                # reorders by the key, so the
                # draw joins every member value;
                # a clean Enum joins no sink.
                return (order, True)
            return (order, unordered)
        # Round 22: deque(E) carries the members
        # in iteration order (deque(E).popleft()
        # / deque(E)[0]), and heapq.nsmallest /
        # nlargest(1, list(E), key=...) carries
        # them reordered by the key; a clean
        # Enum carries no sink/value either way.
        if isinstance(node, _ast.Call) and node.args \
                and (self._is_std_call(
                    node, "collections", "deque") or
                    getattr(node.func, "attr", None)
                    == "deque"):
            return self._enum_member_order(
                node.args[0])
        if isinstance(node, _ast.Call) and \
                len(node.args) > 1 and (
                    (getattr(node.func, "attr", None)
                     in ("nlargest", "nsmallest")
                     and isinstance(
                         node.func, _ast.Attribute)
                     and self.std_module_of(
                         node.func.value) == "heapq")
                    or self.std_names.get(getattr(
                        node.func, "id", None)) in (
                        ("heapq", "nlargest"),
                        ("heapq", "nsmallest"))):
            inner = self._enum_member_order(
                node.args[1])
            if inner is not None:
                return (inner[0], True)
        return None

    def _enum_mapping_entries(self, node):
        """(entries, all_value_spelling) for a
        mapping built from an Enum's members by
        name (round 23: {x.name: x for x in E};
        round 24: the same dict comprehension
        with an `if True` filter, dict((x.name,
        x) for x in E), and a starred merge
        {**{x.name: x for x in E}}; round 25:
        the same mapping built over a container
        of the members, {x.name: x for x in
        list(E)} and {x.name: x for x in
        E.__members__.values()}), or None.
        Entries map each member name to its
        value expression, selected by the
        literal name, so a clean member stays
        clean; all_value_spelling is True only
        when every entry spells x.value, so a
        direct call of the entry is the member
        value itself, not the member.  A filter
        other than a literal True (an `if 1`
        filter included: a declared residual,
        not a break), a key/value computed at
        runtime, or an Enum this file does not
        name yields None (declared residual)."""
        def true_only(gen):
            return all(
                isinstance(cond, _ast.Constant)
                and cond.value is True
                for cond in gen.ifs)

        def member_pair(key, value, target):
            if not (isinstance(key, _ast.Attribute)
                    and key.attr in ("name",
                                     "_name_")
                    and isinstance(key.value,
                                   _ast.Name)
                    and key.value.id == target):
                return None
            if isinstance(value, _ast.Name) and \
                    value.id == target:
                return False
            if isinstance(value, _ast.Attribute) \
                    and value.attr in (
                        "value", "_value_") and \
                    isinstance(value.value,
                               _ast.Name) and \
                    value.value.id == target:
                return True
            return None

        def enum_class_of(iter_node):
            # Round 25: the Enum a container
            # iterates, when this file names
            # it: E itself, list(E) / tuple(E)
            # / iter(E) and kin, E.__members__
            # .values() (or _member_map_), and
            # dict(E.__members__).values(); a
            # container over anything else
            # names no Enum here.
            if isinstance(iter_node, _ast.Name) \
                    and iter_node.id in \
                    self.shared.enum_members:
                return iter_node.id
            if isinstance(iter_node, _ast.Call) \
                    and iter_node.args and \
                    getattr(iter_node.func, "id",
                            None) in (
                        "list", "tuple", "set",
                        "frozenset", "iter",
                        "reversed", "sorted") and \
                    iter_node.func.id not in \
                    self.shadowed:
                return enum_class_of(
                    iter_node.args[0])
            if isinstance(iter_node, _ast.Call) \
                    and isinstance(
                        iter_node.func,
                        _ast.Attribute) and \
                    iter_node.func.attr == \
                    "values" and not iter_node.args:
                receiver = iter_node.func.value
                if isinstance(receiver, _ast.Call) \
                        and getattr(
                            receiver.func, "id",
                            None) == "dict" and \
                        receiver.args:
                    receiver = receiver.args[0]
                if isinstance(receiver,
                              _ast.Attribute) and \
                        receiver.attr in (
                            "__members__",
                            "_member_map_") and \
                        isinstance(receiver.value,
                                   _ast.Name) and \
                        receiver.value.id in \
                        self.shared.enum_members:
                    return receiver.value.id
            if isinstance(iter_node, _ast.Call) \
                    and isinstance(
                        iter_node.func,
                        _ast.Attribute) and \
                    iter_node.func.attr == \
                    "__iter__" and \
                    not iter_node.args:
                return enum_class_of(
                    iter_node.func.value)
            return None

        def entries_for(iter_node, value_spelling):
            cls = enum_class_of(iter_node)
            if cls is not None:
                return (dict(self.shared
                             .enum_members[cls]),
                        value_spelling)
            order = self._enum_member_order(
                iter_node)
            if order is not None and order[0]:
                return ({None: _ast.BoolOp(
                    op=_ast.Or(),
                    values=list(order[0]))},
                    value_spelling)
            return None

        if isinstance(node, _ast.DictComp) and \
                len(node.generators) == 1:
            gen = node.generators[0]
            if true_only(gen) and isinstance(
                    gen.target, _ast.Name):
                spelling = member_pair(
                    node.key, node.value,
                    gen.target.id)
                if spelling is not None:
                    return entries_for(
                        gen.iter, spelling)
            return None
        if isinstance(node, _ast.Call) and \
                getattr(node.func, "id", None) == \
                "dict" and "dict" not in \
                self.shadowed and len(node.args) == 1 \
                and not node.keywords and \
                isinstance(node.args[0],
                           _ast.GeneratorExp) and \
                len(node.args[0].generators) == 1:
            genexp = node.args[0]
            gen = genexp.generators[0]
            if true_only(gen) and isinstance(
                    gen.target, _ast.Name) and \
                    isinstance(genexp.elt,
                               (_ast.Tuple,
                                _ast.List)) and \
                    len(genexp.elt.elts) == 2:
                spelling = member_pair(
                    genexp.elt.elts[0],
                    genexp.elt.elts[1],
                    gen.target.id)
                if spelling is not None:
                    return entries_for(
                        gen.iter, spelling)
            return None
        if isinstance(node, _ast.Dict) and \
                node.keys and all(
                    key is None for key in node.keys):
            entries = {}
            all_value = True
            for value in node.values:
                inner = self._enum_mapping_entries(
                    value)
                if inner is None:
                    return None
                entries.update(inner[0])
                all_value = all_value and inner[1]
            return (entries, all_value)
        return None

    def _enum_member_expr(self, node):
        """Value expression of an Enum member read:
        E.F or E['F'] (round 17),
        E.__members__['F'] / E.__members__.get('F')
        (round 18), E._member_map_['F'] /
        .get('F'), list(E)[0] and next(iter(E))
        (round 19), dict(E.__members__)['F'],
        set(E).pop() and reversed(list(E))
        .__next__() (round 21), or None.  An
        index this file
        cannot resolve yields every member value
        joined, so a doc-valued or sink-valued
        member is not hidden behind it."""
        cls, member = None, None
        if isinstance(node, _ast.Attribute) and \
                isinstance(node.value, _ast.Name):
            cls, member = node.value.id, node.attr
        elif isinstance(node, _ast.Subscript) and \
                isinstance(node.value, _ast.Name):
            cls = node.value.id
            member = _const_str(node.slice)
        elif isinstance(node, _ast.Subscript) and \
                isinstance(node.value, _ast.Attribute) \
                and node.value.attr in (
                    "__members__", "_member_map_") \
                and isinstance(node.value.value,
                               _ast.Name):
            cls = node.value.value.id
            member = _const_str(node.slice)
        elif isinstance(node, _ast.Call) and \
                isinstance(node.func, _ast.Attribute) \
                and node.func.attr == "get" and \
                isinstance(node.func.value,
                           _ast.Attribute) and \
                node.func.value.attr in (
                    "__members__", "_member_map_") \
                and isinstance(
                    node.func.value.value, _ast.Name) \
                and node.args:
            cls = node.func.value.value.id
            member = _const_str(node.args[0])
        elif isinstance(node, _ast.Subscript) and \
                isinstance(node.value, _ast.Call) and \
                getattr(node.value.func, "id",
                        None) == "dict" and \
                node.value.args and \
                isinstance(node.value.args[0],
                           _ast.Attribute) and \
                node.value.args[0].attr in (
                    "__members__", "_member_map_") \
                and isinstance(
                    node.value.args[0].value,
                    _ast.Name):
            # Round 21: dict(E.__members__)['F'].
            cls = node.value.args[0].value.id
            member = _const_str(node.slice)
        elif isinstance(node, _ast.Call) and \
                isinstance(node.func, _ast.Attribute) \
                and node.func.attr == "get" and \
                isinstance(node.func.value,
                           _ast.Call) and \
                getattr(node.func.value.func, "id",
                        None) == "dict" and \
                node.func.value.args and \
                isinstance(
                    node.func.value.args[0],
                    _ast.Attribute) and \
                node.func.value.args[0].attr in (
                    "__members__", "_member_map_") \
                and isinstance(
                    node.func.value.args[0].value,
                    _ast.Name) and node.args:
            cls = node.func.value.args[0].value.id
            member = _const_str(node.args[0])
        elif isinstance(node, _ast.Subscript) and \
                isinstance(node.value, _ast.Call) and \
                isinstance(node.value.func,
                           _ast.Attribute) and \
                node.value.func.attr == "copy" and \
                isinstance(node.value.func.value,
                           _ast.Attribute) and \
                node.value.func.value.attr in (
                    "__members__", "_member_map_") and \
                isinstance(
                    node.value.func.value.value,
                    _ast.Name):
            # Round 22: E.__members__.copy()
            # ['F'].value, sink- and doc-valued;
            # a clean Enum's copy yields none.
            cls = node.value.func.value.value.id
            member = _const_str(node.slice)
        # Round 23: {x.name: x for x in E}['F']
        # .value -- the dict comprehension maps
        # each member name to the member itself
        # (or to x.value, round 22), so the
        # subscript read is that member's value
        # expression, selected by the literal
        # name when one is given; a clean
        # member's value yields no sink and no
        # doc taint, and a name no member bears
        # yields none.  Round 24: the same read
        # through .get('F') directly, through
        # dict((x.name, x) for x in E), through
        # an `if True` filter, and through a
        # starred merge {**{x.name: x for x in
        # E}}, judged by the same entries.
        # Round 25: the same read through
        # .pop('F') and .setdefault('F', E.X)
        # (the default member is the read only
        # when the name is absent, so a clean
        # member selected by name stays clean
        # beside a sink default, and the
        # reverse), and through a mapping
        # built over list(E) /
        # E.__members__.values().
        mapping_base = None
        mapping_wanted = None
        mapping_default = None
        if isinstance(node, _ast.Subscript):
            mapping_base = node.value
            mapping_wanted = _const_str(node.slice)
        elif isinstance(node, _ast.Call) and \
                isinstance(node.func,
                           _ast.Attribute) and \
                node.func.attr in (
                    "get", "pop", "setdefault") and \
                node.args:
            mapping_base = node.func.value
            mapping_wanted = _const_str(
                node.args[0])
            if len(node.args) > 1:
                mapping_default = node.args[1]
        if mapping_base is not None:
            mapping = self._enum_mapping_entries(
                mapping_base)
            if mapping is not None:
                entries = mapping[0]
                if mapping_wanted is not None:
                    if mapping_wanted in entries:
                        return entries[
                            mapping_wanted]
                    if mapping_default is not None:
                        return self \
                            ._enum_member_expr(
                                mapping_default)
                    return None
                if entries:
                    return _ast.BoolOp(
                        op=_ast.Or(),
                        values=list(
                            entries.values()))
                return None
        if cls is not None and member is not None:
            return self.shared.enum_members.get(
                cls, {}).get(member)
        # Round 19 iteration reads: list(E)[0],
        # tuple(E)[-1], next(iter(E)).
        if isinstance(node, _ast.Subscript):
            order = self._enum_member_order(node.value)
            if order is not None:
                members, unordered = order
                index = node.slice
                if not unordered and isinstance(
                        index, _ast.Constant) and \
                        isinstance(index.value, int) \
                        and not isinstance(
                            index.value, bool) and \
                        -len(members) <= index.value \
                        < len(members):
                    return members[index.value]
                if members:
                    return _ast.BoolOp(
                        op=_ast.Or(), values=members)
            return None
        if isinstance(node, _ast.Call) and node.args \
                and getattr(node.func, "id", None) == \
                "next" and "next" not in self.shadowed:
            order = self._enum_member_order(
                node.args[0])
            if order is not None:
                members, unordered = order
                if members and not unordered:
                    return members[0]
                if members:
                    return _ast.BoolOp(
                        op=_ast.Or(), values=members)
        # Round 22: min(E, key=...).value (and
        # max likewise) draws a member reordered
        # by the key, joining every member value;
        # a clean Enum joins no sink/value.
        if isinstance(node, _ast.Call) and node.args \
                and getattr(node.func, "id", None) in (
                    "min", "max") and \
                node.func.id not in self.shadowed:
            order = self._enum_member_order(
                node.args[0])
            if order is not None and order[0]:
                return _ast.BoolOp(
                    op=_ast.Or(), values=order[0])
        # Round 21: set(E).pop().value and
        # reversed(list(E)).__next__().value -- a
        # container/generator over an Enum yields
        # a member however it is drawn from; an
        # unordered draw joins every member value,
        # a clean Enum joins no sink/value.
        if isinstance(node, _ast.Call) and \
                isinstance(node.func, _ast.Attribute) \
                and node.func.attr in (
                    "pop", "popleft", "__next__"):
            order = self._enum_member_order(
                node.func.value)
            if order is not None:
                members, unordered = order
                if members and not unordered and \
                        node.func.attr == "__next__":
                    return members[0]
                if members:
                    return _ast.BoolOp(
                        op=_ast.Or(), values=members)
        return None

    def _weakref_referent(self, node):
        """Referent expression of a weakref.ref(...)
        call (round 18), or None.  Dereferencing it
        (weakref.ref(print)()(text),
        print(weakref.ref(text)())) yields the
        referent itself."""
        if isinstance(node, _ast.Call) and node.args \
                and (self._is_std_call(
                    node, "weakref", "ref") or
                    getattr(node.func, "attr", None)
                    == "ref" and isinstance(
                        node.func, _ast.Attribute)
                    and self.std_module_of(
                        node.func.value) == "weakref"):
            return node.args[0]
        return None

    def _is_partial_call(self, node):
        """functools.partial(...) call (round 21),
        spelled as an attribute or a from-import."""
        if not isinstance(node, _ast.Call) or \
                not node.args:
            return False
        fid = getattr(node.func, "id", None)
        attr = getattr(node.func, "attr", None)
        return fid in ("partial", "partialmethod") \
            or self.std_names.get(fid) in (
                ("functools", "partial"),
                ("functools", "partialmethod")) or \
            (attr in ("partial", "partialmethod")
             and isinstance(node.func, _ast.Attribute)
             and self.std_module_of(node.func.value)
             == "functools")

    def _is_operator_call_ref(self, node):
        """operator.call itself, not a call of it
        (round 21: partial(operator.call, ...),
        map(operator.call, [...]))."""
        if isinstance(node, _ast.Attribute) and \
                node.attr == "call":
            return self.std_module_of(
                node.value) == "operator"
        if isinstance(node, _ast.Name):
            return self.std_names.get(node.id) == \
                ("operator", "call")
        return False

    def _is_getitem_call(self, node):
        """operator.getitem(container, key)
        call (round 24), spelled as an
        attribute or a from-import."""
        return isinstance(node, _ast.Call) and \
            len(node.args) == 2 and (
                (getattr(node.func, "attr", None)
                 == "getitem" and isinstance(
                     node.func, _ast.Attribute)
                 and self.std_module_of(
                     node.func.value) == "operator")
                or self.std_names.get(getattr(
                    node.func, "id", None)) ==
                ("operator", "getitem"))

    def _is_getitem_ref(self, node):
        """operator.getitem itself, not a call
        of it (round 25: partial(operator
        .getitem, container))."""
        if isinstance(node, _ast.Attribute) and \
                node.attr == "getitem":
            return self.std_module_of(
                node.value) == "operator"
        if isinstance(node, _ast.Name):
            return self.std_names.get(node.id) == \
                ("operator", "getitem")
        return False

    def _getitem_application(self, node):
        """(container, key) a getitem spelling
        reads (round 25), or None:
        operator.getitem(container, key),
        partial(operator.getitem, container)
        (key), and operator.itemgetter(key)
        (container) (direct or an assigned
        getter).  A slice key reads the
        sliced carrier, judged by its
        elements; a carrier of len yields
        none either way."""
        if self._is_getitem_call(node):
            return (node.args[0], node.args[1])
        if isinstance(node, _ast.Call) and \
                node.args and \
                self._is_partial_call(node.func) and \
                len(node.func.args) > 1 and \
                self._is_getitem_ref(
                    node.func.args[0]):
            return (node.func.args[1],
                    node.args[0])
        if isinstance(node, _ast.Call) and \
                node.args:
            inner = node.func
            item_key = None
            if isinstance(inner, _ast.Call) and \
                    inner.args and (
                        getattr(inner.func, "attr",
                                None) == "itemgetter"
                        or self.std_names.get(
                            getattr(inner.func, "id",
                                    None)) ==
                        ("operator", "itemgetter")):
                item_key = inner.args[0]
            elif isinstance(inner, _ast.Name) and \
                    inner.id in self.shared \
                    .itemgetter_vars:
                item_key = self.shared \
                    .itemgetter_vars[inner.id]
            if item_key is not None:
                return (node.args[0], item_key)
        return None

    def _is_slice_key(self, node):
        """A slice key, spelled slice(...) or
        as a subscript slice (round 23/24)."""
        return isinstance(node, _ast.Slice) or (
            isinstance(node, _ast.Call) and
            getattr(node.func, "id", None) ==
            "slice" and "slice" not in
            self.shadowed)

    def _lambda_derefs_first(self, node):
        """A lambda dereferencing its first
        argument (round 22/23: lambda r: r();
        round 24: lambda *a: a[0](), the
        starmap spelling whose starred
        parameter collects the unpacked tuple;
        round 25: lambda a, *rest: a(), the
        starmap spelling binding the first
        unpacked element by name and absorbing
        the remainder).  A lambda calling
        anything else, or dereferencing
        another index, is not."""
        if not isinstance(node, _ast.Lambda) or \
                not isinstance(node.body, _ast.Call) \
                or node.body.args or \
                node.body.keywords:
            return False
        func = node.body.func
        if node.args.args and \
                isinstance(func, _ast.Name):
            return func.id == \
                node.args.args[0].arg
        if node.args.vararg is not None and \
                not node.args.args and \
                isinstance(func, _ast.Subscript) \
                and isinstance(func.value,
                               _ast.Name) and \
                func.value.id == \
                node.args.vararg.arg and \
                isinstance(func.slice,
                           _ast.Constant) and \
                func.slice.value == 0 and \
                not isinstance(func.slice.value,
                               bool):
            return True
        return False

    def _weakref_object_exprs(self, node):
        """Weakref expressions an extraction
        denotes (round 23): the weakref.ref(...)
        call itself, a literal mapping's
        .get('r') element ({'r': weakref.ref
        (print)}.get('r')), an itemgetter
        application over a literal container
        (operator.itemgetter(0)([weakref.ref
        (print)]), direct or an assigned
        getter), and a literal container
        subscript element.  Dereferencing any
        of them yields the referent; a weakref
        of len yields none, and an extraction
        from an assigned container this file
        does not name yields no expression
        (declared residual)."""
        if self._weakref_referent(node) is not None:
            return [node]
        # Round 24: next(iter({'r': weakref.ref
        # (print)}.values())) extracts the
        # literal mapping's value element, as
        # next(iter([weakref.ref(print)])) does
        # for a literal container; a weakref of
        # len yields len, and an assigned
        # container's values yield no expression
        # (declared residual).
        if isinstance(node, _ast.Call) and \
                node.args and getattr(
                    node.func, "id", None) == "next" \
                and "next" not in self.shadowed:
            inner = node.args[0]
            if isinstance(inner, _ast.Call) and \
                    inner.args and getattr(
                        inner.func, "id", None) == \
                    "iter" and "iter" not in \
                    self.shadowed:
                inner = inner.args[0]
            if isinstance(inner, _ast.Call) and \
                    isinstance(inner.func,
                               _ast.Attribute) and \
                    inner.func.attr == "values" and \
                    not inner.args:
                entries = self._carrier_entries(
                    inner.func.value)
                if entries is not None:
                    return [value for _key, value
                            in entries]
                return []
            if isinstance(inner, (_ast.List,
                                  _ast.Tuple,
                                  _ast.Set)):
                return list(inner.elts)
            return []
        # Round 25: a literal mapping's
        # .pop('r') / .setdefault('r', ...)
        # element extracts the weakref as
        # .get('r') does (direct, assigned,
        # and through a starred merge
        # {**{'r': weakref.ref(print)}}
        # .get('r')); the setdefault default
        # is the element only when the key
        # is absent, and a weakref of len
        # yields len either way.
        if isinstance(node, _ast.Call) and \
                isinstance(node.func,
                           _ast.Attribute) and \
                node.func.attr in (
                    "get", "pop", "setdefault") and \
                node.args:
            entries = self._carrier_entries(
                node.func.value)
            if entries is not None:
                wanted = _const_str(node.args[0])
                matched = [value for key, value
                           in entries
                           if wanted is None
                           or key == wanted]
                if matched:
                    return matched
                if len(node.args) > 1:
                    return [node.args[1]]
                return []
            return []
        if isinstance(node, _ast.Call) and node.args:
            item_key = None
            inner = node.func
            if isinstance(inner, _ast.Call) and \
                    inner.args and (
                        getattr(inner.func, "attr",
                                None) == "itemgetter"
                        or self.std_names.get(
                            getattr(inner.func, "id",
                                    None)) ==
                        ("operator", "itemgetter")):
                item_key = inner.args[0]
            elif isinstance(inner, _ast.Name) and \
                    inner.id in self.shared \
                    .itemgetter_vars:
                item_key = self.shared \
                    .itemgetter_vars[inner.id]
            if item_key is not None:
                container = node.args[0]
                if isinstance(container,
                              (_ast.List, _ast.Tuple)) \
                        and isinstance(
                            item_key, _ast.Constant) \
                        and isinstance(
                            item_key.value, int) \
                        and not isinstance(
                            item_key.value, bool) \
                        and -len(container.elts) <= \
                        item_key.value < \
                        len(container.elts):
                    return [container.elts[
                        item_key.value]]
                entries = self._carrier_entries(
                    container)
                if entries is not None:
                    wanted = _const_str(item_key)
                    return [value for key, value
                            in entries
                            if wanted is None
                            or key == wanted]
                if isinstance(container,
                              (_ast.List, _ast.Tuple,
                               _ast.Set)):
                    return list(container.elts)
                return []
        if isinstance(node, _ast.Subscript):
            container = node.value
            if isinstance(container,
                          (_ast.List, _ast.Tuple)) \
                    and isinstance(
                        node.slice, _ast.Constant) \
                    and isinstance(
                        node.slice.value, int) \
                    and not isinstance(
                        node.slice.value, bool) \
                    and -len(container.elts) <= \
                    node.slice.value < \
                    len(container.elts):
                return [container.elts[
                    node.slice.value]]
            entries = self._carrier_entries(
                container)
            if entries is not None:
                wanted = _const_str(node.slice)
                return [value for key, value
                        in entries
                        if wanted is None
                        or key == wanted]
            # Round 25: list({'r': weakref.ref
            # (print)}.values())[0] extracts
            # the literal mapping's value
            # element, as next(iter(...values
            # ())) does; a weakref of len
            # yields len, and an assigned
            # container's values yield no
            # expression (declared residual).
            if isinstance(container, _ast.Call) \
                    and container.args and \
                    getattr(container.func, "id",
                            None) in (
                        "list", "tuple") and \
                    container.func.id not in \
                    self.shadowed:
                inner = container.args[0]
                if isinstance(inner, _ast.Call) \
                        and isinstance(
                            inner.func,
                            _ast.Attribute) and \
                        inner.func.attr == \
                        "values" and not inner.args:
                    entries = \
                        self._carrier_entries(
                            inner.func.value)
                    if entries is not None:
                        return [value for _key,
                                value in entries]
                    return []
                if isinstance(inner, (_ast.List,
                                      _ast.Tuple,
                                      _ast.Set)):
                    return list(inner.elts)
        return []

    def _weakref_deref_tainted(self, node):
        """Doc taint dereferencing a weakref
        extraction yields (round 23):
        print({'r': weakref.ref(text)}.get('r')
        ()), the itemgetter spelling, and an
        assigned ref holder; a weakref of a
        clean value stays clean."""
        for obj in self._weakref_object_exprs(node):
            referent = self._weakref_referent(obj)
            if referent is not None and \
                    self.expr(referent):
                return True
        return isinstance(node, _ast.Name) and \
            node.id in self.shared \
            .weakref_tainted_vars

    def _weakref_deref_sink(self, node):
        """Sink kind dereferencing a weakref yields
        (round 21): weakref.ref(print), an assigned
        ref holder, a chained __call__ spelling, or
        a partial whose invocation dereferences
        (partial(weakref.ref(print))(),
        partial(operator.call, weakref.ref(print))
        ()).  A weakref of len yields none; a
        weakref proxy dereference is the declared
        round-18 residual."""
        while isinstance(node, _ast.Attribute) and \
                node.attr == "__call__":
            node = node.value
        # Round 23: an extracted weakref element
        # ({'r': weakref.ref(print)}.get('r'),
        # operator.itemgetter(0)([weakref.ref
        # (print)])) dereferences as the direct
        # ref does; a weakref of len yields
        # none.
        for obj in self._weakref_object_exprs(node):
            referent = self._weakref_referent(obj)
            if referent is not None:
                kind = self._sink_kind(referent)
                if kind:
                    return kind
        if isinstance(node, _ast.Name):
            return self.shared.weakref_sink_vars.get(
                node.id)
        if self._is_partial_call(node):
            return self._partial_result_sink(node)
        # Round 24: partial(operator.methodcaller
        # ('__call__'))(weakref.ref(print)) --
        # the partial of the methodcaller,
        # applied to the weakref, dereferences
        # it as methodcaller('__call__')
        # (weakref.ref(print)) does, direct and
        # through an assigned partial holder
        # (p = partial(methodcaller('__call__'));
        # p(weakref.ref(print))); a weakref of
        # len yields none.
        if isinstance(node, _ast.Call) and \
                node.args:
            applied_spec = None
            if self._is_partial_call(node.func) \
                    and len(node.func.args) == 1:
                applied_spec = _methodcaller_spec(
                    node.func.args[0], self)
            elif isinstance(node.func, _ast.Name):
                record = self.shared \
                    .partial_methodcaller_vars.get(
                        node.func.id)
                if record is not None and \
                        record[2] is None:
                    applied_spec = (record[0],
                                    record[1])
            if applied_spec is not None and \
                    applied_spec[0] == "__call__":
                return self._weakref_deref_sink(
                    node.args[0])
            # Round 25: any number of partial
            # layers around the methodcaller
            # (partial(partial(methodcaller
            # ('__call__')))(weakref.ref
            # (print))) dereference the
            # weakref they are applied to, as
            # one layer does; a weakref of
            # len yields none.
            deferred = _methodcaller_deferred(
                node.func, self)
            if deferred is not None and \
                    deferred[0] == "__call__" and \
                    not deferred[2]:
                return self._weakref_deref_sink(
                    node.args[0])
        return None

    def _partial_result_sink(self, node):
        """Sink kind invoking a partial with no
        further argument yields (round 21):
        partial(weakref.ref(print))() is print and
        partial(operator.call, weakref.ref(print))
        () is print, as operator.call(partial(
        weakref.ref(print))) is; partial(len)()
        and partial(weakref.ref(len))() yield
        none.  The partial object itself, called
        with an argument, is judged by the plain
        partial branch in _sink_kind."""
        if not self._is_partial_call(node):
            return None
        callee = node.args[0]
        kind = self._weakref_deref_sink(callee)
        if kind:
            return kind
        # Round 23: partial(operator.methodcaller
        # ('__call__'), weakref.ref(print))()
        # dereferences the bound weakref as
        # methodcaller('__call__')(weakref.ref
        # (print)) does, direct and through an
        # assigned partial holder; a weakref of
        # len yields none.
        spec = _methodcaller_spec(callee, self)
        if spec is not None and \
                spec[0] == "__call__" and \
                len(node.args) > 1:
            return self._weakref_deref_sink(
                node.args[1])
        if self._is_operator_call_ref(callee) and \
                len(node.args) > 1:
            return self._weakref_deref_sink(
                node.args[1]) or self._sink_kind(
                    node.args[1])
        return None

    def _is_chainmap_call(self, node):
        return isinstance(node, _ast.Call) and (
            self._is_std_call(
                node, "collections", "ChainMap") or
            getattr(node.func, "attr", None) ==
            "ChainMap")

    def _chainmap_maps(self, node):
        """Map expressions of a literal ChainMap
        or one derived from it (round 21), in
        .maps order, or None: ChainMap(a, b) is
        [a, b], .new_child(m) prepends m (or an
        empty map), .parents drops the first map,
        so a derived .maps index reads the
        carrier's maps shifted.  A derived holder
        named in this file is judged by its sink
        container instead (see _element_sink)."""
        if self._is_chainmap_call(node):
            return list(node.args) or [
                _ast.Dict(keys=[], values=[])]
        if isinstance(node, _ast.Call) and \
                isinstance(node.func, _ast.Attribute) \
                and node.func.attr == "new_child":
            inner = self._chainmap_maps(
                node.func.value)
            if inner is None:
                return None
            head = node.args[0] if node.args else \
                _ast.Dict(keys=[], values=[])
            return [head] + inner
        if isinstance(node, _ast.Attribute) and \
                node.attr == "parents":
            inner = self._chainmap_maps(node.value)
            if inner is None:
                return None
            return inner[1:] or [
                _ast.Dict(keys=[], values=[])]
        return None

    def _func_value_tainted(self, name):
        """A same-file function whose referenced
        names, defaults or annotations carry doc
        content (round 18): its closure variables
        (inspect.getclosurevars(g).nonlocals) and
        its code constants (f.__code__.co_consts)
        are value sources.  Judged by referenced
        names, so a function merely measuring doc
        content can false-positive; none on the
        current tree."""
        if name is None:
            return False
        if name in self.shared.closure_tainted_funcs \
                or name in self.source_funcs:
            return True
        for free in self.shared.func_free_vars.get(
                name, ()):
            if free in self.tainted or \
                    free in self.shared.globals or \
                    free in self.shared.containers:
                return True
        values = list(self.shared.func_defaults.get(
            name, [])) + list(
            self.shared.func_kwdefaults.get(
                name, {}).values()) + list(
            self.shared.func_annotations.get(
                name, {}).values())
        return any(self.expr(value) for value in values)

    def _func_captured_sink(self, name, key=None):
        """Sink kind a function's closure carries
        (round 18): a referenced name that is a
        sink (out = print captured by g, or print
        itself), read through
        getclosurevars(g).nonlocals.  A captured
        len is no sink."""
        if name is None:
            return None
        if key is not None:
            return self._sink_kind(
                _ast.Name(id=key, ctx=_ast.Load()))
        for free in sorted(
                self.shared.func_free_vars.get(
                    name, ())):
            kind = self._sink_kind(
                _ast.Name(id=free, ctx=_ast.Load()))
            if kind:
                return kind
        if name in self.shared.closure_sink_funcs:
            return self.shared.closure_sink_funcs[name]
        return None

    def _getclosurevars_owner(self, node):
        """Function name a getclosurevars read
        denotes (round 18):
        inspect.getclosurevars(g) itself, its
        .nonlocals/.globals, or an assigned
        holder's .nonlocals/.globals; else None."""
        if isinstance(node, _ast.Attribute) and \
                node.attr in ("nonlocals", "globals"):
            node = node.value
        if isinstance(node, _ast.Name):
            return self.shared.getclosurevars_vars.get(
                node.id)
        if isinstance(node, _ast.Call) and node.args \
                and (self._is_std_call(
                    node, "inspect",
                    "getclosurevars") or
                    getattr(node.func, "attr", None)
                    == "getclosurevars") and \
                isinstance(node.args[0], _ast.Name):
            return node.args[0].id
        return None

    def _carrier_entries(self, node):
        """(key, value) entries of a mapping
        carrier (round 18): a dict literal, or a
        direct MappingProxyType/UserDict/
        OrderedDict/defaultdict/ChainMap/
        SimpleNamespace/dict() constructor carrying
        the sink or the value, as the assigned
        spelling already was.  None when node is
        no such carrier.  A defaultdict factory is
        not an entry: a missing key yields the
        factory's result, not the factory."""
        # Round 23/24: an Enum mapping by name
        # ({x.name: x for x in E}, the x.value
        # spelling, an `if True` filter,
        # dict((x.name, x) for x in E), and a
        # starred merge) carries each member's
        # value expression by name, so an
        # assigned holder read through .value
        # is judged as the direct subscript is;
        # a clean Enum's entries carry no sink.
        mapping = self._enum_mapping_entries(node)
        if mapping is not None:
            return list(mapping[0].items())
        if isinstance(node, _ast.Dict):
            # Round 25: a starred merge
            # ({**{'r': weakref.ref(print)}})
            # carries the merged mapping's
            # entries, as the literal does; a
            # merged carrier of len yields
            # len's entries, no sink.
            entries = []
            for key, value in zip(
                    node.keys, node.values):
                if key is None:
                    inner = self._carrier_entries(
                        value)
                    if inner is not None:
                        entries += inner
                    else:
                        entries.append((None, value))
                else:
                    entries.append((
                        key.value if isinstance(
                            key, _ast.Constant)
                        else None, value))
            return entries
        # Round 19: a dict carrier's .data
        # (UserDict({'f': print}).data) and any
        # mapping carrier's .copy()
        # (MappingProxyType({'f': print}).copy())
        # carry the same entries; a carrier of len
        # yields len's entries, no sink.
        if isinstance(node, _ast.Attribute) and \
                node.attr == "data":
            return self._carrier_entries(node.value)
        if isinstance(node, _ast.Call) and \
                isinstance(node.func, _ast.Attribute) \
                and node.func.attr == "copy" and \
                not node.args and not node.keywords:
            return self._carrier_entries(
                node.func.value)
        # Round 22: a ChainMap's .maps[i] is
        # that map's entries, and dict(x.items())
        # carries x's entries (dict(ChainMap
        # ({'f': print}).maps[0].items())['f']);
        # a map of len yields len's entries.
        if isinstance(node, _ast.Subscript) and \
                isinstance(node.value,
                           _ast.Attribute) and \
                node.value.attr == "maps":
            maps = self._chainmap_maps(
                node.value.value)
            if maps is not None:
                index = node.slice
                if isinstance(index, _ast.Constant) \
                        and isinstance(index.value,
                                       int) and \
                        not isinstance(index.value,
                                       bool) and \
                        -len(maps) <= index.value \
                        < len(maps):
                    return self._carrier_entries(
                        maps[index.value])
                entries = []
                for map_expr in maps:
                    inner = self._carrier_entries(
                        map_expr)
                    if inner is not None:
                        entries += inner
                return entries
            return None
        if isinstance(node, _ast.Call) and \
                getattr(node.func, "id", None) == \
                "dict" and node.args and \
                isinstance(node.args[0], _ast.Call) \
                and isinstance(node.args[0].func,
                               _ast.Attribute) and \
                node.args[0].func.attr == "items":
            return self._carrier_entries(
                node.args[0].func.value)
        # Round 21: a ChainMap derived by
        # new_child()/parents inherits the
        # carrier's maps (shifted), and
        # dict(E.__members__) carries the member
        # values by name; a derived carrier of len
        # / a clean Enum yields no sink.
        maps = self._chainmap_maps(node)
        if maps is not None and not \
                self._is_chainmap_call(node):
            entries = []
            for map_expr in maps:
                inner = self._carrier_entries(
                    map_expr)
                if inner is not None:
                    entries += inner
                elif isinstance(map_expr, _ast.Name):
                    entries.append((None, map_expr))
            return entries
        if isinstance(node, _ast.Call) and \
                getattr(node.func, "id", None) == \
                "dict" and node.args and \
                isinstance(node.args[0],
                           _ast.Attribute) and \
                node.args[0].attr in (
                    "__members__", "_member_map_") \
                and isinstance(
                    node.args[0].value, _ast.Name):
            members = self.shared.enum_members.get(
                node.args[0].value.id)
            if members is not None:
                return list(members.items())
        if not isinstance(node, _ast.Call):
            return None
        entries = []
        matched = False
        if self._is_std_call(
                node, "types", "MappingProxyType") or \
                getattr(node.func, "attr", None) == \
                "MappingProxyType":
            matched = True
            if node.args:
                inner = self._carrier_entries(
                    node.args[0])
                if inner is not None:
                    entries += inner
                elif isinstance(node.args[0],
                                _ast.Name):
                    entries.append(
                        (None, node.args[0]))
        elif self._is_std_call(
                node, "collections", "ChainMap") or \
                getattr(node.func, "attr", None) == \
                "ChainMap":
            matched = True
            for arg in node.args:
                inner = self._carrier_entries(arg)
                if inner is not None:
                    entries += inner
                elif isinstance(arg, _ast.Name):
                    entries.append((None, arg))
        elif any(self._is_std_call(
                node, "collections", name) or
                getattr(node.func, "attr", None) ==
                name for name in (
                    "UserDict", "OrderedDict",
                    "defaultdict")):
            matched = True
            is_default = self._is_std_call(
                node, "collections", "defaultdict") \
                or getattr(node.func, "attr", None) \
                == "defaultdict"
            args = node.args[1:] if is_default \
                else node.args
            for arg in args:
                inner = self._carrier_entries(arg)
                if inner is not None:
                    entries += inner
                elif isinstance(arg, (_ast.List,
                                      _ast.Tuple)):
                    for elt in arg.elts:
                        if isinstance(
                                elt, (_ast.List,
                                      _ast.Tuple)) \
                                and len(elt.elts) > 1:
                            entries.append((
                                elt.elts[0].value
                                if isinstance(
                                    elt.elts[0],
                                    _ast.Constant)
                                else None,
                                elt.elts[1]))
                elif isinstance(arg, _ast.Name):
                    entries.append((None, arg))
            entries += [(kw.arg, kw.value)
                        for kw in node.keywords
                        if kw.arg is not None]
        elif self._is_std_call(
                node, "types", "SimpleNamespace") or \
                getattr(node.func, "attr", None) == \
                "SimpleNamespace" or \
                getattr(node.func, "id", None) == \
                "dict" and "dict" not in self.shadowed:
            matched = True
            if node.args:
                inner = self._carrier_entries(
                    node.args[0])
                if inner is not None:
                    entries += inner
                elif isinstance(node.args[0],
                                _ast.Name):
                    entries.append(
                        (None, node.args[0]))
            entries += [(kw.arg, kw.value)
                        for kw in node.keywords
                        if kw.arg is not None]
        return entries if matched else None

    def _annotation_expr(self, node):
        """Annotation expression a read denotes
        (round 17): f.__annotations__['x']/.get('x'),
        C.__annotations__['x'], the module
        __annotations__['x'], and
        typing.get_type_hints(f)['x']/.get('x')."""
        base, key, default = None, None, None
        if isinstance(node, _ast.Subscript):
            base, key = node.value, _const_str(
                node.slice)
        elif isinstance(node, _ast.Call) and \
                isinstance(node.func, _ast.Attribute) \
                and node.func.attr == "get" and \
                node.args:
            base = node.func.value
            key = _const_str(node.args[0])
            default = node.args[1] \
                if len(node.args) > 1 else None
        else:
            return None
        if key is None:
            return None
        table = None
        if isinstance(base, _ast.Name) and \
                base.id == "__annotations__":
            table = self.shared.module_annotations
        elif isinstance(base, _ast.Attribute) and \
                base.attr == "__annotations__" and \
                isinstance(base.value, _ast.Name):
            table = self.shared.func_annotations.get(
                base.value.id, {})
        elif isinstance(base, _ast.Call) and \
                base.args and (
                    self._is_std_call(
                        base, "typing",
                        "get_type_hints") or
                    getattr(base.func, "attr", None) ==
                    "get_type_hints") and \
                isinstance(base.args[0], _ast.Name):
            table = self.shared.func_annotations.get(
                base.args[0].id, {})
        if table is None:
            return None
        if key in table:
            return table[key]
        return default

    def _entry_sink(self, value):
        """Sink kind of a carrier entry value; a
        tracked sink container named as the entry
        (MappingProxyType(d) after d = {'f': print})
        yields its sink too (round 18)."""
        if isinstance(value, _ast.Name):
            kind = self.shared.sink_containers.get(
                value.id)
            if kind:
                return kind
        return self._sink_kind(value)

    def _element_sink(self, container, key):
        """Sink kind of container[key] for a literal
        container, a ChainMap/SimpleNamespace/dict()
        carrier, or a tracked sink container
        (round 17: itemgetter, dict get)."""
        # Round 24: an Enum mapping by name
        # ({x.name: x.value for x in E} and the
        # dict((x.name, x.value) for x in E) /
        # `if True` / starred spellings) yields
        # the named member's value as the
        # element, selected by name; the member
        # spelling ({x.name: x ...}['F']) yields
        # the member itself, no sink, and a
        # clean Enum yields none either way.
        mapping = self._enum_mapping_entries(
            container)
        if mapping is not None:
            if not mapping[1]:
                return None
            wanted = _const_str(key) if key is not \
                None else None
            if wanted is not None:
                entry = mapping[0].get(wanted)
                return self._sink_kind(entry) \
                    if entry is not None else None
            for entry in mapping[0].values():
                kind = self._sink_kind(entry)
                if kind:
                    return kind
            return None
        if isinstance(container, (_ast.List,
                                  _ast.Tuple,
                                  _ast.Set)):
            if isinstance(key, _ast.Constant) and \
                    isinstance(key.value, int) and \
                    -len(container.elts) <= \
                    key.value < len(container.elts):
                return self._sink_kind(
                    container.elts[key.value])
            for elt in container.elts:
                kind = self._sink_kind(elt)
                if kind:
                    return kind
            return None
        if isinstance(container, _ast.Dict):
            wanted = _const_str(key) if key is not \
                None else None
            if wanted is None and isinstance(
                    key, _ast.Constant):
                wanted = key.value
            for dict_key, dict_value in zip(
                    container.keys, container.values):
                if wanted is not None and (
                        _const_str(dict_key) == wanted
                        or isinstance(
                            dict_key, _ast.Constant)
                        and dict_key.value == wanted):
                    return self._sink_kind(dict_value)
            for dict_value in container.values:
                kind = self._sink_kind(dict_value)
                if kind:
                    return kind
            return None
        if isinstance(container, _ast.Name):
            return self.shared.sink_containers.get(
                container.id)
        # Round 22: a concatenated carrier
        # ((UserList([print]).data + [])[0]),
        # a ChainMap's .parents read directly
        # (ChainMap({}, {'f': print}).parents
        # ['f'], the first map dropped, so a
        # sink only there yields none), and a
        # dict comprehension over an Enum
        # ({x.name: x.value for x in E}['F']);
        # len / a clean Enum yields none.
        if isinstance(container, _ast.BinOp) and \
                isinstance(container.op, _ast.Add):
            return self._element_sink(
                container.left, key) or \
                self._element_sink(
                    container.right, key)
        if isinstance(container, _ast.Attribute) \
                and container.attr == "parents":
            maps = self._chainmap_maps(container)
            if maps is not None:
                for map_expr in maps:
                    kind = self._element_sink(
                        map_expr, key)
                    if kind:
                        return kind
                return None
            return self._element_sink(
                container.value, key)
        # Round 21: a slice of a carrier carries
        # its elements' taint (UserList([print])
        # .data[:][0], .data[0:1][0],
        # .data[::-1][0]); a slice of len yields
        # none.  Any other subscript container
        # (list(...items())[0][1]) reads through
        # to the container it was drawn from,
        # the .maps spelling below excepted.
        if isinstance(container, _ast.Subscript) \
                and isinstance(container.slice,
                               _ast.Slice):
            return self._element_sink(
                container.value, key) or \
                self._carrier_sink(container.value)
        # Round 19: .data / .copy() of a carrier
        # (direct or an assigned holder) yields
        # the carrier's entry sink; len's carrier
        # yields none.  Round 20: .data on a
        # UserList is its list, judged by the
        # UserList branch below.
        if isinstance(container, _ast.Attribute) \
                and container.attr == "data":
            return self._element_sink(
                container.value, key)
        # Round 20: ChainMap(...).maps[0]['f']
        # and an assigned holder's .maps[0]['f']
        # read the named mapping of the ChainMap
        # carrier; a ChainMap of len yields none.
        # An index this file cannot resolve reads
        # every mapping the carrier names.
        if isinstance(container, _ast.Subscript) \
                and isinstance(container.value,
                               _ast.Attribute) \
                and container.value.attr == "maps":
            base = container.value.value
            if isinstance(base, _ast.Name):
                return self.shared.sink_containers \
                    .get(base.id)
            # Round 21: new_child()/parents inherit
            # the carrier's maps with the index
            # shifted (new_child().maps[1] and
            # parents.maps[0] read the carrier's
            # first/second map); a derived carrier
            # of len yields none, and an index this
            # file cannot resolve reads every map.
            maps = self._chainmap_maps(base)
            if maps is not None:
                index = container.slice
                if isinstance(index, _ast.Constant) \
                        and isinstance(index.value,
                                       int) and \
                        not isinstance(index.value,
                                       bool) and \
                        -len(maps) <= index.value \
                        < len(maps):
                    return self._element_sink(
                        maps[index.value], key)
                for map_expr in maps:
                    kind = self._element_sink(
                        map_expr, key)
                    if kind:
                        return kind
                return None
            # A derived assigned holder
            # (cm.new_child().maps[1]['f'],
            # cm.parents.maps[0]['f']) carries the
            # holder's sink container; the empty
            # head map new_child() prepends does not.
            holder = None
            head_empty = False
            if isinstance(base, _ast.Call) and \
                    isinstance(base.func,
                               _ast.Attribute) and \
                    base.func.attr == "new_child":
                holder = base.func.value
                head_empty = not base.args and \
                    isinstance(container.slice,
                               _ast.Constant) and \
                    container.slice.value == 0
            elif isinstance(base, _ast.Attribute) \
                    and base.attr == "parents":
                holder = base.value
            if isinstance(holder, _ast.Name):
                if head_empty:
                    return None
                return self.shared.sink_containers \
                    .get(holder.id)
            return self._element_sink(base, key)
        if isinstance(container, _ast.Subscript) \
                and not isinstance(container.slice,
                                   _ast.Slice):
            # list(...items())[0][1] and kin: the
            # element drawn from the inner
            # container, read at the outer key.
            return self._element_sink(
                container.value, key)
        if isinstance(container, _ast.Call) and \
                isinstance(container.func,
                           _ast.Attribute) and \
                container.func.attr == "copy" and \
                not container.args and \
                not container.keywords:
            return self._element_sink(
                container.func.value, key)
        if isinstance(container, _ast.Call):
            # Round 21: values()/items() on a
            # literal map carry its values
            # (list(ChainMap({'f': print}).maps[0]
            # .values())[0], list(...items())[0]
            # [1]); the items key at [0] is the
            # key itself, no sink, and a map of
            # len yields none.  list()/tuple() of
            # a carrier reads through to it.
            call_attr = getattr(container.func,
                                "attr", None)
            call_id = getattr(container.func, "id",
                              None)
            # Round 24: operator.getitem(
            # UserList([print]).data,
            # slice(None))[0] -- a slice read
            # through operator.getitem is the
            # sliced carrier, judged by its
            # elements as .data[:][0] is; a
            # carrier of len yields none.  A
            # non-slice getitem reads the named
            # element, then the outer key.
            # Round 25: the same slice read
            # spelled partial(operator.getitem,
            # UserList([print]).data)(slice
            # (None))[0] and operator
            # .itemgetter(slice(None))
            # (UserList([print]).data)[0].
            application = \
                self._getitem_application(container)
            if application is not None:
                inner, inner_key = application
                if self._is_slice_key(inner_key):
                    return self._element_sink(
                        inner, key) or \
                        self._carrier_sink(inner)
                return self._element_sink(
                    _ast.Subscript(
                        value=inner,
                        slice=inner_key,
                        ctx=_ast.Load()), key)
            # Round 23: UserList([print]).data
            # .__getitem__(slice(None))[0] -- a
            # slice read through __getitem__ is
            # the sliced carrier, judged by its
            # elements as .data[:][0] is; a
            # carrier of len yields none.
            if call_attr == "__getitem__" and \
                    container.args and (
                        isinstance(
                            container.args[0],
                            _ast.Slice) or
                        (isinstance(
                            container.args[0],
                            _ast.Call) and
                         getattr(
                             container.args[0].func,
                             "id", None) == "slice"
                         and "slice" not in
                         self.shadowed)):
                receiver = container.func.value
                return self._element_sink(
                    receiver, key) or \
                    self._carrier_sink(receiver)
            if call_attr in ("values", "items") and \
                    isinstance(container.func,
                               _ast.Attribute):
                if call_attr == "items" and \
                        isinstance(key, _ast.Constant) \
                        and key.value == 0:
                    return None
                receiver = container.func.value
                return self._carrier_sink(receiver) \
                    or self._element_sink(
                        receiver, None)
            if call_id in ("list", "tuple", "set",
                           "frozenset", "reversed",
                           "sorted") and \
                    container.args and \
                    call_id not in self.shadowed:
                inner = container.args[0]
                if isinstance(inner, _ast.Call) and \
                        getattr(inner.func, "attr",
                                None) == "items" and \
                        isinstance(key, _ast.Constant) \
                        and key.value == 0:
                    # list(...items())[0][0] is the
                    # key itself, no sink.
                    return None
                return self._element_sink(
                    inner, key) or \
                    self._carrier_sink(inner)
            # Round 20: UserList([print]).data[0]
            # (through the .data branch above) and
            # a direct UserList([print])[0] read
            # the carried list's element; a
            # UserList of len yields none.
            if self._is_std_call(
                    container, "collections",
                    "UserList") or \
                    getattr(container.func, "attr",
                            None) == "UserList":
                if container.args:
                    return self._element_sink(
                        container.args[0], key)
                return None
            # Round 20: heapq.nlargest(1,
            # [print])[0] / nsmallest likewise --
            # an element of the result is an
            # element of the iterable, so it
            # carries the iterable's element
            # sink; nlargest of len yields none.
            heap_attr = getattr(container.func,
                                "attr", None)
            heap_id = getattr(container.func, "id",
                              None)
            if len(container.args) > 1 and (
                    (heap_attr in ("nlargest",
                                   "nsmallest")
                     and isinstance(
                         container.func,
                         _ast.Attribute)
                     and self.std_module_of(
                         container.func.value)
                     == "heapq")
                    or self.std_names.get(heap_id)
                    in (("heapq", "nlargest"),
                        ("heapq", "nsmallest"))):
                return self._carrier_sink(
                    container.args[1]) or \
                    self._element_sink(
                        container.args[1], None)
            # Round 18: a direct mapping carrier
            # (MappingProxyType/UserDict/OrderedDict/
            # defaultdict, as ChainMap/SimpleNamespace/
            # dict() before) yields its entry sink,
            # as the assigned spelling already did; a
            # carrier of len yields none.
            entries = self._carrier_entries(container)
            if entries is not None:
                wanted = key.value if isinstance(
                    key, _ast.Constant) else None
                for entry_key, entry_value in entries:
                    if wanted is not None and \
                            entry_key == wanted:
                        return self._entry_sink(
                            entry_value)
                for entry_key, entry_value in entries:
                    kind = self._entry_sink(entry_value)
                    if kind:
                        return kind
                return None
        return None

    def _carrier_sink(self, node):
        """Sink kind of the element a carrier yields
        (round 17): reversed/iter/list/tuple/set/
        sorted of a carrier, itertools.repeat(print),
        ChainMap/SimpleNamespace/dict values, and a
        tracked sink container.  A carrier of len
        yields no sink."""
        if isinstance(node, (_ast.List, _ast.Tuple,
                             _ast.Set)):
            # Round 20: [*E] carries a sink-valued
            # member as list(E) does; [*clean]
            # carries none.
            enum_order = self._enum_member_order(node)
            if enum_order is not None:
                for member in enum_order[0]:
                    kind = self._sink_kind(member)
                    if kind:
                        return kind
                return None
            for elt in node.elts:
                kind = self._sink_kind(elt)
                if kind:
                    return kind
            return None
        # Round 24: an Enum mapping by name
        # carries its member values only in
        # the x.value spelling; the member
        # spelling carries members, no sink,
        # and a clean Enum carries none.
        mapping = self._enum_mapping_entries(node)
        if mapping is not None:
            if not mapping[1]:
                return None
            for entry in mapping[0].values():
                kind = self._sink_kind(entry)
                if kind:
                    return kind
            return None
        if isinstance(node, _ast.Dict):
            for dict_value in node.values:
                kind = self._sink_kind(dict_value)
                if kind:
                    return kind
            return None
        owner = self._getclosurevars_owner(node)
        if owner is not None:
            return self._func_captured_sink(owner)
        if isinstance(node, _ast.Name):
            return self.shared.sink_containers.get(
                node.id)
        if isinstance(node, _ast.Attribute) and \
                node.attr in ("__members__",
                              "_member_map_") and \
                isinstance(node.value, _ast.Name):
            # list(E.__members__.values())[0] and kin
            # (round 18; _member_map_ round 19).
            for member in self.shared.enum_members.get(
                    node.value.id, {}).values():
                kind = self._sink_kind(member)
                if kind:
                    return kind
            return None
        # Round 19: iterating an Enum (for member
        # in E, list(E), next(iter(E)) carriers)
        # yields a sink-valued member; a clean
        # Enum yields none.
        enum_order = self._enum_member_order(node)
        if enum_order is not None:
            for member in enum_order[0]:
                kind = self._sink_kind(member)
                if kind:
                    return kind
            return None
        # Round 21: a subscript carrier yields its
        # element sink (a slice of .data, a
        # .maps[0] literal map read through
        # values()/items()); a slice/map of len
        # yields none.
        if isinstance(node, _ast.Subscript):
            return self._element_sink(node, None)
        # Round 19: .data / .copy() of a carrier
        # yields its element sink; round 20 a
        # ChainMap's .maps likewise; round 21 a
        # derived ChainMap's .parents likewise.
        if isinstance(node, _ast.Attribute) and \
                node.attr in ("data", "maps",
                              "parents"):
            return self._carrier_sink(node.value)
        if isinstance(node, _ast.Call) and \
                isinstance(node.func, _ast.Attribute) \
                and node.func.attr == "copy" and \
                not node.args and not node.keywords:
            return self._carrier_sink(node.func.value)
        if isinstance(node, _ast.Call):
            # Round 24: an operator.getitem slice
            # read carries the container's
            # element sink (an assigned slice
            # holder read this way); of len,
            # none.  A non-slice getitem carries
            # the named element's sink.
            # Round 25: partial(operator
            # .getitem, container)(slice(None))
            # and operator.itemgetter(slice
            # (None))(container) likewise.
            application = \
                self._getitem_application(node)
            if application is not None:
                inner, inner_key = application
                if self._is_slice_key(inner_key):
                    return self._carrier_sink(inner)
                return self._element_sink(
                    inner, inner_key)
            # Round 23: a __getitem__(slice(...))
            # read carries the receiver's element
            # sink (an assigned slice holder read
            # this way); of len, none.
            if isinstance(node.func,
                          _ast.Attribute) and \
                    node.func.attr == \
                    "__getitem__" and node.args and (
                        isinstance(node.args[0],
                                   _ast.Slice) or
                        (isinstance(node.args[0],
                                    _ast.Call) and
                         getattr(node.args[0].func,
                                 "id", None) ==
                         "slice" and "slice" not in
                         self.shadowed)):
                return self._carrier_sink(
                    node.func.value)
            entries = self._carrier_entries(node)
            if entries is not None:
                for _key, entry_value in entries:
                    kind = self._entry_sink(entry_value)
                    if kind:
                        return kind
                return None
            fid = getattr(node.func, "id", None)
            attr = getattr(node.func, "attr", None)
            if fid in ("reversed", "iter", "list",
                       "tuple", "set", "frozenset",
                       "sorted") and node.args and \
                    fid not in self.shadowed:
                return self._carrier_sink(
                    node.args[0])
            if (self._is_std_call(
                    node, "itertools", "repeat") or
                    attr == "repeat" and
                    self.std_module_of(
                        node.func.value) ==
                    "itertools") and node.args:
                return self._sink_kind(node.args[0])
            if self._is_std_call(
                    node, "collections",
                    "ChainMap") or attr == "ChainMap":
                for arg in node.args:
                    kind = self._carrier_sink(arg)
                    if kind:
                        return kind
                return None
            if self._is_std_call(
                    node, "types",
                    "SimpleNamespace") or \
                    attr == "SimpleNamespace":
                for kw in node.keywords:
                    kind = self._sink_kind(kw.value)
                    if kind:
                        return kind
                return None
            if attr in ("values", "items") and \
                    isinstance(node.func,
                               _ast.Attribute):
                # Round 21: items() carries the
                # map's values in its tuples, as
                # values() does directly.
                return self._carrier_sink(
                    node.func.value)
            # Round 21: map(operator.call,
            # [weakref.ref(print)]) dereferences
            # each element, yielding the referent;
            # a map over weakref.ref(len) yields
            # none, and map(operator.call, [print])
            # calls print() itself, no sink element.
            if fid == "map" and \
                    "map" not in self.shadowed and \
                    len(node.args) > 1 and \
                    self._is_operator_call_ref(
                        node.args[0]):
                iterable = node.args[1]
                if isinstance(iterable, (_ast.List,
                                         _ast.Tuple,
                                         _ast.Set)):
                    for elt in iterable.elts:
                        kind = \
                            self._weakref_deref_sink(
                                elt)
                        if kind:
                            return kind
                    return None
                if isinstance(iterable, _ast.Name):
                    return self.shared \
                        .sink_containers.get(
                            iterable.id)
                return self._weakref_deref_sink(
                    iterable)
            # Round 22: map(lambda r: r(),
            # [weakref.ref(print)]) and
            # itertools.starmap(operator.call,
            # [(weakref.ref(print),)])
            # dereference each weakref element as
            # map(operator.call, ...) does; a
            # weakref of len yields none.
            if fid == "map" and \
                    "map" not in self.shadowed and \
                    len(node.args) > 1 and \
                    self._lambda_derefs_first(
                        node.args[0]):
                iterable = node.args[1]
                if isinstance(iterable, (_ast.List,
                                         _ast.Tuple,
                                         _ast.Set)):
                    for elt in iterable.elts:
                        kind = \
                            self._weakref_deref_sink(
                                elt)
                        if kind:
                            return kind
                    return None
                return self._weakref_deref_sink(
                    iterable)
            if len(node.args) > 1 and (
                    (attr == "starmap" and isinstance(
                        node.func, _ast.Attribute)
                     and self.std_module_of(
                         node.func.value)
                     == "itertools")
                    or self.std_names.get(fid) ==
                    ("itertools", "starmap")) and (
                    self._is_operator_call_ref(
                        node.args[0]) or
                    # Round 23: starmap(lambda r:
                    # r(), [(weakref.ref(print),)])
                    # dereferences each weakref
                    # element as starmap(operator
                    # .call, ...) does; a weakref
                    # of len yields none.
                    # Round 24: starmap(lambda *a:
                    # a[0](), [(weakref.ref(print),
                    # )]) dereferences each weakref
                    # element the same way, as does
                    # map(lambda *a: a[0](), ...);
                    # a weakref of len yields none.
                    self._lambda_derefs_first(
                        node.args[0])):
                iterable = node.args[1]
                if isinstance(iterable, (_ast.List,
                                         _ast.Tuple,
                                         _ast.Set)):
                    for elt in iterable.elts:
                        first = elt.elts[0] \
                            if isinstance(
                                elt, (_ast.List,
                                      _ast.Tuple)) \
                            and elt.elts else elt
                        kind = \
                            self._weakref_deref_sink(
                                first)
                        if kind:
                            return kind
                    return None
                return self._weakref_deref_sink(
                    iterable)
            # Round 20: iterating heapq.nlargest/
            # nsmallest(1, [print]) yields the
            # iterable's element sink; of len,
            # none.  A UserList carrier likewise.
            if len(node.args) > 1 and (
                    (attr in ("nlargest", "nsmallest")
                     and isinstance(
                         node.func, _ast.Attribute)
                     and self.std_module_of(
                         node.func.value) == "heapq")
                    or self.std_names.get(fid) in (
                        ("heapq", "nlargest"),
                        ("heapq", "nsmallest"))):
                return self._carrier_sink(
                    node.args[1]) or \
                    self._element_sink(
                        node.args[1], None)
            if (self._is_std_call(
                    node, "collections", "UserList")
                    or attr == "UserList") and \
                    node.args:
                return self._carrier_sink(
                    node.args[0])
            if node.args and isinstance(
                    node.args[0], (_ast.List,
                                   _ast.Tuple,
                                   _ast.Set, _ast.Dict)):
                # deque([print]) and kin.
                return self._carrier_sink(
                    node.args[0])
        return None

    def _is_popen_expr(self, node):
        """Expression denoting a subprocess.Popen
        object (round 14: p.communicate(text),
        p.stdin.write(text))."""
        if isinstance(node, _ast.Name):
            return self.shared.call_instances.get(
                node.id) == "Popen"
        if isinstance(node, _ast.Call):
            attr = getattr(node.func, "attr", None)
            fid = getattr(node.func, "id", None)
            return attr == "Popen" or \
                self.std_names.get(fid) == (
                    "subprocess", "Popen")
        return False

    def path_expr(self, node):
        """Expression naming a private owned-doc path."""
        if isinstance(node, _ast.Name):
            return node.id in self.path_tainted
        value = _fold_str(node)
        if value is not None:
            # Also "cat ext/uao-doc/..." shell strings.
            # ext//uao-doc and ext/./uao-doc name the
            # same tree (round 7): collapse duplicate
            # slashes and /./ segments before matching.
            normalized = value.replace("\\", "/")
            while "//" in normalized:
                normalized = normalized.replace("//", "/")
            while "/./" in normalized:
                normalized = normalized.replace("/./", "/")
            # ext as a whole path component in any
            # spelling (round 8): ext, ext/..., ./ext/...,
            # $PWD/ext, a glob pattern ext/**/*.md.
            return normalized == "ext" or \
                normalized.startswith("ext/") or \
                "/ext/" in normalized or \
                normalized.endswith("/ext") or \
                "ext/uao-" in normalized
        if isinstance(node, _ast.BinOp):
            # 'ext' + '/...' / base / 'uao-doc' / ROOT / 'ext'
            return self.path_expr(node.left) or \
                self.path_expr(node.right)
        if isinstance(node, _ast.Call):
            if self.canonical(node) == "docpath":
                if node.args:
                    arg = _const_str(node.args[0])
                    return True if arg is None \
                        else arg in self.owned
                return True
            # Path('ext'), os.path.join(ROOT, 'ext', ...),
            # '/'.join(['ext', ...]), base.joinpath('uao-doc')
            func = node.func
            if isinstance(func, _ast.Attribute) and \
                    self.path_expr(func.value):
                return True
            return any(self.path_expr(arg)
                       for arg in node.args) or \
                any(self.path_expr(elt)
                    for arg in node.args
                    if isinstance(arg, (_ast.List,
                                        _ast.Tuple))
                    for elt in arg.elts)
        if isinstance(node, _ast.JoinedStr) and node.values:
            head = _const_str(node.values[0])
            return bool(head) and head.startswith("ext/")
        if isinstance(node, _ast.Subscript):
            return self.path_expr(node.value)
        if isinstance(node, (_ast.List, _ast.Tuple,
                             _ast.Set)):
            return any(self.path_expr(elt)
                       for elt in node.elts)
        if isinstance(node, _ast.Dict):
            return any(self.path_expr(part)
                       for part in list(node.keys) +
                       list(node.values) if part is not None)
        if isinstance(node, _ast.Starred):
            return self.path_expr(node.value)
        return False

    def is_private_source(self, node):
        if not isinstance(node, _ast.Call):
            return False
        canonical = self.canonical(node)
        if canonical in ("read", "doc_text"):
            if node.args:
                value = _const_str(node.args[0])
                return True if value is None \
                    else value in self.owned
            return True
        func = node.func
        attr = getattr(func, "attr", None)
        # os.read(os.open('ext/...', 0), n): the fd
        # argument names the private file (round 7).
        if attr in ("read", "pread") and \
                self.std_module_of(func.value) == "os":
            return any(self.path_expr(arg)
                       for arg in node.args)
        if attr in ("read_text", "read_bytes", "read",
                    "open"):
            return self.path_expr(func.value)
        if canonical == "open" and node.args:
            return self.path_expr(node.args[0])
        # Directory listing of ext/ is a source: the
        # names it yields open private files (round 8:
        # glob.glob/iglob('ext/**/*.md'), os.scandir/
        # listdir/walk('ext/...'), Path('ext').glob/
        # rglob(...)).  A public listing stays clean.
        fid = getattr(func, "id", None)
        if attr in ("glob", "iglob") and \
                self.std_module_of(func.value) == "glob":
            return any(self.path_expr(arg)
                       for arg in node.args)
        if self.std_names.get(fid) in (
                ("glob", "glob"), ("glob", "iglob")):
            return any(self.path_expr(arg)
                       for arg in node.args)
        if attr in ("scandir", "listdir", "walk") and \
                self.std_module_of(func.value) == "os":
            return any(self.path_expr(arg)
                       for arg in node.args)
        if attr in ("glob", "rglob") and \
                isinstance(func, _ast.Attribute):
            return self.path_expr(func.value)
        # mmap over an ext/ file: the mapping is the
        # content (round 8: mmap.mmap(fd, 0)[:] where fd
        # came from os.open('ext/...'), or fileno() of an
        # ext/ open).  mmap of a public file stays clean.
        if (attr == "mmap" and
                self.std_module_of(func.value) == "mmap") or \
                self.std_names.get(fid) == ("mmap", "mmap"):
            for arg in node.args:
                if self.path_expr(arg) or self.expr(arg):
                    return True
                if isinstance(arg, _ast.Call) and \
                        getattr(arg.func, "attr", None) == \
                        "fileno" and (
                            self.path_expr(arg.func.value)
                            or self.expr(arg.func.value)):
                    return True
            return False
        # subprocess cat/head/... of an ext/ path: the
        # captured stdout is doc content (round 5).
        if attr in ("run", "check_output", "check_call",
                    "call", "Popen", "getoutput",
                    "getstatusoutput") and (
                self.std_module_of(func.value) ==
                "subprocess" if isinstance(
                    func, _ast.Attribute) else
                self.std_names.get(
                    getattr(func, "id", None)) ==
                ("subprocess", attr)):
            return any(self.path_expr(arg)
                       for arg in node.args) or \
                any(self.path_expr(kw.value)
                    for kw in node.keywords)
        return False

    def _is_logger_expr(self, node):
        if isinstance(node, _ast.Name):
            return node.id in self.shared.logger_vars or \
                "log" in node.id.lower()
        if isinstance(node, _ast.Attribute):
            return "log" in node.attr.lower() or \
                self._is_logger_expr(node.value)
        if isinstance(node, _ast.Call):
            return self._is_getlogger_call(node) or \
                self._is_logger_adapter_call(node)
        return False

    def _is_logger_adapter_call(self, node):
        if not isinstance(node, _ast.Call):
            return False
        func = node.func
        if isinstance(func, _ast.Name):
            return self.std_names.get(func.id) == \
                ("logging", "LoggerAdapter") or \
                func.id == "LoggerAdapter"
        if isinstance(func, _ast.Attribute) and \
                func.attr == "LoggerAdapter":
            return self.std_module_of(func.value) == \
                "logging" or \
                _ast.unparse(func.value).rsplit(
                    ".", 1)[-1] == "logging"
        return False

    def _is_getlogger_call(self, node):
        if not isinstance(node, _ast.Call):
            return False
        func = node.func
        if isinstance(func, _ast.Name):
            return self.std_names.get(func.id) == \
                ("logging", "getLogger") or \
                func.id == "getLogger"
        if isinstance(func, _ast.Attribute) and \
                func.attr == "getLogger":
            return self.std_module_of(func.value) == \
                "logging" or \
                _ast.unparse(func.value).rsplit(
                    ".", 1)[-1] == "logging"
        return False

    def expr(self, node):
        if node is None or isinstance(node, _ast.Constant):
            return False
        if isinstance(node, _ast.Name):
            if node.id in self.clean_names:
                return False
            if node.id in self.tainted or \
                    node.id in self.shared.globals:
                return True
            # An instance whose __str__/__repr__/__iter__
            # returns doc content, or an attribute that
            # is doc-tainted, carries the content itself
            # when printed/formatted/iterated (round 6).
            cls = self.shared.instance_classes.get(node.id)
            if cls is not None:
                # A NamedTuple/namedtuple/dataclass
                # field default of doc content is in
                # the instance repr (round 16).
                if cls in self.shared \
                        .repr_default_classes and any(
                        default is not None and
                        self.expr(default)
                        for _name, default, _factory in
                        self.shared.field_defaults.get(
                            cls, [])):
                    return True
                if cls in self.shared.str_source_classes or \
                        cls in \
                        self.shared.iter_source_classes:
                    return True
                for table in (self.shared.str_attr_classes,
                              self.shared.iter_attr_classes):
                    if table.get(cls, set()) & \
                            self.shared.attrs:
                        return True
            return False
        if isinstance(node, _ast.Attribute):
            if node.attr in ("returncode",):
                return False  # scalar, never doc content
            if node.attr == "__dict__":
                if self.std_module_of(node.value):
                    return False
                return bool(self.shared.attrs) or \
                    self.expr(node.value)
            if node.attr in ("__defaults__",
                             "__kwdefaults__") and \
                    isinstance(node.value, _ast.Name):
                # print(f.__defaults__) prints the
                # default values (round 15).
                defaults = list(
                    self.shared.func_defaults.get(
                        node.value.id, [])) + list(
                    self.shared.func_kwdefaults.get(
                        node.value.id, {}).values())
                return any(self.expr(default)
                           for default in defaults)
            if node.attr == "cell_contents":
                # outer().__closure__[0].cell_contents
                # is the captured doc value (round
                # 15); a clean capture stays clean.
                receiver = node.value
                while isinstance(receiver,
                                 _ast.Subscript):
                    receiver = receiver.value
                if isinstance(receiver, _ast.Attribute) \
                        and receiver.attr == \
                        "__closure__":
                    owner = receiver.value
                    name = None
                    if isinstance(owner, _ast.Call):
                        name = getattr(
                            owner.func, "id", None)
                    elif isinstance(owner, _ast.Name):
                        name = self.shared \
                            .call_instances.get(owner.id)
                    if name in self.shared \
                            .closure_tainted_funcs:
                        return True
                    return self.expr(owner)
            if node.attr in ("default",
                             "default_factory"):
                # signature/fields default read
                # (round 16); a clean default is
                # clean, an unresolved .default
                # falls through to the generic rule.
                default = self._default_expr(node)
                if default is not None:
                    return self.expr(default)
            if node.attr in ("value", "_value_"):
                # E.X.value where the member value is
                # doc content (round 17); a clean
                # member value stays clean.
                member = self._enum_member_expr(
                    node.value)
                if member is not None:
                    return self.expr(member)
            member = self._enum_member_expr(node)
            if member is not None:
                # print(E.X): the member repr
                # carries its value (round 17).
                return self.expr(member)
            if node.attr == "__annotations__":
                # print(f.__annotations__) prints
                # every annotation (round 17).
                table = {}
                if isinstance(node.value, _ast.Name):
                    table = self.shared \
                        .func_annotations.get(
                            node.value.id, {})
                return any(self.expr(annotation)
                           for annotation in
                           table.values())
            if node.attr in ("__members__",
                             "_member_map_") and \
                    isinstance(node.value, _ast.Name):
                # print(E.__members__) prints every
                # member value (round 18;
                # _member_map_ round 19); a clean
                # Enum stays clean.
                return any(
                    self.expr(member) for member in
                    self.shared.enum_members.get(
                        node.value.id, {}).values())
            if node.attr == "co_consts" and \
                    isinstance(node.value,
                               _ast.Attribute) and \
                    node.value.attr == "__code__":
                # print(f.__code__.co_consts) (round
                # 18): a value source when f
                # references doc content.
                owner = node.value.value
                name = owner.id if isinstance(
                    owner, _ast.Name) else \
                    self.shared.call_instances.get(
                        getattr(owner, "id", None))
                if name is None and isinstance(
                        owner, _ast.Call):
                    name = getattr(owner.func, "id",
                                   None)
                return self._func_value_tainted(name)
            if node.attr in ("nonlocals", "globals"):
                # print(getclosurevars(g).nonlocals)
                # (round 18).
                owner = self._getclosurevars_owner(node)
                if owner is not None:
                    return self._func_value_tainted(
                        owner)
            if node.attr in ("defaults",
                             "kwonlydefaults",
                             "annotations") and \
                    isinstance(node.value, _ast.Call) \
                    and node.value.args and (
                        self._is_std_call(
                            node.value, "inspect",
                            "getfullargspec") or
                        getattr(node.value.func,
                                "attr", None) ==
                        "getfullargspec") and \
                    isinstance(node.value.args[0],
                               _ast.Name):
                # print(getfullargspec(f).defaults)
                # prints the defaults (round 17).
                owner = node.value.args[0].id
                if node.attr == "defaults":
                    values = self.shared \
                        .func_defaults.get(owner, [])
                elif node.attr == "kwonlydefaults":
                    values = list(self.shared
                                  .func_kwdefaults
                                  .get(owner, {})
                                  .values())
                else:
                    values = list(self.shared
                                  .func_annotations
                                  .get(owner, {})
                                  .values())
                return any(self.expr(value)
                           for value in values)
            # Property/descriptor alias: c.x reads the
            # underlying self._x (round 6).
            if self.shared.attr_aliases.get(
                    node.attr, set()) & self.shared.attrs:
                return True
            return node.attr in self.shared.attrs or \
                self.expr(node.value)
        if isinstance(node, _ast.Subscript):
            base = node.value
            # vars(sys)['path'] / vars(builtins)
            # ['print'] is the module entry itself,
            # not doc content (round 14); the sink
            # forms are judged in _sink_kind /
            # _is_std_stream.  vars(self)['x'] keeps
            # the attribute taint below.
            if self._vars_module(base) is not None:
                return False
            kind, key, _default = self._dict_entry(node)
            if kind == "__scope__":
                # locals()['n'] / vars()['n'] with a
                # clean literal key is that variable,
                # not the whole scope (round 15
                # false positive); locals()['text']
                # is the doc value.
                return key in self.tainted or \
                    key in self.shared.globals or \
                    key in self.shared.containers
            if kind is not None:
                return False
            default = self._default_expr(node)
            if default is not None:
                return self.expr(default)
            annotation = self._annotation_expr(node)
            if annotation is not None:
                return self.expr(annotation)
            member = self._enum_member_expr(node)
            if member is not None:
                return self.expr(member)
            if isinstance(base, _ast.Attribute) and \
                    base.attr == "__dict__":
                return _const_str(node.slice) in \
                    self.shared.attrs or \
                    self.expr(base.value)
            if isinstance(base, _ast.Name) and \
                    base.id in self.shared.containers:
                return True
            # __getitem__ returning doc content or a
            # doc-tainted attribute (round 6).
            if isinstance(base, _ast.Name):
                cls = self.shared.instance_classes.get(
                    base.id)
                if cls is not None and (
                        cls in self.shared
                        .getitem_source_classes or
                        self.shared.getitem_attr_classes
                        .get(cls, set()) &
                        self.shared.attrs):
                    return True
            return self.expr(base)
        if isinstance(node, (_ast.List, _ast.Tuple,
                             _ast.Set)):
            # Round 20: [*E] holds doc-valued
            # members as list(E) does; a clean
            # Enum literal stays clean.
            enum_order = self._enum_member_order(node)
            if enum_order is not None:
                return any(self.expr(member)
                           for member in enum_order[0])
            return any(self.expr(elt)
                       for elt in node.elts)
        if isinstance(node, _ast.BoolOp):
            # text or 'x' / True and text return an operand.
            return any(self.expr(value)
                       for value in node.values)
        if isinstance(node, _ast.Yield):
            return self.yield_tainted
        if isinstance(node, _ast.Await):
            # await fut (round 11): an asyncio future
            # fed by set_result(text)/set_exception(
            # ValueError(text)) carries it when
            # awaited, as result() did; a clean future
            # awaited stays clean.
            value = node.value
            if isinstance(value, _ast.Name) and \
                    value.id in self.shared.future_tainted:
                return True
            if isinstance(value, _ast.Call) and \
                    getattr(value.func, "attr", None) in (
                        "gather", "wait", "shield",
                        "ensure_future", "create_task") and \
                    any(isinstance(arg, _ast.Name) and
                        arg.id in
                        self.shared.future_tainted
                        for arg in value.args):
                return True
            return self.expr(value)
        if isinstance(node, _ast.Call):
            func = node.func
            fid = getattr(func, "id", None)
            attr = getattr(func, "attr", None)
            canonical = self.canonical(node)
            kind, key, default = self._dict_entry(node)
            if kind == "__scope__":
                if key in self.tainted or \
                        key in self.shared.globals or \
                        key in self.shared.containers:
                    return True
                return default is not None and \
                    self.expr(default)
            if kind is not None:
                return False
            default_expr = self._default_expr(node)
            if default_expr is not None:
                return self.expr(default_expr)
            annotation = self._annotation_expr(node)
            if annotation is not None:
                return self.expr(annotation)
            member = self._enum_member_expr(node)
            if member is not None:
                # E.__members__.get('F') (round 18);
                # next(iter(E)) (round 19).
                return self.expr(member)
            enum_order = self._enum_member_order(node)
            if enum_order is not None:
                # list(E) / iter(E) assigned: the
                # carrier holds doc-valued members
                # (round 19); a clean Enum carrier
                # stays clean.
                return any(self.expr(member_value)
                           for member_value in
                           enum_order[0])
            application = \
                self._getitem_application(node)
            if application is not None:
                # Round 25: print(partial(operator
                # .getitem, UserList([text]).data)
                # (slice(None))[0]) reads the
                # sliced carrier's element, as
                # operator.getitem(...) and
                # operator.itemgetter(slice(None))
                # (...) do; a carrier of a clean
                # value stays clean.
                return self.expr(application[0])
            if isinstance(func, _ast.Call):
                referent = self._weakref_referent(func)
                if referent is not None:
                    # print(weakref.ref(text)())
                    # (round 18).
                    return self.expr(referent)
                # Round 23: print({'r': weakref
                # .ref(text)}.get('r')()) and the
                # itemgetter spelling dereference
                # the extracted weakref element; a
                # weakref of a clean value stays
                # clean.
                if self._weakref_deref_tainted(func):
                    return True
            # Round 25: print(list({'r': weakref
            # .ref(text)}.values())[0]()) and
            # the .pop / starred-merge .get
            # spellings dereference the
            # extracted weakref element whose
            # extraction is a subscript, not a
            # call; a weakref of a clean value
            # stays clean.
            if self._weakref_deref_tainted(func):
                return True
            if isinstance(func, _ast.Name) and \
                    func.id in self.shared \
                    .weakref_tainted_vars:
                # r = weakref.ref(text); print(r()).
                return True
            if self._is_partial_call(func):
                # Round 21: print(partial(weakref
                # .ref(text))()) and print(partial
                # (operator.call, weakref.ref(text))
                # ()) dereference as the chained
                # __call__ spelling does; a partial
                # of a clean referent stays clean.
                callee = func.args[0]
                referent = self._weakref_referent(
                    callee)
                if referent is not None:
                    return self.expr(referent)
                if isinstance(callee, _ast.Name) and \
                        callee.id in self.shared \
                        .weakref_tainted_vars:
                    return True
                if self._is_operator_call_ref(
                        callee) and len(func.args) > 1:
                    bound = func.args[1]
                    referent = \
                        self._weakref_referent(bound)
                    if referent is not None:
                        return self.expr(referent)
                    if isinstance(bound, _ast.Name) \
                            and bound.id in \
                            self.shared \
                            .weakref_tainted_vars:
                        return True
                # Round 23: print(partial(operator
                # .methodcaller('__call__'),
                # weakref.ref(text))())
                # dereferences the bound weakref;
                # a clean referent stays clean.
                spec = _methodcaller_spec(
                    callee, self)
                if spec is not None and \
                        spec[0] == "__call__" and \
                        len(func.args) > 1 and \
                        self._weakref_deref_tainted(
                            func.args[1]):
                    return True
            if attr == "__call__" and isinstance(
                    func, _ast.Attribute):
                # Round 20: chained __call__
                # attributes dereference a weakref
                # as one does.
                receiver = func.value
                while isinstance(receiver,
                                 _ast.Attribute) and \
                        receiver.attr == "__call__":
                    receiver = receiver.value
                referent = self._weakref_referent(
                    receiver)
                if referent is not None:
                    return self.expr(referent)
                if isinstance(receiver, _ast.Name) \
                        and receiver.id in \
                        self.shared \
                        .weakref_tainted_vars:
                    return True
            owner = self._getclosurevars_owner(node)
            if owner is not None:
                # print(inspect.getclosurevars(g))
                # (round 18).
                return self._func_value_tainted(owner)
            if attr == "default_factory":
                # fields(C)[0].default_factory()
                # runs the factory (round 16).
                factory = self._default_expr(func)
                if isinstance(factory, _ast.Lambda):
                    return self.expr(factory.body)
                if factory is not None:
                    return self.expr(factory)
            if attr in ("pop", "popleft", "get",
                        "get_nowait") and \
                    isinstance(func, _ast.Attribute) and \
                    isinstance(func.value, _ast.Name) and \
                    func.value.id in \
                    self.shared.clean_containers:
                # deque([len]).pop() is len itself
                # (round 15 clean counterpart).
                return False
            if isinstance(func, _ast.Call) and \
                    getattr(func.func, "attr", None) in (
                        "pop", "popleft", "get",
                        "get_nowait") and \
                    isinstance(func.func.value,
                               _ast.Name) and \
                    func.func.value.id in \
                    self.shared.clean_containers:
                # deque([len]).pop()(text) is a
                # scalar, as len(text) is.
                return False
            if attr in ("result", "get", "get_nowait",
                        "exception") and \
                    isinstance(func, _ast.Attribute):
                # fut.result() / q.get(): the value a
                # doc-derived future/queue carries
                # (round 9, partial: a future or queue
                # arriving from another module or a
                # callback is not tracked).
                # fut.exception() after set_exception(
                # ValueError(text)) is that error
                # (round 11).
                receiver = func.value
                if isinstance(receiver, _ast.Name) and (
                        receiver.id in
                        self.shared.future_tainted or
                        receiver.id in
                        self.shared.queue_tainted):
                    return True
                if attr == "result" and isinstance(
                        receiver, _ast.Call) and getattr(
                            receiver.func, "attr", None) in (
                            "submit", "apply_async"):
                    # pool.submit(len, text).result()
                    # is a scalar; the submit call's
                    # tainted argument does not taint it.
                    return _future_call_tainted(receiver,
                                                self)
            if attr in ("recv", "recvfrom", "recvmsg") \
                    and isinstance(func, _ast.Attribute) \
                    and isinstance(func.value,
                                   _ast.Name) and \
                    func.value.id in \
                    self.shared.socket_tainted:
                # Peer of a socketpair a doc value was
                # sent into (round 10): recv() returns
                # the content.
                return True
            if (attr in ("heappop", "heappushpop",
                         "heapreplace") and
                    isinstance(func, _ast.Attribute) and
                    self.std_module_of(func.value) ==
                    "heapq") or \
                    self.std_names.get(fid) in (
                        ("heapq", "heappop"),
                        ("heapq", "heappushpop"),
                        ("heapq", "heapreplace")):
                # heapq.heappop(h) after heappush(h,
                # text) returns the text (round 11);
                # a heap of lengths stays clean.
                return bool(node.args) and (
                    self.expr(node.args[0]) or
                    (isinstance(node.args[0], _ast.Name)
                     and node.args[0].id in
                     self.shared.containers))
            if attr in ("read", "readline", "readlines") \
                    and isinstance(func, _ast.Attribute):
                # b.makefile('rb').read() / an assigned
                # makefile read (round 11): the peer
                # file carries what was sent.
                receiver = func.value
                if isinstance(receiver, _ast.Name) and \
                        receiver.id in \
                        self.shared.socket_file_tainted:
                    return True
                if isinstance(receiver, _ast.Call) and \
                        getattr(receiver.func, "attr",
                                None) == "makefile" and \
                        isinstance(receiver.func.value,
                                   _ast.Name) and \
                        receiver.func.value.id in \
                        self.shared.socket_tainted:
                    return True
            if attr == "makefile" and \
                    isinstance(func, _ast.Attribute) and \
                    isinstance(func.value, _ast.Name) and \
                    func.value.id in \
                    self.shared.socket_tainted:
                # Iterating the peer makefile yields
                # the content lines (round 11).
                return True
            if fid == "getattr" and len(node.args) > 1:
                # getattr(self, 'x') reads the attribute
                # setattr(self, 'x', text) stored (round 7).
                name = _const_str(node.args[1])
                if name is not None and \
                        name in self.shared.attrs:
                    return True
                if self.expr(node.args[0]):
                    return True
            if fid in ("vars", "locals", "globals") and \
                    fid not in self.shadowed:
                # vars(sys) is the module dict, not
                # doc content (round 14).
                if self._vars_module(node) is not None:
                    return False
                if node.args and self.expr(node.args[0]):
                    return True
                # vars(self) exposes every tainted attribute.
                return bool(self.shared.attrs) or \
                    bool(self.tainted)
            if canonical in ("read", "doc_text") and node.args:
                value = _const_str(node.args[0])
                if value is not None and \
                        value not in self.owned:
                    return False  # public uao path, even
                    # through a same-file read() helper
            if canonical in self.source_funcs or \
                    fid in self.source_funcs or \
                    (attr in self.source_funcs and
                     isinstance(func, _ast.Attribute) and
                     isinstance(func.value, _ast.Name) and
                     func.value.id in ("self", "cls")):
                # attr alone would taint every f.read();
                # only a same-file self.read() helper that
                # itself reads a private doc counts.
                return True
            if attr is not None and \
                    isinstance(func, _ast.Attribute):
                # Source method through a known instance
                # or class (c.get() / C.get() where get
                # returns doc content), and a method
                # returning an attribute that a setter
                # stored doc content into (round 6).
                receiver = func.value
                cls = None
                if isinstance(receiver, _ast.Name):
                    cls = self.shared.instance_classes.get(
                        receiver.id)
                    if receiver.id in \
                            self.shared.class_names:
                        cls = receiver.id
                elif isinstance(receiver, _ast.Call) and \
                        isinstance(receiver.func,
                                   _ast.Name) and \
                        receiver.func.id in \
                        self.shared.class_names:
                    cls = receiver.func.id
                if cls is not None and attr in \
                        self.shared.class_methods.get(
                            cls, set()) and \
                        attr in self.source_funcs:
                    return True
                if self.shared.return_attrs.get(
                        attr, set()) & self.shared.attrs:
                    return True
            if fid in self.shared.class_names:
                # C() directly, not only c = C(): an
                # instance whose __str__/__format__/
                # __bytes__/__iter__ returns doc
                # content carries it (round 10), as
                # does a NamedTuple/namedtuple whose
                # field default is doc content
                # (round 16).
                if fid in self.shared \
                        .repr_default_classes and any(
                        default is not None and
                        self.expr(default)
                        for _name, default, _factory in
                        self.shared.field_defaults.get(
                            fid, [])):
                    return True
                if fid in self.shared.str_source_classes \
                        or fid in \
                        self.shared.iter_source_classes:
                    return True
                for table in (
                        self.shared.str_attr_classes,
                        self.shared.iter_attr_classes):
                    if table.get(fid, set()) & \
                            self.shared.attrs:
                        return True
            if canonical in _CLEAN_FUNCS and \
                    fid not in self.shadowed:
                return False
            entry_kind, entry_key, _d = \
                self._dict_entry(func)
            if entry_kind == "builtins" and \
                    entry_key in _CLEAN_FUNCS:
                # vars(builtins)['len'](text) and
                # builtins.__dict__.get('len')(text)
                # are scalars (rounds 14-15).
                return False
            if attr in _CLEAN_METHODS:
                return False
            if canonical in ("assert_in", "assert_not_in"):
                return False
            if self._is_getlogger_call(node):
                return False
            if self.is_private_source(node):
                return True
            if isinstance(func, _ast.Lambda):
                inner = self._child(self.tainted)
                _seed_lambda(inner, func, node, self)
                return inner.expr(func.body)
            # Conservative: any other call carrying a
            # tainted argument or receiver returns tainted
            # (transform, join, format, min/max, box.pop
            # on a tainted container, ...).  A bare
            # tainted container passed to an unknown
            # function does not taint its return (round
            # 9: check_markers(texts, values) returns
            # file+key names only, and printing them is
            # the declared docnum output); printing the
            # container itself, or converting it with
            # bytes/str/repr/list/join, does carry it.
            if isinstance(func, _ast.Attribute):
                receiver = func.value
                if isinstance(receiver, _ast.Name) and \
                        receiver.id in \
                        self.shared.containers:
                    return True
                if self.expr(receiver):
                    return True

            def arg_tainted(arg):
                if isinstance(arg, _ast.Name) and \
                        arg.id in self.shared.containers \
                        and arg.id not in self.tainted \
                        and arg.id not in \
                        self.shared.globals:
                    return fid in (
                        "bytes", "str", "repr", "list",
                        "tuple", "set", "frozenset",
                        "bytearray", "format", "sorted",
                        "min", "max") or attr in (
                            "join", "format")
                return self.expr(arg)

            return any(arg_tainted(arg)
                       for arg in node.args) or \
                any(arg_tainted(kw.value)
                    for kw in node.keywords)
        if isinstance(node, _ast.Compare):
            return False
        if isinstance(node, _ast.UnaryOp) and \
                isinstance(node.op, _ast.Not):
            return False
        if isinstance(node, _ast.IfExp):
            return self.expr(node.body) or \
                self.expr(node.orelse)
        if isinstance(node, _ast.Lambda):
            return False
        return any(self.expr(child)
                   for child in _ast.iter_child_nodes(node)
                   if isinstance(child, _ast.expr))

    def _child(self, seed):
        inner = _Taint((self.source_funcs,
                        self.param_funcs), self.owned,
                       (self.aliases, self.modules,
                        self.std_modules, self.std_names),
                       self.shared, seed)
        inner.path_tainted = set(self.path_tainted)
        inner.clean_names = set(self.clean_names)
        inner.shadowed = set(self.shadowed)
        inner.local_sink_aliases = dict(
            self.local_sink_aliases)
        return inner

    def _is_std_stream(self, node):
        """Expression denoting stdout/stderr itself:
        sys.stdout(.buffer), a stream alias,
        open('/dev/stdout'|'stderr'|'/dev/fd/1'|2),
        open(1|2), os.fdopen(1|2), Path('/dev/stdout')
        (round 7), open('/proc/self/fd/1'|2),
        os.fdopen(os.dup(1|2)), and an io wrapper around
        any of those (io.TextIOWrapper(os.fdopen(1)),
        BufferedWriter) (round 8), io.open(1|2), and
        operator.attrgetter('stdout')(sys) /
        getattr(sys, 'stdout') (round 11),
        io.FileIO(1|2) and an io wrapper around it
        (io.BufferedWriter(io.FileIO(1)),
        io.TextIOWrapper(io.FileIO(1))) and a logging
        handler on the log itself
        (logging.FileHandler('/dev/stdout'),
        StreamHandler() by default) (round 13), a
        literal path held in a variable
        (p='/dev/stdout'; FileHandler(p)/open(p)),
        socket.socket(fileno=1), os.popen(cmd, 'w'),
        vars(sys)['stdout'], a Popen's stdin, and
        StreamHandler(__import__('sys').stdout)
        (round 14).  /dev/null,
        /proc/self/fd/0 and io.StringIO() are not
        streams to the public log."""
        if isinstance(node, _ast.Name):
            return self.shared.sink_aliases.get(
                node.id) == "stream" or \
                self.local_sink_aliases.get(
                    node.id) == "stream" or \
                self.std_names.get(node.id) in (
                    ("sys", "stdout"), ("sys", "stderr"))
        kind, key, _default = self._dict_entry(node)
        if kind == "sys" and key in (
                "stdout", "stderr", "__stdout__",
                "__stderr__"):
            # vars(sys).get('stdout') /
            # sys.__dict__['stdout'] (round 15).
            return True
        if kind == "__scope__" and \
                self.shared.sink_aliases.get(key) == \
                "stream":
            return True
        if isinstance(node, _ast.Attribute):
            if node.attr == "stdin" and \
                    self._is_popen_expr(node.value):
                # p.stdin.write(text) feeds the child
                # inheriting the log (round 14).
                return True
            if node.attr in ("buffer", "stream"):
                # handler.stream is the handler's own
                # stream (round 13:
                # FileHandler('/dev/stdout').stream).
                return self._is_std_stream(node.value)
            return node.attr in ("stdout", "stderr",
                                 "__stdout__",
                                 "__stderr__") and \
                self.std_module_of(node.value) == "sys"
        if isinstance(node, _ast.Call):
            fid = getattr(node.func, "id", None)
            attr = getattr(node.func, "attr", None)
            ctor = attr or fid
            if ctor in ("StreamHandler", "FileHandler",
                        "WatchedFileHandler",
                        "RotatingFileHandler",
                        "TimedRotatingFileHandler"):
                # A logging handler on the public log
                # (round 13): StreamHandler() defaults
                # to stderr, FileHandler('/dev/stdout')
                # names it; FileHandler('/dev/null')
                # and StreamHandler(StringIO()) do not.
                target = node.args[0] if node.args else \
                    next((kw.value for kw in
                          node.keywords
                          if kw.arg in ("filename",
                                        "stream",
                                        "file")), None)
                if target is None:
                    return ctor == "StreamHandler"
                if self._literal_str(target) in (
                        "/dev/stdout", "/dev/stderr",
                        "/dev/fd/1", "/dev/fd/2",
                        "/proc/self/fd/1",
                        "/proc/self/fd/2"):
                    return True
                if self._is_std_fd(target):
                    return True
                return self._is_std_stream(target)
            if node.args:
                target = self._literal_str(node.args[0])
                if target in ("/dev/stdout", "/dev/stderr",
                              "/dev/fd/1", "/dev/fd/2",
                              "/proc/self/fd/1",
                              "/proc/self/fd/2"):
                    return True
                if self._is_std_fd(node.args[0]) and \
                        (fid in ("open", "fdopen",
                                 "FileIO") or
                         attr in ("fdopen", "FileIO") or
                         (attr == "open" and
                          self.std_module_of(
                              node.func.value) == "io") or
                         self.std_names.get(fid) in (
                             ("os", "fdopen"),
                             ("io", "open"),
                             ("io", "FileIO"))):
                    # io.open(1, 'w') is open(1) spelled
                    # through io (round 11) and
                    # io.FileIO(1) is the raw fd itself
                    # (round 13); io.open(3),
                    # io.FileIO(3) and
                    # io.open('README.md') are not.
                    return True
                # os.fdopen(os.dup(1)) / open(dup(2)):
                # dup of fd 1/2 is the same log (round 8).
                first = node.args[0]
                if (fid in ("open", "fdopen") or
                        attr == "fdopen") \
                        and isinstance(first, _ast.Call) \
                        and (getattr(first.func, "attr",
                                     None) == "dup" or
                             self.std_names.get(
                                 getattr(first.func, "id",
                                         None)) ==
                             ("os", "dup")) \
                        and first.args and \
                        self._is_std_fd(first.args[0]):
                    return True
                # io.TextIOWrapper(os.fdopen(1)) and the
                # other io wrappers pass the stream
                # through (round 8).
                wrapper = attr or fid
                if wrapper in ("TextIOWrapper",
                               "BufferedWriter",
                               "BufferedReader",
                               "BufferedRandom",
                               "BufferedRWPair") and \
                        self._is_std_stream(node.args[0]):
                    # Around io.FileIO(1) too (round
                    # 13): the wrapper passes the fd
                    # through, assigned or direct.
                    return True
            if ctor in ("FileIO", "open", "fdopen"):
                target = next(
                    (kw.value for kw in node.keywords
                     if kw.arg in ("file", "filename",
                                   "name", "fd")), None)
                if target is not None and (
                        self._literal_str(target) in (
                            "/dev/stdout", "/dev/stderr",
                            "/dev/fd/1", "/dev/fd/2") or
                        self._is_std_fd(target)):
                    return True
            if attr == "fileno":
                return self._is_std_stream(node.func.value)
            # socket.fromfd(1, ...): a socket wrapped
            # around stdout itself; .send/.sendall on
            # it writes to the public log (round 9).
            # fromfd(3) is some other descriptor, clean.
            if attr == "fromfd" and node.args and \
                    self._is_std_fd(node.args[0]) and (
                        self.std_module_of(node.func.value)
                        == "socket" or
                        self.std_names.get(fid) ==
                        ("socket", "fromfd")):
                return True
            # socket.socket(fileno=1): a socket
            # wrapped around stdout itself, as
            # fromfd(1) was (round 14); fileno=3 is
            # some other descriptor, clean.  The
            # fileno may be the 4th positional.
            if ctor == "socket" and (
                    self.std_module_of(node.func.value)
                    == "socket" if isinstance(
                        node.func, _ast.Attribute) else
                    self.std_names.get(fid) ==
                    ("socket", "socket")):
                fileno = next(
                    (kw.value for kw in node.keywords
                     if kw.arg == "fileno"), None)
                if fileno is None and len(node.args) > 3:
                    fileno = node.args[3]
                if fileno is not None and \
                        self._is_std_fd(fileno):
                    return True
            # os.popen(cmd, 'w'): writing to the
            # child inheriting the log (round 14);
            # the default/'r' mode reads, clean.
            if (attr == "popen" and
                    self.std_module_of(node.func.value)
                    == "os" if isinstance(
                        node.func, _ast.Attribute) else
                    self.std_names.get(fid) ==
                    ("os", "popen")):
                mode = node.args[1] \
                    if len(node.args) > 1 else next(
                        (kw.value for kw in node.keywords
                         if kw.arg == "mode"), None)
                mode_text = self._literal_str(mode) \
                    if mode is not None else None
                if mode_text and any(
                        char in mode_text
                        for char in "wa+"):
                    return True
            # socket.socket(fileno=1).makefile('w')
            # writes to the log (round 15), as does
            # an assigned socket's makefile('wb');
            # fileno=3 and a read mode stay clean.
            if attr == "makefile" and isinstance(
                    node.func, _ast.Attribute) and \
                    self._is_std_stream(
                        node.func.value):
                mode = node.args[0] if node.args else \
                    next((kw.value for kw in
                          node.keywords
                          if kw.arg == "mode"), None)
                mode_text = self._literal_str(mode) \
                    if mode is not None else None
                if mode_text and any(
                        char in mode_text
                        for char in "wa+"):
                    return True
            # operator.attrgetter('stdout')(sys) /
            # attrgetter('stdout.buffer')(sys) and
            # getattr(sys, 'stdout') denote the log
            # stream (round 11); attrgetter on any
            # other object, or of another attribute,
            # does not.
            stream_attrs = ("stdout", "stderr",
                            "__stdout__", "__stderr__",
                            "stdout.buffer",
                            "stderr.buffer")
            inner = node.func
            if isinstance(inner, _ast.Call) and \
                    node.args and (
                        getattr(inner.func, "attr",
                                None) == "attrgetter" or
                        self.std_names.get(getattr(
                            inner.func, "id", None)) ==
                        ("operator", "attrgetter")) and \
                    inner.args and _const_str(
                        inner.args[0]) in stream_attrs \
                    and self.std_module_of(
                        node.args[0]) == "sys":
                return True
            if fid == "getattr" and len(node.args) > 1 \
                    and self.std_module_of(
                        node.args[0]) == "sys" and \
                    _const_str(node.args[1]) in \
                    stream_attrs:
                return True
        return False

    def _sink_kind(self, value):
        """Sink kind a value aliases, or None."""
        # Dispatch through a literal container or a
        # conditional (round 8): (print,)[0](text),
        # [print][0](text), {'f': print}['f'](text),
        # (print if cond else len)(text),
        # (print or len)(text).  A literal holding no
        # sink stays clean ((len,)[0](text)).
        if isinstance(value, _ast.Subscript) and \
                isinstance(value.value, (_ast.List,
                                         _ast.Tuple,
                                         _ast.Set)):
            elts = value.value.elts
            index = value.slice
            if isinstance(index, _ast.Constant) and \
                    isinstance(index.value, int) and \
                    -len(elts) <= index.value < len(elts):
                return self._sink_kind(
                    elts[index.value])
            for elt in elts:
                kind = self._sink_kind(elt)
                if kind:
                    return kind
            return None
        if isinstance(value, _ast.Subscript) and \
                isinstance(value.value, _ast.Dict):
            # Round 24: a starred Enum mapping
            # ({**{x.name: x.value for x in
            # E}}['F']) yields the named member
            # value; the member spelling yields
            # the member itself, no sink.
            if self._enum_mapping_entries(
                    value.value) is not None:
                return self._element_sink(
                    value.value, value.slice)
            key = _const_str(value.slice)
            for dict_key, dict_value in zip(
                    value.value.keys, value.value.values):
                if key is not None and \
                        _const_str(dict_key) == key:
                    return self._sink_kind(dict_value)
            for dict_value in value.value.values:
                kind = self._sink_kind(dict_value)
                if kind:
                    return kind
            return None
        if isinstance(value, _ast.IfExp):
            return self._sink_kind(value.body) or \
                self._sink_kind(value.orelse)
        if isinstance(value, _ast.BoolOp):
            for operand in value.values:
                kind = self._sink_kind(operand)
                if kind:
                    return kind
            return None
        # Round 18: a weakref.ref object itself is
        # no sink (r = weakref.ref(print) does not
        # make r(text) print); dereferencing it is
        # the referent.  Likewise a __members__ /
        # getclosurevars mapping itself is a
        # carrier, judged by its entries below and
        # in collect, not a sink alias.
        if self._weakref_referent(value) is not None:
            return None
        if isinstance(value, _ast.Attribute) and \
                value.attr in ("__members__",
                               "_member_map_",
                               "nonlocals", "globals") \
                and (isinstance(value.value,
                                _ast.Name) or
                     self._getclosurevars_owner(value)
                     is not None):
            return None
        if isinstance(value, _ast.Call):
            # weakref.ref(print)()(text) and an
            # assigned r = weakref.ref(print);
            # r()(text); weakref.ref(len)() is no
            # sink (round 18).
            if isinstance(value.func, _ast.Call):
                referent = self._weakref_referent(
                    value.func)
                if referent is not None:
                    return self._sink_kind(referent)
            if isinstance(value.func, _ast.Name) and \
                    value.func.id in self.shared \
                    .weakref_sink_vars:
                return self.shared.weakref_sink_vars[
                    value.func.id]
            # Round 21: partial(weakref.ref(print))
            # ()(text) and partial(operator.call,
            # weakref.ref(print))()(text), direct
            # and through an assigned partial
            # holder, dereference as the chained
            # __call__ spelling does; a partial of
            # weakref.ref(len) yields len, no sink.
            if self._is_partial_call(value.func):
                kind = self._partial_result_sink(
                    value.func)
                if kind:
                    return kind
            if isinstance(value.func, _ast.Name) and \
                    value.func.id in self.shared \
                    .partial_weakref_sink_vars:
                return self.shared \
                    .partial_weakref_sink_vars[
                        value.func.id]
            # Round 23: {'r': weakref.ref(print)}
            # .get('r')()(text) and operator
            # .itemgetter(0)([weakref.ref(print)])
            # ()(text) -- the no-argument call
            # dereferences the extracted weakref
            # element, yielding the referent as
            # the callee; a weakref of len yields
            # len, no sink.
            if not value.args and \
                    not value.keywords:
                kind = self._weakref_deref_sink(
                    value.func)
                if kind:
                    return kind
            # Round 24: partial(operator
            # .methodcaller('__call__'))
            # (weakref.ref(print))(text), direct
            # and through an assigned partial
            # holder, dereferences the weakref
            # it is applied to, yielding the
            # referent as the callee; a weakref
            # of len yields len, no sink.
            if value.args and (
                    self._is_partial_call(value.func)
                    or isinstance(value.func,
                                  _ast.Name)
                    and value.func.id in self.shared
                    .partial_methodcaller_vars):
                kind = self._weakref_deref_sink(
                    value)
                if kind:
                    return kind
            # Round 19: weakref.ref(print)
            # .__call__()(text) and an assigned
            # r.__call__()(text) dereference
            # through __call__ itself; round 20
            # any number of chained __call__
            # attributes dereference the same
            # way (.__call__.__call__()(text),
            # r.__call__.__call__()(text)); a
            # weakref of len dereferences to
            # len, no sink.
            if isinstance(value.func, _ast.Attribute) \
                    and value.func.attr == "__call__":
                receiver = value.func.value
                while isinstance(receiver,
                                 _ast.Attribute) and \
                        receiver.attr == "__call__":
                    receiver = receiver.value
                referent = self._weakref_referent(
                    receiver)
                if referent is not None:
                    return self._sink_kind(referent)
                if isinstance(receiver, _ast.Name) \
                        and receiver.id in \
                        self.shared.weakref_sink_vars:
                    return self.shared \
                        .weakref_sink_vars[receiver.id]
            # Round 20: operator.call(
            # weakref.ref(print))(text) -- the
            # operator.call dereferences the
            # weakref, yielding the referent as
            # the callee; an assigned ref holder
            # and a __call__-spelled ref likewise.
            # operator.call(weakref.ref(len)) is
            # len, no sink.
            if value.args and (
                    (getattr(value.func, "attr", None)
                     == "call" and isinstance(
                         value.func, _ast.Attribute)
                     and self.std_module_of(
                         value.func.value)
                     == "operator")
                    or self.std_names.get(getattr(
                        value.func, "id", None))
                    == ("operator", "call")):
                callee = value.args[0]
                while isinstance(callee,
                                 _ast.Attribute) and \
                        callee.attr == "__call__":
                    callee = callee.value
                referent = self._weakref_referent(
                    callee)
                if referent is not None:
                    return self._sink_kind(referent)
                if isinstance(callee, _ast.Name) \
                        and callee.id in \
                        self.shared.weakref_sink_vars:
                    return self.shared \
                        .weakref_sink_vars[callee.id]
                # Round 21: operator.call(partial(
                # weakref.ref(print)))(text), and an
                # assigned partial holder likewise;
                # of weakref.ref(len) it is len.
                kind = self._weakref_deref_sink(
                    callee)
                if kind:
                    return kind
                # Round 25: operator.call(partial(
                # methodcaller('__call__')),
                # weakref.ref(print))(text)
                # dereferences the weakref it
                # applies the partial to, as
                # partial(methodcaller
                # ('__call__'))(weakref.ref
                # (print)) does, through any
                # partial layers or an assigned
                # holder; a weakref of len
                # yields none.
                deferred = _methodcaller_deferred(
                    callee, self)
                if deferred is not None and \
                        deferred[0] == "__call__" \
                        and not deferred[2] and \
                        len(value.args) > 1:
                    return self._weakref_deref_sink(
                        value.args[1])
                if isinstance(callee, _ast.Name):
                    return self.shared \
                        .partial_weakref_sink_vars \
                        .get(callee.id)
            # Round 22: UserList([print]).data
            # .__getitem__(0)(text) reads the
            # carrier's element as .data[0] does;
            # a carrier of len yields none.
            if isinstance(value.func, _ast.Attribute) \
                    and value.func.attr == \
                    "__getitem__" and value.args:
                return self._element_sink(
                    value.func.value, value.args[0])
            # Round 24: operator.getitem([print],
            # 0)(text) reads the carrier's
            # element as [print][0] does; a
            # slice getitem is the sliced
            # carrier itself, no sink, and a
            # carrier of len yields none.
            if self._is_getitem_call(value):
                if self._is_slice_key(
                        value.args[1]):
                    return None
                return self._element_sink(
                    value.args[0], value.args[1])
            # Round 22: methodcaller('__call__')
            # (weakref.ref(print))(text)
            # dereferences the weakref as
            # weakref.ref(print)() does; a
            # weakref of len yields none.
            if value.args:
                spec = _methodcaller_spec(
                    value.func, self)
                if spec is not None and \
                        spec[0] == "__call__":
                    return self._weakref_deref_sink(
                        value.args[0])
            # Round 22: [weakref.ref(print)][0]()
            # (text) and {'r': weakref.ref(print)}
            # ['r']()(text) dereference the
            # literal element; a weakref of len
            # yields none.
            if isinstance(value.func, _ast.Subscript):
                container = value.func.value
                element = None
                if isinstance(container, (_ast.List,
                                          _ast.Tuple)) \
                        and isinstance(
                            value.func.slice,
                            _ast.Constant) and \
                        isinstance(
                            value.func.slice.value,
                            int) and \
                        -len(container.elts) <= \
                        value.func.slice.value < \
                        len(container.elts):
                    element = container.elts[
                        value.func.slice.value]
                elif isinstance(container, _ast.Dict):
                    wanted = _const_str(
                        value.func.slice)
                    for dict_key, dict_value in zip(
                            container.keys,
                            container.values):
                        if wanted is not None and \
                                _const_str(dict_key) \
                                == wanted:
                            element = dict_value
                if element is not None:
                    return self._weakref_deref_sink(
                        element)
            # Round 19: a sink popped from a heap
            # (heappop(h)(text) after h = [print]
            # and heapify(h), or heappop([print])
            # direct); a heap of len pops len.
            heap_attr = getattr(value.func, "attr",
                                None)
            heap_id = getattr(value.func, "id", None)
            if value.args and (
                    (heap_attr in (
                        "heappop", "heappushpop",
                        "heapreplace") and isinstance(
                            value.func, _ast.Attribute)
                     and self.std_module_of(
                         value.func.value) == "heapq")
                    or self.std_names.get(heap_id) in (
                        ("heapq", "heappop"),
                        ("heapq", "heappushpop"),
                        ("heapq", "heapreplace"))):
                return self._carrier_sink(
                    value.args[0]) or \
                    self._element_sink(
                        value.args[0], None)
            if isinstance(value.func, _ast.Attribute) \
                    and value.func.attr in (
                        "get", "pop", "setdefault"):
                # Round 24: {x.name: x for x in
                # E}.get('F')(text) calls the
                # member itself, no sink; only
                # the x.value spelling yields the
                # member value as the callee.
                # Round 25: .pop('F') /
                # .setdefault('F', E.X) likewise.
                mapping = self._enum_mapping_entries(
                    value.func.value)
                member = None if mapping is not None \
                    and not mapping[1] else \
                    self._enum_member_expr(value)
                if member is not None:
                    return self._sink_kind(member)
                owner = self._getclosurevars_owner(
                    value.func.value)
                if owner is not None and value.args:
                    return self._func_captured_sink(
                        owner, _const_str(
                            value.args[0]))
        if isinstance(value, _ast.Subscript):
            # E.__members__['F'] and
            # getclosurevars(g).nonlocals['out']
            # (round 18).  Round 24: an Enum
            # mapping's member spelling
            # ({x.name: x for x in E}['F'])
            # yields the member itself, no
            # sink; only x.value yields the
            # member value as the callee.
            mapping = self._enum_mapping_entries(
                value.value)
            member = None if mapping is not None \
                and not mapping[1] else \
                self._enum_member_expr(value)
            if member is not None:
                return self._sink_kind(member)
            owner = self._getclosurevars_owner(
                value.value)
            if owner is not None:
                return self._func_captured_sink(
                    owner, _const_str(value.slice))
        # Round 17 carriers: print.__call__,
        # attrgetter/itemgetter __call__, itemgetter,
        # ChainMap/SimpleNamespace, dict get/popitem,
        # reversed/repeat, Enum .value, annotations,
        # and getfullargspec defaults (the last via
        # _default_expr below).  A carrier of len is
        # no sink.
        if isinstance(value, _ast.Attribute) and \
                value.attr == "__call__":
            # print.__call__(text) /
            # self.fail.__call__(text); len.__call__
            # is no sink.  weakref.ref(print)
            # .__call__(text) dereferences first
            # (round 18).
            referent = self._weakref_referent(
                value.value)
            if referent is not None:
                return self._sink_kind(referent)
            if isinstance(value.value, _ast.Name) \
                    and value.value.id in \
                    self.shared.weakref_sink_vars:
                return self.shared.weakref_sink_vars[
                    value.value.id]
            return self._sink_kind(value.value)
        if isinstance(value, _ast.Attribute) and \
                value.attr in ("value", "_value_"):
            member = self._enum_member_expr(
                value.value)
            if member is not None:
                return self._sink_kind(member)
            # Round 19: an assigned Enum member /
            # mapping holder (m = list(E)[0];
            # d = E._member_map_; members =
            # list(E)) read through .value; a
            # clean holder carries no sink.
            holder = value.value
            if isinstance(holder, _ast.Subscript) \
                    and isinstance(holder.value,
                                   _ast.Name):
                return self.shared.sink_containers \
                    .get(holder.value.id)
            # Round 24: an assigned Enum mapping
            # holder read through .get (d =
            # {x.name: x for x in E};
            # d.get('F').value(text)) carries
            # the holder's sink container, as
            # the subscript read does; a clean
            # holder carries none.
            if isinstance(holder, _ast.Call) and \
                    isinstance(holder.func,
                               _ast.Attribute) and \
                    holder.func.attr == "get" and \
                    isinstance(holder.func.value,
                                   _ast.Name):
                return self.shared.sink_containers \
                    .get(holder.func.value.id)
            if isinstance(holder, _ast.Name):
                return self.shared.sink_containers \
                    .get(holder.id) or \
                    self.shared.sink_aliases.get(
                        holder.id)
        annotation = self._annotation_expr(value)
        if annotation is not None:
            return self._sink_kind(annotation)
        if isinstance(value, _ast.Attribute):
            # SimpleNamespace(f=print).f, and an
            # assigned namespace/ChainMap holder's
            # attribute (ns.f after ns =
            # SimpleNamespace(f=print)).
            if isinstance(value.value, _ast.Call):
                kind = self._element_sink(
                    value.value,
                    _ast.Constant(value=value.attr))
                if kind:
                    return kind
            if isinstance(value.value, _ast.Name) \
                    and value.value.id in \
                    self.shared.sink_containers:
                return self.shared.sink_containers[
                    value.value.id]
        if isinstance(value, _ast.Subscript) and \
                isinstance(value.value,
                           _ast.Attribute) and \
                value.value.attr == "data":
            # Round 19: UserDict({'f': print})
            # .data['f'](text) and an assigned
            # holder's .data['f']; round 20
            # UserList([print]).data[0](text);
            # len's carrier yields no sink.
            return self._element_sink(
                value.value, value.slice)
        if isinstance(value, _ast.Subscript) and \
                isinstance(value.value, _ast.Subscript):
            # Round 20: ChainMap({'f': print})
            # .maps[0]['f'](text) and an assigned
            # holder's .maps[0]['f']; a ChainMap
            # of len yields no sink.
            return self._element_sink(
                value.value, value.slice)
        if isinstance(value, _ast.Subscript) and (
                isinstance(value.value, _ast.BinOp)
                or isinstance(value.value,
                              _ast.DictComp)
                or isinstance(value.value,
                              _ast.Attribute)
                and value.value.attr == "parents"):
            # Round 22: (UserList([print]).data
            # + [])[0](text), ChainMap({}, {'f':
            # print}).parents['f'](text) and
            # {x.name: x.value for x in E}['F']
            # (text), judged by _element_sink;
            # len / a clean Enum yields none.
            return self._element_sink(
                value.value, value.slice)
        if isinstance(value, _ast.Subscript) and \
                isinstance(value.value, _ast.Call):
            # ChainMap({'f': print})['f'],
            # list(reversed([print]))[0],
            # {'f': print}.popitem()[1], and
            # round 19 MappingProxyType(
            # {'f': print}).copy()['f'].
            base = value.value
            element_kind = self._element_sink(
                base, value.slice)
            if element_kind:
                return element_kind
            if self._carrier_entries(base) is not None:
                # ChainMap({'f': print})['f'] and,
                # round 18, MappingProxyType/UserDict/
                # OrderedDict/defaultdict direct.
                return self._element_sink(
                    base, value.slice)
            if isinstance(base.func, _ast.Attribute) \
                    and base.func.attr == "popitem":
                return self._carrier_sink(
                    base.func.value)
            if getattr(base.func, "id", None) in (
                    "list", "tuple", "set",
                    "frozenset", "reversed",
                    "sorted"):
                return self._carrier_sink(base)
        if isinstance(value, _ast.Call):
            func = value.func
            # g.__call__(sys)(text) /
            # operator.attrgetter('stdout.write')
            # .__call__(sys)(text), and the
            # itemgetter __call__ spelling.
            if isinstance(func, _ast.Attribute) and \
                    func.attr == "__call__" and \
                    value.args:
                receiver = func.value
                getter_attr = None
                item_key = None
                if isinstance(receiver, _ast.Call) \
                        and receiver.args and (
                            getattr(receiver.func,
                                    "attr", None) ==
                            "attrgetter" or
                            self.std_names.get(
                                getattr(receiver.func,
                                        "id", None)) ==
                            ("operator",
                             "attrgetter")):
                    getter_attr = _const_str(
                        receiver.args[0])
                elif isinstance(receiver, _ast.Name):
                    getter_attr = self.shared \
                        .attrgetter_vars.get(
                            receiver.id)
                    if receiver.id in self.shared \
                            .itemgetter_vars:
                        item_key = self.shared \
                            .itemgetter_vars[
                                receiver.id]
                if isinstance(receiver, _ast.Call) \
                        and receiver.args and (
                            getattr(receiver.func,
                                    "attr", None) ==
                            "itemgetter" or
                            self.std_names.get(
                                getattr(receiver.func,
                                        "id", None)) ==
                            ("operator",
                             "itemgetter")):
                    item_key = receiver.args[0]
                if getter_attr is not None:
                    if getter_attr in (
                            "stdout.write",
                            "stderr.write",
                            "stdout.writelines",
                            "stderr.writelines",
                            "stdout.buffer.write",
                            "stderr.buffer.write") and \
                            self.std_module_of(
                                value.args[0]) == \
                            "sys":
                        return "write"
                    if getter_attr in (
                            "stdout", "stderr",
                            "stdout.buffer",
                            "stderr.buffer") and \
                            self.std_module_of(
                                value.args[0]) == \
                            "sys":
                        return "stream"
                    if getter_attr in (
                            "write", "writelines") \
                            and self._is_std_stream(
                                value.args[0]):
                        return "write"
                    return None
                if item_key is not None:
                    return self._element_sink(
                        value.args[0], item_key)
            # operator.itemgetter(0)((print,))(text)
            # and an assigned getter g({'f': print}).
            inner = func
            item_key = None
            if isinstance(inner, _ast.Call) and \
                    inner.args and (
                        getattr(inner.func, "attr",
                                None) == "itemgetter"
                        or self.std_names.get(
                            getattr(inner.func, "id",
                                    None)) ==
                        ("operator", "itemgetter")):
                item_key = inner.args[0]
            elif isinstance(inner, _ast.Name) and \
                    inner.id in self.shared \
                    .itemgetter_vars:
                item_key = self.shared \
                    .itemgetter_vars[inner.id]
            if item_key is not None and value.args:
                return self._element_sink(
                    value.args[0], item_key)
            # {'f': print}.get('f')(text),
            # ChainMap({'f': print}).get('f'),
            # {'f': print}.pop('f')/popitem()[1],
            # and a get default that is the sink.
            if isinstance(func, _ast.Attribute) and \
                    func.attr in ("get", "pop",
                                  "popitem"):
                receiver = func.value
                if func.attr == "popitem":
                    return self._carrier_sink(receiver)
                key = value.args[0] if value.args \
                    else None
                kind = self._element_sink(
                    receiver, key)
                if kind:
                    return kind
                if func.attr == "get" and \
                        len(value.args) > 1:
                    return self._sink_kind(
                        value.args[1])
                if isinstance(receiver, _ast.Name):
                    return self.shared \
                        .sink_containers.get(
                            receiver.id)
                # vars(builtins).get('print') /
                # sys.__dict__.get('stdout') /
                # locals().get('show') are the dict
                # entries judged below (rounds
                # 14-15), not a dict carrier.
                entry_kind, entry_key, _d = \
                    self._dict_entry(value)
                if entry_kind == "builtins" and \
                        entry_key in ("print", "input",
                                      "help"):
                    return "print"
                if entry_kind == "sys" and \
                        entry_key in ("stdout", "stderr",
                                      "__stdout__",
                                      "__stderr__"):
                    return "stream"
                if entry_kind == "__scope__":
                    return self.shared.sink_aliases \
                        .get(entry_key)
                return None
            # A bare carrier: reversed([print]),
            # itertools.repeat(print),
            # ChainMap({'f': print}) -- a for target
            # or next()/list() over it yields the
            # sink; a carrier of len yields none.
            carrier = self._carrier_sink(value)
            if carrier:
                return carrier
        # Carriers (round 16): deque([print])[0],
        # list({'f': print}.values())[0],
        # next(iter(d.values())), a dict's values()
        # itself (for fn in d.values(): fn(text)),
        # and q.get()[1] after a PriorityQueue
        # q.put((0, print)).  A carrier of len is
        # no sink.
        if isinstance(value, _ast.Subscript) and \
                isinstance(value.value, _ast.Call):
            base = value.value
            base_attr = getattr(base.func, "attr",
                                None)
            if base_attr in ("pop", "popleft", "get",
                             "get_nowait") and \
                    isinstance(base.func.value,
                               _ast.Name):
                return self.shared.sink_containers \
                    .get(base.func.value.id)
            if base.args and isinstance(
                    base.args[0],
                    (_ast.List, _ast.Tuple, _ast.Set)):
                for elt in base.args[0].elts:
                    kind = self._sink_kind(elt)
                    if kind:
                        return kind
                return None
            if getattr(base.func, "id", None) in (
                    "list", "tuple") and base.args:
                return self._sink_kind(base.args[0])
            if base_attr == "values":
                return self._sink_kind(base)
        if isinstance(value, _ast.Call) and \
                isinstance(value.func, _ast.Attribute) \
                and value.func.attr == "values":
            receiver = value.func.value
            if isinstance(receiver, _ast.Dict):
                for dict_value in receiver.values:
                    kind = self._sink_kind(dict_value)
                    if kind:
                        return kind
                return None
            if isinstance(receiver, _ast.Name):
                return self.shared.sink_containers \
                    .get(receiver.id)
            return None
        if isinstance(value, _ast.Call) and \
                getattr(value.func, "id", None) in (
                    "list", "tuple", "set",
                    "frozenset") and value.args and \
                value.func.id not in self.shadowed:
            return self._sink_kind(value.args[0])
        # operator.attrgetter('stdout.write')(sys)
        # and an assigned getter g(sys) (round 16);
        # attrgetter('stdout')(sys) is the stream.
        if isinstance(value, _ast.Call) and value.args:
            getter_attr = None
            inner = value.func
            if isinstance(inner, _ast.Call) and \
                    inner.args and (
                        getattr(inner.func, "attr",
                                None) == "attrgetter"
                        or self.std_names.get(
                            getattr(inner.func, "id",
                                    None)) ==
                        ("operator", "attrgetter")):
                getter_attr = _const_str(inner.args[0])
            elif isinstance(inner, _ast.Name):
                getter_attr = self.shared \
                    .attrgetter_vars.get(inner.id)
            if getter_attr is not None:
                if getter_attr in (
                        "stdout.write",
                        "stderr.write",
                        "stdout.writelines",
                        "stderr.writelines",
                        "stdout.buffer.write",
                        "stderr.buffer.write") and \
                        self.std_module_of(
                            value.args[0]) == "sys":
                    return "write"
                if getter_attr in (
                        "stdout", "stderr",
                        "stdout.buffer",
                        "stderr.buffer") and \
                        self.std_module_of(
                            value.args[0]) == "sys":
                    return "stream"
                if getter_attr in ("write",
                                   "writelines") and \
                        self._is_std_stream(
                            value.args[0]):
                    return "write"
        # next(iter([print]))(text) (round 8), and
        # next(iter(d.values())) / next(iter(deque))
        # (round 16).
        if isinstance(value, _ast.Call) and \
                getattr(value.func, "id", None) == "next" \
                and "next" not in self.shadowed \
                and value.args:
            # next(iter([print])) (round 8),
            # next(iter(d.values())) (round 16),
            # next(reversed([print])) and
            # next(itertools.repeat(print))
            # (round 17); next(repeat(len)) is no
            # sink.
            inner = value.args[0]
            if isinstance(inner, _ast.Call) and \
                    getattr(inner.func, "id",
                            None) == "iter" and \
                    inner.args:
                inner = inner.args[0]
            kind = self._carrier_sink(inner)
            if kind:
                return kind
            if isinstance(inner, _ast.Name):
                # r = repeat(print) / reversed(
                # [print]); next(r)(text) (round 17):
                # the assigned carrier is a sink
                # alias / sink container by name.
                return self.shared.sink_containers \
                    .get(inner.id) or \
                    self._sink_kind(inner)
            return self._sink_kind(inner)
        # partial(print) / partialmethod(print) as a
        # value: the bound callee is the sink (round 8;
        # class show = partialmethod(print), then
        # self.show(text)).
        if isinstance(value, _ast.Call) and value.args:
            callee = getattr(value.func, "id", None)
            callee_attr = getattr(value.func, "attr", None)
            if callee in ("staticmethod", "classmethod") \
                    and callee not in self.shadowed:
                # show = staticmethod(print) in a class
                # body, then C.show(text) / self.show
                # (round 9; partialmethod(print) was
                # round 8).
                return self._sink_kind(value.args[0])
            if callee in ("partial", "partialmethod") or \
                    self.std_names.get(callee) in (
                        ("functools", "partial"),
                        ("functools", "partialmethod")) or \
                    (callee_attr in ("partial",
                                     "partialmethod") and
                     self.std_module_of(value.func.value)
                     == "functools"):
                return self._sink_kind(value.args[0])
        # vars(builtins)['print'](text) /
        # vars(sys)['stdout'] (round 14), and the
        # .get / __dict__ spellings (round 15:
        # vars(builtins).get('print'),
        # builtins.__dict__['print'],
        # sys.__dict__.get('stdout')); another
        # entry (vars(builtins)['len'],
        # vars(sys)['path']) is no sink.
        kind, key, _default = self._dict_entry(value)
        if kind == "builtins" and key in (
                "print", "input", "help"):
            return "print"
        if kind == "sys" and key in (
                "stdout", "stderr", "__stdout__",
                "__stderr__"):
            return "stream"
        if kind == "sys" and key == "exit":
            return "exit"
        if kind == "__scope__":
            return self.shared.sink_aliases.get(key)
        # f.__defaults__[0](text) /
        # f.__kwdefaults__['out'](text) where the
        # default is print (round 15).
        default = self._default_expr(value)
        if default is not None:
            return self._sink_kind(default)
        # outer().__closure__[0].cell_contents(text)
        # where the captured value is print
        # (round 15).
        if isinstance(value, _ast.Attribute) and \
                value.attr == "cell_contents":
            receiver = value.value
            while isinstance(receiver, _ast.Subscript):
                receiver = receiver.value
            if isinstance(receiver, _ast.Attribute) \
                    and receiver.attr == "__closure__":
                owner = receiver.value
                name = None
                if isinstance(owner, _ast.Call):
                    name = getattr(owner.func, "id",
                                   None)
                elif isinstance(owner, _ast.Name):
                    name = self.shared.call_instances \
                        .get(owner.id)
                if name in self.shared \
                        .closure_sink_funcs:
                    return self.shared \
                        .closure_sink_funcs[name]
        # deque([print]).pop()(text) / d.popleft()
        # / q.get()(text) after q.put(print)
        # (round 15); a clean container's pop is
        # no sink.  Round 22: reversed(UserList
        # ([print]).data).__next__()(text) draws
        # the carrier's element the same way; a
        # carrier of len yields none.
        if isinstance(value, _ast.Call) and \
                isinstance(value.func, _ast.Attribute) \
                and value.func.attr in (
                    "pop", "popleft", "get",
                    "get_nowait", "__next__"):
            receiver = value.func.value
            if isinstance(receiver, _ast.Name):
                return self.shared.sink_containers \
                    .get(receiver.id)
            if isinstance(receiver, _ast.Call) and \
                    receiver.args and isinstance(
                        receiver.args[0],
                        (_ast.List, _ast.Tuple,
                         _ast.Set)):
                for elt in receiver.args[0].elts:
                    elt_kind = self._sink_kind(elt)
                    if elt_kind:
                        return elt_kind
            return self._carrier_sink(receiver)
        # globals()['show'](text) after
        # globals()['show'] = print (round 8).
        if isinstance(value, _ast.Subscript) and \
                isinstance(value.value, _ast.Call) and \
                getattr(value.value.func, "id", None) in (
                    "globals", "vars", "locals"):
            key = _const_str(value.slice)
            if key is not None:
                return self.shared.sink_aliases.get(key)
            return None
        if isinstance(value, _ast.Subscript) and \
                isinstance(value.value, _ast.Name):
            # box = [print]; box[0](text) (round 7).
            return self.shared.sink_containers.get(
                value.value.id)
        if isinstance(value, _ast.Attribute) and \
                value.attr in self.shared.sink_attrs:
            return self.shared.sink_attrs[value.attr]
        if isinstance(value, _ast.Attribute) and \
                value.attr in self.shared.sink_aliases:
            # Class attribute bound to a sink:
            # show = partialmethod(print) in the class
            # body, then self.show(text) / C().show(text)
            # (round 8).
            return self.shared.sink_aliases[value.attr]
        if isinstance(value, _ast.Call) and \
                self._is_std_stream(value):
            return "stream"
        # pydoc.Helper()(text) / h = pydoc.Helper();
        # h(text) prints the help text (round 11),
        # unless output= names a non-std stream.
        if isinstance(value, _ast.Call) and (
                getattr(value.func, "attr", None) ==
                "Helper" and self.std_module_of(
                    value.func.value) == "pydoc" or
                self.std_names.get(getattr(
                    value.func, "id", None)) ==
                ("pydoc", "Helper")):
            output = next(
                (kw.value for kw in value.keywords
                 if kw.arg == "output"), None)
            if output is None or \
                    self._is_std_stream(output):
                return "print"
            return None
        if isinstance(value, _ast.Name) and \
                value.id in self.local_sink_aliases:
            return self.local_sink_aliases[value.id]
        if isinstance(value, _ast.Name):
            if value.id == "print" and \
                    "print" not in self.shadowed:
                return "print"
            if self.std_names.get(value.id) in (
                    ("warnings", "warn"),
                    ("warnings", "warn_explicit"),
                    ("warnings", "showwarning"),
                    ("logging", "info"),
                    ("logging", "warning"),
                    ("logging", "error"),
                    ("logging", "debug"),
                    ("logging", "critical"),
                    ("logging", "exception"),
                    ("logging", "log")):
                return "log"
            if self.std_names.get(value.id) in (
                    ("os", "write"), ("os", "writev"),
                    ("os", "pwrite")):
                return "oswrite"
            if self.std_names.get(value.id) == \
                    ("builtins", "print"):
                return "print"
            if self.std_names.get(value.id) in (
                    ("sys", "stdout"), ("sys", "stderr")):
                return "stream"
            if self.std_names.get(value.id) in (
                    ("pprint", "pprint"), ("pprint", "pp")):
                return "pprint"
            if self.std_names.get(value.id) in (
                    ("pydoc", "help"), ("pydoc", "pager")):
                # pydoc.pager(text) pages it to the
                # terminal (round 11).
                return "print"
            std = self.std_names.get(value.id)
            if std is not None and std[1] in _SPAWN_FUNCS.get(
                    std[0], set()):
                return "spawn:" + std[0] + "." + std[1]
            if std in (("shutil", "copyfileobj"),
                       ("shutil", "copyfile"),
                       ("shutil", "copy"),
                       ("shutil", "copy2")):
                return "copyfile"
            if std == ("os", "sendfile"):
                return "sendfile"
            return self.shared.sink_aliases.get(value.id)
        if isinstance(value, _ast.Attribute):
            attr = _ASSERT_ALIASES.get(value.attr, value.attr)
            if attr in _SINK_ATTRS:
                return attr
            receiver = _ast.unparse(value.value)
            tail = receiver.rsplit(".", 1)[-1]
            if value.attr in ("write", "writelines") and \
                    tail in ("stdout", "stderr", "buffer"):
                return "write"
            if value.attr in ("stdout", "stderr") and \
                    self.std_module_of(value.value) == "sys":
                # out = sys.stdout; out.write(text)
                return "stream"
            if value.attr == "print" and \
                    self.std_module_of(value.value) == \
                    "builtins":
                return "print"
            if value.attr in _LOG_METHODS and \
                    (self._is_logger_expr(value.value) or
                     self.std_module_of(value.value) in
                     ("logging", "warnings")):
                return "log"
            if value.attr in ("write", "writev", "pwrite") \
                    and self.std_module_of(
                        value.value) == "os":
                return "oswrite"
            module = self.std_module_of(value.value)
            if module is not None and value.attr in \
                    _SPAWN_FUNCS.get(module, set()):
                return "spawn:" + module + "." + value.attr
            if module == "shutil" and value.attr in (
                    "copyfileobj", "copyfile", "copy",
                    "copy2"):
                return "copyfile"
            if module == "os" and value.attr == "sendfile":
                return "sendfile"
            if value.attr == "exit" and \
                    self.std_module_of(value.value) == "sys":
                return "exit"
            if value.attr in ("pprint", "pp") and \
                    self.std_module_of(value.value) == \
                    "pprint":
                return "pprint"
            if value.attr in ("help", "pager") and \
                    self.std_module_of(value.value) == \
                    "pydoc":
                return "print"
        return None

    def collect(self, scope, is_class=False):
        # A parameter named len/print/vars shadows the
        # builtin in this scope (round 5): len(text) is
        # then an unknown call, not a clean derivation.
        if isinstance(scope, (_ast.FunctionDef,
                              _ast.AsyncFunctionDef)):
            for param in _all_params(scope):
                if param in _CLEAN_FUNCS | {
                        "print", "vars", "locals",
                        "globals", "map", "input",
                        "help", "filter", "sorted"}:
                    self.shadowed.add(param)
        global_names = set()
        nonlocal_names = set()
        for node in _ast.walk(scope):
            if isinstance(node, _ast.Global):
                global_names.update(node.names)
            elif isinstance(node, _ast.Nonlocal):
                nonlocal_names.update(node.names)
        for _ in range(30):
            changed = False
            nodes = _scope_nodes(scope)
            for node in nodes:
                # Shadowing of clean/sink builtin names.
                bound = []
                if isinstance(node, (_ast.FunctionDef,
                                     _ast.AsyncFunctionDef,
                                     _ast.ClassDef)):
                    bound = [node.name]
                elif isinstance(node, _ast.Import):
                    bound = [(a.asname or
                              a.name.split(".")[0])
                             for a in node.names]
                elif isinstance(node, _ast.ImportFrom):
                    bound = [(a.asname or a.name)
                             for a in node.names]
                for name in bound:
                    if name in _CLEAN_FUNCS | {"print", "vars",
                                               "locals",
                                               "globals",
                                               "map", "input",
                                               "help", "filter",
                                               "sorted"} \
                            and name not in self.shadowed:
                        # An import of the real builtin is
                        # not shadowing; a def/class is.
                        if isinstance(node, (_ast.FunctionDef,
                                             _ast.AsyncFunctionDef,
                                             _ast.ClassDef)):
                            self.shadowed.add(name)
                            changed = True
                # match text: case str() as s / case [s]:
                # every capture name of a tainted subject
                # is tainted (round 5).
                if isinstance(node, _ast.Match) and \
                        self.expr(node.subject):
                    for sub in _ast.walk(node):
                        name = None
                        if isinstance(sub, _ast.MatchAs):
                            name = sub.name
                        elif isinstance(sub, _ast.MatchStar):
                            name = sub.name
                        elif isinstance(sub,
                                        _ast.MatchMapping):
                            name = sub.rest
                        if name and name not in self.tainted:
                            self.tainted.add(name)
                            changed = True
                # Container mutation: box.append(text),
                # box.extend([text]), box.setdefault(k,
                # text), box.update/add/insert -- later
                # box[0] / box.pop() loads are tainted.
                if isinstance(node, _ast.Call) and \
                        isinstance(node.func,
                                   _ast.Attribute) and \
                        node.func.attr in (
                            "append", "extend", "insert",
                            "add", "update", "setdefault",
                            "push") and \
                        (any(self.expr(arg)
                             for arg in node.args) or
                         any(self.expr(kw.value)
                             for kw in node.keywords)):
                    receiver = node.func.value
                    while isinstance(receiver,
                                     _ast.Subscript):
                        receiver = receiver.value
                    if isinstance(receiver, _ast.Name) and \
                            receiver.id not in \
                            self.shared.containers:
                        self.shared.containers.add(
                            receiver.id)
                        changed = True
                    elif isinstance(receiver,
                                    _ast.Attribute) and \
                            receiver.attr not in \
                            self.shared.attrs:
                        self.shared.attrs.add(receiver.attr)
                        changed = True
                # b.extend(text.encode()) on a bytearray:
                # the bytearray itself is the content, so
                # print(b) / bytes(b) carries it (round
                # 9).  A list/dict container name stays
                # clean as before (box[0] is the tainted
                # load; check_markers(texts) returns
                # names only).
                if isinstance(node, _ast.Call) and \
                        isinstance(node.func,
                                   _ast.Attribute) and \
                        node.func.attr in (
                            "extend", "append") and \
                        isinstance(node.func.value,
                                   _ast.Name) and \
                        node.func.value.id in \
                        self.shared.bytearray_vars and \
                        any(self.expr(arg)
                            for arg in node.args):
                    if node.func.value.id not in \
                            self.tainted:
                        self.tainted.add(
                            node.func.value.id)
                        changed = True
                # q.put(text): a later q.get() returns
                # the doc value (round 9, partial: the
                # queue object itself is tracked by name
                # in this file only).
                if isinstance(node, _ast.Call) and \
                        isinstance(node.func,
                                   _ast.Attribute) and \
                        node.func.attr in (
                            "put", "put_nowait") and \
                        isinstance(node.func.value,
                                   _ast.Name) and \
                        any(self.expr(arg)
                            for arg in node.args):
                    if node.func.value.id not in \
                            self.shared.queue_tainted:
                        self.shared.queue_tainted.add(
                            node.func.value.id)
                        changed = True
                # fut.set_result(text): a later
                # fut.result() returns it (round 10;
                # set_exception with a doc-derived
                # error likewise).  A clean result
                # stays clean.
                if isinstance(node, _ast.Call) and \
                        isinstance(node.func,
                                   _ast.Attribute) and \
                        node.func.attr in (
                            "set_result",
                            "set_exception") and \
                        isinstance(node.func.value,
                                   _ast.Name) and \
                        any(self.expr(arg)
                            for arg in node.args):
                    if node.func.value.id not in \
                            self.shared.future_tainted:
                        self.shared.future_tainted.add(
                            node.func.value.id)
                        changed = True
                # a.send(text) into a socketpair
                # endpoint: the peer recv() is
                # doc-derived (round 10).
                if isinstance(node, _ast.Call) and \
                        isinstance(node.func,
                                   _ast.Attribute) and \
                        node.func.attr in (
                            "send", "sendall",
                            "sendmsg") and \
                        isinstance(node.func.value,
                                   _ast.Name) and \
                        node.func.value.id in \
                        self.shared.socketpair_vars and \
                        any(self.expr(arg)
                            for arg in node.args):
                    for peer in \
                            self.shared.socketpair_vars:
                        if peer not in \
                                self.shared.socket_tainted:
                            self.shared.socket_tainted \
                                .add(peer)
                            changed = True
                # a.makefile('wb').write(text) / an
                # assigned makefile write is a send
                # into the socketpair (round 11); the
                # peer recv()/makefile read carries it.
                if isinstance(node, _ast.Call) and \
                        isinstance(node.func,
                                   _ast.Attribute) and \
                        node.func.attr in (
                            "write", "writelines") and \
                        any(self.expr(arg)
                            for arg in node.args):
                    receiver = node.func.value
                    is_pair_file = (
                        isinstance(receiver, _ast.Name)
                        and receiver.id in
                        self.shared.socket_file_vars) or (
                        isinstance(receiver, _ast.Call)
                        and getattr(receiver.func,
                                    "attr", None) ==
                        "makefile" and isinstance(
                            receiver.func.value,
                            _ast.Name) and
                        receiver.func.value.id in
                        self.shared.socketpair_vars)
                    if is_pair_file:
                        for peer in \
                                self.shared.socketpair_vars:
                            if peer not in \
                                    self.shared \
                                    .socket_tainted:
                                self.shared \
                                    .socket_tainted \
                                    .add(peer)
                                changed = True
                # heapq.heappush(h, text): h is a
                # container of the text, heappop(h)
                # returns it (round 11).  A heap of
                # lengths stays clean.  Round 19:
                # heappush(h, print) makes h a sink
                # carrier heappop(h)(text) pops;
                # heappush(h, len) stays clean.
                if isinstance(node, _ast.Call) and \
                        len(node.args) > 1 and (
                            (getattr(node.func, "attr",
                                     None) in (
                                "heappush", "heappushpop",
                                "heapreplace") and
                             isinstance(node.func,
                                        _ast.Attribute)
                             and self.std_module_of(
                                 node.func.value) ==
                             "heapq") or
                            self.std_names.get(getattr(
                                node.func, "id", None)) in (
                                ("heapq", "heappush"),
                                ("heapq", "heappushpop"),
                                ("heapq",
                                 "heapreplace"))) and \
                        isinstance(node.args[0], _ast.Name):
                    if self.expr(node.args[1]) and \
                            node.args[0].id not in \
                            self.shared.containers:
                        self.shared.containers.add(
                            node.args[0].id)
                        changed = True
                    heap_kind = self._sink_kind(
                        node.args[1])
                    if heap_kind and self.shared \
                            .sink_containers.get(
                                node.args[0].id) != \
                            heap_kind:
                        self.shared.sink_containers[
                            node.args[0].id] = heap_kind
                        self.shared.clean_containers \
                            .discard(node.args[0].id)
                        changed = True
                    if not heap_kind and isinstance(
                            node.args[1], _ast.Name) \
                            and node.args[1].id in \
                            _CLEAN_FUNCS and \
                            node.args[0].id not in \
                            self.shared.sink_containers \
                            and node.args[0].id not in \
                            self.shared.clean_containers:
                        self.shared.clean_containers \
                            .add(node.args[0].id)
                        changed = True
                # os.dup2(1, 4): fd 4 becomes the log;
                # os.dup2(3, 4) does not (round 14).
                if isinstance(node, _ast.Call) and \
                        (getattr(node.func, "attr",
                                 None) == "dup2" or
                         self.std_names.get(getattr(
                             node.func, "id", None)) ==
                         ("os", "dup2")) and \
                        len(node.args) > 1 and \
                        self._is_std_fd(node.args[0]) and \
                        isinstance(node.args[1],
                                   _ast.Constant) and \
                        isinstance(node.args[1].value,
                                   int) and \
                        node.args[1].value not in \
                        self.shared.std_fds:
                    self.shared.std_fds.add(
                        node.args[1].value)
                    changed = True
                # setattr(obj, 'x', text) stores into the
                # attribute getattr(obj, 'x') reads
                # (round 7).
                if isinstance(node, _ast.Call) and \
                        getattr(node.func, "id", None) == \
                        "setattr" and len(node.args) > 2:
                    name = _const_str(node.args[1])
                    if name is not None and \
                            self.expr(node.args[2]) and \
                            name not in self.shared.attrs:
                        self.shared.attrs.add(name)
                        changed = True
                # A sink stored in a container:
                # box = [print] / {'f': print} /
                # box.append(print) (round 7).
                if isinstance(node, _ast.Call) and \
                        isinstance(node.func,
                                   _ast.Attribute) and \
                        node.func.attr in (
                            "append", "appendleft",
                            "extend", "extendleft",
                            "insert", "add", "update",
                            "setdefault", "put",
                            "put_nowait") \
                        and node.args and \
                        isinstance(node.func.value,
                                   _ast.Name):
                    kinds = [self._sink_kind(arg)
                             for arg in node.args]
                    kinds += [self._sink_kind(elt)
                              for arg in node.args
                              if isinstance(arg, (
                                  _ast.List, _ast.Tuple,
                                  _ast.Set))
                              for elt in arg.elts]
                    for kind in kinds:
                        if kind and self.shared \
                                .sink_containers.get(
                                    node.func.value.id) \
                                != kind:
                            self.shared.sink_containers[
                                node.func.value.id] = kind
                            self.shared.clean_containers \
                                .discard(
                                    node.func.value.id)
                            changed = True
                    # d.append(len) / q.put(len): a
                    # clean-function container, whose
                    # pop()/get() is that function
                    # (round 15).
                    if not any(kinds) and all(
                            isinstance(arg, _ast.Name)
                            and arg.id in _CLEAN_FUNCS
                            for arg in node.args) and \
                            node.func.value.id not in \
                            self.shared.sink_containers \
                            and node.func.value.id not in \
                            self.shared.clean_containers:
                        self.shared.clean_containers.add(
                            node.func.value.id)
                        changed = True
                # Setter method/constructor storing a
                # parameter into an attribute:
                # c.set(text) / C(text) taints that
                # attribute for every later reader
                # (show() printing self.x, get()
                # returning it, __str__ of the instance).
                if isinstance(node, _ast.Call):
                    callee = getattr(node.func, "id", None) \
                        or getattr(node.func, "attr", None)
                    for index, stored in \
                            self.shared.setter_methods.get(
                                callee, set()):
                        arg_index = index - 1 \
                            if index >= 1 else index
                        arg = node.args[arg_index] \
                            if 0 <= arg_index < \
                            len(node.args) else None
                        if arg is not None and \
                                self.expr(arg) and \
                                stored not in \
                                self.shared.attrs:
                            self.shared.attrs.add(stored)
                            changed = True
                targets, value = [], None
                if isinstance(node, _ast.Assign):
                    targets, value = node.targets, node.value
                elif isinstance(node, _ast.AnnAssign) and \
                        node.value:
                    targets, value = [node.target], node.value
                elif isinstance(node, _ast.AugAssign):
                    targets, value = [node.target], node.value
                elif isinstance(node, (_ast.For,
                                       _ast.AsyncFor)):
                    targets, value = [node.target], node.iter
                elif isinstance(node, _ast.comprehension):
                    targets, value = [node.target], node.iter
                elif isinstance(node, _ast.withitem) and \
                        node.optional_vars:
                    targets = [node.optional_vars]
                    value = node.context_expr
                elif isinstance(node, _ast.NamedExpr):
                    targets, value = [node.target], node.value
                else:
                    continue
                if value is None:
                    continue
                value_tainted = self.expr(value) or (
                    # field(default_factory=lambda:
                    # doc_text(...)) (round 15).
                    isinstance(value, _ast.Call) and
                    any(kw.arg == "default_factory" and (
                        isinstance(kw.value,
                                   _ast.Lambda) and
                        self.expr(kw.value.body) or
                        getattr(kw.value, "id", None)
                        in self.source_funcs)
                        for kw in value.keywords)) or (
                    isinstance(node, _ast.withitem) and
                    isinstance(value, _ast.Call) and
                    getattr(value.func, "id", None) in
                    self.shared.enter_source_classes)
                value_path = self.path_expr(value) or (
                    isinstance(value, _ast.Call) and
                    self.canonical(value) == "open" and
                    bool(value.args) and
                    self.path_expr(value.args[0])) or (
                    isinstance(value, _ast.Call) and
                    getattr(value.func, "attr", None) ==
                    "open" and
                    self.path_expr(value.func.value))
                if isinstance(value, _ast.Call) and \
                        getattr(value.func, "attr", None) \
                        in ("submit", "apply_async"):
                    # A future object is not its result:
                    # fut = pool.submit(len, text) does
                    # not taint fut (round 9 clean
                    # counterpart); fut.result() is
                    # judged by future_tainted.
                    value_tainted = False
                sink = self._sink_kind(value)
                # Round 14 literal/fd facts: a path or
                # fd held in a variable, a dup2 making
                # its target the log only when its
                # source is (dup2(1, 4) yes, dup2(3, 4)
                # no), an __import__ module alias, and
                # a Popen stdin alias.
                if isinstance(value, _ast.Call) and \
                        (getattr(value.func, "attr",
                                 None) == "dup2" or
                         self.std_names.get(getattr(
                             value.func, "id", None)) ==
                         ("os", "dup2")) and \
                        len(value.args) > 1 and \
                        self._is_std_fd(value.args[0]) and \
                        isinstance(value.args[1],
                                   _ast.Constant) and \
                        isinstance(value.args[1].value,
                                   int) and \
                        value.args[1].value not in \
                        self.shared.std_fds:
                    self.shared.std_fds.add(
                        value.args[1].value)
                    changed = True
                literal_text = self._literal_str(value)
                literal_number = value.value \
                    if isinstance(value, _ast.Constant) \
                    and isinstance(value.value, int) \
                    and not isinstance(value.value,
                                       bool) else None
                if isinstance(value, _ast.Name):
                    literal_number = \
                        self.shared.literal_ints.get(
                            value.id)
                imported_module = \
                    self.std_module_of(value) \
                    if isinstance(value, _ast.Call) \
                    else None
                for target in targets:
                    if not isinstance(target, _ast.Name):
                        continue
                    if literal_text is not None and \
                            self.shared.literal_strs.get(
                                target.id) != literal_text:
                        self.shared.literal_strs[
                            target.id] = literal_text
                        changed = True
                    if literal_number is not None and \
                            self.shared.literal_ints.get(
                                target.id) != \
                            literal_number:
                        self.shared.literal_ints[
                            target.id] = literal_number
                        changed = True
                    if imported_module and \
                            self.std_modules.get(
                                target.id) != \
                            imported_module:
                        self.std_modules[target.id] = \
                            imported_module
                        changed = True
                    if self._is_std_fd(value) and \
                            target.id not in \
                            self.shared.std_fd_vars:
                        self.shared.std_fd_vars.add(
                            target.id)
                        changed = True
                    if isinstance(value, _ast.Attribute) \
                            and value.attr == "stdin" \
                            and self._is_popen_expr(
                                value.value) and \
                            self.shared.sink_aliases.get(
                                target.id) != "stream":
                        self.shared.sink_aliases[
                            target.id] = "stream"
                        changed = True
                # box = [print] / {'f': print}: a sink
                # inside a container literal (round 7).
                container_sink = None
                container_elts = []
                if isinstance(value, (_ast.List, _ast.Tuple,
                                      _ast.Set)):
                    container_elts = list(value.elts)
                elif isinstance(value, _ast.Dict):
                    container_elts = list(value.values)
                elif isinstance(value, _ast.Call) and \
                        value.args and isinstance(
                            value.args[0],
                            (_ast.List, _ast.Tuple,
                             _ast.Set)):
                    # deque([print]) / deque([len])
                    # (round 15).
                    container_elts = list(
                        value.args[0].elts)
                elif isinstance(value, _ast.Call) and \
                        value.args and isinstance(
                            value.args[0], _ast.Dict):
                    # ChainMap({'f': print}) /
                    # dict({'f': print}) (round 17).
                    container_elts = list(
                        value.args[0].values)
                elif isinstance(value, _ast.Call) and \
                        value.keywords:
                    # SimpleNamespace(f=print) /
                    # dict(f=print) (round 17).
                    container_elts = [
                        kw.value for kw in
                        value.keywords]
                elif isinstance(value, _ast.Call) and \
                        len(value.args) > 1 and (
                            (getattr(value.func, "attr",
                                     None) in (
                                "nlargest",
                                "nsmallest")
                             and isinstance(
                                 value.func,
                                 _ast.Attribute)
                             and self.std_module_of(
                                 value.func.value)
                             == "heapq")
                            or self.std_names.get(
                                getattr(value.func,
                                        "id", None))
                            in (("heapq", "nlargest"),
                                ("heapq",
                                 "nsmallest"))) and \
                        isinstance(value.args[1],
                                   (_ast.List,
                                    _ast.Tuple,
                                    _ast.Set)):
                    # Round 20: r = heapq.nlargest(
                    # 1, [print]); r[0](text) -- the
                    # result carries the iterable's
                    # elements; r of len is clean.
                    container_elts = list(
                        value.args[1].elts)
                entries = self._carrier_entries(value)
                if entries is not None:
                    # Assigned direct carrier (round
                    # 18): defaultdict(None,
                    # {'f': print}) and kin, as the
                    # dict/kwargs spellings above.
                    container_elts = [
                        entry_value for _key,
                        entry_value in entries]
                for elt in container_elts:
                    container_sink = \
                        container_sink or \
                        self._entry_sink(elt)
                if container_sink is None and \
                        isinstance(value, _ast.Attribute) \
                        and value.attr in (
                            "__members__",
                            "_member_map_") \
                        and isinstance(value.value,
                                       _ast.Name):
                    # d = E.__members__; d['F'].value
                    # (text) (round 18; _member_map_
                    # round 19).
                    container_sink = \
                        self._carrier_sink(value)
                # Round 19: an assigned .data/.copy()
                # holder (data = d.data; c =
                # p.copy()) carries the holder's
                # sink/clean container kind, and an
                # Enum carrier (members = list(E),
                # for member in E) carries a
                # sink-valued / doc-valued member.
                holder_base = None
                if isinstance(value, _ast.Attribute) \
                        and value.attr == "data":
                    holder_base = value.value
                elif isinstance(value, _ast.Call) and \
                        isinstance(value.func,
                                   _ast.Attribute) and \
                        value.func.attr == "copy" and \
                        not value.args and \
                        not value.keywords:
                    holder_base = value.func.value
                if isinstance(holder_base, _ast.Name):
                    if container_sink is None:
                        container_sink = self.shared \
                            .sink_containers.get(
                                holder_base.id)
                    if holder_base.id in \
                            self.shared.clean_containers \
                            and container_sink is None:
                        container_elts = container_elts \
                            or [_ast.Name(
                                id="len",
                                ctx=_ast.Load())]
                enum_order = self._enum_member_order(
                    value)
                if enum_order is not None:
                    for member in enum_order[0]:
                        container_sink = \
                            container_sink or \
                            self._sink_kind(member)
                        if self.expr(member):
                            value_tainted = True
                # Round 22: an assigned slice holder
                # (h = UserList([print]).data[:];
                # h[0](text)) carries the sliced
                # carrier's element sink; a slice
                # of len carries none.
                if container_sink is None and \
                        isinstance(value, _ast.Subscript) \
                        and isinstance(value.slice,
                                       _ast.Slice):
                    container_sink = \
                        self._carrier_sink(value)
                # Round 23: an assigned
                # __getitem__(slice(...)) holder
                # (h = UserList([print]).data
                # .__getitem__(slice(None));
                # h[0](text)) carries the sliced
                # carrier's element sink; a slice
                # of len carries none.
                if container_sink is None and \
                        isinstance(value, _ast.Call) \
                        and isinstance(
                            value.func,
                            _ast.Attribute) and \
                        value.func.attr == \
                        "__getitem__" and value.args \
                        and (isinstance(
                            value.args[0], _ast.Slice)
                            or (isinstance(
                                value.args[0],
                                _ast.Call) and
                                getattr(
                                    value.args[0]
                                    .func, "id",
                                    None) == "slice")):
                    container_sink = \
                        self._carrier_sink(value)
                # Round 24: an assigned
                # operator.getitem slice holder
                # (h = operator.getitem(
                # UserList([print]).data,
                # slice(None)); h[0](text))
                # carries the sliced carrier's
                # element sink; a slice of len
                # carries none.  Round 25: the
                # partial(operator.getitem, ...)
                # and operator.itemgetter(slice
                # (None)) spellings likewise.
                application = \
                    self._getitem_application(value)
                if container_sink is None and \
                        application is not None \
                        and self._is_slice_key(
                            application[1]):
                    container_sink = \
                        self._carrier_sink(value)
                # Round 21: a loop/comprehension
                # variable over literal elements is
                # judged by those elements, as the
                # round-20 function consumers are:
                # for s in [sys.stdout] (and the
                # listcomp/genexp/setcomp spellings)
                # makes s the log stream, so
                # methodcaller('write', text)(s) and
                # s.write(text) sink; a non-std
                # stream element stays clean.  An
                # assigned stream container likewise.
                if isinstance(node, (_ast.For,
                                     _ast.AsyncFor,
                                     _ast.comprehension)):
                    if isinstance(value, (_ast.List,
                                          _ast.Tuple,
                                          _ast.Set)):
                        loop_elts = list(value.elts)
                    elif isinstance(value, _ast.Dict):
                        loop_elts = [
                            key for key in value.keys
                            if key is not None]
                    elif isinstance(value, _ast.Name) \
                            and self.shared \
                            .sink_containers.get(
                                value.id) == "stream":
                        loop_elts = [value]
                    else:
                        loop_elts = []
                    for target in targets:
                        # Round 24: a starred or
                        # nested loop target (for
                        # s, *_ in [[sys.stdout]])
                        # binds by the same unpacking
                        # mapping as an assignment.
                        pairs = []
                        for elt in loop_elts:
                            pairs += _unpack_pairs(
                                target, elt)
                        for name, elt in pairs:
                            if isinstance(
                                    elt, _ast.Starred):
                                elt = elt.value
                            if (self._is_std_stream(elt)
                                    or isinstance(
                                        elt, _ast.Name)
                                    and self.shared
                                    .sink_containers
                                    .get(elt.id) ==
                                    "stream") and \
                                    self.shared \
                                    .sink_aliases.get(
                                        name) != \
                                    "stream":
                                self.shared \
                                    .sink_aliases[name] \
                                    = "stream"
                                changed = True
                # Round 22: an unpacked stream
                # element (s, = [sys.stdout];
                # methodcaller('write', text)(s))
                # is the log stream, judged on the
                # literal elements as the loop
                # variable is; a non-std element
                # stays clean.  Round 23: a
                # starred target absorbs the
                # remainder, so s, *_ =
                # [sys.stdout] and *_, s =
                # [sys.stdout] likewise make s the
                # log stream -- prefix targets map
                # to the first literal elements
                # and suffix targets after the
                # starred one to the last; a
                # non-std element stays clean.
                # Round 24: a nested unpacking
                # ((s, *_), = [[sys.stdout]])
                # binds s the same way.
                if isinstance(node, _ast.Assign) and \
                        isinstance(value, (_ast.List,
                                          _ast.Tuple)):
                    for target in targets:
                        if not isinstance(
                                target, (_ast.Tuple,
                                         _ast.List)):
                            continue
                        for name, elt in \
                                _unpack_pairs(
                                    target, value):
                            if isinstance(
                                    elt, _ast.Starred):
                                elt = elt.value
                            if self._is_std_stream(
                                    elt) and \
                                    self.shared \
                                    .sink_aliases.get(
                                        name) != \
                                    "stream":
                                self.shared \
                                    .sink_aliases[
                                        name] \
                                    = "stream"
                                changed = True
                # Round 25: an unpacked getitem
                # slice element (h, = operator
                # .getitem(UserList([print])
                # .data, slice(None)); h(text),
                # and the partial(operator
                # .getitem, ...) / operator
                # .itemgetter(slice(None))
                # spellings) is the sliced
                # carrier's element sink; a
                # carrier of len registers none.
                if isinstance(node, _ast.Assign):
                    application = self \
                        ._getitem_application(value)
                    if application is not None and \
                            self._is_slice_key(
                                application[1]):
                        unpacked_sink = self \
                            ._carrier_sink(value)
                        if unpacked_sink:
                            for target in targets:
                                if not isinstance(
                                        target,
                                        (_ast.Tuple,
                                         _ast.List)):
                                    continue
                                for name_node in \
                                        _ast.walk(
                                            target):
                                    if isinstance(
                                            name_node,
                                            _ast.Name) \
                                            and isinstance(
                                                name_node
                                                .ctx,
                                                _ast.Store) \
                                            and self.shared \
                                            .sink_aliases \
                                            .get(
                                                name_node
                                                .id) != \
                                            unpacked_sink:
                                        self.shared \
                                            .sink_aliases[
                                                name_node
                                                .id] = \
                                            unpacked_sink
                                        changed = True
                if container_sink is None:
                    owner = \
                        self._getclosurevars_owner(value)
                    if owner is not None and isinstance(
                            value, _ast.Attribute):
                        # d = getclosurevars(g)
                        # .nonlocals; d['out'](text).
                        container_sink = \
                            self._func_captured_sink(
                                owner)
                container_clean = bool(
                    container_elts) and not \
                    container_sink and all(
                        isinstance(elt, _ast.Name)
                        and elt.id in _CLEAN_FUNCS
                        for elt in container_elts)
                is_logger = self._is_getlogger_call(value) or \
                    self._is_logger_adapter_call(value) or \
                    (isinstance(value, _ast.Name) and
                     value.id in self.shared.logger_vars)
                # a, b = socket.socketpair() (round
                # 10): both endpoints are tracked; a
                # doc send into one taints peer recv.
                if isinstance(value, _ast.Call) and (
                        getattr(value.func, "attr",
                                None) == "socketpair" or
                        self.std_names.get(getattr(
                            value.func, "id", None)) ==
                        ("socket", "socketpair")):
                    for target in targets:
                        for name_node in _ast.walk(target):
                            if isinstance(
                                    name_node, _ast.Name) \
                                    and isinstance(
                                        name_node.ctx,
                                        _ast.Store) and \
                                    name_node.id not in \
                                    self.shared \
                                    .socketpair_vars:
                                self.shared \
                                    .socketpair_vars.add(
                                        name_node.id)
                                changed = True
                # f = b.makefile('rb') (round 11): f
                # is a socketpair file; its read is
                # the content once a doc send taints
                # the peer, its write is a send.
                if isinstance(value, _ast.Call) and \
                        getattr(value.func, "attr",
                                None) == "makefile" and \
                        isinstance(value.func.value,
                                   _ast.Name) and \
                        value.func.value.id in \
                        self.shared.socketpair_vars:
                    for target in targets:
                        if isinstance(target, _ast.Name):
                            if target.id not in \
                                    self.shared \
                                    .socket_file_vars:
                                self.shared \
                                    .socket_file_vars.add(
                                        target.id)
                                changed = True
                            if value.func.value.id in \
                                    self.shared \
                                    .socket_tainted and \
                                    target.id not in \
                                    self.shared \
                                    .socket_file_tainted:
                                self.shared \
                                    .socket_file_tainted \
                                    .add(target.id)
                                changed = True
                # r = weakref.ref(print); r()(text),
                # and cv = inspect.getclosurevars(g);
                # cv.nonlocals['out'](text) (round 18).
                # Round 24: an assigned extraction
                # of a weakref element from a
                # literal container (r = {'r':
                # weakref.ref(print)}.get('r');
                # r()(text), and the itemgetter /
                # subscript / next-values spellings)
                # is a weakref holder as the direct
                # ref is; a weakref of len / of a
                # clean value registers none, and
                # an extraction from an assigned
                # container this file does not name
                # registers none (declared
                # residual).
                referents = [
                    self._weakref_referent(obj)
                    for obj in
                    self._weakref_object_exprs(value)]
                referents = [
                    ref for ref in referents
                    if ref is not None]
                if referents:
                    ref_sink = None
                    for referent in referents:
                        ref_sink = ref_sink or \
                            self._sink_kind(referent)
                    for target in targets:
                        if not isinstance(
                                target, _ast.Name):
                            continue
                        if ref_sink and self.shared \
                                .weakref_sink_vars.get(
                                    target.id) != \
                                ref_sink:
                            self.shared \
                                .weakref_sink_vars[
                                    target.id] = ref_sink
                            changed = True
                        if any(self.expr(ref)
                               for ref in referents) \
                                and target.id not in \
                                self.shared \
                                .weakref_tainted_vars:
                            self.shared \
                                .weakref_tainted_vars \
                                .add(target.id)
                            changed = True
                owner = self._getclosurevars_owner(
                    value) if isinstance(
                        value, _ast.Call) else None
                if owner is not None:
                    for target in targets:
                        if isinstance(
                                target, _ast.Name) and \
                                self.shared \
                                .getclosurevars_vars.get(
                                    target.id) != owner:
                            self.shared \
                                .getclosurevars_vars[
                                    target.id] = owner
                            changed = True
                # m = operator.methodcaller('write',
                # text): m(sys.stdout) sinks (round
                # 10); f = operator.attrgetter(
                # 'write')(sys.stdout): f is the
                # stream write sink itself.
                if isinstance(value, _ast.Call):
                    callee_attr = getattr(
                        value.func, "attr", None)
                    callee_id = getattr(
                        value.func, "id", None)
                    is_methodcaller = \
                        callee_attr == "methodcaller" or \
                        self.std_names.get(callee_id) == \
                        ("operator", "methodcaller")
                    if is_methodcaller and value.args:
                        method = _const_str(value.args[0])
                        carries = any(
                            self.expr(arg)
                            for arg in value.args[1:]) or \
                            any(self.expr(kw.value)
                                for kw in value.keywords)
                        for target in targets:
                            if isinstance(
                                    target, _ast.Name) and \
                                    self.shared \
                                    .methodcaller_vars.get(
                                        target.id) != (
                                        method, carries):
                                self.shared \
                                    .methodcaller_vars[
                                        target.id] = (
                                        method, carries)
                                changed = True
                    # g = operator.attrgetter(
                    # 'stdout.write'); g(sys)(text)
                    # (round 16).
                    if (callee_attr == "attrgetter" or
                            self.std_names.get(
                                callee_id) ==
                            ("operator",
                             "attrgetter")) and \
                            value.args:
                        getter = _const_str(
                            value.args[0])
                        for target in targets:
                            if isinstance(
                                    target, _ast.Name) \
                                    and getter is not \
                                    None and self.shared \
                                    .attrgetter_vars.get(
                                        target.id) != \
                                    getter:
                                self.shared \
                                    .attrgetter_vars[
                                        target.id] = \
                                    getter
                                changed = True
                    # g = operator.itemgetter('f');
                    # g({'f': print})(text)
                    # (round 17).
                    if (callee_attr == "itemgetter" or
                            self.std_names.get(
                                callee_id) ==
                            ("operator",
                             "itemgetter")) and                             value.args:
                        for target in targets:
                            if isinstance(
                                    target, _ast.Name)                                     and self.shared                                     .itemgetter_vars.get(
                                        target.id) is not                                     value.args[0]:
                                self.shared                                     .itemgetter_vars[
                                        target.id] =                                     value.args[0]
                                changed = True
                    inner = value.func
                    if isinstance(inner, _ast.Call) and                             value.args and (
                                getattr(inner.func, "attr",
                                        None) ==
                                "attrgetter" or
                                self.std_names.get(
                                    getattr(inner.func,
                                            "id", None)) ==
                                ("operator",
                                 "attrgetter")) and \
                            inner.args and _const_str(
                                inner.args[0]) in (
                                "write", "writelines") and \
                            self._is_std_stream(
                                value.args[0]):
                        for target in targets:
                            if isinstance(
                                    target, _ast.Name) and \
                                    self.shared \
                                    .sink_aliases.get(
                                        target.id) != \
                                    "write":
                                self.shared.sink_aliases[
                                    target.id] = "write"
                                changed = True
                # Round 19: p = partial(
                # methodcaller('write', text)) /
                # p = partial(m, sys.stdout) for an
                # assigned methodcaller m; p(stream)
                # sinks when the bound or passed
                # stream is the log.  A clean
                # argument or a bound non-std stream
                # stays clean.
                if isinstance(value, _ast.Call) and \
                        value.args and (
                            getattr(value.func, "id",
                                    None) == "partial" or
                            self.std_names.get(getattr(
                                value.func, "id", None))
                            == ("functools", "partial")
                            or (getattr(value.func,
                                        "attr", None)
                                == "partial" and
                                self.std_module_of(
                                    value.func.value)
                                == "functools")):
                    # Round 21: p = partial(weakref
                    # .ref(print)) / partial(operator
                    # .call, weakref.ref(print));
                    # p()(text) dereferences.
                    partial_kind = \
                        self._partial_result_sink(value)
                    if partial_kind:
                        for target in targets:
                            if isinstance(
                                    target, _ast.Name) \
                                    and self.shared \
                                    .partial_weakref_sink_vars \
                                    .get(target.id) != \
                                    partial_kind:
                                self.shared \
                                    .partial_weakref_sink_vars[
                                        target.id] = \
                                    partial_kind
                                changed = True
                    mc_spec = _methodcaller_spec(
                        value.args[0], self)
                    if mc_spec is not None:
                        bound_std = None
                        if len(value.args) > 1:
                            bound_std = \
                                self._is_std_stream(
                                    value.args[1])
                        record = (mc_spec[0],
                                  mc_spec[1], bound_std)
                        for target in targets:
                            if isinstance(
                                    target, _ast.Name) \
                                    and self.shared \
                                    .partial_methodcaller_vars \
                                    .get(target.id) != \
                                    record:
                                self.shared \
                                    .partial_methodcaller_vars[
                                        target.id] = record
                                changed = True
                for target in targets:
                    if isinstance(target, _ast.Attribute) \
                            and value_tainted and \
                            target.attr not in \
                            self.shared.attrs:
                        self.shared.attrs.add(target.attr)
                        changed = True
                    # self.f = print; self.f(text).
                    if isinstance(target, _ast.Attribute) \
                            and sink and self.shared \
                            .sink_attrs.get(target.attr) \
                            != sink:
                        self.shared.sink_attrs[
                            target.attr] = sink
                        changed = True
                    if isinstance(target, _ast.Name) and \
                            container_sink and self.shared \
                            .sink_containers.get(
                                target.id) != \
                            container_sink:
                        self.shared.sink_containers[
                            target.id] = container_sink
                        self.shared.clean_containers \
                            .discard(target.id)
                        changed = True
                    if isinstance(target, _ast.Name) and \
                            container_clean and \
                            target.id not in self.shared \
                            .sink_containers and \
                            target.id not in self.shared \
                            .clean_containers:
                        self.shared.clean_containers.add(
                            target.id)
                        changed = True
                    if isinstance(target, _ast.Subscript) \
                            and value_tainted and \
                            isinstance(target.value,
                                       _ast.Name) and \
                            target.value.id not in \
                            self.shared.containers:
                        self.shared.containers.add(
                            target.value.id)
                        changed = True
                    # self.__dict__['x'] = text /
                    # vars(self)['x'] = text /
                    # globals()['x'] = text: the named
                    # attribute/global carries it (round 7).
                    # globals()['show'] = print stores a
                    # sink under that name instead: a later
                    # show(text) or globals()['show'](text)
                    # sinks (round 8).
                    if isinstance(target, _ast.Subscript) \
                            and (value_tainted or sink):
                        base = target.value
                        key = _const_str(target.slice)
                        is_dict_store = (
                            isinstance(base,
                                       _ast.Attribute)
                            and base.attr == "__dict__") or (
                            isinstance(base, _ast.Call)
                            and getattr(base.func, "id",
                                        None) in (
                                "vars", "globals",
                                "locals"))
                        if is_dict_store and key is not None:
                            if value_tainted:
                                if key not in \
                                        self.shared.attrs:
                                    self.shared.attrs.add(
                                        key)
                                    changed = True
                                if key not in \
                                        self.shared.globals:
                                    self.shared.globals.add(
                                        key)
                                    changed = True
                            if sink and self.shared \
                                    .sink_aliases.get(key) \
                                    != sink:
                                self.shared.sink_aliases[
                                    key] = sink
                                changed = True
                            if sink and self.shared \
                                    .sink_attrs.get(key) \
                                    != sink:
                                self.shared.sink_attrs[
                                    key] = sink
                                changed = True
                    # Property setter: c.x = text stores
                    # into the underlying self._x.
                    if isinstance(target, _ast.Attribute) \
                            and value_tainted:
                        for stored in \
                                self.shared.setter_attrs.get(
                                    target.attr, set()):
                            if stored not in \
                                    self.shared.attrs:
                                self.shared.attrs.add(stored)
                                changed = True
                    # __setitem__ storing into an attribute:
                    # c[k] = text taints self._x.
                    if isinstance(target, _ast.Subscript) \
                            and value_tainted and \
                            isinstance(target.value,
                                       _ast.Name):
                        cls = self.shared.instance_classes \
                            .get(target.value.id)
                        for stored in \
                                self.shared.setitem_attrs.get(
                                    cls, set()):
                            if stored not in \
                                    self.shared.attrs:
                                self.shared.attrs.add(stored)
                                changed = True
                    # Instance variable of a known class,
                    # partial(...) alias, and decorator
                    # application alias (round 6).
                    if isinstance(target, _ast.Name) and \
                            isinstance(value, _ast.Call):
                        callee_name = getattr(
                            value.func, "id", None)
                        if callee_name in \
                                self.shared.class_names and \
                                self.shared.instance_classes \
                                .get(target.id) != callee_name:
                            self.shared.instance_classes[
                                target.id] = callee_name
                            changed = True
                        # g = sink(): remember the callee
                        # so g.send(text) can be judged
                        # against generator-sink
                        # functions (round 9).
                        callee_any = callee_name or \
                            getattr(value.func, "attr",
                                    None)
                        if callee_any == "bytearray" and \
                                target.id not in \
                                self.shared.bytearray_vars:
                            self.shared.bytearray_vars.add(
                                target.id)
                            changed = True
                        if callee_any and self.shared \
                                .call_instances.get(
                                    target.id) != callee_any:
                            self.shared.call_instances[
                                target.id] = callee_any
                            changed = True
                        # libc = ctypes.CDLL(...): its
                        # .write(1, ...) is the log
                        # (round 9).
                        if callee_any in (
                                "CDLL", "WinDLL", "OleDLL",
                                "PyDLL") and target.id not in \
                                self.shared.cdll_vars:
                            self.shared.cdll_vars.add(
                                target.id)
                            changed = True
                        # fut = pool.submit(...): a later
                        # fut.result() carries the
                        # result value (round 9).
                        if _future_call_tainted(value,
                                                self) and \
                                target.id not in \
                                self.shared.future_tainted:
                            self.shared.future_tainted.add(
                                target.id)
                            changed = True
                        callee_attr = getattr(
                            value.func, "attr", None)
                        is_partial = callee_name in (
                                "partial", "partialmethod",
                                "staticmethod",
                                "classmethod") \
                            or self.std_names.get(
                                callee_name) in (
                                ("functools", "partial"),
                                ("functools",
                                 "partialmethod")) or \
                            (callee_attr in (
                                "partial", "partialmethod")
                             and self.std_module_of(
                                 value.func.value) ==
                             "functools")
                        # Round 9: go =
                        # partialmethod(helper) /
                        # staticmethod(helper) aliases
                        # the helper, as partial(helper)
                        # did; partialmethod(print) is a
                        # sink alias via _sink_kind.
                        if is_partial and value.args:
                            inner = value.args[0]
                            inner_kind = self._sink_kind(inner)
                            if inner_kind and \
                                    self.shared.sink_aliases \
                                    .get(target.id) != \
                                    inner_kind:
                                self.shared.sink_aliases[
                                    target.id] = inner_kind
                                changed = True
                            inner_name = getattr(
                                inner, "id", None) or \
                                getattr(inner, "attr", None)
                            if inner_name and \
                                    self.shared.partial_aliases \
                                    .get(target.id) != \
                                    inner_name:
                                self.shared.partial_aliases[
                                    target.id] = inner_name
                                changed = True
                        wrapper = self.shared.deco_returns \
                            .get(callee_name)
                        if wrapper and \
                                self.shared.partial_aliases \
                                .get(target.id) != wrapper:
                            self.shared.partial_aliases[
                                target.id] = wrapper
                            changed = True
                    # box = {'m': text} / box = [text]:
                    # the container itself is tainted, and
                    # subscript stores above cover the rest.
                    for name in _ast.walk(target):
                        if not isinstance(name, _ast.Name) \
                                or not isinstance(
                                    name.ctx, _ast.Store):
                            continue
                        if name.id in _CLEAN_FUNCS | \
                                {"print", "vars", "locals",
                                 "globals", "map",
                                 "input", "help",
                                 "filter", "sorted"} and \
                                name.id not in self.shadowed:
                            self.shadowed.add(name.id)
                            changed = True
                        if value_tainted and \
                                name.id not in self.tainted:
                            self.tainted.add(name.id)
                            changed = True
                            if is_class and \
                                    name.id not in \
                                    self.shared.attrs:
                                # Class attribute: C.TEXT /
                                # self.TEXT load by attr.
                                self.shared.attrs.add(name.id)
                            if name.id in global_names and \
                                    name.id not in \
                                    self.shared.globals:
                                self.shared.globals.add(
                                    name.id)
                            if name.id in nonlocal_names \
                                    and name.id not in \
                                    self.shared.globals:
                                # nonlocal holder; holder
                                # = text inside a nested
                                # function: the enclosing
                                # scope reads the doc value
                                # back (round 9).
                                self.shared.globals.add(
                                    name.id)
                                changed = True
                        if value_path and \
                                name.id not in \
                                self.path_tainted:
                            self.path_tainted.add(name.id)
                            changed = True
                        if sink and \
                                self.shared.sink_aliases.get(
                                    name.id) != sink:
                            self.shared.sink_aliases[
                                name.id] = sink
                            changed = True
                        if is_logger and \
                                name.id not in \
                                self.shared.logger_vars:
                            self.shared.logger_vars.add(
                                name.id)
                            changed = True
                        if isinstance(value, _ast.Name):
                            canon = self.aliases.get(
                                value.id, value.id)
                            if canon in ("doc_text", "read") \
                                    and name.id not in \
                                    self.source_funcs:
                                self.source_funcs.add(name.id)
                                changed = True
                            elif canon in self.param_funcs \
                                    and name.id not in \
                                    self.param_funcs:
                                self.param_funcs.add(name.id)
                                changed = True
                            elif canon in self.source_funcs \
                                    and name.id not in \
                                    self.source_funcs:
                                self.source_funcs.add(name.id)
                                changed = True
                        if isinstance(value, _ast.Lambda):
                            params = [a.arg for a in
                                      list(value.args.args) +
                                      list(value.args
                                           .kwonlyargs)]
                            clean = self._child(self.tainted)
                            for param in params:
                                clean.tainted.discard(param)
                                clean.clean_names.discard(
                                    param)
                            for param, default in \
                                    _lambda_defaults(value):
                                if self.expr(default):
                                    clean.tainted.add(param)
                            if clean.expr(value.body):
                                if name.id not in \
                                        self.source_funcs:
                                    self.source_funcs.add(
                                        name.id)
                                    changed = True
                            else:
                                seeded = self._child(
                                    self.tainted | set(params))
                                for param in params:
                                    seeded.clean_names.discard(
                                        param)
                                if seeded.expr(value.body) \
                                        and name.id not in \
                                        self.param_funcs:
                                    self.param_funcs.add(
                                        name.id)
                                    changed = True
            if not changed:
                break


def _future_call_tainted(node, taint):
    """submit/apply_async/map call whose result value is
    doc-derived (round 9): pool.submit(doc_text, path),
    pool.submit(lambda: text), pool.submit(helper, text)
    where helper returns its parameter, executor.map of
    a tainted iterable.  A clean callee washes it:
    pool.submit(len, text).result() is a scalar."""
    if not isinstance(node, _ast.Call):
        return False
    attr = getattr(node.func, "attr", None)
    if attr not in ("submit", "apply_async", "map") or \
            not node.args:
        return False
    callee, rest = node.args[0], list(node.args[1:])
    callee_name = getattr(callee, "id", None)
    if callee_name in _CLEAN_FUNCS and \
            callee_name not in taint.shadowed:
        return False
    canonical = taint.aliases.get(callee_name, callee_name)
    if canonical in ("doc_text", "read"):
        if rest:
            value = _const_str(rest[0])
            return value is None or value in taint.owned
        return True
    if callee_name in taint.source_funcs or \
            getattr(callee, "attr", None) in \
            taint.source_funcs:
        return True
    if isinstance(callee, _ast.Lambda):
        inner = taint._child(taint.tainted)
        _seed_lambda(inner, callee, node, taint)
        for param, arg in zip(_params_of(callee), rest):
            if taint.expr(arg):
                inner.tainted.add(param)
        # map(lambda x: x, [text]): the parameter takes
        # the iterable's elements, not the iterable.
        params = _params_of(callee)
        if attr == "map" and params and any(
                taint.expr(arg) for arg in rest):
            inner.tainted.add(params[0])
        return inner.expr(callee.body)
    if callee_name in taint.param_funcs:
        return any(taint.expr(arg) for arg in rest)
    # Unknown callee carrying a doc-derived argument:
    # its return value is conservatively doc-derived,
    # as for any unknown call.
    return any(taint.expr(arg) for arg in rest) or \
        any(taint.expr(kw.value) for kw in node.keywords)


def _lambda_defaults(node):
    args = node.args
    pairs = []
    positional = list(args.args)
    defaults = list(args.defaults)
    for arg, default in zip(
            positional[len(positional) - len(defaults):],
            defaults):
        pairs.append((arg.arg, default))
    for arg, default in zip(args.kwonlyargs,
                            args.kw_defaults):
        if default is not None:
            pairs.append((arg.arg, default))
    return pairs


def _seed_lambda(inner, func, node, taint):
    params = [a.arg for a in list(func.args.posonlyargs) +
              list(func.args.args) +
              list(func.args.kwonlyargs)]
    for param in params + [
            a.arg for a in (func.args.vararg,
                            func.args.kwarg) if a]:
        if param in _CLEAN_FUNCS | {"print", "vars",
                                    "locals", "globals",
                                    "map", "input",
                                    "help", "filter",
                                    "sorted"}:
            inner.shadowed.add(param)
    # A lambda parameter shadows an outer tainted
    # name of the same spelling (round 13); only a
    # tainted argument/default below re-taints it.
    for param in params + [
            a.arg for a in (func.args.vararg,
                            func.args.kwarg) if a]:
        inner.tainted.discard(param)
        inner.clean_names.discard(param)
    for param, arg in zip(params, node.args):
        if taint.expr(arg):
            inner.tainted.add(param)
    if func.args.vararg is not None and any(
            taint.expr(arg)
            for arg in node.args[len(params):]):
        inner.tainted.add(func.args.vararg.arg)
    if func.args.kwarg is not None and any(
            taint.expr(kw.value) for kw in node.keywords):
        inner.tainted.add(func.args.kwarg.arg)
    for kw in node.keywords:
        if kw.arg in params and taint.expr(kw.value):
            inner.tainted.add(kw.arg)
    for param, default in _lambda_defaults(func):
        if taint.expr(default):
            inner.tainted.add(param)


def _scope_nodes(scope):
    """Nodes of one scope, not descending into a nested
    function/class (each is its own scope)."""
    stack, nodes = [scope], []
    while stack:
        current = stack.pop()
        nodes.append(current)
        for child in _ast.iter_child_nodes(current):
            if isinstance(child, (_ast.FunctionDef,
                                  _ast.AsyncFunctionDef,
                                  _ast.ClassDef)) and \
                    child is not scope:
                # The nested scope's name binds here and
                # its decorators/defaults/bases evaluate
                # here; its body is its own scope.
                nodes.append(child)
                header = list(child.decorator_list)
                if isinstance(child, _ast.ClassDef):
                    header += list(child.bases) + \
                        [kw.value for kw in child.keywords]
                else:
                    header += list(child.args.defaults) + \
                        [d for d in child.args.kw_defaults
                         if d is not None]
                for part in header:
                    nodes.extend(_ast.walk(part))
                continue
            stack.append(child)
    return nodes


def _all_scopes(tree):
    """[(node, parent_node)] for module/class/function."""
    scopes = [(tree, None)]
    stack = [(tree, tree)]
    while stack:
        node, scope = stack.pop()
        for child in _ast.iter_child_nodes(node):
            if isinstance(child, (_ast.FunctionDef,
                                  _ast.AsyncFunctionDef,
                                  _ast.ClassDef)):
                scopes.append((child, scope))
                stack.append((child, child))
            else:
                stack.append((child, scope))
    return scopes


def _params_of(node):
    args = node.args
    return [a.arg for a in list(args.posonlyargs) +
            list(args.args) + list(args.kwonlyargs)]


def _all_params(node):
    args = node.args
    names = _params_of(node)
    if args.vararg is not None:
        names.append(args.vararg.arg)
    if args.kwarg is not None:
        names.append(args.kwarg.arg)
    return names


def _sink_args_match(spec, args, keywords, offset, taint):
    """True if a call's arguments reach a helper's sink
    parameter(s): positional indices, keyword names, a
    *args sink (any positional from its index on), or a
    **kwargs sink (any keyword value)."""
    indices, kw_names, vararg_index, kwarg_sink = spec
    for i, arg in enumerate(args):
        if (i + offset in indices or
                (vararg_index is not None and
                 i + offset >= vararg_index)) and \
                taint.expr(arg):
            return True
    for kw in keywords:
        if (kw.arg is None or kw.arg in kw_names or
                kwarg_sink) and taint.expr(kw.value):
            return True
    return False



def _decorator_names(node):
    names = []
    for deco in node.decorator_list:
        if isinstance(deco, _ast.Name):
            names.append(deco.id)
        elif isinstance(deco, _ast.Attribute):
            names.append(deco.attr)
        elif isinstance(deco, _ast.Call):
            names.append(getattr(deco.func, "id", None) or
                         getattr(deco.func, "attr", None))
    return [name for name in names if name]


def _self_attrs_in(node, self_name):
    """Attributes read off self_name in an expression,
    including iter(self.x) / list(self.x) wrappers."""
    found = set()
    for sub in _ast.walk(node):
        if isinstance(sub, _ast.Attribute) and \
                isinstance(sub.value, _ast.Name) and \
                sub.value.id == self_name:
            found.add(sub.attr)
    return found


def _analyze_classes_syntax(tree, shared):
    """Syntactic class-flow facts (round 6): class and
    method names, static/class/property/setter kinds,
    setter methods and property setters storing a
    parameter into an attribute, methods returning an
    attribute, __str__/__iter__/__getitem__ reading an
    attribute, descriptor classes, decorator wrappers.
    Source-returning variants are classified after the
    first taint pass in _analyze_classes_source."""
    descriptor_attr = {}
    # Round 15 syntactic facts: function defaults
    # (f.__defaults__/__kwdefaults__), closure
    # captures of a doc source or a sink
    # (outer().__closure__[0].cell_contents), and
    # dataclass generated __repr__/__init__ fields.
    for node in _ast.walk(tree):
        if isinstance(node, (_ast.FunctionDef,
                             _ast.AsyncFunctionDef)):
            shared.func_defaults[node.name] = list(
                node.args.defaults)
            shared.func_kwdefaults[node.name] = {
                arg.arg: default for arg, default in
                zip(node.args.kwonlyargs,
                    node.args.kw_defaults)
                if default is not None}
            # Parameter defaults by name (round 16:
            # inspect.signature(f).parameters['x']
            # .default).
            params = {}
            positional = list(node.args.posonlyargs) + \
                list(node.args.args)
            if node.args.defaults:
                for arg, default in zip(
                        positional[
                            -len(node.args.defaults):],
                        node.args.defaults):
                    params[arg.arg] = default
            for arg, default in zip(
                    node.args.kwonlyargs,
                    node.args.kw_defaults):
                if default is not None:
                    params[arg.arg] = default
            shared.func_param_defaults[node.name] = \
                params
            # Annotations by parameter (round 17:
            # f.__annotations__['x'](text),
            # typing.get_type_hints(f)['x']).
            annotations = {}
            for arg in list(node.args.posonlyargs) + \
                    list(node.args.args) + \
                    list(node.args.kwonlyargs):
                if arg.annotation is not None:
                    annotations[arg.arg] = \
                        arg.annotation
            for arg in (node.args.vararg,
                        node.args.kwarg):
                if arg is not None and \
                        arg.annotation is not None:
                    annotations[arg.arg] = \
                        arg.annotation
            if node.returns is not None:
                annotations["return"] = node.returns
            if annotations:
                shared.func_annotations[
                    node.name] = annotations
            # Names the function references (round
            # 18): getclosurevars(g).nonlocals and
            # f.__code__.co_consts are value sources
            # when a referenced name is doc-derived,
            # and a captured sink name sinks through
            # the closure mapping.  Parameters and
            # names assigned in the body itself are
            # not captures.
            referenced = {
                sub.id for sub in _ast.walk(node)
                if isinstance(sub, _ast.Name) and
                isinstance(sub.ctx, _ast.Load)}
            assigned = set()
            stack = list(node.body)
            while stack:
                sub = stack.pop()
                if isinstance(sub, (
                        _ast.FunctionDef,
                        _ast.AsyncFunctionDef,
                        _ast.Lambda, _ast.ClassDef)):
                    assigned.add(getattr(
                        sub, "name", ""))
                    continue
                if isinstance(sub, _ast.Name) and \
                        isinstance(sub.ctx, _ast.Store):
                    assigned.add(sub.id)
                if isinstance(sub, _ast.Import):
                    for alias in sub.names:
                        assigned.add(
                            alias.asname or
                            alias.name.split(".")[0])
                if isinstance(sub, _ast.ImportFrom):
                    for alias in sub.names:
                        assigned.add(
                            alias.asname or alias.name)
                if isinstance(sub, _ast.ExceptHandler) \
                        and sub.name:
                    assigned.add(sub.name)
                stack.extend(_ast.iter_child_nodes(sub))
            params = {
                arg.arg for arg in
                list(node.args.posonlyargs) +
                list(node.args.args) +
                list(node.args.kwonlyargs)}
            for arg in (node.args.vararg,
                        node.args.kwarg):
                if arg is not None:
                    params.add(arg.arg)
            shared.func_free_vars[node.name] = (
                referenced - assigned - params -
                {node.name})
            nested = [child for child in
                      _ast.walk(node)
                      if isinstance(child, (
                          _ast.FunctionDef,
                          _ast.AsyncFunctionDef,
                          _ast.Lambda))
                      and child is not node]
            if nested:
                referenced = {
                    sub.id for child in nested
                    for sub in _ast.walk(child)
                    if isinstance(sub, _ast.Name)}
                for sub in _ast.walk(node):
                    targets, value = [], None
                    if isinstance(sub, _ast.Assign):
                        targets, value = \
                            sub.targets, sub.value
                    elif isinstance(sub, _ast.AnnAssign) \
                            and sub.value:
                        targets, value = \
                            [sub.target], sub.value
                    for target in targets:
                        if not isinstance(
                                target, _ast.Name) or \
                                target.id not in \
                                referenced:
                            continue
                        callee = getattr(
                            getattr(value, "func", None),
                            "id", None) or getattr(
                            getattr(value, "func", None),
                            "attr", None)
                        if callee in ("doc_text", "read"):
                            shared.closure_tainted_funcs \
                                .add(node.name)
                        if isinstance(value, _ast.Name) \
                                and value.id == "print":
                            shared.closure_sink_funcs[
                                node.name] = "print"
                        if isinstance(value,
                                      _ast.Attribute) and \
                                value.attr in (
                                    "stdout", "stderr"):
                            shared.closure_sink_funcs[
                                node.name] = "stream"
        if isinstance(node, _ast.Assign) and \
                isinstance(node.value, _ast.Lambda):
            for target in node.targets:
                if isinstance(target, _ast.Name):
                    shared.func_defaults[target.id] = \
                        list(node.value.args.defaults)
                    shared.func_kwdefaults[
                        target.id] = {
                        arg.arg: default
                        for arg, default in zip(
                            node.value.args.kwonlyargs,
                            node.value.args
                            .kw_defaults)
                        if default is not None}
                    params = {}
                    positional = list(
                        node.value.args.posonlyargs) + \
                        list(node.value.args.args)
                    if node.value.args.defaults:
                        for arg, default in zip(
                                positional[-len(
                                    node.value.args
                                    .defaults):],
                                node.value.args
                                .defaults):
                            params[arg.arg] = default
                    for arg, default in zip(
                            node.value.args.kwonlyargs,
                            node.value.args
                            .kw_defaults):
                        if default is not None:
                            params[arg.arg] = default
                    shared.func_param_defaults[
                        target.id] = params
                    shared.func_free_vars[target.id] = {
                        sub.id for sub in _ast.walk(
                            node.value)
                        if isinstance(sub, _ast.Name)
                        and isinstance(
                            sub.ctx, _ast.Load)} - {
                        arg.arg for arg in
                        list(node.value.args.posonlyargs)
                        + list(node.value.args.args)
                        + list(
                            node.value.args.kwonlyargs)}
        # Variable annotations (round 17:
        # x: print; __annotations__['x'](text)).
        # A class-body annotation is registered under
        # the class in the class loop below; this
        # walk records the module spelling.
        if isinstance(node, _ast.AnnAssign) and \
                isinstance(node.target, _ast.Name):
            shared.module_annotations[
                node.target.id] = node.annotation
        # Functional Enum (round 17):
        # E = Enum('E', {'F': print}) /
        # Enum('E', [('F', print)]).
        if isinstance(node, _ast.Assign) and \
                isinstance(node.value, _ast.Call):
            callee = getattr(node.value.func, "id",
                             None) or getattr(
                                 node.value.func,
                                 "attr", None)
            if callee in ("Enum", "IntEnum",
                          "StrEnum", "Flag",
                          "IntFlag") and \
                    len(node.value.args) > 1:
                members = {}
                spec = node.value.args[1]
                if isinstance(spec, _ast.Dict):
                    for key, value in zip(
                            spec.keys, spec.values):
                        name = _const_str(key)
                        if name is not None:
                            members[name] = value
                elif isinstance(spec, (_ast.List,
                                       _ast.Tuple)):
                    for elt in spec.elts:
                        if isinstance(elt, (_ast.List,
                                            _ast.Tuple)) \
                                and len(elt.elts) > 1:
                            name = _const_str(
                                elt.elts[0])
                            if name is not None:
                                members[name] = \
                                    elt.elts[1]
                if members:
                    for target in node.targets:
                        if isinstance(target,
                                      _ast.Name):
                            shared.enum_members[
                                target.id] = members
                            shared.class_names.add(
                                target.id)
        # Functional namedtuple (round 16):
        # C = namedtuple('C', ['x'], defaults=[...])
        # / NamedTuple('C', [('x', str)], defaults=).
        if isinstance(node, _ast.Assign) and \
                isinstance(node.value, _ast.Call):
            callee = getattr(node.value.func, "id",
                             None) or getattr(
                                 node.value.func,
                                 "attr", None)
            if callee in ("namedtuple", "NamedTuple"):
                defaults = []
                for kw in node.value.keywords:
                    if kw.arg == "defaults" and \
                            isinstance(kw.value, (
                                _ast.List, _ast.Tuple)):
                        defaults = list(kw.value.elts)
                field_names = []
                if len(node.value.args) > 1:
                    spec = node.value.args[1]
                    if isinstance(spec, _ast.Constant) \
                            and isinstance(
                                spec.value, str):
                        field_names = spec.value \
                            .replace(",", " ").split()
                    elif isinstance(spec, (
                            _ast.List, _ast.Tuple)):
                        for elt in spec.elts:
                            if isinstance(
                                    elt, _ast.Constant) \
                                    and isinstance(
                                        elt.value, str):
                                field_names.append(
                                    elt.value)
                            elif isinstance(elt, (
                                    _ast.List,
                                    _ast.Tuple)) and \
                                    elt.elts and \
                                    isinstance(
                                        elt.elts[0],
                                        _ast.Constant):
                                field_names.append(
                                    elt.elts[0].value)
                entries = []
                offset = len(field_names) - \
                    len(defaults)
                for index, field_name in enumerate(
                        field_names):
                    default = defaults[
                        index - offset] if \
                        index >= offset and defaults \
                        else None
                    entries.append(
                        (field_name, default, None))
                for target in node.targets:
                    if isinstance(target, _ast.Name):
                        shared.class_names.add(
                            target.id)
                        shared.field_defaults[
                            target.id] = entries
                        shared.repr_default_classes \
                            .add(target.id)
                        shared.str_attr_classes \
                            .setdefault(
                                target.id, set()) \
                            .update(field_names)
    for node in _ast.walk(tree):
        if isinstance(node, (_ast.FunctionDef,
                             _ast.AsyncFunctionDef)):
            # Decorator factory: def deco(fn): def wrap
            # (...): ...; return wrap
            inner = {child.name for child in node.body
                     if isinstance(child, (_ast.FunctionDef,
                                           _ast.AsyncFunctionDef))}
            for child in node.body:
                if isinstance(child, _ast.Return) and \
                        isinstance(child.value, _ast.Name) and \
                        child.value.id in inner:
                    shared.deco_returns[node.name] = \
                        child.value.id
            for deco in _decorator_names(node):
                if deco in shared.deco_returns or True:
                    shared.decorated_by.setdefault(
                        node.name, deco)
    for node in _ast.walk(tree):
        if not isinstance(node, _ast.ClassDef):
            continue
        shared.class_names.add(node.name)
        # Dataclass (round 15): the generated
        # __repr__ prints every field not excluded
        # by repr=False (class or field), so an
        # instance whose field default is doc
        # content carries it; the generated
        # __init__ stores each field like a setter.
        dataclass_deco = None
        for deco in node.decorator_list:
            deco_name = getattr(deco, "id", None) or \
                getattr(deco, "attr", None) or \
                getattr(getattr(deco, "func", None),
                        "id", None) or getattr(
                    getattr(deco, "func", None),
                    "attr", None)
            if deco_name == "dataclass":
                dataclass_deco = deco
        if dataclass_deco is not None:
            repr_off = isinstance(
                dataclass_deco, _ast.Call) and any(
                    kw.arg == "repr" and isinstance(
                        kw.value, _ast.Constant) and
                    kw.value.value is False
                    for kw in dataclass_deco.keywords)
            fields = []
            entries = []
            for child in node.body:
                if isinstance(child, _ast.AnnAssign) \
                        and isinstance(child.target,
                                       _ast.Name):
                    field_repr_off = isinstance(
                        child.value, _ast.Call) and any(
                            kw.arg == "repr" and
                            isinstance(kw.value,
                                       _ast.Constant)
                            and kw.value.value is False
                            for kw in
                            child.value.keywords)
                    fields.append(child.target.id)
                    # Field default/factory (round
                    # 16: fields(C)[0].default,
                    # C.__dataclass_fields__['x']
                    # .default); field(default=X) and
                    # field(default_factory=Y) unwrap.
                    default, factory = child.value, None
                    if isinstance(child.value,
                                  _ast.Call) and (
                            getattr(child.value.func,
                                    "id", None) ==
                            "field" or getattr(
                                child.value.func,
                                "attr", None) ==
                            "field"):
                        default = None
                        for kw in child.value.keywords:
                            if kw.arg == "default":
                                default = kw.value
                            elif kw.arg == \
                                    "default_factory":
                                factory = kw.value
                    entries.append(
                        (child.target.id, default,
                         factory))
                    if not repr_off and \
                            not field_repr_off:
                        shared.str_attr_classes \
                            .setdefault(
                                node.name, set()).add(
                                    child.target.id)
            shared.field_defaults[node.name] = entries
            for position, field_name in \
                    enumerate(fields, start=1):
                shared.setter_methods.setdefault(
                    node.name, set()).add(
                        (position, field_name))
        # NamedTuple class (round 16): the tuple
        # repr prints every field, so a field default
        # of doc content carries it, as a dataclass
        # default did; _field_defaults reads it too.
        if any(getattr(base, "id", None) ==
               "NamedTuple" or getattr(
                   base, "attr", None) ==
               "NamedTuple" for base in node.bases):
            entries = []
            for child in node.body:
                if isinstance(child, _ast.AnnAssign) \
                        and isinstance(child.target,
                                       _ast.Name):
                    entries.append(
                        (child.target.id, child.value,
                         None))
                    shared.str_attr_classes \
                        .setdefault(
                            node.name, set()).add(
                                child.target.id)
            shared.field_defaults[node.name] = entries
            shared.repr_default_classes.add(node.name)
            for position, entry in enumerate(
                    entries, start=1):
                shared.setter_methods.setdefault(
                    node.name, set()).add(
                        (position, entry[0]))
        # Enum class (round 17): a member value
        # carrying doc content or a sink reads back
        # through E.X.value / E['X'].value, and the
        # member repr carries it too.
        if any(getattr(base, "id", None) in (
                "Enum", "IntEnum", "StrEnum", "Flag",
                "IntFlag") or getattr(
                    base, "attr", None) in (
                    "Enum", "IntEnum", "StrEnum",
                    "Flag", "IntFlag")
                for base in node.bases):
            members = {}
            for child in node.body:
                targets, value = [], None
                if isinstance(child, _ast.Assign):
                    targets, value = \
                        child.targets, child.value
                elif isinstance(child, _ast.AnnAssign) \
                        and child.value is not None:
                    targets, value = \
                        [child.target], child.value
                for target in targets:
                    if isinstance(target, _ast.Name) \
                            and not target.id.startswith(
                                "_"):
                        members[target.id] = value
            if members:
                shared.enum_members[node.name] = \
                    members
        # Class annotations (round 17:
        # C.__annotations__['x']).
        class_annotations = {
            child.target.id: child.annotation
            for child in node.body
            if isinstance(child, _ast.AnnAssign)
            and isinstance(child.target, _ast.Name)}
        if class_annotations:
            shared.func_annotations[node.name] = \
                class_annotations
        methods = {}
        for child in node.body:
            if isinstance(child, (_ast.FunctionDef,
                                  _ast.AsyncFunctionDef)):
                methods[child.name] = child
        shared.class_methods[node.name] = set(methods)
        for name, method in methods.items():
            decos = _decorator_names(method)
            for kind in ("staticmethod", "classmethod",
                         "property"):
                if kind in decos:
                    shared.method_kinds.setdefault(
                        name, set()).add(kind)
            if any(isinstance(deco, _ast.Attribute) and
                   deco.attr == "setter"
                   for deco in method.decorator_list):
                shared.method_kinds.setdefault(
                    name, set()).add("setter")
            params = _params_of(method)
            self_name = params[0] if params else "self"
            # Parameter stored into self.<attr>.
            for sub in _ast.walk(method):
                targets, value = [], None
                if isinstance(sub, _ast.Assign):
                    targets, value = sub.targets, sub.value
                elif isinstance(sub, _ast.AnnAssign) and \
                        sub.value:
                    targets, value = [sub.target], sub.value
                if value is None:
                    continue
                value_names = {n.id for n in _ast.walk(value)
                               if isinstance(n, _ast.Name)}
                for target in targets:
                    if isinstance(target, _ast.Attribute) \
                            and isinstance(target.value,
                                           _ast.Name) and \
                            target.value.id == self_name:
                        for index, param in \
                                enumerate(params):
                            if param in value_names and \
                                    param != self_name:
                                if "setter" in \
                                        shared.method_kinds \
                                        .get(name, set()):
                                    shared.setter_attrs \
                                        .setdefault(
                                            name, set()).add(
                                                target.attr)
                                elif name == "__setitem__":
                                    shared.setitem_attrs \
                                        .setdefault(
                                            node.name,
                                            set()).add(
                                                target.attr)
                                else:
                                    shared.setter_methods \
                                        .setdefault(
                                            name, set()).add(
                                                (index,
                                                 target.attr))
                                    if name == "__init__":
                                        shared.setter_methods \
                                            .setdefault(
                                                node.name,
                                                set()).add(
                                                    (index,
                                                     target.attr))
            # Attribute returned / yielded / read by the
            # dunder and property forms.
            returned_attrs = set()
            for sub in _ast.walk(method):
                if isinstance(sub, _ast.Return) and \
                        sub.value is not None:
                    returned_attrs |= _self_attrs_in(
                        sub.value, self_name)
                elif isinstance(sub, (_ast.Yield,
                                      _ast.YieldFrom)) and \
                        sub.value is not None:
                    returned_attrs |= _self_attrs_in(
                        sub.value, self_name)
            if name == "__get__" and len(params) > 1:
                # Descriptor returning obj.<attr>.
                obj_attrs = set()
                for sub in _ast.walk(method):
                    if isinstance(sub, _ast.Return) and \
                            sub.value is not None:
                        obj_attrs |= _self_attrs_in(
                            sub.value, params[1])
                if obj_attrs:
                    descriptor_attr[node.name] = obj_attrs
            if returned_attrs:
                shared.return_attrs.setdefault(
                    name, set()).update(returned_attrs)
                if name in ("__str__", "__repr__",
                            "__format__", "__bytes__"):
                    shared.str_attr_classes.setdefault(
                        node.name, set()).update(
                            returned_attrs)
                elif name == "__iter__":
                    shared.iter_attr_classes.setdefault(
                        node.name, set()).update(
                            returned_attrs)
                elif name == "__getitem__":
                    shared.getitem_attr_classes.setdefault(
                        node.name, set()).update(
                            returned_attrs)
                elif "property" in shared.method_kinds.get(
                        name, set()):
                    shared.attr_aliases.setdefault(
                        name, set()).update(returned_attrs)

        # Descriptor instance assigned in the class body:
        # x = D() where D.__get__ returns obj.<attr>.
        for child in node.body:
            if isinstance(child, _ast.Assign) and \
                    isinstance(child.value, _ast.Call) and \
                    isinstance(child.value.func, _ast.Name):
                desc = child.value.func.id
                for target in child.targets:
                    if isinstance(target, _ast.Name):
                        shared.descriptor_assignments \
                            .setdefault(target.id,
                                        set()).add(desc)
                if desc in descriptor_attr:
                    for target in child.targets:
                        if isinstance(target, _ast.Name):
                            shared.attr_aliases.setdefault(
                                target.id, set()).update(
                                    descriptor_attr[desc])
    return descriptor_attr


def _tainted_return_funcs(tree, owned, imports, shared,
                          scopes=(), taints=None):
    source_funcs, param_funcs = set(), set()
    funcs = (source_funcs, param_funcs)
    parents = {id(node): parent for node, parent in scopes}
    for _ in range(4):
        changed = False
        for node in _ast.walk(tree):
            if not isinstance(node, (_ast.FunctionDef,
                                     _ast.AsyncFunctionDef)):
                continue
            # A helper returning a global or a closure
            # variable assigned doc content in its parent
            # scope is a source (round 5); parent
            # parameters are not (unknown origin).
            inherited = set()
            parent = parents.get(id(node))
            if taints is not None and parent is not None:
                parent_taint = taints.get(id(parent))
                if parent_taint is not None:
                    inherited = set(parent_taint.tainted)
                    if isinstance(parent, (_ast.FunctionDef,
                                           _ast.AsyncFunctionDef)):
                        inherited -= set(_all_params(parent))
            probes = []
            for seed in (inherited,
                         inherited | set(_all_params(node))):
                probe = _Taint(funcs, owned, imports,
                               shared.copy(), seed)
                probe.collect(node)
                probes.append(any(
                    isinstance(sub, (_ast.Return, _ast.Yield,
                                     _ast.YieldFrom)) and
                    sub.value is not None and
                    probe.expr(sub.value)
                    for sub in _ast.walk(node)))
            if probes[0] or any(
                    _Taint(funcs, owned, imports,
                           shared.copy())
                    .is_private_source(sub2)
                    for sub2 in _ast.walk(node)) and \
                    probes[1]:
                target = source_funcs
            elif probes[1]:
                target = param_funcs
            else:
                continue
            if node.name not in target:
                target.add(node.name)
                changed = True
        if not changed:
            break
    return funcs



def _analyze_classes_source(tree, owned, imports, shared,
                            tainted_funcs, scopes, taints):
    """Source-returning class forms (round 6): a
    property/descriptor/__str__/__iter__/__getitem__/
    __enter__ returning doc content (not merely a
    stored attribute, which the syntactic pass aliases)
    makes the attribute/instance itself doc-derived.
    The probe clears stored-attribute taint so a getter
    returning self._x is not misread as a source."""
    parents = {id(node): parent for node, parent in scopes}
    descriptor_source = set()
    for node in _ast.walk(tree):
        if not isinstance(node, _ast.ClassDef):
            continue
        for method in node.body:
            if not isinstance(method, (_ast.FunctionDef,
                                        _ast.AsyncFunctionDef)):
                continue
            if method.name not in (
                    "__str__", "__repr__", "__format__",
                    "__bytes__", "__iter__",
                    "__getitem__", "__enter__", "__get__") \
                    and "property" not in \
                    shared.method_kinds.get(method.name,
                                            set()):
                continue
            inherited = set()
            parent = parents.get(id(method))
            if parent is not None:
                parent_taint = taints.get(id(parent))
                if parent_taint is not None:
                    inherited = set(parent_taint.tainted)
                    if isinstance(parent, (_ast.FunctionDef,
                                           _ast.AsyncFunctionDef)):
                        inherited -= set(_all_params(parent))
            probe_shared = shared.copy()
            probe_shared.attrs = set()
            probe = _Taint(tainted_funcs, owned, imports,
                           probe_shared, inherited)
            probe.collect(method)
            returns_source = any(
                isinstance(sub, (_ast.Return, _ast.Yield,
                                 _ast.YieldFrom)) and
                sub.value is not None and
                probe.expr(sub.value)
                for sub in _ast.walk(method))
            if not returns_source:
                continue
            kinds = shared.method_kinds.get(method.name,
                                            set())
            if "property" in kinds:
                shared.attrs.add(method.name)
            elif method.name in ("__str__", "__repr__",
                                 "__format__",
                                 "__bytes__"):
                shared.str_source_classes.add(node.name)
            elif method.name == "__iter__":
                shared.iter_source_classes.add(node.name)
            elif method.name == "__getitem__":
                shared.getitem_source_classes.add(node.name)
            elif method.name == "__enter__":
                shared.enter_source_classes.add(node.name)
            elif method.name == "__get__":
                descriptor_source.add(node.name)
    for attr, descs in shared.descriptor_assignments.items():
        if descs & descriptor_source:
            shared.attrs.add(attr)
    # Setter/__setitem__ bodies that sink the stored
    # value directly: c.x = text / c[k] = text leaks at
    # the assignment itself.
    for node in _ast.walk(tree):
        if not isinstance(node, _ast.ClassDef):
            continue
        for method in node.body:
            if not isinstance(method, (_ast.FunctionDef,
                                        _ast.AsyncFunctionDef)):
                continue
            kinds = shared.method_kinds.get(method.name,
                                            set())
            if "setter" not in kinds and \
                    method.name != "__setitem__":
                continue
            params = _params_of(method)
            for param in params[1:]:
                probe = _Taint(tainted_funcs, owned, imports,
                               shared.copy(), {param})
                probe.collect(method)
                baseline_taint = _Taint(
                    tainted_funcs, owned, imports,
                    shared.copy(), set())
                baseline_taint.collect(method)
                baseline = set(_scan_scope(
                    method, baseline_taint, in_helper=True))
                found = [item for item in _scan_scope(
                    method, probe, in_helper=True)
                    if item not in baseline]
                if found:
                    if "setter" in kinds:
                        shared.sink_assignment_attrs.add(
                            method.name)
                    else:
                        shared.setitem_sink_classes.add(
                            node.name)


def _resolve_lambda_and_decorator_sinks(tree, owned,
                                        imports, shared,
                                        tainted_funcs):
    """Assigned lambdas sinking a parameter
    (show = lambda m: print(m)) and decorated functions
    whose decorator wrapper sinks a parameter become
    named sink functions (round 6)."""
    for _ in range(3):
        changed = False
        for node in _ast.walk(tree):
            if isinstance(node, _ast.Assign) and \
                    isinstance(node.value, _ast.Lambda):
                lam = node.value
                params = _params_of(lam)
                indices, kw_names = set(), set()
                for index, param in enumerate(params):
                    probe = _Taint(tainted_funcs, owned,
                                   imports, shared.copy(),
                                   {param})
                    for dparam, default in \
                            _lambda_defaults(lam):
                        kind = probe._sink_kind(default)
                        if kind:
                            probe.local_sink_aliases[
                                dparam] = kind
                    found = []
                    for sub in _ast.walk(lam.body):
                        if isinstance(sub, _ast.Call):
                            found += _sink_problems(
                                sub, probe, in_helper=True)
                        if isinstance(sub, _ast.Assert) and \
                                sub.msg and \
                                probe.expr(sub.msg):
                            found.append((sub.lineno,
                                          "assert"))
                    if found:
                        indices.add(index)
                        kw_names.add(param)
                vararg_index = None
                kwarg_sink = False
                if lam.args.vararg is not None:
                    probe = _Taint(
                        tainted_funcs, owned, imports,
                        shared.copy(),
                        {lam.args.vararg.arg})
                    if any(isinstance(sub, _ast.Call) and
                           _sink_problems(sub, probe,
                                          in_helper=True)
                           for sub in _ast.walk(lam.body)):
                        vararg_index = len(params)
                if lam.args.kwarg is not None:
                    probe = _Taint(
                        tainted_funcs, owned, imports,
                        shared.copy(),
                        {lam.args.kwarg.arg})
                    if any(isinstance(sub, _ast.Call) and
                           _sink_problems(sub, probe,
                                          in_helper=True)
                           for sub in _ast.walk(lam.body)):
                        kwarg_sink = True
                if indices or vararg_index is not None or \
                        kwarg_sink:
                    spec = (indices, kw_names, vararg_index,
                            kwarg_sink)
                    for target in node.targets:
                        if isinstance(target, _ast.Name) and \
                                shared.sink_funcs.get(
                                    target.id) != spec:
                            shared.sink_funcs[target.id] = \
                                spec
                            changed = True
        for name, deco in list(shared.decorated_by.items()):
            wrapper = shared.deco_returns.get(deco)
            if wrapper in shared.sink_funcs and \
                    shared.sink_funcs.get(name) != \
                    shared.sink_funcs[wrapper]:
                shared.sink_funcs[name] = \
                    shared.sink_funcs[wrapper]
                changed = True
        if not changed:
            break


def _callable_sink_spec(callee, taint):
    """Sink spec of a same-file helper class invoked
    as a callable (round 11): Show(text) runs an
    __init__ whose parameter reaches a sink, and
    Show()(text) / s(text) for s = Show() runs such
    a __call__.  A class whose __init__/__call__
    only stores the parameter is no sink here (the
    setter flow judges later readers)."""
    cls = None
    method = None
    if isinstance(callee, _ast.Name):
        if callee.id in taint.shared.class_names:
            cls, method = callee.id, "__init__"
        elif callee.id in taint.shared.instance_classes:
            cls = taint.shared.instance_classes[callee.id]
            method = "__call__"
    elif isinstance(callee, _ast.Call) and \
            isinstance(callee.func, _ast.Name) and \
            callee.func.id in taint.shared.class_names:
        cls, method = callee.func.id, "__call__"
    if cls is None or method not in \
            taint.shared.class_methods.get(cls, set()):
        return None
    return taint.shared.sink_funcs.get(method)


def _callee_sink_problems(callee, args, keywords, taint,
                          lineno, what):
    """Sink/helper callee invoked later with these args:
    addCleanup/atexit/partial/Thread/submit/map forms."""
    # Round 20: a methodcaller spec carried as the
    # deferred callee (direct, assigned, or under
    # partial) is judged on the invocation args,
    # as a direct methodcaller call is; a clean
    # argument or a non-std stream stays clean.
    mc_problems = _methodcaller_deferred_problems(
        callee, args, taint, lineno)
    if mc_problems is not None:
        return mc_problems
    kind = taint._sink_kind(callee)
    if kind is not None:
        if kind == "oswrite":
            # os.write(fd=1, data=text) spelled by
            # keyword (round 15); os.write(3, ...)
            # / dup2(3, 4) then os.write(4, ...)
            # is not the log (round 14).
            fd_node = args[0] if args else next(
                (kw.value for kw in keywords
                 if kw.arg == "fd"), None)
            if fd_node is None or not \
                    taint._is_std_fd(fd_node):
                return []
            check_args = list(args[1:]) + [
                kw.value for kw in keywords
                if kw.arg in ("data", "buffers")]
            if any(taint.expr(arg)
                   for arg in check_args):
                return [(lineno, f"{what} sink "
                                 f"carries doc-"
                                 f"derived value")]
            return []
        check_args = args
        if any(taint.expr(arg) for arg in check_args) or \
                any(taint.expr(kw.value)
                    for kw in keywords):
            return [(lineno, f"{what} sink carries "
                             f"doc-derived value")]
        return []
    if isinstance(callee, _ast.Lambda):
        if any(taint.expr(arg) for arg in args) or \
                any(taint.expr(kw.value)
                    for kw in keywords):
            return [(lineno, f"{what} lambda sink "
                             f"carries doc-derived value")]
        # A lambda closing over doc content and sinking
        # it when the deferred call runs:
        # weakref.finalize(obj, lambda: print(text)).
        inner = taint._child(taint.tainted)
        for sub in _ast.walk(callee.body):
            if isinstance(sub, _ast.Call) and \
                    _sink_problems(sub, inner,
                                   in_helper=True):
                return [(lineno, f"{what} lambda sink "
                                 f"carries doc-derived "
                                 f"value")]
        return []
    name = getattr(callee, "id", None) or \
        getattr(callee, "attr", None)
    if name in taint.shared.sink_funcs:
        offset = 1 if isinstance(callee, _ast.Attribute) \
            else 0
        if _sink_args_match(
                taint.shared.sink_funcs[name], args,
                keywords, offset, taint):
            return [(lineno, f"{what} helper sink "
                             f"carries doc-derived value")]
    spec = _callable_sink_spec(callee, taint)
    if spec is not None and _sink_args_match(
            spec, args, keywords, 1, taint):
        return [(lineno, f"{what} helper "
                         f"__call__/__init__ sink carries "
                         f"doc-derived value")]
    return []


def _methodcaller_spec(callee, taint):
    """(method, carries tainted args) for an
    operator.methodcaller callee, direct or an
    assigned holder (round 19), or None."""
    if isinstance(callee, _ast.Call) and callee.args \
            and (getattr(callee.func, "attr", None)
                 == "methodcaller" or
                 taint.std_names.get(getattr(
                     callee.func, "id", None))
                 == ("operator", "methodcaller")):
        return (_const_str(callee.args[0]),
                any(taint.expr(arg)
                    for arg in callee.args[1:]) or
                any(taint.expr(kw.value)
                    for kw in callee.keywords))
    if isinstance(callee, _ast.Name):
        return taint.shared.methodcaller_vars.get(
            callee.id)
    return None


def _methodcaller_problems(callee, args, taint,
                           lineno):
    """Problems invoking a methodcaller callee on
    args (round 19): methodcaller('write', text)
    onto sys.stdout, however invoked -- direct,
    __call__, partial or operator.call.  A clean
    method/argument or a non-std stream is clean."""
    spec = _methodcaller_spec(callee, taint)
    if spec is None:
        return []
    method, carries = spec
    problems = []
    if method in ("write", "writelines") and \
            carries and args and \
            taint._is_std_stream(args[0]):
        problems.append(
            (lineno, "operator.methodcaller write "
                     "carries doc-derived value"))
    if method in _SINK_ATTRS | {"fail"} and carries:
        problems.append(
            (lineno, "operator.methodcaller sink "
                     "carries doc-derived value"))
    return problems


def _is_partial_call(node, taint):
    """functools.partial(...) call, spelled as an
    attribute or a from-import (round 20)."""
    if not isinstance(node, _ast.Call) or not node.args:
        return False
    fid = getattr(node.func, "id", None)
    attr = getattr(node.func, "attr", None)
    return fid in ("partial", "partialmethod") or \
        taint.std_names.get(fid) in (
            ("functools", "partial"),
            ("functools", "partialmethod")) or \
        (attr in ("partial", "partialmethod") and
         taint.std_module_of(node.func.value)
         == "functools")


def _methodcaller_deferred(callee, taint):
    """(method, carries, bound_args, bound_std) for
    a methodcaller carried as a deferred function
    (round 20): direct, an assigned holder, under
    any number of partial layers, or an assigned
    partial-of-methodcaller holder.  None when the
    callee is no methodcaller."""
    bound = []
    node = callee
    while _is_partial_call(node, taint):
        bound = list(node.args[1:]) + bound
        node = node.args[0]
    spec = _methodcaller_spec(node, taint)
    if spec is not None:
        return (spec[0], spec[1], bound, None)
    if isinstance(node, _ast.Name) and node.id in \
            taint.shared.partial_methodcaller_vars:
        method, carries, bound_std = \
            taint.shared.partial_methodcaller_vars[
                node.id]
        return (method, carries, bound, bound_std)
    return None


def _methodcaller_deferred_problems(callee, supplied,
                                    taint, lineno):
    """Problems invoking a deferred methodcaller
    callee with supplied args (round 20), or None
    when the callee is no methodcaller.  A bound
    stream (partial(mc, sys.stdout), or the
    assigned holder's bound stream) is the stream
    judged; otherwise the first supplied arg is.
    A clean argument/method or a non-std stream
    is clean."""
    deferred = _methodcaller_deferred(callee, taint)
    if deferred is None:
        return None
    method, carries, bound, bound_std = deferred
    args = bound + list(supplied)
    if bound_std is not None:
        stream_ok = bound_std
    else:
        stream_ok = bool(args) and \
            taint._is_std_stream(args[0])
    problems = []
    if method in ("write", "writelines") and \
            carries and stream_ok:
        problems.append(
            (lineno, "operator.methodcaller write "
                     "carries doc-derived value"))
    if method in _SINK_ATTRS | {"fail"} and carries:
        problems.append(
            (lineno, "operator.methodcaller sink "
                     "carries doc-derived value"))
    return problems


def _methodcaller_element_problems(callee, iterable,
                                   taint, lineno,
                                   unpack=False):
    """Problems for a function consumer calling a
    deferred methodcaller on each element of an
    iterable (round 20): map/filter/sorted(key=)/
    starmap and kin.  Literal elements are judged
    one by one (starmap unpacks each tuple); a
    non-literal iterable is judged as the element
    itself, so an assigned stream still counts
    and a non-std stream stays clean.  None when
    the callee is no methodcaller."""
    if _methodcaller_deferred(callee, taint) is None:
        return None
    if isinstance(iterable, (_ast.List, _ast.Tuple,
                             _ast.Set)):
        elements = list(iterable.elts)
    elif isinstance(iterable, _ast.Dict):
        elements = list(iterable.keys)
    else:
        elements = [iterable]
    problems = []
    for elt in elements:
        if isinstance(elt, _ast.Starred):
            elt = elt.value
        if unpack and isinstance(
                elt, (_ast.List, _ast.Tuple)):
            supplied = list(elt.elts)
        else:
            supplied = [elt]
        problems += _methodcaller_deferred_problems(
            callee, supplied, taint, lineno) or []
    return problems


def _deferred_sink_problems(node, taint):
    """Deferred sinks leak when the deferred call runs,
    in the same public log: addCleanup/atexit.register/
    partial(print, text), Thread/Process(target=print,
    args=(text,)), Timer(0, print, [text]),
    executor.submit(print, text), pool.apply_async,
    and map(print, [text]) / executor.map."""
    func = node.func
    attr = getattr(func, "attr", None)
    fid = getattr(func, "id", None)
    is_register = attr in ("addCleanup", "doCleanup") or \
        (attr == "register" and
         taint.std_module_of(func.value) == "atexit") or \
        fid in ("addCleanup",) or \
        taint.std_names.get(fid) == ("atexit", "register")
    is_partial = fid == "partial" or \
        taint.std_names.get(fid) == ("functools", "partial") or \
        (attr == "partial" and
         taint.std_module_of(func.value) == "functools")
    if (is_register or is_partial) and node.args:
        # Round 19: partial(methodcaller('write',
        # text), sys.stdout) -- the methodcaller
        # is the deferred callee; a clean
        # argument or non-std stream is clean.
        if _methodcaller_spec(node.args[0],
                              taint) is not None:
            return _methodcaller_problems(
                node.args[0], node.args[1:], taint,
                node.lineno)
        return _callee_sink_problems(
            node.args[0], node.args[1:], node.keywords,
            taint, node.lineno, "deferred")
    # weakref.finalize(obj, print, text): the callback
    # runs at collection/exit in the same log (round 7).
    is_finalize = (attr == "finalize" and
                   taint.std_module_of(func.value) ==
                   "weakref") or \
        taint.std_names.get(fid) == ("weakref", "finalize")
    if is_finalize and len(node.args) > 1:
        return _callee_sink_problems(
            node.args[1], node.args[2:], node.keywords,
            taint, node.lineno, "weakref.finalize")
    # contextlib.ExitStack().callback(print, text)
    # and an assigned/with-bound stack (round 16):
    # the callback runs on close in the same log.
    # callback(len, text) is no sink.
    if attr == "callback" and node.args and \
            isinstance(func, _ast.Attribute):
        receiver = func.value
        is_stack = False
        if isinstance(receiver, _ast.Name):
            is_stack = taint.shared.call_instances \
                .get(receiver.id) in (
                    "ExitStack", "AsyncExitStack")
        elif isinstance(receiver, _ast.Call):
            callee = getattr(receiver.func, "id",
                             None) or getattr(
                                 receiver.func,
                                 "attr", None)
            is_stack = callee in (
                "ExitStack", "AsyncExitStack")
        if is_stack:
            return _callee_sink_problems(
                node.args[0], node.args[1:],
                node.keywords, taint, node.lineno,
                "ExitStack.callback")
    # sorted([text], key=print) / filter(print, [text]):
    # the key/predicate is called with each element
    # (round 7).  key=len stays clean: len is no sink.
    if fid == "sorted" and "sorted" not in taint.shadowed:
        key = next((kw.value for kw in node.keywords
                    if kw.arg == "key"), None)
        if key is not None and node.args:
            # Round 20: sorted([sys.stdout],
            # key=methodcaller('write', text))
            # calls the methodcaller on the
            # stream element; a non-std stream
            # element stays clean.
            mc_problems = \
                _methodcaller_element_problems(
                    key, node.args[0], taint,
                    node.lineno)
            if mc_problems is not None:
                return mc_problems
            if taint.expr(node.args[0]):
                return _callee_sink_problems(
                    key, [node.args[0]], [], taint,
                    node.lineno, "sorted key")
        return []
    if fid == "filter" and "filter" not in taint.shadowed \
            and len(node.args) > 1:
        # Round 20: filter(methodcaller('write',
        # text), [sys.stdout]) likewise.
        mc_problems = _methodcaller_element_problems(
            node.args[0], node.args[1], taint,
            node.lineno)
        if mc_problems is not None:
            return mc_problems
        if taint.expr(node.args[1]):
            return _callee_sink_problems(
                node.args[0], [node.args[1]], [], taint,
                node.lineno, "filter")
    # Executor submit/apply_async: first arg is callee.
    if attr in ("submit", "apply_async") and node.args:
        return _callee_sink_problems(
            node.args[0], node.args[1:], node.keywords,
            taint, node.lineno, "executor")
    # map(print, [text]) builtin or executor.map: the
    # iterable's elements are the callee's argument.
    is_map = (fid == "map" and "map" not in taint.shadowed) \
        or attr == "map"
    if is_map and len(node.args) >= 2:
        callee = node.args[0]
        # Round 20: list(map(methodcaller(
        # 'write', text), [sys.stdout])) calls
        # the methodcaller on the stream
        # element; a non-std stream element or
        # a clean argument stays clean.
        mc_problems = _methodcaller_element_problems(
            callee, node.args[1], taint, node.lineno)
        if mc_problems is not None:
            return mc_problems
        kind = taint._sink_kind(callee)
        name = getattr(callee, "id", None) or \
            getattr(callee, "attr", None)
        if (kind is not None or
                name in taint.shared.sink_funcs or
                isinstance(callee, _ast.Lambda)) and \
                any(taint.expr(arg)
                    for arg in node.args[1:]):
            return [(node.lineno,
                     "map sink carries doc-derived value")]
        return []
    # itertools.starmap(print, [(text,)]): the callee is
    # called with each tuple unpacked (round 8);
    # starmap(len, ...) stays clean.
    is_starmap = (attr == "starmap" and
                  taint.std_module_of(func.value) ==
                  "itertools") or \
        taint.std_names.get(fid) == ("itertools",
                                     "starmap")
    if is_starmap and len(node.args) >= 2:
        # Round 20: starmap(methodcaller(
        # 'write', text), [(sys.stdout,)])
        # unpacks the stream element.
        mc_problems = _methodcaller_element_problems(
            node.args[0], node.args[1], taint,
            node.lineno, unpack=True)
        if mc_problems is not None:
            return mc_problems
        return _callee_sink_problems(
            node.args[0], [node.args[1]], [],
            taint, node.lineno, "starmap")
    # operator.call(print, text) invokes the callee
    # with the remaining arguments (round 9).
    is_op_call = (attr == "call" and
                  taint.std_module_of(func.value) ==
                  "operator") or \
        taint.std_names.get(fid) == ("operator", "call")
    if is_op_call and node.args:
        # Round 19: operator.call(methodcaller(
        # 'write', text), sys.stdout), direct or
        # an assigned methodcaller holder.
        if _methodcaller_spec(node.args[0],
                              taint) is not None:
            return _methodcaller_problems(
                node.args[0], node.args[1:], taint,
                node.lineno)
        return _callee_sink_problems(
            node.args[0], node.args[1:], node.keywords,
            taint, node.lineno, "operator.call")
    # Key/predicate sinks (round 9): min/max with
    # key=print, heapq.nsmallest/nlargest key=print,
    # itertools.groupby key=print call the key on each
    # element, as sorted(key=print) did (round 7);
    # key=len stays clean.
    key = next((kw.value for kw in node.keywords
                if kw.arg == "key"), None)
    iterable = None
    if fid in ("min", "max") and \
            fid not in taint.shadowed and node.args:
        iterable = node.args[0] if len(node.args) == 1 \
            else None
        elements = list(node.args)
    elif (attr in ("nsmallest", "nlargest") and
          taint.std_module_of(func.value) == "heapq") or \
            taint.std_names.get(fid) in (
                ("heapq", "nsmallest"),
                ("heapq", "nlargest")):
        if len(node.args) > 1:
            iterable = node.args[1]
            if key is None and len(node.args) > 2:
                key = node.args[2]
        elements = [iterable] if iterable is not None \
            else []
    elif (attr == "groupby" and
          taint.std_module_of(func.value) ==
          "itertools") or \
            taint.std_names.get(fid) == \
            ("itertools", "groupby"):
        if node.args:
            iterable = node.args[0]
            if key is None and len(node.args) > 1:
                key = node.args[1]
        elements = [iterable] if iterable is not None \
            else []
    else:
        elements = []
    if key is not None and elements:
        # Round 20: a methodcaller key function
        # is called on each element, as sorted
        # (key=) is; a non-std stream element
        # stays clean.
        for element in elements:
            if element is None:
                continue
            mc_problems = \
                _methodcaller_element_problems(
                    key, element, taint, node.lineno)
            if mc_problems is not None:
                return mc_problems
        if any(element is not None and
               taint.expr(element)
               for element in elements):
            return _callee_sink_problems(
                key, elements, [], taint, node.lineno,
                "key function")
    # itertools.filterfalse/takewhile/dropwhile call
    # the predicate on each element (round 9), as
    # filter(print, ...) did (round 7).
    is_predicate = (attr in ("filterfalse", "takewhile",
                             "dropwhile") and
                    taint.std_module_of(func.value) ==
                    "itertools") or \
        taint.std_names.get(fid) in (
            ("itertools", "filterfalse"),
            ("itertools", "takewhile"),
            ("itertools", "dropwhile"))
    if is_predicate and len(node.args) > 1:
        # Round 20: a methodcaller predicate is
        # called on each element, as filter is.
        mc_problems = _methodcaller_element_problems(
            node.args[0], node.args[1], taint,
            node.lineno)
        if mc_problems is not None:
            return mc_problems
        if taint.expr(node.args[1]):
            return _callee_sink_problems(
                node.args[0], [node.args[1]], [], taint,
                node.lineno, "itertools predicate")
    # itertools.accumulate(iterable, print) and
    # functools.reduce(print, iterable) call the
    # function on (accumulator, element) pairs
    # (round 9).
    is_accumulate = (attr == "accumulate" and
                     taint.std_module_of(func.value) ==
                     "itertools") or \
        taint.std_names.get(fid) == \
        ("itertools", "accumulate")
    if is_accumulate and node.args:
        func_arg = node.args[1] if len(node.args) > 1 \
            else next((kw.value for kw in node.keywords
                       if kw.arg == "func"), None)
        if func_arg is not None:
            # Round 20: a methodcaller accumulate
            # function is called on the
            # accumulator element first.
            mc_problems = \
                _methodcaller_element_problems(
                    func_arg, node.args[0], taint,
                    node.lineno)
            if mc_problems is not None:
                return mc_problems
            if taint.expr(node.args[0]):
                return _callee_sink_problems(
                    func_arg,
                    [node.args[0], node.args[0]],
                    [], taint, node.lineno,
                    "accumulate")
    is_reduce = (attr == "reduce" and
                 taint.std_module_of(func.value) ==
                 "functools") or \
        taint.std_names.get(fid) == ("functools",
                                     "reduce")
    if is_reduce and len(node.args) > 1:
        # Round 20: a methodcaller reduce
        # function is called on the accumulator
        # element first, as accumulate is.
        mc_problems = _methodcaller_element_problems(
            node.args[0], node.args[1], taint,
            node.lineno)
        if mc_problems is not None:
            return mc_problems
        if taint.expr(node.args[1]):
            return _callee_sink_problems(
                node.args[0],
                [node.args[1], node.args[1]],
                [], taint, node.lineno, "reduce")
    # Thread/Process/Timer constructors.
    ctor = fid or attr
    if ctor in ("Thread", "Process", "Timer"):
        keywords = {kw.arg: kw.value
                    for kw in node.keywords if kw.arg}
        if ctor == "Timer":
            if len(node.args) < 2:
                return []
            callee = node.args[1]
            args = []
            if len(node.args) > 2 and isinstance(
                    node.args[2], (_ast.List, _ast.Tuple)):
                args = list(node.args[2].elts)
            elif "args" in keywords and isinstance(
                    keywords["args"], (_ast.List, _ast.Tuple)):
                args = list(keywords["args"].elts)
            return _callee_sink_problems(
                callee, args, [], taint, node.lineno,
                "timer")
        callee = keywords.get("target")
        if callee is None and len(node.args) > 1:
            callee = node.args[1]
        if callee is None:
            return []
        args = []
        args_node = keywords.get("args")
        if args_node is None and len(node.args) > 3:
            args_node = node.args[3]
        if isinstance(args_node, (_ast.List, _ast.Tuple)):
            args = list(args_node.elts)
        elif args_node is not None and taint.expr(args_node):
            args = [args_node]
        kw_node = keywords.get("kwargs")
        kw_list = []
        if isinstance(kw_node, _ast.Dict):
            kw_list = [type("KW", (), {"arg": (
                k.value if isinstance(k, _ast.Constant)
                else None), "value": v})()
                for k, v in zip(kw_node.keys,
                                kw_node.values)]
        return _callee_sink_problems(
            callee, args, kw_list, taint, node.lineno,
            "thread/process")
    return []


def _stream_inherited(value, taint):
    """True/False/None: a stdout=/stderr= value inherits
    the public log, is captured/redirected, or follows
    the other stream (STDOUT)."""
    if value is None:
        return True
    if isinstance(value, _ast.Constant):
        return value.value is None or value.value in (1, 2)
    if isinstance(value, _ast.Attribute):
        if value.attr == "STDOUT":
            return None
        if value.attr in ("stdout", "stderr",
                          "__stdout__", "__stderr__"):
            return True
        if value.attr in ("PIPE", "DEVNULL"):
            return False
    if isinstance(value, _ast.Name):
        if value.id in ("PIPE", "DEVNULL"):
            return False
        if taint.shared.sink_aliases.get(value.id) == \
                "stream":
            return True
    # stdout=open('/dev/stdout', 'w') / open(1) /
    # os.fdopen(1) inherits the log (round 7);
    # open('/dev/null') does not.
    if taint._is_std_stream(value):
        return True
    return False


def _spawn_problems(node, taint, module, func_name):
    """Child process inheriting stdout (or stderr for a
    command that can write doc content there) while the
    command names an ext/ path or carries a doc-derived
    argument: cat/head/grep/shell string/docpath()/
    literal command variable, os.system/execl/spawnl,
    pty.spawn (round 6).  Captured stdout
    (capture_output=True, stdout=PIPE/DEVNULL/file,
    check_output) is not a sink; the captured value is
    a source instead."""
    keywords = {kw.arg: kw.value for kw in node.keywords
                if kw.arg}
    command_args = list(node.args)
    tainted_arg = any(taint.expr(arg)
                      for arg in command_args) or \
        any(taint.expr(kw.value) for kw in node.keywords
            if kw.arg not in ("stdout", "stderr",
                              "env", "cwd"))
    ext_arg = any(taint.path_expr(arg)
                  for arg in command_args) or \
        any(taint.path_expr(kw.value)
            for kw in node.keywords
            if kw.arg not in ("stdout", "stderr",
                              "env")) or \
        (keywords.get("cwd") is not None and
         taint.path_expr(keywords["cwd"]) and
         bool(command_args))
    if not (tainted_arg or ext_arg):
        return []
    folded = " ".join(
        text for text in (_fold_str(arg)
                          for arg in command_args)
        if text)
    for arg in command_args:
        for sub in _ast.walk(arg):
            text = _fold_str(sub)
            if text:
                folded += " " + text
    stderr_risk = tainted_arg or ".py" in folded or \
        ">&2" in folded or "2>&1" in folded or \
        "python" in folded
    if module in ("os", "pty"):
        # system/exec*/spawn*/pty.spawn replace or fork
        # with inherited streams; posix_spawn file
        # actions are not modelled (declared limit).
        return [(node.lineno,
                 f"{module}.{func_name} inherits stdout "
                 f"with doc-derived/ext command")]
    capture = keywords.get("capture_output")
    capture_all = isinstance(capture, _ast.Constant) and \
        capture.value is True
    stdout_inherited = not capture_all and \
        _stream_inherited(keywords.get("stdout"), taint)
    if func_name in ("check_output", "getoutput",
                     "getstatusoutput"):
        stdout_inherited = False
    stderr_value = keywords.get("stderr")
    stderr_inherited = not capture_all and \
        _stream_inherited(stderr_value, taint)
    if stderr_inherited is None:  # stderr=STDOUT
        stderr_inherited = stdout_inherited
    if stdout_inherited or \
            (stderr_inherited and stderr_risk):
        return [(node.lineno,
                 f"subprocess.{func_name} without capture "
                 f"on doc-derived/ext command")]
    return []


def _copyfile_problems(node, taint):
    """shutil.copyfileobj(src, sys.stdout) and friends:
    doc content or an ext/ file copied to the public
    log stream (round 6)."""
    if len(node.args) < 2:
        return []
    src, dst = node.args[0], node.args[1]
    dst_stream = False
    if isinstance(dst, _ast.Attribute) and \
            dst.attr in ("stdout", "stderr", "buffer"):
        dst_stream = True
    elif isinstance(dst, _ast.Name) and \
            taint.shared.sink_aliases.get(dst.id) == "stream":
        dst_stream = True
    elif _fold_str(dst) in ("/dev/stdout", "/dev/stderr",
                            "/dev/fd/1", "/dev/fd/2"):
        dst_stream = True
    if dst_stream and (taint.expr(src) or
                       taint.path_expr(src)):
        return [(node.lineno,
                 "copyfile to stdout/stderr carries "
                 "doc-derived/ext content")]
    return []


def _sink_problems(node, taint, in_helper=False):
    """Problems for one Call node under the given taint."""
    problems = _deferred_sink_problems(node, taint)
    func = node.func
    attr = getattr(func, "attr", None)
    fid = getattr(func, "id", None)
    canonical = taint.canonical(node)
    attr = _ASSERT_ALIASES.get(attr, attr)
    # Unbound TestCase call: TestCase.fail(self, text)
    # shifts every argument by one (round 5).
    offset = 0
    if isinstance(func, _ast.Attribute):
        tail = _ast.unparse(func.value).rsplit(".", 1)[-1]
        if tail.endswith("TestCase"):
            offset = 1
        # type(self).fail(self, text): the unbound form
        # through type() shifts arguments the same way
        # (round 8); the bound type(self).fail(text)
        # keeps offset 0, told apart by the explicit
        # self/cls first argument.
        if isinstance(func.value, _ast.Call) and \
                getattr(func.value.func, "id", None) == \
                "type" and node.args and isinstance(
                    node.args[0], _ast.Name) and \
                node.args[0].id in ("self", "cls"):
            offset = 1
    # Same-file helper whose parameter reaches a sink.
    # Checked inside helpers too, so a chain of helpers
    # (a -> b -> print) is caught by the sink-func
    # fixpoint (round 5); baseline subtraction in the
    # probe keeps file-level taint from being blamed on
    # the probed parameter.
    if canonical not in ("assert_in", "assert_not_in"):
        name = fid or attr
        # partial(show)(text) / p = partial(show); p(text)
        # and show = deco(show) resolve to the wrapped
        # helper (round 6).
        if fid in taint.shared.partial_aliases:
            name = taint.shared.partial_aliases[fid]
        elif attr in taint.shared.partial_aliases:
            # go = partialmethod(helper) in the class
            # body, then self.go(text) (round 9).
            name = taint.shared.partial_aliases[attr]
        via_partial_alias = name != (fid or attr)
        if name in taint.shared.sink_funcs and \
                attr not in _SINK_ATTRS:
            # A staticmethod sink takes its parameter at
            # index 0 through C.show(text)/self.show(text);
            # instance/class methods at index 1.  Try
            # every offset the name's kinds allow.
            offsets = {0, 1} if via_partial_alias else {0}
            if isinstance(func, _ast.Attribute) and \
                    not via_partial_alias:
                kinds = taint.shared.method_kinds.get(
                    name, set())
                offsets = {0} if kinds == {"staticmethod"} \
                    else {0, 1} if "staticmethod" in kinds \
                    else {1}
            if any(_sink_args_match(
                    taint.shared.sink_funcs[name],
                    node.args, node.keywords,
                    helper_offset, taint)
                   for helper_offset in offsets):
                problems.append(
                    (node.lineno, f"helper {name} sink "
                                  f"parameter carries "
                                  f"doc-derived value"))
        # Show(text) / Show()(text) / s(text): a
        # helper class whose __init__/__call__ sinks
        # its parameter (round 11).
        spec = _callable_sink_spec(func, taint)
        if spec is not None and _sink_args_match(
                spec, node.args, node.keywords, 1, taint):
            problems.append(
                (node.lineno, "helper __call__/__init__ "
                              "sink parameter carries "
                              "doc-derived value"))
    # partial(print)(text): the bound callee is invoked
    # with the outer arguments (round 6).
    if isinstance(func, _ast.Call):
        inner = func
        inner_name = getattr(inner.func, "id", None)
        is_partial = inner_name in (
                "partial", "partialmethod",
                "staticmethod", "classmethod") or \
            taint.std_names.get(inner_name) in (
                ("functools", "partial"),
                ("functools", "partialmethod")) or \
            (getattr(inner.func, "attr", None) in (
                "partial", "partialmethod") and
             taint.std_module_of(inner.func.value) ==
             "functools")
        if is_partial and inner.args:
            # Round 19: partial(methodcaller(
            # 'write', text))(sys.stdout) -- the
            # stream may arrive at invocation.
            if _methodcaller_spec(inner.args[0],
                                  taint) is not None:
                problems += _methodcaller_problems(
                    inner.args[0],
                    list(inner.args[1:]) +
                    list(node.args), taint,
                    node.lineno)
            else:
                problems += _callee_sink_problems(
                    inner.args[0],
                    list(inner.args[1:]) +
                    list(node.args),
                    list(inner.keywords) +
                    list(node.keywords),
                    taint, node.lineno, "partial")
    # operator.methodcaller('write', text)(sys.stdout)
    # and the assigned m = methodcaller(...); m(stream)
    # (round 10).  A methodcaller of a clean method or
    # clean arguments, or onto a non-std stream, is
    # clean.  operator.attrgetter('write')(sys.stdout)
    # (text) is the stream write itself.
    if isinstance(func, _ast.Call) and func.args:
        inner_attr = getattr(func.func, "attr", None)
        inner_id = getattr(func.func, "id", None)
        if inner_attr == "methodcaller" or \
                taint.std_names.get(inner_id) == \
                ("operator", "methodcaller"):
            method = _const_str(func.args[0])
            carries = any(taint.expr(arg)
                          for arg in func.args[1:]) or \
                any(taint.expr(kw.value)
                    for kw in func.keywords)
            if method in ("write", "writelines") and \
                    carries and node.args and \
                    taint._is_std_stream(node.args[0]):
                problems.append(
                    (node.lineno, "operator.methodcaller "
                                  "write carries "
                                  "doc-derived value"))
            if method in _SINK_ATTRS | {"fail"} and \
                    carries:
                problems.append(
                    (node.lineno, "operator.methodcaller "
                                  "sink carries "
                                  "doc-derived value"))
        if isinstance(func.func, _ast.Call):
            getter = func.func
            getter_attr = getattr(getter.func, "attr",
                                  None)
            getter_id = getattr(getter.func, "id", None)
            if (getter_attr == "attrgetter" or
                    taint.std_names.get(getter_id) ==
                    ("operator", "attrgetter")) and \
                    getter.args and _const_str(
                        getter.args[0]) in (
                        "write", "writelines") and \
                    func.args and taint._is_std_stream(
                        func.args[0]) and \
                    any(taint.expr(arg)
                        for arg in node.args):
                problems.append(
                    (node.lineno, "operator.attrgetter "
                                  "write carries "
                                  "doc-derived value"))
    # operator.methodcaller('write', text)
    # .__call__(sys.stdout) and an assigned
    # m.__call__(sys.stdout) (round 18), as
    # attrgetter.__call__ was round 17; a clean
    # method/argument or a non-std stream is clean.
    if isinstance(func, _ast.Attribute) and \
            func.attr == "__call__":
        receiver = func.value
        method = carries = None
        if isinstance(receiver, _ast.Call) and \
                receiver.args and (
                    getattr(receiver.func, "attr",
                            None) == "methodcaller" or
                    taint.std_names.get(getattr(
                        receiver.func, "id", None)) ==
                    ("operator", "methodcaller")):
            method = _const_str(receiver.args[0])
            carries = any(
                taint.expr(arg)
                for arg in receiver.args[1:]) or any(
                taint.expr(kw.value)
                for kw in receiver.keywords)
        elif isinstance(receiver, _ast.Name) and \
                receiver.id in \
                taint.shared.methodcaller_vars:
            method, carries = \
                taint.shared.methodcaller_vars[
                    receiver.id]
        if method in ("write", "writelines") and \
                carries and node.args and \
                taint._is_std_stream(node.args[0]):
            problems.append(
                (node.lineno, "operator.methodcaller "
                              "write carries "
                              "doc-derived value"))
        if method in _SINK_ATTRS | {"fail"} and \
                carries:
            problems.append(
                (node.lineno, "operator.methodcaller "
                              "sink carries "
                              "doc-derived value"))
    if fid in taint.shared.methodcaller_vars:
        method, carries = \
            taint.shared.methodcaller_vars[fid]
        if method in ("write", "writelines") and \
                carries and node.args and \
                taint._is_std_stream(node.args[0]):
            problems.append(
                (node.lineno, "operator.methodcaller "
                              "write carries "
                              "doc-derived value"))
        if method in _SINK_ATTRS | {"fail"} and carries:
            problems.append(
                (node.lineno, "operator.methodcaller "
                              "sink carries "
                              "doc-derived value"))
    # Round 19: p(sys.stdout) / p.__call__(
    # sys.stdout) for p = partial(methodcaller(
    # 'write', text)) with the stream bound at
    # partial() time or passed at invocation; a
    # bound non-std stream or clean argument is
    # clean.
    partial_mc = None
    if fid in taint.shared.partial_methodcaller_vars:
        partial_mc = taint.shared \
            .partial_methodcaller_vars[fid]
    elif isinstance(func, _ast.Attribute) and \
            func.attr == "__call__" and isinstance(
                func.value, _ast.Name):
        partial_mc = taint.shared \
            .partial_methodcaller_vars.get(
                func.value.id)
    if partial_mc is not None:
        method, carries, bound_std = partial_mc
        stream_ok = bound_std if bound_std is \
            not None else bool(node.args) and \
            taint._is_std_stream(node.args[0])
        if method in ("write", "writelines") and \
                carries and stream_ok:
            problems.append(
                (node.lineno, "operator.methodcaller "
                              "write carries "
                              "doc-derived value"))
        if method in _SINK_ATTRS | {"fail"} and \
                carries:
            problems.append(
                (node.lineno, "operator.methodcaller "
                              "sink carries "
                              "doc-derived value"))
    # Aliased sink: f = self.fail; f(text).  Also direct
    # builtins.print / warnings.warn_explicit /
    # LoggerAdapter.info via _sink_kind on the func.
    kind = taint.shared.sink_aliases.get(fid) if fid else None
    if kind is None:
        kind = taint._sink_kind(func)
    if kind is not None and kind.startswith("spawn:"):
        module, _, func_name = kind[6:].partition(".")
        problems += _spawn_problems(node, taint, module,
                                    func_name)
        return problems
    if kind == "copyfile":
        problems += _copyfile_problems(node, taint)
        return problems
    if kind == "sendfile":
        dest = node.args[0] if node.args else None
        dest_std = dest is not None and (
            taint._is_std_fd(dest) or
            taint._is_std_stream(dest))
        if dest_std and len(node.args) > 1 and \
                (taint.expr(node.args[1]) or
                 taint.path_expr(node.args[1])):
            problems.append(
                (node.lineno, "os.sendfile to stdout/"
                              "stderr carries ext content"))
        return problems
    if kind is not None:
        if kind in _SINK_ATTRS:
            attr = kind
        elif kind in ("print", "write", "log", "exit",
                      "oswrite", "pprint"):
            if kind == "oswrite":
                fd_node = node.args[0] \
                    if node.args else next(
                        (kw.value for kw in
                         node.keywords
                         if kw.arg == "fd"), None)
                if fd_node is None or not \
                        taint._is_std_fd(fd_node):
                    return problems
            args = node.args[1:] if kind == "oswrite" \
                else node.args
            # pprint(text, stream=StringIO()) does not
            # reach the log (round 7 clean counterpart).
            if kind == "pprint":
                stream = next(
                    (kw.value for kw in node.keywords
                     if kw.arg == "stream"), None)
                if len(node.args) > 1:
                    stream = node.args[1]
                if stream is not None and not \
                        taint._is_std_stream(stream):
                    return problems
                args = node.args[:1]
            if any(taint.expr(arg) for arg in args) or \
                    any(taint.expr(kw.value)
                        for kw in node.keywords
                        if kw.arg != "stream"):
                problems.append(
                    (node.lineno, f"aliased {kind} sink "
                                  f"carries doc-derived "
                                  f"value"))
            return problems
    # out = sys.stdout; out.write(text) / out.buffer.write
    if attr in ("write", "writelines") and \
            isinstance(func, _ast.Attribute):
        receiver = func.value
        stream_alias = isinstance(receiver, _ast.Name) and \
            taint.shared.sink_aliases.get(
                receiver.id) == "stream"
        buffer_alias = isinstance(receiver,
                                  _ast.Attribute) and \
            receiver.attr == "buffer" and \
            isinstance(receiver.value, _ast.Name) and \
            taint.shared.sink_aliases.get(
                receiver.value.id) == "stream"
        if (stream_alias or buffer_alias) and \
                any(taint.expr(arg) for arg in node.args):
            problems.append(
                (node.lineno, "stdout/stderr alias write "
                              "carries doc-derived value"))
    if attr in ("assertIn", "assertNotIn") and (
            any(taint.expr(arg)
                for arg in node.args[offset:offset + 2]) or
            any(keyword.arg in ("member", "container") and
                taint.expr(keyword.value)
                for keyword in node.keywords)):
        problems.append(
            (node.lineno, f"raw {attr} prints the haystack"))
    if attr in _MSG_INDEX:
        index = _MSG_INDEX[attr] + offset
        msg = node.args[index] \
            if len(node.args) > index else None
        for keyword in node.keywords:
            if keyword.arg == "msg":
                msg = keyword.value
            elif keyword.arg is None and \
                    taint.expr(keyword.value):
                problems.append(
                    (node.lineno, f"{attr} ** expansion "
                                  f"carries doc-derived "
                                  f"value"))
        if msg is not None and taint.expr(msg):
            problems.append(
                (node.lineno, f"{attr} message carries "
                              f"doc-derived value"))
        for arg in node.args[
                offset:offset + _PRINTED_ARGS.get(attr, 0)]:
            if taint.expr(arg):
                problems.append(
                    (node.lineno, f"{attr} argument is "
                                  f"doc-derived (failure "
                                  f"prints it)"))
                break
        # Keyword spellings of the printed arguments
        # (first=/container=/expr=/obj=/text=/...).
        for keyword in node.keywords:
            if keyword.arg in _PRINTED_KWARGS.get(
                    attr, set()) and \
                    taint.expr(keyword.value):
                problems.append(
                    (node.lineno, f"{attr} keyword argument "
                                  f"is doc-derived "
                                  f"(failure prints it)"))
                break
    if attr in ("assertRaisesRegex", "assertWarnsRegex"):
        # (exception, regex, ...): the pattern is printed
        # on failure; so is an explicit msg.
        if len(node.args) > 1 + offset and \
                taint.expr(node.args[1 + offset]):
            problems.append(
                (node.lineno, f"{attr} pattern carries "
                              f"doc-derived value"))
        for keyword in node.keywords:
            if keyword.arg in ("msg", "expected_regex") \
                    and taint.expr(keyword.value):
                problems.append(
                    (node.lineno, f"{attr} message "
                                  f"carries doc-derived "
                                  f"value"))
            elif keyword.arg is None and \
                    taint.expr(keyword.value):
                problems.append(
                    (node.lineno, f"{attr} ** expansion "
                                  f"carries doc-derived "
                                  f"value"))
    if attr in ("assertRaises", "assertWarns"):
        # msg= is printed when the expected exception /
        # warning does not happen (round 5).
        for keyword in node.keywords:
            if keyword.arg == "msg" and \
                    taint.expr(keyword.value):
                problems.append(
                    (node.lineno, f"{attr} message "
                                  f"carries doc-derived "
                                  f"value"))
            elif keyword.arg is None and \
                    taint.expr(keyword.value):
                problems.append(
                    (node.lineno, f"{attr} ** expansion "
                                  f"carries doc-derived "
                                  f"value"))
    if attr == "fail":
        msg = node.args[offset] \
            if len(node.args) > offset else None
        for keyword in node.keywords:
            if keyword.arg == "msg":
                msg = keyword.value
            elif keyword.arg is None and \
                    taint.expr(keyword.value):
                problems.append(
                    (node.lineno, "fail ** expansion "
                                  "carries doc-derived "
                                  "value"))
        if msg is not None and taint.expr(msg):
            problems.append(
                (node.lineno, "fail message carries "
                              "doc-derived value"))
    if canonical in ("assert_in", "assert_not_in"):
        # The needle and message are printed on failure;
        # the haystack is not.  Positional or keyword.
        needle = node.args[1] if len(node.args) > 1 else None
        msg = node.args[3] if len(node.args) > 3 else None
        for keyword in node.keywords:
            if keyword.arg == "needle":
                needle = keyword.value
            elif keyword.arg == "msg":
                msg = keyword.value
            elif keyword.arg is None and \
                    taint.expr(keyword.value):
                problems.append(
                    (node.lineno, f"{canonical} ** "
                                  f"expansion carries "
                                  f"doc-derived value"))
        if needle is not None and taint.expr(needle):
            problems.append(
                (node.lineno, f"{canonical} needle carries "
                              f"doc-derived value"))
        if msg is not None and taint.expr(msg):
            problems.append(
                (node.lineno, f"{canonical} message "
                              f"carries doc-derived "
                              f"value"))
    if attr == "subTest":
        for arg in node.args[offset:]:
            if taint.expr(arg):
                problems.append(
                    (node.lineno, "subTest label carries "
                                  "doc-derived value"))
        for keyword in node.keywords:
            if taint.expr(keyword.value):
                problems.append(
                    (node.lineno, "subTest label carries "
                                  "doc-derived value"))
    if (fid == "print" and "print" not in taint.shadowed) \
            or fid in ("exit", "quit"):
        if any(taint.expr(arg) for arg in node.args) or \
                any(taint.expr(kw.value)
                    for kw in node.keywords):
            problems.append(
                (node.lineno, "print/exit carries "
                              "doc-derived value"))
    if isinstance(func, _ast.Attribute):
        receiver = _ast.unparse(func.value)
        tail = receiver.rsplit(".", 1)[-1]
        if attr in ("write", "writelines") and \
                tail in ("stdout", "stderr", "buffer") and \
                ("stdout" in receiver or
                 "stderr" in receiver):
            if any(taint.expr(arg) for arg in node.args):
                problems.append(
                    (node.lineno, "stdout/stderr write "
                                  "carries doc-derived "
                                  "value"))
        if attr in ("write", "writev", "pwrite") and \
                taint.std_module_of(func.value) == "os":
            if node.args and taint._is_std_fd(
                    node.args[0]) and any(
                    taint.expr(arg)
                    for arg in node.args[1:]):
                problems.append(
                    (node.lineno, f"os.{attr} carries "
                                  f"doc-derived value"))
        if attr == "exit" and \
                taint.std_module_of(func.value) == "sys":
            if any(taint.expr(arg) for arg in node.args):
                problems.append(
                    (node.lineno, "sys.exit carries "
                                  "doc-derived value"))
        if attr in _LOG_METHODS and \
                (taint._is_logger_expr(func.value) or
                 taint.std_module_of(func.value) in
                 ("logging", "warnings")):
            if any(taint.expr(arg) for arg in node.args) or \
                    any(taint.expr(kw.value)
                        for kw in node.keywords):
                problems.append(
                    (node.lineno, "logging/warnings call "
                                  "carries doc-derived "
                                  "value"))
    if isinstance(func, _ast.Name) and \
            taint.std_names.get(fid) in (
                ("sys", "stdout"), ("sys", "stderr")):
        pass  # stdout.write is an Attribute call, above
    if isinstance(func, _ast.Attribute) and \
            isinstance(func.value, _ast.Name) and \
            taint.std_names.get(func.value.id) in (
                ("sys", "stdout"), ("sys", "stderr")) and \
            attr in ("write", "writelines"):
        if any(taint.expr(arg) for arg in node.args):
            problems.append(
                (node.lineno, "stdout/stderr write "
                              "carries doc-derived value"))
    # pprint.pprint(text) prints to stdout unless a
    # non-std stream= is spelled out (round 7).
    is_pprint = (attr in ("pprint", "pp") and
                 taint.std_module_of(func.value) ==
                 "pprint") or taint.std_names.get(fid) in (
                     ("pprint", "pprint"), ("pprint", "pp"))
    if is_pprint and node.args and taint.expr(node.args[0]):
        stream = next((kw.value for kw in node.keywords
                       if kw.arg == "stream"), None)
        if len(node.args) > 1:
            stream = node.args[1]
        if stream is None or taint._is_std_stream(stream):
            problems.append(
                (node.lineno, "pprint carries "
                              "doc-derived value"))
    # json.dump(text, sys.stdout) / pickle.dump(text,
    # sys.stdout.buffer): dump to the log stream
    # (round 7); dump to a file/StringIO is clean.
    is_dump = (attr == "dump" and
               taint.std_module_of(func.value) in
               ("json", "pickle")) or \
        taint.std_names.get(fid) in (("json", "dump"),
                                     ("pickle", "dump"))
    if is_dump and len(node.args) > 1 and \
            taint.expr(node.args[0]) and \
            taint._is_std_stream(node.args[1]):
        problems.append(
            (node.lineno, "json/pickle dump to stdout/"
                          "stderr carries doc-derived "
                          "value"))
    # input(text) / help(text): the prompt/help text is
    # printed (round 7).
    if fid in ("input", "help") and \
            fid not in taint.shadowed and node.args and \
            taint.expr(node.args[0]):
        problems.append(
            (node.lineno, f"{fid} prompt carries "
                          f"doc-derived value"))
    # logging.StreamHandler().emit(record): emit writes
    # the record to the handler stream, stdout/stderr
    # by default (round 7).  Round 13:
    # logging.FileHandler('/dev/stdout').emit/handle,
    # an assigned handler on the log, and
    # handler.stream.write (the stream write below);
    # FileHandler('/dev/null').emit stays clean.
    if attr in ("emit", "handle") and \
            isinstance(func, _ast.Attribute):
        receiver = func.value
        handler = taint._is_std_stream(receiver) or (
            isinstance(receiver, _ast.Call) and
            (getattr(receiver.func, "attr", None) or
             getattr(receiver.func, "id", None)) in (
                "StreamHandler", "FileHandler",
                "WatchedFileHandler",
                "RotatingFileHandler",
                "TimedRotatingFileHandler") and
            taint._is_std_stream(receiver)) or (
            isinstance(receiver, _ast.Name) and
            "handler" in receiver.id.lower() and
            taint.shared.sink_aliases.get(
                receiver.id) == "stream")
        if handler and any(taint.expr(arg)
                           for arg in node.args):
            problems.append(
                (node.lineno, "logging handler emit "
                              "carries doc-derived "
                              "value"))
    # Writing through a stream expression directly:
    # open('/dev/stdout','w').write(text),
    # os.fdopen(1).write(text),
    # Path('/dev/stderr').write_text(text) (round 7).
    if attr in ("write", "writelines", "write_text",
                "write_bytes") and \
            isinstance(func, _ast.Attribute) and \
            taint._is_std_stream(func.value) and \
            any(taint.expr(arg) for arg in node.args):
        problems.append(
            (node.lineno, "stdout/stderr stream write "
                          "carries doc-derived value"))
    # g.send(text) / g.throw(...) into a same-file
    # generator whose yield-received value reaches a
    # sink (round 9).
    if attr in ("send", "throw") and \
            isinstance(func, _ast.Attribute):
        receiver = func.value
        gen_name = None
        if isinstance(receiver, _ast.Name):
            gen_name = taint.shared.call_instances.get(
                receiver.id)
        elif isinstance(receiver, _ast.Call):
            gen_name = getattr(receiver.func, "id",
                               None) or getattr(
                                   receiver.func, "attr",
                                   None)
        if gen_name in taint.shared.gen_sink_funcs and \
                any(taint.expr(arg) for arg in node.args):
            problems.append(
                (node.lineno, "generator send carries "
                              "doc-derived value"))
    # ctypes.CDLL(None).write(1, text, n) / a tracked
    # CDLL handle's write to fd 1/2 (round 9); fd 3
    # and a clean buffer stay clean.
    if attr == "write" and isinstance(func,
                                      _ast.Attribute) \
            and len(node.args) > 1 and \
            taint._is_std_fd(node.args[0]):
        receiver = func.value
        is_cdll = isinstance(receiver, _ast.Name) and \
            receiver.id in taint.shared.cdll_vars
        if isinstance(receiver, _ast.Call):
            ctor = getattr(receiver.func, "attr", None) \
                or getattr(receiver.func, "id", None)
            is_cdll = ctor in ("CDLL", "WinDLL", "OleDLL",
                               "PyDLL")
        if is_cdll and any(taint.expr(arg)
                           for arg in node.args[1:]):
            problems.append(
                (node.lineno, "ctypes write to fd 1/2 "
                              "carries doc-derived "
                              "value"))
    # ctypes puts/printf/PySys_WriteStdout (round
    # 10): CDLL(None).puts(text.encode()),
    # libc.printf(...), ctypes.pythonapi.
    # PySys_WriteStdout(...).  A clean buffer stays
    # clean.
    if attr in ("puts", "printf", "PySys_WriteStdout",
                "PySys_WriteStderr") and \
            isinstance(func, _ast.Attribute):
        receiver = func.value
        is_cdll = isinstance(receiver, _ast.Name) and \
            receiver.id in taint.shared.cdll_vars
        if isinstance(receiver, _ast.Call):
            ctor = getattr(receiver.func, "attr", None) \
                or getattr(receiver.func, "id", None)
            is_cdll = ctor in ("CDLL", "WinDLL", "OleDLL",
                               "PyDLL")
        if getattr(receiver, "attr", None) in (
                "pythonapi", "PyDLL") or \
                taint.std_module_of(receiver) == "ctypes":
            is_cdll = True
        if is_cdll and any(taint.expr(arg)
                           for arg in node.args):
            problems.append(
                (node.lineno, f"ctypes {attr} carries "
                              f"doc-derived value"))
    # ctypes fwrite/fputs/fprintf to stdout (round
    # 11): libc.fwrite(text, 1, n, libc.stdout),
    # fputs(text, stdout), fprintf(stdout, text).
    # A plain file-handle destination variable and a
    # clean buffer stay clean.
    if attr in ("fwrite", "fputs", "fprintf") and \
            isinstance(func, _ast.Attribute) and \
            node.args:
        receiver = func.value
        is_cdll = isinstance(receiver, _ast.Name) and \
            receiver.id in taint.shared.cdll_vars
        if isinstance(receiver, _ast.Call):
            ctor = getattr(receiver.func, "attr", None) \
                or getattr(receiver.func, "id", None)
            is_cdll = ctor in ("CDLL", "WinDLL", "OleDLL",
                               "PyDLL")
        if taint.std_module_of(receiver) == "ctypes":
            is_cdll = True
        if attr == "fprintf":
            dest = node.args[0]
            carried = node.args[1:]
        elif attr == "fputs":
            dest = node.args[1] if len(node.args) > 1 \
                else None
            carried = node.args[:1]
        else:
            dest = node.args[3] if len(node.args) > 3 \
                else None
            carried = node.args[:1]
        dest_std = dest is None or \
            taint._is_std_stream(dest) or \
            getattr(dest, "attr", None) in (
                "stdout", "stderr", "__stdoutp",
                "__stderrp") or \
            (isinstance(dest, _ast.Name) and
             dest.id in ("stdout", "stderr")) or \
            (isinstance(dest, _ast.Constant) and
             dest.value in (1, 2)) or \
            (isinstance(dest, _ast.Call) and
             dest.args and isinstance(
                 dest.args[0], _ast.Constant) and
             dest.args[0].value in (1, 2))
        if is_cdll and dest_std and any(
                taint.expr(arg) for arg in carried):
            problems.append(
                (node.lineno, f"ctypes {attr} to stdout/"
                              f"stderr carries "
                              f"doc-derived value"))
    # traceback.print_exception/print_exc of a
    # doc-derived error prints its message (round
    # 11); a clean error stays clean.
    if (attr in ("print_exception", "print_exc") and
            isinstance(func, _ast.Attribute) and
            taint.std_module_of(func.value) ==
            "traceback") or \
            taint.std_names.get(fid) in (
                ("traceback", "print_exception"),
                ("traceback", "print_exc")):
        if any(taint.expr(arg) for arg in node.args) or \
                any(taint.expr(kw.value)
                    for kw in node.keywords
                    if kw.arg != "file"):
            problems.append(
                (node.lineno, "traceback.print_exception "
                              "carries doc-derived "
                              "value"))
    # pydoc.help(text) prints the help text (round
    # 10), as builtin help(text) did in round 7.
    if (attr == "help" and
            taint.std_module_of(func.value) == "pydoc"
            if isinstance(func, _ast.Attribute) else
            taint.std_names.get(fid) ==
            ("pydoc", "help")) and node.args and \
            taint.expr(node.args[0]):
        problems.append(
            (node.lineno, "pydoc.help carries "
                          "doc-derived value"))
    # code.InteractiveConsole().write(text) and an
    # assigned console's write (round 10): the
    # console writes to stdout by default.
    if attr == "write" and isinstance(func,
                                      _ast.Attribute):
        receiver = func.value
        is_console = False
        if isinstance(receiver, _ast.Call):
            ctor = getattr(receiver.func, "attr", None) \
                or getattr(receiver.func, "id", None)
            is_console = ctor in (
                "InteractiveConsole",
                "InteractiveInterpreter")
        elif isinstance(receiver, _ast.Name):
            is_console = taint.shared.call_instances.get(
                receiver.id) in (
                "InteractiveConsole",
                "InteractiveInterpreter")
        if is_console and any(taint.expr(arg)
                              for arg in node.args):
            problems.append(
                (node.lineno, "InteractiveConsole.write "
                              "carries doc-derived "
                              "value"))
    # Popen communicate/stdin (round 14):
    # p.communicate(text.encode()),
    # communicate(input=text), p.stdin.write(text)
    # feed a child inheriting the log; a clean
    # input stays clean.
    if attr == "communicate" and \
            isinstance(func, _ast.Attribute) and \
            taint._is_popen_expr(func.value):
        carried = list(node.args) + [
            kw.value for kw in node.keywords
            if kw.arg == "input"]
        if any(taint.expr(arg) for arg in carried):
            problems.append(
                (node.lineno, "Popen.communicate carries "
                              "doc-derived value"))
    if attr in ("write", "writelines") and \
            isinstance(func, _ast.Attribute) and \
            isinstance(func.value, _ast.Attribute) and \
            func.value.attr == "stdin" and \
            taint._is_popen_expr(func.value.value) and \
            any(taint.expr(arg) for arg in node.args):
        problems.append(
            (node.lineno, "Popen.stdin write carries "
                          "doc-derived value"))
    # socket.fromfd(1, ...).send(text) and the assigned
    # stream alias s.sendall(text) (round 9).
    if attr in ("send", "sendall", "sendmsg") and \
            isinstance(func, _ast.Attribute):
        receiver = func.value
        stream = taint._is_std_stream(receiver) or (
            isinstance(receiver, _ast.Name) and
            taint.shared.sink_aliases.get(receiver.id)
            == "stream")
        if stream and any(taint.expr(arg)
                          for arg in node.args):
            problems.append(
                (node.lineno, "socket.fromfd(1/2) send "
                              "carries doc-derived "
                              "value"))
    # result.addFailure(test, err) / addError: the
    # runner prints the error tuple, exception message
    # included (round 9, partial: an err tuple built
    # in another module is not tracked).
    if attr in ("addFailure", "addError") and \
            len(node.args) > 1 and \
            any(taint.expr(arg)
                for arg in node.args[1:]):
        problems.append(
            (node.lineno, f"{attr} error carries "
                          f"doc-derived value"))
    if isinstance(func, _ast.Lambda):
        inner = taint._child(taint.tainted)
        _seed_lambda(inner, func, node, taint)
        for sub in _ast.walk(func.body):
            if isinstance(sub, _ast.Call):
                problems += _sink_problems(sub, inner,
                                           in_helper)
            if isinstance(sub, _ast.Assert) and sub.msg \
                    and inner.expr(sub.msg):
                problems.append(
                    (sub.lineno, "plain assert message "
                                 "carries doc-derived "
                                 "value"))
    return problems


def _scan_scope(scope, taint, in_helper=False):
    problems = []
    # Clean rebinding (round 13): an unconditional
    # assignment in the scope body to a provably
    # clean value clears the name for later sinks in
    # source order (text = doc_text(...);
    # text = 'hello'; print(text) is clean, and
    # text = len(text) likewise), a later tainted
    # assignment re-taints it, and a sink before the
    # rebinding still fires.  A rebinding inside a
    # branch/loop/try is not unconditional and does
    # not clear (declared limit in the guard header).
    body = getattr(scope, "body", [])
    direct = {id(node) for node in body
              if isinstance(node, (_ast.Assign,
                                   _ast.AnnAssign,
                                   _ast.For,
                                   _ast.AsyncFor))}
    # A name a nested scope assigns through
    # nonlocal/global, or mutates as a container,
    # is never cleared by an outer clean rebinding
    # (round 13: holder = ''; def grab(): nonlocal
    # holder; holder = text; grab(); print(holder)
    # still leaks).
    nested_mutated = set()
    for sub in _ast.walk(scope):
        if sub is scope or not isinstance(
                sub, (_ast.FunctionDef,
                      _ast.AsyncFunctionDef,
                      _ast.ClassDef)):
            continue
        declared = set()
        for inner in _ast.walk(sub):
            if isinstance(inner, (_ast.Global,
                                  _ast.Nonlocal)):
                declared.update(inner.names)
        for inner in _ast.walk(sub):
            targets = []
            if isinstance(inner, _ast.Assign):
                targets = inner.targets
            elif isinstance(inner, (_ast.AnnAssign,
                                    _ast.AugAssign)):
                targets = [inner.target]
            for target in targets:
                for name_node in _ast.walk(target):
                    if isinstance(name_node, _ast.Name) \
                            and name_node.id in declared:
                        nested_mutated.add(name_node.id)
            if isinstance(inner, _ast.Call) and \
                    isinstance(inner.func,
                               _ast.Attribute) and \
                    inner.func.attr in (
                        "append", "extend", "insert",
                        "add", "update", "setdefault",
                        "push") and isinstance(
                        inner.func.value, _ast.Name):
                nested_mutated.add(inner.func.value.id)
    saved_clean = set(taint.clean_names)
    nodes = sorted(
        _scope_nodes(scope),
        key=lambda node: (getattr(node, "lineno", 0),
                          getattr(node, "col_offset", 0)))
    # Lambda/comprehension parameters shadow an outer
    # tainted name inside their body (round 13):
    # show = lambda text: print(text) is not itself a
    # leak; show(text) is judged at the call.  A
    # tainted lambda default re-taints its parameter.
    shadow_ranges = []
    for sub in nodes:
        if isinstance(sub, _ast.Lambda):
            params = set(_all_params(sub))
            for param, default in _lambda_defaults(sub):
                if taint.expr(default):
                    params.discard(param)
            shadow_ranges.append((sub.body, params))
        elif isinstance(sub, (_ast.ListComp, _ast.SetComp,
                              _ast.DictComp,
                              _ast.GeneratorExp)):
            names = set()
            for generator in sub.generators:
                names.update(
                    name.id for name in
                    _ast.walk(generator.target)
                    if isinstance(name, _ast.Name))
            elt = sub.key if isinstance(
                sub, _ast.DictComp) else sub.elt
            shadow_ranges.append((elt, names))
            if isinstance(sub, _ast.DictComp):
                shadow_ranges.append((sub.value, names))

    def shadowed_names(node):
        names = set()
        start = (getattr(node, "lineno", 0),
                 getattr(node, "col_offset", 0))
        for body, params in shadow_ranges:
            body_start = (getattr(body, "lineno", 0),
                          getattr(body, "col_offset", 0))
            body_end = (getattr(body, "end_lineno", 0),
                        getattr(body, "end_col_offset", 0))
            if body_start <= start <= body_end:
                names |= params
        return names

    for node in nodes:
        if isinstance(node, _ast.Call):
            shadow = shadowed_names(node)
            added = shadow - taint.clean_names
            taint.clean_names |= shadow
            problems += _sink_problems(node, taint,
                                       in_helper)
            taint.clean_names -= added
        if isinstance(node, _ast.Assert) and node.msg \
                and taint.expr(node.msg):
            problems.append(
                (node.lineno, "plain assert message "
                              "carries doc-derived value"))
        if isinstance(node, _ast.Assign) and \
                taint.expr(node.value):
            # Property setter / __setitem__ body sinks
            # the assigned value itself (round 6).
            for target in node.targets:
                if isinstance(target, _ast.Attribute) and \
                        target.attr in \
                        taint.shared.sink_assignment_attrs:
                    problems.append(
                        (node.lineno, "property setter sink "
                                      "carries doc-derived "
                                      "value"))
                if isinstance(target, _ast.Subscript) and \
                        isinstance(target.value,
                                   _ast.Name) and \
                        taint.shared.instance_classes.get(
                            target.value.id) in \
                        taint.shared.setitem_sink_classes:
                    problems.append(
                        (node.lineno, "__setitem__ sink "
                                      "carries doc-derived "
                                      "value"))
        if isinstance(node, _ast.Raise) and node.exc:
            exc = node.exc
            args = exc.args if isinstance(
                exc, _ast.Call) else [exc]
            if any(taint.expr(arg) for arg in args):
                problems.append(
                    (node.lineno, "raise message "
                                  "carries doc-derived "
                                  "value"))
        # A later mutation re-taints a cleanly rebound
        # name (round 13: b = bytearray();
        # b.extend(text.encode()); print(b), and a
        # branch assignment text = doc_text(...) after
        # text = 'hello').
        if isinstance(node, _ast.Call) and \
                isinstance(node.func, _ast.Attribute) \
                and node.func.attr in (
                    "append", "extend", "insert", "add",
                    "update", "setdefault", "push") and \
                isinstance(node.func.value, _ast.Name) \
                and (any(taint.expr(arg)
                         for arg in node.args) or
                     any(taint.expr(kw.value)
                         for kw in node.keywords)):
            taint.clean_names.discard(
                node.func.value.id)
        if isinstance(node, _ast.AugAssign) and \
                isinstance(node.target, _ast.Name) and \
                taint.expr(node.value):
            taint.clean_names.discard(node.target.id)
        if isinstance(node, (_ast.Assign,
                             _ast.AnnAssign)) and \
                id(node) not in direct and \
                node.value is not None and \
                taint.expr(node.value):
            targets = node.targets \
                if isinstance(node, _ast.Assign) \
                else [node.target]
            for target in targets:
                for name_node in _ast.walk(target):
                    if isinstance(name_node, _ast.Name):
                        taint.clean_names.discard(
                            name_node.id)
        if id(node) in direct:
            # Applied after judging this statement's
            # own sinks, so text = print(text) still
            # fires on the old value.
            if isinstance(node, (_ast.For,
                                 _ast.AsyncFor)):
                names = [sub.id for sub in
                         _ast.walk(node.target)
                         if isinstance(sub, _ast.Name)
                         and isinstance(sub.ctx,
                                        _ast.Store)]
                iterable = node.iter
                clean_iter = isinstance(
                    iterable, (_ast.List, _ast.Tuple,
                               _ast.Set)) and bool(
                    iterable.elts) and not any(
                    taint.expr(elt)
                    for elt in iterable.elts)
                for name in names:
                    if clean_iter and \
                            name not in nested_mutated:
                        taint.clean_names.add(name)
                    elif taint.expr(iterable):
                        taint.clean_names.discard(name)
            else:
                targets = node.targets \
                    if isinstance(node, _ast.Assign) \
                    else [node.target]
                value = node.value
                if value is not None:
                    for target in targets:
                        if isinstance(target, _ast.Name):
                            if taint.expr(value) or \
                                    taint.path_expr(value) or \
                                    target.id in \
                                    nested_mutated:
                                taint.clean_names.discard(
                                    target.id)
                            else:
                                taint.clean_names.add(
                                    target.id)
                        elif isinstance(
                                target, (_ast.Tuple,
                                         _ast.List)) and \
                                isinstance(
                                    value, (_ast.Tuple,
                                            _ast.List)) and \
                                len(target.elts) == \
                                len(value.elts):
                            for elt, elt_value in zip(
                                    target.elts,
                                    value.elts):
                                if isinstance(
                                        elt, _ast.Name):
                                    if taint.expr(
                                            elt_value) or \
                                            elt.id in \
                                            nested_mutated:
                                        taint.clean_names \
                                            .discard(elt.id)
                                    else:
                                        taint.clean_names \
                                            .add(elt.id)
    taint.clean_names = saved_clean
    return problems


def _detect_gen_sink_funcs(scopes, taints, tainted_funcs,
                           owned, imports, shared):
    """Generator functions whose yield-received value
    reaches a sink (round 9): def sink(): v = yield;
    print(v), then g = sink(); g.send(text).  Probed
    like a helper parameter, with the yield targets
    (and yield expressions themselves) seeded tainted
    and a baseline subtracted.  Returns True when a
    new generator sink was found."""
    found_new = False
    for node, _parent in scopes:
        if not isinstance(node, (_ast.FunctionDef,
                                 _ast.AsyncFunctionDef)):
            continue
        if node.name in shared.gen_sink_funcs:
            continue
        own = _scope_nodes(node)
        if not any(isinstance(sub, _ast.Yield)
                   for sub in own):
            continue
        yield_targets = set()
        for sub in own:
            targets = []
            if isinstance(sub, _ast.Assign) and \
                    isinstance(sub.value, _ast.Yield):
                targets = sub.targets
            elif isinstance(sub, _ast.AnnAssign) and \
                    isinstance(sub.value, _ast.Yield):
                targets = [sub.target]
            elif isinstance(sub, _ast.NamedExpr) and \
                    isinstance(sub.value, _ast.Yield):
                targets = [sub.target]
            for target in targets:
                for name in _ast.walk(target):
                    if isinstance(name, _ast.Name) and \
                            isinstance(name.ctx,
                                       _ast.Store):
                        yield_targets.add(name.id)
        base = taints.get(id(node))

        def make_probe(seed, yield_tainted):
            probe = _Taint(tainted_funcs, owned, imports,
                           shared.copy(), seed)
            if base is not None:
                probe.path_tainted = set(
                    base.path_tainted)
                probe.shadowed = set(base.shadowed)
                probe.local_sink_aliases = dict(
                    base.local_sink_aliases)
            probe.yield_tainted = yield_tainted
            probe.collect(node)
            return probe

        baseline = set(_scan_scope(
            node, make_probe(set(), False),
            in_helper=True))
        found = [problem for problem in _scan_scope(
            node, make_probe(yield_targets, True),
            in_helper=True) if problem not in baseline]
        if found:
            shared.gen_sink_funcs.add(node.name)
            found_new = True
    return found_new


def leak_problems_in_source(text, owned=None):
    """Content-bearing failure messages in one file.

    Returns [(lineno, description)]; descriptions name the
    sink only, never doc content.
    """
    if owned is None:
        owned = _owned_paths_set()
    tree = _ast.parse(text)
    imports = _import_aliases(tree)
    shared = _Shared()
    scopes = _all_scopes(tree)
    taints = {}

    def run_scopes(tainted_funcs):
        # Fixpoint over scopes: a scope inherits its
        # parent's taint (closure capture, class
        # attributes, globals) plus tainted default
        # arguments evaluated in the parent; shared
        # attrs/containers/globals/logger vars only
        # grow, so this terminates.
        for _ in range(6):
            before = (len(shared.attrs),
                      len(shared.containers),
                      len(shared.globals),
                      len(shared.logger_vars),
                      len(shared.sink_aliases),
                      sum(len(t.tainted)
                          for t in taints.values()))
            for node, parent in scopes:
                seed = set(shared.globals)
                parent_taint = taints.get(id(parent))
                if parent_taint is not None:
                    seed |= parent_taint.tainted
                if isinstance(node, (
                        _ast.FunctionDef,
                        _ast.AsyncFunctionDef)):
                    # A parameter shadows an outer
                    # tainted name (round 13); a
                    # tainted default re-taints it
                    # below, and a helper called with
                    # doc content is a sink function
                    # by probe, not by inheritance.
                    for param in _all_params(node):
                        seed.discard(param)
                taint = _Taint(tainted_funcs, owned,
                               imports, shared, seed)
                if parent_taint is not None:
                    taint.path_tainted = set(
                        parent_taint.path_tainted)
                    taint.shadowed = set(
                        parent_taint.shadowed)
                    if isinstance(node, (
                            _ast.FunctionDef,
                            _ast.AsyncFunctionDef)):
                        for param, default in \
                                _lambda_defaults(node):
                            if parent_taint.expr(default):
                                taint.tainted.add(param)
                            if parent_taint.path_expr(default):
                                taint.path_tainted.add(param)
                            # def show(v, out=print):
                            # out(v) sinks through the
                            # default (round 7).
                            kind = parent_taint._sink_kind(
                                default)
                            if kind:
                                taint.local_sink_aliases[
                                    param] = kind
                taint.collect(
                    node,
                    is_class=isinstance(node,
                                        _ast.ClassDef))
                taints[id(node)] = taint
            after = (len(shared.attrs),
                     len(shared.containers),
                     len(shared.globals),
                     len(shared.logger_vars),
                     len(shared.sink_aliases),
                     sum(len(t.tainted)
                         for t in taints.values()))
            if after == before:
                break

    # First pass populates shared globals/attrs/
    # containers, so a helper returning a global or a
    # closure variable is recognised as a source; then
    # re-run with the return-function knowledge.
    _analyze_classes_syntax(tree, shared)
    run_scopes((set(), set()))
    tainted_funcs = _tainted_return_funcs(
        tree, owned, imports, shared, scopes, taints)
    _analyze_classes_source(tree, owned, imports, shared,
                            tainted_funcs, scopes, taints)
    run_scopes(tainted_funcs)
    # Same-file helpers: which parameter reaches a sink?
    # Fixpoint, so a chain a -> b -> print is caught
    # whatever the definition order (round 5).
    for _round in range(6):
        changed = _detect_gen_sink_funcs(
            scopes, taints, tainted_funcs, owned,
            imports, shared)
        for node, parent in scopes:
            if not isinstance(node, (_ast.FunctionDef,
                                     _ast.AsyncFunctionDef)):
                continue
            params = _params_of(node)
            probes = [(index, param, "pos")
                      for index, param in
                      enumerate(params)]
            if node.args.vararg is not None:
                probes.append((len(params),
                               node.args.vararg.arg,
                               "vararg"))
            if node.args.kwarg is not None:
                probes.append((None, node.args.kwarg.arg,
                               "kwarg"))
            indices, kw_names = set(), set()
            vararg_index, kwarg_sink = None, False
            for index, param, kind in probes:
                if param in ("self", "cls"):
                    continue
                base = taints.get(id(node))

                def make_probe(seed):
                    probe = _Taint(tainted_funcs, owned,
                                   imports,
                                   shared.copy(), seed)
                    if base is not None:
                        probe.path_tainted = set(
                            base.path_tainted)
                        probe.shadowed = set(base.shadowed)
                        probe.local_sink_aliases = dict(
                            base.local_sink_aliases)
                    probe.collect(node)
                    return probe

                probe = make_probe({param})
                # Baseline: sinks already firing on
                # file-level taint alone are not this
                # parameter's fault.
                baseline = set(_scan_scope(
                    node, make_probe(set()),
                    in_helper=True))
                found = [p for p in _scan_scope(
                    node, probe, in_helper=True)
                    if p not in baseline]
                for child, child_parent in scopes:
                    if child_parent is node and isinstance(
                            child, (_ast.FunctionDef,
                                    _ast.AsyncFunctionDef)):
                        inner = _Taint(
                            tainted_funcs, owned, imports,
                            probe.shared, probe.tainted)
                        inner.collect(child)
                        found += _scan_scope(
                            child, inner, in_helper=True)
                if found:
                    if kind == "pos":
                        indices.add(index)
                        kw_names.add(param)
                    elif kind == "vararg":
                        vararg_index = index
                    else:
                        kwarg_sink = True
            if indices or vararg_index is not None or \
                    kwarg_sink:
                spec = (indices, kw_names, vararg_index,
                        kwarg_sink)
                if shared.sink_funcs.get(node.name) != spec:
                    shared.sink_funcs[node.name] = spec
                    changed = True
        if not changed:
            break
    _resolve_lambda_and_decorator_sinks(
        tree, owned, imports, shared, tainted_funcs)
    problems = []
    for node, parent in scopes:
        problems += _scan_scope(node, taints[id(node)])
    return sorted(set(problems))

class TestSFinalReviewBreaks(unittest.TestCase):
    """Equivalents for general guards deleted with the mirror
    kits, and the CI-log leak fix (S-FINAL review breaks)."""

    def test_assert_helpers_do_not_print_haystack(self):
        from _docpaths import assert_in as ai, assert_not_in as ani
        secret = "PRIVATE-DOC-CONTENT-" + "x" * 500
        with self.assertRaises(AssertionError) as ctx:
            ai(self, "absent needle", secret)
        assert_not_in(self, "PRIVATE-DOC-CONTENT", str(ctx.exception))
        with self.assertRaises(AssertionError) as ctx:
            ani(self, "PRIVATE-DOC-CONTENT", secret)
        assert_not_in(self, "x" * 100, str(ctx.exception))
        ai(self, "PRIVATE", secret)       # passing path unchanged
        ani(self, "absent", secret)
        # No doc-reading file may carry doc-derived content
        # in a failure message or printed output (taint
        # guard above).  Scope (S-FINAL round 4): every
        # test, every script, tests/_docpaths.py,
        # tests/_isolation.py, poc/*.py and training/*.py
        # -- all of them can run in the same public CI
        # log.  Declared limit in the guard header.
        scanned = sorted((ROOT / "tests").glob("test_*.py"))
        scanned += sorted((ROOT / "scripts").glob("*.py"))
        scanned.append(ROOT / "tests" / "_docpaths.py")
        scanned.append(ROOT / "tests" / "_isolation.py")
        scanned += sorted((ROOT / "poc").glob("*.py"))
        scanned += sorted((ROOT / "training").glob("*.py"))
        for path in scanned:
            text = path.read_text(encoding="utf-8")
            problems = leak_problems_in_source(text)
            self.assertTrue(
                problems == [],
                f"{path.name}: {len(problems)} leak-guard "
                f"problems at lines "
                f"{[line for line, _ in problems]}")

    def test_leak_guard_catches_equivalent_forms(self):
        # Mutation-kill the guard itself: each synthetic
        # leak form must be caught, the clean form must not.
        header = "from _docpaths import doc_text\n"
        leaks = [
            # assertTrue msg = doc line list
            header + "def t(self):\n"
            "    line = doc_text('STATUS.md').splitlines()\n"
            "    self.assertTrue(line, line)\n",
            # f-string !r of a window
            header + "def t(self):\n"
            "    text = doc_text('docs/GATES.md')\n"
            "    window = text[:200]\n"
            "    self.assertTrue(False, f'{window!r}')\n",
            # tuple msg with slice
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertTrue(False, ('STATUS.md',"
            " text[:200]))\n",
            # assertEqual diff prints doc text
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertEqual(text, 'x')\n",
            # ext/ read without _docpaths
            "from pathlib import Path\n"
            "def t(self):\n"
            "    text = Path('ext/uao-doc/project/STATUS.md')"
            ".read_text()\n"
            "    self.assertFalse(True, text[-60:])\n",
            # fail / print / raise / subTest
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.fail(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    print(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    raise AssertionError(text[:40])\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    with self.subTest(text=text):\n"
            "        pass\n",
            # raw assertIn
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertIn('x', text)\n",
            # --- S-FINAL round 3 auditor escapes ---
            # plain assert with content message
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    assert 'x' in text, text\n",
            # positional subTest label
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    with self.subTest(text):\n"
            "        pass\n",
            # sys.stderr.write / logging / warnings sinks
            header + "import sys\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    sys.stderr.write(text)\n",
            header + "import logging\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    logging.info(text)\n",
            header + "import warnings\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    warnings.warn(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    logger.error('%s', text)\n",
            # ''.join / format carrying the text
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.fail(''.join([text]))\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.fail('{}'.format(text))\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.fail(format(text))\n",
            # unknown transform() of the text
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.fail(transform(text))\n",
            # path variable between docpath() and read_text
            "from _docpaths import docpath\n"
            "def t(self):\n"
            "    path = docpath('STATUS.md')\n"
            "    text = path.read_text()\n"
            "    self.fail(text)\n",
            # aliased imports: doc_text as dt, module attr
            "from _docpaths import doc_text as dt\n"
            "def t(self):\n"
            "    text = dt('STATUS.md')\n"
            "    self.fail(text)\n",
            "import _docpaths\n"
            "def t(self):\n"
            "    text = _docpaths.doc_text('STATUS.md')\n"
            "    self.fail(text)\n",
            "import _docpaths as dp\n"
            "def t(self):\n"
            "    text = dp.doc_text('STATUS.md')\n"
            "    print(text)\n",
            # lambda returning / carrying the text
            header + "def t(self):\n"
            "    get = lambda: doc_text('STATUS.md')\n"
            "    self.fail(get())\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show = lambda value: value\n"
            "    self.fail(show(text))\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    (lambda value: self.fail(value))(text)\n",
            # assertTrue **{'msg': text}
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertTrue(False, **{'msg': text})\n",
            # aliased sink f = self.fail
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    f = self.fail\n"
            "    f(text)\n",
            header + "import sys\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    w = sys.stderr.write\n"
            "    w(text)\n",
            # base = Path('ext') joined later
            "from pathlib import Path\n"
            "def t(self):\n"
            "    base = Path('ext')\n"
            "    text = (base / 'uao-doc' / 'project' /"
            " 'STATUS.md').read_text()\n"
            "    self.fail(text)\n",
            # container / attribute store then load
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    box = {}\n"
            "    box['msg'] = text\n"
            "    self.fail(box['msg'])\n",
            # assertFalse prints the truthy value
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertFalse(text)\n",

            # --- S-FINAL round 4 auditor escapes ---
            # BoolOp returns an operand
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.fail(text or 'x')\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.fail(True and text)\n",
            # min/max of doc lines is a doc line
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.fail(min(text.splitlines()))\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.fail(max(text.splitlines()))\n",
            # shadowed len (assignment and def)
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    len = lambda s: s\n"
            "    self.fail(len(text))\n",
            header + "def len(s):\n"
            "    return s\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.fail(len(text))\n",
            # closure capture / tainted default / global /
            # class attribute / helper function and method
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    def show():\n"
            "        print(text)\n"
            "    show()\n",
            header + "def t(self):\n"
            "    def show(m=doc_text('STATUS.md')):\n"
            "        print(m)\n"
            "    show()\n",
            header + "def load():\n"
            "    global TEXT\n"
            "    TEXT = doc_text('STATUS.md')\n"
            "def t(self):\n"
            "    print(TEXT)\n",
            header + "class C:\n"
            "    TEXT = doc_text('STATUS.md')\n"
            "    def t(self):\n"
            "        print(self.TEXT)\n",
            header + "def show(m):\n"
            "    print(m)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show(text)\n",
            header + "class C:\n"
            "    def show(self, m):\n"
            "        self.fail(m)\n"
            "    def t(self):\n"
            "        text = doc_text('STATUS.md')\n"
            "        self.show(text)\n",
            # LOGGER / aliased logging+warnings / getLogger
            header + "import logging\n"
            "LOGGER = logging.getLogger(__name__)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    LOGGER.info(text)\n",
            header + "import logging as lg\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    lg.info(text)\n",
            header + "import warnings as w\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    w.warn(text)\n",
            header + "from logging import getLogger\n"
            "log = getLogger(__name__)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    log.warning(text)\n",
            header + "from warnings import warn\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    warn(text)\n",
            # sys.stdout.buffer.write / os.write
            header + "import sys\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    sys.stdout.buffer.write(text.encode())\n",
            header + "import os\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.write(1, text.encode())\n",
            # deferred sinks
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.addCleanup(print, text)\n",
            header + "import atexit\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    atexit.register(print, text)\n",
            header + "from functools import partial\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    p = partial(print, text)\n"
            "    p()\n",
            # fail ** expansion / keyword, assert_in keyword
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.fail(**{'msg': text})\n",
            "from _docpaths import doc_text, assert_in\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    assert_in(self, needle=text,"
            " haystack='x')\n",
            # box.pop after a subscript store
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    box = {}\n"
            "    box['m'] = text\n"
            "    self.fail(box.pop('m'))\n",
            # tainted regex pattern
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertRegex('x', text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    with self.assertRaisesRegex(ValueError,"
            " text):\n"
            "        pass\n",
            # deprecated unittest aliases
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.failUnlessEqual(text, 'x')\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assert_(False, text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.failIf(True, text)\n",
            # open('ext' + '/...') and path joins
            "def t(self):\n"
            "    text = open('ext' +"
            " '/uao-doc/project/STATUS.md').read()\n"
            "    self.fail(text)\n",
            "import os\n"
            "def t(self):\n"
            "    text = open(os.path.join('ext', 'uao-doc',"
            " 'project', 'STATUS.md')).read()\n"
            "    self.fail(text)\n",
            "def t(self):\n"
            "    text = open('/'.join(['ext', 'uao-doc',"
            " 'project', 'STATUS.md'])).read()\n"
            "    self.fail(text)\n",
            # vars(self) / self.__dict__
            header + "class C:\n"
            "    def s(self):\n"
            "        self.x = doc_text('STATUS.md')\n"
            "    def t(self):\n"
            "        print(vars(self))\n",
            header + "class C:\n"
            "    def s(self):\n"
            "        self.x = doc_text('STATUS.md')\n"
            "    def t(self):\n"
            "        print(self.__dict__)\n",

            # --- S-FINAL round 5 auditor escapes ---
            # builtins.print (module and from-import)
            header + "import builtins\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    builtins.print(text)\n",
            header + "from builtins import print as bp\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    bp(text)\n",
            # box.append then box[0]
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    box = []\n"
            "    box.append(text)\n"
            "    print(box[0])\n",
            # helper sinking *args / **kwargs
            header + "def show(*args):\n"
            "    print(args[0])\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show(text)\n",
            header + "def show(**kwargs):\n"
            "    print(kwargs['m'])\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show(m=text)\n",
            header + "def show(*args, **kwargs):\n"
            "    print(args, kwargs)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show('x', m=text)\n",
            # chain of helpers, both definition orders
            header + "def a(m):\n"
            "    b(m)\n"
            "def b(m):\n"
            "    print(m)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    a(text)\n",
            header + "def b(m):\n"
            "    print(m)\n"
            "def a(m):\n"
            "    b(m)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    a(text)\n",
            # match/case capture
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    match text:\n"
            "        case str() as s:\n"
            "            print(s)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    match [text]:\n"
            "        case [s]:\n"
            "            print(s)\n",
            # out = sys.stdout; out.write
            header + "import sys\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    out = sys.stdout\n"
            "    out.write(text)\n",
            header + "import sys\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    out = sys.stderr\n"
            "    out.buffer.write(text.encode())\n",
            # list(map(print, [text]))
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    list(map(print, [text]))\n",
            # len shadowed by a function parameter
            header + "def t(self, len):\n"
            "    text = doc_text('STATUS.md')\n"
            "    print(len(text))\n",
            header + "def show(m, len):\n"
            "    print(len(m))\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show(text, lambda s: s)\n",
            # helper returning a generic formatted string,
            # a global, and a closure variable
            header + "def wrap(m):\n"
            "    return 'msg: {}'.format(m)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    print(wrap(text))\n",
            header + "TEXT = doc_text('STATUS.md')\n"
            "def get():\n"
            "    return TEXT\n"
            "def t(self):\n"
            "    print(get())\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    def get():\n"
            "        return text\n"
            "    print(get())\n",
            # warnings.warn_explicit
            header + "import warnings\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    warnings.warn_explicit(text,"
            " UserWarning, 'f', 1)\n",
            header + "from warnings import warn_explicit\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    warn_explicit(text, UserWarning, 'f', 1)\n",
            # os.writev / os.pwrite
            header + "import os\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.writev(1, [text.encode()])\n",
            header + "import os\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.pwrite(1, text.encode(), 0)\n",
            # subprocess cat of an ext/ path as a source
            "import subprocess\n"
            "def t(self):\n"
            "    out = subprocess.run(\n"
            "        ['cat',"
            " 'ext/uao-doc/project/STATUS.md'],\n"
            "        capture_output=True, text=True)\n"
            "    print(out.stdout)\n",
            "import subprocess\n"
            "def t(self):\n"
            "    text = subprocess.check_output(\n"
            "        'cat ext/uao-map/project/docs/GATES.md',\n"
            "        shell=True, text=True)\n"
            "    print(text)\n",
            "import subprocess\n"
            "def t(self):\n"
            "    cmd = ['cat',"
            " 'ext/uao-doc/project/STATUS.md']\n"
            "    print(subprocess.check_output(cmd,"
            " text=True))\n",
            # container extend / setdefault
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    box = []\n"
            "    box.extend([text])\n"
            "    print(box[0])\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    box = {}\n"
            "    box.setdefault('m', text)\n"
            "    print(box['m'])\n",
            # LoggerAdapter
            header + "import logging\n"
            "adapter = logging.LoggerAdapter(\n"
            "    logging.getLogger(__name__), {})\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    adapter.info(text)\n",
            header + "import logging\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    logging.LoggerAdapter(\n"
            "        logging.getLogger(__name__),"
            " {}).error(text)\n",
            # Thread / Executor.submit(print, text)
            header + "import threading\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    threading.Thread(target=print,"
            " args=(text,)).start()\n",
            header + "def t(self, pool):\n"
            "    text = doc_text('STATUS.md')\n"
            "    pool.submit(print, text)\n",
            header + "def show(m):\n"
            "    print(m)\n"
            "def t(self, pool):\n"
            "    text = doc_text('STATUS.md')\n"
            "    pool.submit(show, text)\n",
            # assertRaises msg=text
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    with self.assertRaises(ValueError,"
            " msg=text):\n"
            "        pass\n",
            # unbound TestCase.fail(self, text)
            header + "import unittest\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    unittest.TestCase.fail(self, text)\n",

            # --- S-FINAL round 6 auditor escapes ---
            # subprocess without capture on an ext/ path:
            # list, shell string, docpath(), literal
            # command variable, stdout=sys.stdout
            "import subprocess\n"
            "def t(self):\n"
            "    subprocess.run(['cat',"
            " 'ext/uao-doc/project/STATUS.md'])\n",
            "import subprocess\n"
            "def t(self):\n"
            "    subprocess.Popen(['head', '-5',"
            " 'ext/uao-map/project/docs/GATES.md'])\n",
            "import subprocess\n"
            "def t(self):\n"
            "    subprocess.call('grep x"
            " ext/uao-doc/project/STATUS.md',"
            " shell=True)\n",
            "import subprocess\n"
            "from _docpaths import docpath\n"
            "def t(self):\n"
            "    subprocess.run(['cat',"
            " str(docpath('STATUS.md'))])\n",
            "import subprocess\n"
            "def t(self):\n"
            "    cmd = 'cat ext/uao-doc/project/STATUS.md'\n"
            "    subprocess.run(cmd, shell=True)\n",
            "import subprocess, sys\n"
            "def t(self):\n"
            "    subprocess.run(['cat',"
            " 'ext/uao-doc/project/STATUS.md'],"
            " stdout=sys.stdout)\n",
            "from subprocess import run\n"
            "def t(self):\n"
            "    run(['cat',"
            " 'ext/uao-doc/project/STATUS.md'])\n",
            header + "import subprocess\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    subprocess.run(['echo', text])\n",
            # os.system/execl/spawnl, pty.spawn,
            # shutil.copyfileobj to stdout
            "import os\n"
            "def t(self):\n"
            "    os.system('cat"
            " ext/uao-doc/project/STATUS.md')\n",
            header + "import os\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.execl('/bin/echo', 'echo', text)\n",
            "import os\n"
            "def t(self):\n"
            "    os.spawnl(os.P_WAIT, '/bin/cat', 'cat',"
            " 'ext/uao-doc/project/STATUS.md')\n",
            "import pty\n"
            "def t(self):\n"
            "    pty.spawn(['cat',"
            " 'ext/uao-doc/project/STATUS.md'])\n",
            "import shutil, sys\n"
            "def t(self):\n"
            "    shutil.copyfileobj("
            "open('ext/uao-doc/project/STATUS.md'),"
            " sys.stdout)\n",
            header + "import shutil, sys, io\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    shutil.copyfileobj(io.StringIO(text),"
            " sys.stdout)\n",
            # assert* printed arguments by keyword
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertEqual(first=text, second='x')\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertIn(member='x',"
            " container=text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertFalse(expr=text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertIsNone(obj=text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertRegex(text='x',"
            " expected_regex=text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertGreater(a=text, b='x')\n",
            # warnings.showwarning
            header + "import warnings\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    warnings.showwarning(text, UserWarning,"
            " 'f', 1)\n",
            header + "from warnings import showwarning\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    showwarning(text, UserWarning, 'f', 1)\n",
            # staticmethod sink through class and instance
            header + "class C:\n"
            "    @staticmethod\n"
            "    def show(m):\n"
            "        print(m)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    C.show(text)\n",
            header + "class C:\n"
            "    @staticmethod\n"
            "    def show(m):\n"
            "        print(m)\n"
            "    def t(self):\n"
            "        text = doc_text('STATUS.md')\n"
            "        self.show(text)\n",
            # assigned lambda sink, partial(print)(text),
            # p = partial(print); p(text)
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show = lambda m: print(m)\n"
            "    show(text)\n",
            header + "from functools import partial\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    partial(print)(text)\n",
            header + "from functools import partial\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    p = partial(print)\n"
            "    p(text)\n",
            # attribute flow through two methods / setter
            header + "class C:\n"
            "    def set(self, v):\n"
            "        self.x = v\n"
            "    def show(self):\n"
            "        print(self.x)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    c = C()\n"
            "    c.set(text)\n"
            "    c.show()\n",
            header + "class C:\n"
            "    def __init__(self, v):\n"
            "        self.x = v\n"
            "    def get(self):\n"
            "        return self.x\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    print(C(text).get())\n",
            header + "class C:\n"
            "    @property\n"
            "    def x(self):\n"
            "        return self._x\n"
            "    @x.setter\n"
            "    def x(self, v):\n"
            "        self._x = v\n"
            "    def show(self):\n"
            "        print(self._x)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    c = C()\n"
            "    c.x = text\n"
            "    c.show()\n",
            header + "class C:\n"
            "    @property\n"
            "    def x(self):\n"
            "        return self._x\n"
            "    @x.setter\n"
            "    def x(self, v):\n"
            "        print(v)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    c = C()\n"
            "    c.x = text\n",
            # yield source / param
            header + "def gen():\n"
            "    yield doc_text('STATUS.md')\n"
            "def t(self):\n"
            "    print(next(gen()))\n",
            header + "def gen(m):\n"
            "    yield m\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    for value in gen(text):\n"
            "        print(value)\n",
            # property source
            header + "class C:\n"
            "    @property\n"
            "    def x(self):\n"
            "        return doc_text('STATUS.md')\n"
            "def t(self):\n"
            "    c = C()\n"
            "    print(c.x)\n",
            # __enter__ source
            header + "class C:\n"
            "    def __enter__(self):\n"
            "        return doc_text('STATUS.md')\n"
            "    def __exit__(self, *a):\n"
            "        pass\n"
            "def t(self):\n"
            "    with C() as value:\n"
            "        print(value)\n",
            # decorator wrapper sink
            header + "def deco(fn):\n"
            "    def wrap(m):\n"
            "        print(m)\n"
            "    return wrap\n"
            "@deco\n"
            "def show(m):\n"
            "    pass\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show(text)\n",
            # __str__/__repr__ of an instance carrying doc
            header + "class C:\n"
            "    def __init__(self, v):\n"
            "        self.x = v\n"
            "    def __str__(self):\n"
            "        return self.x\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    c = C(text)\n"
            "    print(c)\n",
            header + "class C:\n"
            "    def __repr__(self):\n"
            "        return doc_text('STATUS.md')\n"
            "def t(self):\n"
            "    c = C()\n"
            "    self.fail(f'{c!r}')\n",
            # descriptor source and obj-attribute alias
            header + "class D:\n"
            "    def __get__(self, obj, objtype=None):\n"
            "        return doc_text('STATUS.md')\n"
            "class C:\n"
            "    x = D()\n"
            "def t(self):\n"
            "    c = C()\n"
            "    print(c.x)\n",
            header + "class D:\n"
            "    def __get__(self, obj, objtype=None):\n"
            "        return obj._x\n"
            "class C:\n"
            "    x = D()\n"
            "    def set(self, v):\n"
            "        self._x = v\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    c = C()\n"
            "    c.set(text)\n"
            "    print(c.x)\n",
            # __getitem__/__iter__ source
            header + "class C:\n"
            "    def __getitem__(self, key):\n"
            "        return doc_text('STATUS.md')\n"
            "def t(self):\n"
            "    c = C()\n"
            "    print(c[0])\n",
            header + "class C:\n"
            "    def __iter__(self):\n"
            "        yield doc_text('STATUS.md')\n"
            "def t(self):\n"
            "    c = C()\n"
            "    for value in c:\n"
            "        print(value)\n",
            # source method through a known instance
            header + "class C:\n"
            "    def get(self):\n"
            "        return doc_text('STATUS.md')\n"
            "def t(self):\n"
            "    c = C()\n"
            "    print(c.get())\n",
            # --- round 7 auditor escapes ---
            header + "import pprint\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    pprint.pprint(text)\n",
            "from pprint import pprint\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    pprint(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    open('/dev/stdout', 'w').write(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    open('/dev/stderr', 'w').write(text)\n",
            header + "from pathlib import Path\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    Path('/dev/stdout').write_text(text)\n",
            header + "import os\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.fdopen(1, 'w').write(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    open(1, 'w').write(text)\n",
            header + "import json, sys\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    json.dump(text, sys.stdout)\n",
            header + "import pickle, sys\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    pickle.dump(text, sys.stdout.buffer)\n",
            "import os, sys\n"
            "def t(self):\n"
            "    fd = os.open("
            "'ext/uao-doc/project/STATUS.md', 0)\n"
            "    os.sendfile(sys.stdout.fileno(), fd,"
            " None, 10)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    input(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    help(text)\n",
            header + "import weakref\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    weakref.finalize(object(), print,"
            " text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    sorted([text], key=print)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    list(filter(print, [text]))\n",
            header + "import logging\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    logging.StreamHandler().emit("
            "logging.LogRecord('n', 1, 'p', 1, text,"
            " (), None))\n",
            "def t(self):\n"
            "    text = open("
            "b'ext/uao-doc/project/STATUS.md').read()\n"
            "    print(text)\n",
            "def t(self):\n"
            "    text = open("
            "'ext//uao-doc/project/STATUS.md').read()\n"
            "    print(text)\n",
            "def t(self):\n"
            "    text = open("
            "'ext/./uao-doc/project/STATUS.md').read()\n"
            "    print(text)\n",
            "import os\n"
            "def t(self):\n"
            "    text = os.read(os.open("
            "'ext/uao-doc/project/STATUS.md', 0), 100)\n"
            "    print(text)\n",
            "import subprocess\n"
            "def t(self):\n"
            "    subprocess.run(['cat',"
            " 'ext/uao-doc/project/STATUS.md'],"
            " stdout=open('/dev/stdout', 'w'))\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    globals()['x'] = text\n"
            "    print(globals()['x'])\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    vars(self)['x'] = text\n"
            "    print(vars(self)['x'])\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.__dict__['x'] = text\n"
            "    print(self.__dict__['x'])\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    setattr(self, 'x', text)\n"
            "    print(getattr(self, 'x'))\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    box = [print]\n"
            "    box[0](text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    box = {'f': print}\n"
            "    box['f'](text)\n",
            header + "def show(v, out=print):\n"
            "    out(v)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show(text)\n",
            # --- S-FINAL round 8 auditor escapes ---
            # /proc/self/fd/1|2 is the same log stream.
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    open('/proc/self/fd/1', 'w').write(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    s = open('/proc/self/fd/2', 'w')\n"
            "    s.write(text)\n",
            "from pathlib import Path\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    Path('/proc/self/fd/1').write_text(text)\n",
            # os.fdopen(os.dup(1)) duplicates the log fd.
            "import os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.fdopen(os.dup(1), 'w').write(text)\n",
            "import os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    s = os.fdopen(os.dup(2), 'w')\n"
            "    s.write(text)\n",
            # io wrappers around fdopen(1).
            "import io, os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    io.TextIOWrapper(os.fdopen(1, 'wb'))"
            ".write(text)\n",
            "from io import TextIOWrapper\n"
            "from os import fdopen\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    TextIOWrapper(fdopen(1, 'wb'))"
            ".write(text)\n",
            "import io, os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    io.BufferedWriter(os.fdopen(1, 'wb'))"
            ".write(text.encode())\n",
            # mmap over an ext/ fd is the content.
            "import mmap, os\n"
            "def t(self):\n"
            "    fd = os.open('ext/uao-doc/project/"
            "STATUS.md', os.O_RDONLY)\n"
            "    data = mmap.mmap(fd, 0)\n"
            "    print(data[:])\n",
            # glob/iglob over ext/ yields private paths.
            "import glob\n"
            "def t(self):\n"
            "    for p in glob.glob('ext/**/*.md',"
            " recursive=True):\n"
            "        print(open(p).read())\n",
            "import glob\n"
            "def t(self):\n"
            "    p = next(glob.iglob('ext/**/*.md',"
            " recursive=True))\n"
            "    print(open(p).read())\n",
            # Sink dispatch through a literal container.
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    (print,)[0](text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    [print][0](text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    {'f': print}['f'](text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    next(iter([print]))(text)\n",
            # Sink dispatch through a conditional.
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    (print if True else len)(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    (print or len)(text)\n",
            # itertools.starmap calls the sink per tuple.
            "import itertools\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    list(itertools.starmap(print,"
            " [(text,)]))\n",
            "from itertools import starmap\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    list(starmap(print, [(text,)]))\n",
            # type(self).fail(self, text) unbound form.
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    type(self).fail(self, text)\n",
            # partialmethod bound in the class body.
            "import functools\n" + header +
            "class C:\n"
            "    show = functools.partialmethod(print)\n"
            "    def t(self):\n"
            "        text = doc_text('STATUS.md')\n"
            "        self.show(text)\n",
            "from functools import partialmethod\n" +
            header +
            "class C:\n"
            "    show = partialmethod(print)\n"
            "    def t(self):\n"
            "        text = doc_text('STATUS.md')\n"
            "        C().show(text)\n",
            # Sink stored through globals().
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    globals()['show'] = print\n"
            "    show(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    globals()['show'] = print\n"
            "    globals()['show'](text)\n",
            # --- S-FINAL round 9 auditor escapes ---
            # operator.call invokes the sink.
            "import operator\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    operator.call(print, text)\n",
            "from operator import call\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    call(print, text)\n",
            # min/max/heapq/groupby key=print.
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    min([text], key=print)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    max([text], key=print)\n",
            "import heapq\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    heapq.nsmallest(1, [text], key=print)\n",
            "from heapq import nlargest\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    nlargest(1, [text], key=print)\n",
            "import itertools\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    list(itertools.groupby([text],"
            " key=print))\n",
            # filterfalse/takewhile/accumulate/reduce.
            "import itertools\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    list(itertools.filterfalse(print,"
            " [text]))\n",
            "import itertools\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    list(itertools.takewhile(print,"
            " [text]))\n",
            "import itertools\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    list(itertools.accumulate([text],"
            " print))\n",
            "import functools\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    functools.reduce(print, [text])\n",
            "from functools import reduce\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    reduce(print, [text, 'x'])\n",
            # Generator sink fed by send().
            header + "def sink():\n"
            "    while True:\n"
            "        v = yield\n"
            "        print(v)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    g = sink()\n"
            "    next(g)\n"
            "    g.send(text)\n",
            header + "def sink():\n"
            "    print((yield))\n"
            "def t(self):\n"
            "    g = sink()\n"
            "    next(g)\n"
            "    g.send(doc_text('STATUS.md'))\n",
            # nonlocal holder.
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    holder = ''\n"
            "    def grab():\n"
            "        nonlocal holder\n"
            "        holder = text\n"
            "    grab()\n"
            "    print(holder)\n",
            header + "def t(self):\n"
            "    holder = ''\n"
            "    def grab():\n"
            "        nonlocal holder\n"
            "        holder = doc_text('STATUS.md')\n"
            "    grab()\n"
            "    print(holder)\n",
            # bytearray extend.
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    b = bytearray()\n"
            "    b.extend(text.encode())\n"
            "    print(b)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    b = bytearray()\n"
            "    b.extend(text.encode())\n"
            "    print(bytes(b))\n",
            # staticmethod(print).
            header + "class C:\n"
            "    show = staticmethod(print)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    C.show(text)\n",
            header + "class C:\n"
            "    show = staticmethod(print)\n"
            "    def t(self):\n"
            "        text = doc_text('STATUS.md')\n"
            "        self.show(text)\n",
            # partialmethod(helper).
            "import functools\n" + header +
            "class C:\n"
            "    def show(self, v):\n"
            "        print(v)\n"
            "    go = functools.partialmethod(show)\n"
            "    def t(self):\n"
            "        text = doc_text('STATUS.md')\n"
            "        self.go(text)\n",
            "import functools\n" + header +
            "def show(obj, v):\n"
            "    print(v)\n"
            "class C:\n"
            "    go = functools.partialmethod(show)\n"
            "    def t(self):\n"
            "        text = doc_text('STATUS.md')\n"
            "        self.go(text)\n",
            # ctypes write to fd 1.
            "import ctypes\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    ctypes.CDLL(None).write(1,"
            " text.encode(), len(text))\n",
            "import ctypes\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    libc = ctypes.CDLL('libc.so.6')\n"
            "    libc.write(1, text.encode(),"
            " len(text))\n",
            # socket.fromfd(1).send.
            "import socket\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    socket.fromfd(1, socket.AF_INET,"
            " socket.SOCK_STREAM).send(text.encode())\n",
            "import socket\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    s = socket.fromfd(2, socket.AF_INET,"
            " socket.SOCK_STREAM)\n"
            "    s.sendall(text.encode())\n",
            # Executor future result (partial form).
            header + "def t(self, pool):\n"
            "    text = doc_text('STATUS.md')\n"
            "    fut = pool.submit(lambda: text)\n"
            "    print(fut.result())\n",
            "from concurrent.futures import"
            " ThreadPoolExecutor\n" + header +
            "def t(self):\n"
            "    with ThreadPoolExecutor() as pool:\n"
            "        fut = pool.submit(doc_text,"
            " 'STATUS.md')\n"
            "        print(fut.result())\n",
            # multiprocessing Queue put/get (partial).
            "import multiprocessing\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    q = multiprocessing.Queue()\n"
            "    q.put(text)\n"
            "    print(q.get())\n",
            "from multiprocessing import Queue\n" +
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    q = Queue()\n"
            "    q.put(text)\n"
            "    print(q.get())\n",
            # addFailure/addError (partial form).
            header + "def t(self, result):\n"
            "    text = doc_text('STATUS.md')\n"
            "    result.addFailure(self,"
            " (AssertionError, AssertionError(text),"
            " None))\n",
            header + "def t(self, result):\n"
            "    text = doc_text('STATUS.md')\n"
            "    result.addError(self,"
            " (AssertionError, text, None))\n",
            # Round 10: methodcaller/attrgetter,
            # Future set_result, socketpair,
            # ctypes puts/printf/PySys, pydoc.help,
            # InteractiveConsole.write,
            # __format__/__bytes__.
            "import operator, sys\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    operator.methodcaller('write',"
            " text)(sys.stdout)\n",
            "import operator, sys\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    m = operator.methodcaller('write',"
            " text)\n"
            "    m(sys.stdout)\n",
            "import operator, sys\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    operator.attrgetter('write')"
            "(sys.stdout)(text)\n",
            "import operator, sys\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    f = operator.attrgetter('write')"
            "(sys.stdout)\n"
            "    f(text)\n",
            "from concurrent.futures import Future\n"
            + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    fut = Future()\n"
            "    fut.set_result(text)\n"
            "    print(fut.result())\n",
            "import socket\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    a, b = socket.socketpair()\n"
            "    a.sendall(text.encode())\n"
            "    print(b.recv(99999))\n",
            "import ctypes\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    ctypes.CDLL(None).puts("
            "text.encode())\n",
            "import ctypes\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    libc = ctypes.CDLL(None)\n"
            "    libc.printf(text.encode())\n",
            "import ctypes\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    ctypes.pythonapi."
            "PySys_WriteStdout(text.encode())\n",
            "import pydoc\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    pydoc.help(text)\n",
            "import code\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    code.InteractiveConsole().write(text)\n",
            "import code\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    console = code.InteractiveConsole()\n"
            "    console.write(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    class C:\n"
            "        def __format__(self, spec):\n"
            "            return text\n"
            "    print(f'{C()}')\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    class C:\n"
            "        def __bytes__(self):\n"
            "            return text.encode()\n"
            "    print(bytes(C()))\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    class C:\n"
            "        def __init__(self, v):\n"
            "            self.x = v\n"
            "        def __format__(self, spec):\n"
            "            return self.x\n"
            "    print(format(C(text)))\n",
            "import os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    class C:\n"
            "        def __init__(self, v):\n"
            "            self.x = v\n"
            "        def __bytes__(self):\n"
            "            return self.x.encode()\n"
            "    os.write(1, bytes(C(text)))\n",
            # Round 11: pydoc.pager/Helper,
            # attrgetter('stdout'), Future
            # set_exception + asyncio await,
            # socketpair makefile, helper
            # __call__/__init__, traceback.
            # print_exception, io.open(1), ctypes
            # fwrite, heapq push/pop.
            "import pydoc\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    pydoc.pager(text)\n",
            "import pydoc\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    pydoc.Helper()(text)\n",
            "from pydoc import Helper\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    h = Helper()\n"
            "    h(text)\n",
            "from pydoc import pager\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    pager(text)\n",
            "import operator, sys\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    operator.attrgetter('stdout')"
            "(sys).write(text)\n",
            "import operator, sys\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    out = operator.attrgetter('stdout')"
            "(sys)\n"
            "    out.write(text)\n",
            "import operator, sys\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    operator.attrgetter('stderr.buffer')"
            "(sys).write(text.encode())\n",
            "from concurrent.futures import Future\n"
            + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    fut = Future()\n"
            "    fut.set_exception(ValueError(text))\n"
            "    print(fut.exception())\n",
            "import asyncio\n" + header +
            "async def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    fut = asyncio.get_running_loop()"
            ".create_future()\n"
            "    fut.set_result(text)\n"
            "    print(await fut)\n",
            "import asyncio\n" + header +
            "async def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    fut = asyncio.Future()\n"
            "    fut.set_exception(ValueError(text))\n"
            "    print(await fut)\n",
            "import socket\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    a, b = socket.socketpair()\n"
            "    a.sendall(text.encode())\n"
            "    print(b.makefile('rb').read())\n",
            "import socket\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    a, b = socket.socketpair()\n"
            "    a.sendall(text.encode())\n"
            "    f = b.makefile('rb')\n"
            "    print(f.read())\n",
            "import socket\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    a, b = socket.socketpair()\n"
            "    a.makefile('wb').write(text.encode())\n"
            "    print(b.recv(99999))\n",
            "import socket\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    a, b = socket.socketpair()\n"
            "    f = a.makefile('wb')\n"
            "    f.write(text.encode())\n"
            "    print(b.makefile('rb').read())\n",
            header + "class Show:\n"
            "    def __call__(self, m):\n"
            "        print(m)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    Show()(text)\n",
            header + "class Show:\n"
            "    def __call__(self, m):\n"
            "        print(m)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show = Show()\n"
            "    show(text)\n",
            header + "class Show:\n"
            "    def __init__(self, m):\n"
            "        print(m)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    Show(text)\n",
            "import traceback\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    traceback.print_exception(ValueError,"
            " ValueError(text), None)\n",
            "from traceback import print_exception\n"
            + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    print_exception(ValueError(text))\n",
            "import io\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    io.open(1, 'w').write(text)\n",
            "import io\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    f = io.open(2, 'w')\n"
            "    f.write(text)\n",
            "import ctypes\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    libc = ctypes.CDLL('libc.so.6')\n"
            "    libc.fwrite(text.encode(), 1,"
            " len(text), libc.stdout)\n",
            "import ctypes\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    ctypes.CDLL(None).fwrite("
            "text.encode(), 1, len(text),"
            " ctypes.c_void_p(1))\n",
            "import heapq\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    h = []\n"
            "    heapq.heappush(h, text)\n"
            "    print(heapq.heappop(h))\n",
            "from heapq import heappush, heappop\n"
            + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    h = []\n"
            "    heappush(h, text)\n"
            "    print(heappop(h))\n",
            # --- round 13 auditor escapes ---
            # io.FileIO(1) and its wrappers, and
            # logging.FileHandler('/dev/stdout').
            "import io\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    io.FileIO(1).write(text.encode())\n",
            "import io\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    f = io.FileIO(2)\n"
            "    f.write(text.encode())\n",
            "from io import FileIO\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    FileIO(1).write(text.encode())\n",
            "import io\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    io.BufferedWriter(io.FileIO(1))"
            ".write(text.encode())\n",
            "import io\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    w = io.TextIOWrapper(io.FileIO(1))\n"
            "    w.write(text)\n",
            "import logging\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    logging.FileHandler('/dev/stdout')"
            ".emit(text)\n",
            "import logging\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    h = logging.FileHandler("
            "'/dev/stderr')\n"
            "    h.emit(text)\n",
            "import logging\n" + header +
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    logging.FileHandler('/dev/stdout')"
            ".stream.write(text)\n",
            # --- round 14 auditor escapes ---
            # Popen communicate/stdin, os.popen w,
            # socket fileno=1, literal path via a
            # variable, vars(sys/builtins), and
            # StreamHandler(__import__('sys')...).
            "import subprocess\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    p = subprocess.Popen(['cat'],"
            " stdin=subprocess.PIPE)\n"
            "    p.communicate(text.encode())\n",
            "import subprocess\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    p = subprocess.Popen(['cat'],"
            " stdin=subprocess.PIPE)\n"
            "    p.stdin.write(text.encode())\n",
            "import subprocess\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    subprocess.Popen(['cat'],"
            " stdin=subprocess.PIPE).communicate("
            "input=text.encode())\n",
            "import os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.popen('cat', 'w').write(text)\n",
            "import os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    f = os.popen('cat', 'w')\n"
            "    f.write(text)\n",
            "import socket\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    socket.socket(fileno=1).send("
            "text.encode())\n",
            "import socket\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    s = socket.socket(fileno=2)\n"
            "    s.sendall(text.encode())\n",
            "import logging\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    p = '/dev/stdout'\n"
            "    logging.FileHandler(p).emit(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    p = '/dev/stdout'\n"
            "    open(p, 'w').write(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    p = '/dev/stderr'\n"
            "    f = open(p, 'w')\n"
            "    f.write(text)\n",
            "import builtins\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    vars(builtins)['print'](text)\n",
            "import sys\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    vars(sys)['stdout'].write(text)\n",
            "import logging\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    logging.StreamHandler("
            "__import__('sys').stdout).emit(text)\n",
            "import logging\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    logging.StreamHandler("
            "__import__('sys').stderr).stream"
            ".write(text)\n",
            "import os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.dup2(1, 4)\n"
            "    os.write(4, text.encode())\n",
            # Clean rebinding does not wash a sink
            # before it, and a tainted call through a
            # shadowing parameter still fires.
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    print(text)\n"
            "    text = 'hello'\n",
            header + "def show(text):\n"
            "    print(text)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show(text)\n",
            # --- round 15 auditor escapes ---
            # subprocess stdin=open(ext), keyword
            # os.write/writev/pwrite/fdopen, vars
            # .get / __dict__, socket makefile,
            # deque/queue sink, dataclass default
            # repr, __defaults__/__kwdefaults__/
            # closure cell.
            "import subprocess\n"
            "def t(self):\n"
            "    subprocess.Popen(['cat'], stdin=open("
            "'ext/uao-doc/project/STATUS.md'))\n",
            "import subprocess\n"
            "def t(self):\n"
            "    f = open('ext/uao-doc/project/"
            "STATUS.md')\n"
            "    subprocess.run(['cat'], stdin=f)\n",
            "import os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.write(fd=1, data=text.encode())\n",
            "import os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.writev(fd=2, "
            "buffers=[text.encode()])\n",
            "import os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.pwrite(fd=1, data=text.encode(),"
            " offset=0)\n",
            "import os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.fdopen(fd=1, mode='w').write(text)\n",
            "import os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    s = os.fdopen(fd=2)\n"
            "    s.write(text)\n",
            "import builtins\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    vars(builtins).get('print')(text)\n",
            "import sys\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    vars(sys).get('stdout').write(text)\n",
            "import builtins\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    builtins.__dict__['print'](text)\n",
            "import sys\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    sys.__dict__.get('stdout')"
            ".write(text)\n",
            "import socket\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    socket.socket(fileno=1)"
            ".makefile('w').write(text)\n",
            "import socket\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    s = socket.socket(fileno=2)\n"
            "    s.makefile('wb').write(text.encode())\n",
            "from collections import deque\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    d = deque([print])\n"
            "    d.pop()(text)\n",
            "from collections import deque\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    d = deque()\n"
            "    d.append(print)\n"
            "    d.popleft()(text)\n",
            "import queue\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    q = queue.Queue()\n"
            "    q.put(print)\n"
            "    q.get()(text)\n",
            header + "from dataclasses import dataclass\n"
            "@dataclass\n"
            "class C:\n"
            "    x: str = doc_text('STATUS.md')\n"
            "def t(self):\n"
            "    print(C())\n",
            header + "from dataclasses import "
            "dataclass, field\n"
            "@dataclass\n"
            "class C:\n"
            "    x: str = field(default_factory="
            "lambda: doc_text('STATUS.md'))\n"
            "def t(self):\n"
            "    c = C()\n"
            "    print(c)\n",
            header + "def f(x=doc_text('STATUS.md')):\n"
            "    pass\n"
            "def t(self):\n"
            "    print(f.__defaults__[0])\n",
            header + "def f(*, x=doc_text('STATUS.md')):\n"
            "    pass\n"
            "def t(self):\n"
            "    print(f.__kwdefaults__['x'])\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    def f(out=print):\n"
            "        pass\n"
            "    f.__defaults__[0](text)\n",
            header + "def outer():\n"
            "    v = doc_text('STATUS.md')\n"
            "    def inner():\n"
            "        return len(v)\n"
            "    return inner\n"
            "def t(self):\n"
            "    print(outer().__closure__[0]"
            ".cell_contents)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    def outer():\n"
            "        out = print\n"
            "        def inner():\n"
            "            return out\n"
            "        return inner\n"
            "    outer().__closure__[0]"
            ".cell_contents(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    print(locals()['text'])\n",
            # --- round 16 auditor escapes ---
            # attrgetter dotted, os.open log fd,
            # NamedTuple/signature/fields defaults,
            # ExitStack callback, deque[0]/dict
            # values/PriorityQueue sink carriers.
            "import operator, sys\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    operator.attrgetter('stdout.write')"
            "(sys)(text)\n",
            "import operator, sys\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    w = operator.attrgetter("
            "'stderr.buffer.write')(sys)\n"
            "    w(text.encode())\n",
            "import operator, sys\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    g = operator.attrgetter("
            "'stdout.write')\n"
            "    g(sys)(text)\n",
            "import os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    fd = os.open('/dev/stdout', "
            "os.O_WRONLY)\n"
            "    os.write(fd, text.encode())\n",
            "import os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.write(os.open('/dev/stderr', 1),"
            " text.encode())\n",
            "import os\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    fd = os.open('/proc/self/fd/1', 1)\n"
            "    os.fdopen(fd, 'w').write(text)\n",
            header + "from typing import NamedTuple\n"
            "class C(NamedTuple):\n"
            "    x: str = doc_text('STATUS.md')\n"
            "def t(self):\n"
            "    print(C())\n",
            header + "from typing import NamedTuple\n"
            "class C(NamedTuple):\n"
            "    x: str = doc_text('STATUS.md')\n"
            "def t(self):\n"
            "    print(C._field_defaults['x'])\n",
            header + "from collections import "
            "namedtuple\n"
            "C = namedtuple('C', ['x'], defaults=["
            "doc_text('STATUS.md')])\n"
            "def t(self):\n"
            "    print(C())\n",
            header + "import inspect\n"
            "def f(x=doc_text('STATUS.md')):\n"
            "    pass\n"
            "def t(self):\n"
            "    print(inspect.signature(f)"
            ".parameters['x'].default)\n",
            header + "import inspect\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    def f(out=print):\n"
            "        pass\n"
            "    inspect.signature(f).parameters"
            "['out'].default(text)\n",
            header + "from dataclasses import "
            "dataclass, fields\n"
            "@dataclass\n"
            "class C:\n"
            "    x: str = doc_text('STATUS.md')\n"
            "def t(self):\n"
            "    print(fields(C)[0].default)\n",
            header + "from dataclasses import "
            "dataclass\n"
            "@dataclass\n"
            "class C:\n"
            "    x: str = doc_text('STATUS.md')\n"
            "def t(self):\n"
            "    print(C.__dataclass_fields__"
            "['x'].default)\n",
            header + "from dataclasses import "
            "dataclass, fields\n"
            "@dataclass\n"
            "class C:\n"
            "    out: object = print\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    fields(C)[0].default(text)\n",
            "import contextlib\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    s = contextlib.ExitStack()\n"
            "    s.callback(print, text)\n",
            "from contextlib import ExitStack\n"
            + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    with ExitStack() as s:\n"
            "        s.callback(print, text)\n",
            "from collections import deque\n" + header
            + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    deque([print])[0](text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    list({'f': print}.values())"
            "[0](text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    next(iter({'f': print}.values()))"
            "(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    d = {'f': print}\n"
            "    for fn in d.values():\n"
            "        fn(text)\n",
            "import queue\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    q = queue.PriorityQueue()\n"
            "    q.put((0, print))\n"
            "    q.get()[1](text)\n",
            "import queue\n" + header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    q = queue.PriorityQueue()\n"
            "    q.put((0, print))\n"
            "    fn = q.get()[1]\n"
            "    fn(text)\n",
            # --- round 17 auditor escapes ---
            # itemgetter/ChainMap/SimpleNamespace/
            # repeat/getfullargspec/attrgetter
            # __call__/print.__call__/dict get/
            # popitem/reversed/Enum value/
            # annotations.
            'import operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    operator.itemgetter(0)((print,))(text)\n',
            'import operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    f = operator.itemgetter('k')\n"
            "    f({'k': print})(text)\n",
            'import operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    f = operator.itemgetter(0)\n'
            '    f.__call__((print,))(text)\n',
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    collections.ChainMap({'f': print})['f'](text)\n",
            'from collections import ChainMap\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    cm = ChainMap({'f': print})\n"
            "    cm.get('f')(text)\n",
            'import types\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    types.SimpleNamespace(f=print).f(text)\n',
            'from types import SimpleNamespace\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    ns = SimpleNamespace(f=print)\n'
            '    ns.f(text)\n',
            'import itertools\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    next(itertools.repeat(print))(text)\n',
            'from itertools import repeat\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    r = repeat(print)\n'
            '    next(r)(text)\n',
            'import inspect\n' + header +
            "def f(x=doc_text('STATUS.md')):\n"
            '    pass\n'
            'def t(self):\n'
            '    print(inspect.getfullargspec(f).defaults[0])\n',
            'import inspect\n'
            'def f(out=print):\n'
            '    pass\n'
            'from _docpaths import doc_text\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    inspect.getfullargspec(f).defaults[0](text)\n',
            'from inspect import getfullargspec\n' + header +
            "def f(*, x=doc_text('STATUS.md')):\n"
            '    pass\n'
            'def t(self):\n'
            "    print(getfullargspec(f).kwonlydefaults['x'])\n",
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    operator.attrgetter('stdout.write').__call__(sys)(text)\n",
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    g = operator.attrgetter('stdout.write')\n"
            '    g.__call__(sys)(text)\n',
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    print.__call__(text)\n',
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    self.fail.__call__(text)\n',
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {'f': print}.get('f')(text)\n",
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    d = {'f': print}\n"
            "    d.get('f')(text)\n",
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {}.get('f', print)(text)\n",
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {'f': print}.popitem()[1](text)\n",
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    k, f = {'f': print}.popitem()\n"
            '    f(text)\n',
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    next(reversed([print]))(text)\n',
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(reversed([print]))[0](text)\n',
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    for fn in reversed([print]):\n'
            '        fn(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    X = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    print(E.X.value)\n',
            'from enum import Enum\n' + header +
            'class E(Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    E.F.value(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    X = doc_text('STATUS.md')\n"
            'def t(self):\n'
            "    print(E['X'].value)\n",
            'import enum\n' + header +
            "E = enum.Enum('E', {'F': print})\n"
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    E.F.value(text)\n',
            header +
            "def f(x: doc_text('STATUS.md')):\n"
            '    pass\n'
            'def t(self):\n'
            "    print(f.__annotations__['x'])\n",
            header +
            'def f(x: print):\n'
            '    pass\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    f.__annotations__['x'](text)\n",
            header +
            "x: doc_text('STATUS.md') = 'a'\n"
            'def t(self):\n'
            "    print(__annotations__['x'])\n",
            'import typing\n' + header +
            'def f(x: print):\n'
            '    pass\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    typing.get_type_hints(f)['x'](text)\n",
            # --- round 18 auditor escapes ---
            # direct mapping carriers, weakref deref,
            # Enum __members__, methodcaller
            # __call__, getclosurevars/co_consts.
            'import types\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    types.MappingProxyType({'f': print})['f'](text)\n",
            'import types\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    types.MappingProxyType({'f': print}).get('f')(text)\n",
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.UserDict(f=print)[\'f\'](text)\n',
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    collections.OrderedDict(f=print)['f'](text)\n",
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    collections.defaultdict(None, f=print)['f'](text)\n",
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    d = collections.defaultdict(None, {'f': print})\n"
            "    d['f'](text)\n",
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    weakref.ref(print)()(text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    print(weakref.ref(text)())\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    r = weakref.ref(print)\n'
            '    r()(text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    r = weakref.ref(text)\n'
            '    print(r())\n',
            'from weakref import ref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    ref(print)()(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            "    print(E.__members__['F'].value)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    print(E.__members__)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    E.__members__['F'].value(text)\n",
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    operator.methodcaller('write', text).__call__(sys.stdout)\n",
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    m = operator.methodcaller('write', text)\n"
            '    m.__call__(sys.stdout)\n',
            'import inspect\n' + header +
            'def outer():\n'
            "    t = doc_text('STATUS.md')\n"
            '    def g():\n'
            '        return t\n'
            '    print(inspect.getclosurevars(g).nonlocals)\n',
            'import inspect\n' + header +
            'def outer():\n'
            "    t = doc_text('STATUS.md')\n"
            '    def g():\n'
            '        return t\n'
            "    print(inspect.getclosurevars(g).nonlocals['t'])\n",
            'import inspect\n' + header +
            'def outer():\n'
            '    out = print\n'
            '    def g():\n'
            '        return out\n'
            "    text = doc_text('STATUS.md')\n"
            "    inspect.getclosurevars(g).nonlocals['out'](text)\n",
            'import inspect\n' + header +
            'def outer():\n'
            '    out = print\n'
            '    def g():\n'
            '        return out\n'
            '    cv = inspect.getclosurevars(g)\n'
            "    text = doc_text('STATUS.md')\n"
            "    cv.nonlocals['out'](text)\n",
            header +
            "text = doc_text('STATUS.md')\n"
            'def f():\n'
            '    return text\n'
            'def t(self):\n'
            '    print(f.__code__.co_consts)\n',
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    def f():\n'
            '        return text\n'
            '    c = f.__code__.co_consts\n'
            '    print(c)\n',
            # --- round 19 auditor escapes ---
            # .data/.copy() carriers, weakref
            # __call__ deref, Enum _member_map_/
            # iteration, methodcaller under
            # partial/operator.call, heap sink.
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    collections.UserDict({'f': print})"
            ".data['f'](text)\n",
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    d = collections.UserDict(f=print)\n'
            "    d.data['f'](text)\n",
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    data = collections.UserDict'
            '(f=print).data\n'
            "    data['f'](text)\n",
            'import types\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    types.MappingProxyType({'f': print})"
            ".copy()['f'](text)\n",
            'import types\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    p = types.MappingProxyType'
            "({'f': print})\n"
            "    p.copy()['f'](text)\n",
            'import types\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    c = types.MappingProxyType'
            "({'f': print}).copy()\n"
            "    c['f'](text)\n",
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    weakref.ref(print).__call__()'
            '(text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    r = weakref.ref(print)\n'
            '    r.__call__()(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            "    print(E._member_map_['F'].value)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            "    m = E._member_map_['F']\n"
            '    print(m.value)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    print(list(E)[0].value)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    members = list(E)\n'
            '    print(members[0].value)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    print(next(iter(E)).value)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    m = next(iter(E))\n'
            '    print(m.value)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    for member in E:\n'
            '        print(member.value)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(E)[0].value(text)\n',
            'import functools, operator, sys\n' +
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    functools.partial(operator.'
            "methodcaller('write', text), "
            'sys.stdout)()\n',
            'import functools, operator, sys\n' +
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    p = functools.partial(operator.'
            "methodcaller('write', text), "
            'sys.stdout)\n'
            '    p()\n',
            'import functools, operator, sys\n' +
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    functools.partial(operator.'
            "methodcaller('write', text))"
            '(sys.stdout)\n',
            'import functools, operator, sys\n' +
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    p = functools.partial(operator.'
            "methodcaller('write', text))\n"
            '    p(sys.stdout)\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    operator.call(operator.'
            "methodcaller('write', text), "
            'sys.stdout)\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    m = operator.methodcaller'
            "('write', text)\n"
            '    operator.call(m, sys.stdout)\n',
            'import heapq\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    heapq.heappop([print])(text)\n',
            'import heapq\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    h = [print]\n'
            '    heapq.heapify(h)\n'
            '    heapq.heappop(h)(text)\n',
            'import heapq\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    h = []\n'
            '    heapq.heappush(h, print)\n'
            '    heapq.heappop(h)(text)\n',
            # --- round 20 auditor escapes ---
            # UserList.data / ChainMap.maps
            # carriers, weakref chained __call__
            # and operator.call deref, Enum
            # starred/__iter__ iteration, a
            # methodcaller deferred through
            # map/starmap/filter/sorted(key=)/
            # operator.call(partial(...)), and
            # nlargest/nsmallest elements.
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.UserList([print])'
            '.data[0](text)\n',
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    u = collections.UserList([print])\n'
            '    u.data[0](text)\n',
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    collections.ChainMap({'f': print})"
            ".maps[0]['f'](text)\n",
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    cm = collections.ChainMap"
            "({'f': print})\n"
            "    cm.maps[0]['f'](text)\n",
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.ChainMap'
            "({'f': len}, {'f': print})"
            ".maps[1]['f'](text)\n",
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    weakref.ref(print)'
            '.__call__.__call__()(text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    r = weakref.ref(print)\n'
            '    r.__call__.__call__()(text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    weakref.ref(print)'
            '.__call__.__call__.__call__()'
            '(text)\n',
            'import operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    operator.call(weakref.ref(print))'
            '(text)\n',
            'import operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    r = weakref.ref(print)\n'
            '    operator.call(r)(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    [*E][0].value(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    next(E.__iter__()).value(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    print([*E][0].value)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    print(next(E.__iter__()).value)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    for m in [*E]:\n'
            '        m.value(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    for m in E.__iter__():\n'
            '        m.value(text)\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(map(operator.methodcaller'
            "('write', text), [sys.stdout]))\n",
            'import itertools, operator, sys\n' +
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(itertools.starmap(operator.'
            "methodcaller('write', text), "
            '[(sys.stdout,)]))\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(filter(operator.methodcaller'
            "('write', text), [sys.stdout]))\n",
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    sorted([sys.stdout], key=operator.'
            "methodcaller('write', text))\n",
            'import functools, operator, sys\n' +
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    operator.call(functools.partial'
            "(operator.methodcaller('write', "
            'text)), sys.stdout)\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    m = operator.methodcaller'
            "('write', text)\n"
            '    list(map(m, [sys.stdout]))\n',
            'import functools, operator, sys\n' +
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(map(functools.partial'
            "(operator.methodcaller('write', "
            'text)), [sys.stdout]))\n',
            'import functools, operator, sys\n' +
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    p = functools.partial(operator.'
            "methodcaller('write', text))\n"
            '    operator.call(p, sys.stdout)\n',
            'import heapq\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    heapq.nlargest(1, [print])[0]'
            '(text)\n',
            'import heapq\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    heapq.nsmallest(1, [print])[0]'
            '(text)\n',
            'import heapq\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    r = heapq.nlargest(1, [print])\n'
            '    r[0](text)\n',
            'import heapq\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    print(heapq.nlargest(1, [text])[0])\n',
            # --- round 21 auditor escapes ---
            # UserList.data slices, ChainMap
            # new_child/parents maps and
            # values/items, weakref through
            # partial/operator.call/map, Enum
            # containers/generators, methodcaller
            # on a loop/comprehension variable.
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.UserList([print])'
            '.data[:][0](text)\n',
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.UserList([print])'
            '.data[0:1][0](text)\n',
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.UserList([print])'
            '.data[::-1][0](text)\n',
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    u = collections.UserList([print])\n'
            '    u.data[:][0](text)\n',
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    collections.ChainMap({'f': print})"
            ".new_child().maps[1]['f'](text)\n",
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.ChainMap'
            "({}, {'f': print})"
            ".parents.maps[0]['f'](text)\n",
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    cm = collections.ChainMap'
            "({'f': print})\n"
            "    cm.new_child().maps[1]['f'](text)\n",
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    list(collections.ChainMap"
            "({'f': print}).maps[0].values())"
            '[0](text)\n',
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    list(collections.ChainMap"
            "({'f': print}).maps[0].items())"
            '[0][1](text)\n',
            'from functools import partial\n'
            'import operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    partial(operator.call, '
            'weakref.ref(print))()(text)\n',
            'from functools import partial\n'
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    partial(weakref.ref(print))()'
            '(text)\n',
            'from functools import partial\n'
            'import operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    operator.call(partial'
            '(weakref.ref(print)))(text)\n',
            'import operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(map(operator.call, '
            '[weakref.ref(print)]))[0](text)\n',
            'from functools import partial\n'
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    p = partial(weakref.ref(print))\n'
            '    p()(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    set(E).pop().value(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    reversed(list(E)).__next__()'
            '.value(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    next(x for x in E).value(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    dict(E.__members__)['F']"
            '.value(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    print(set(E).pop().value)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            "    print(dict(E.__members__)['F']"
            '.value)\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    for s in [sys.stdout]:\n'
            "        operator.methodcaller('write', "
            'text)(s)\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    [operator.methodcaller('write', "
            'text)(s) for s in [sys.stdout]]\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    list(operator.methodcaller"
            "('write', text)(s) "
            'for s in [sys.stdout])\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {operator.methodcaller('write', "
            'text)(s) for s in [sys.stdout]}\n',
            # --- round 22 auditor escapes ---
            # UserList.data concat/__getitem__/
            # reversed __next__/assigned slice,
            # dict(ChainMap maps items), direct
            # ChainMap parents, weakref through
            # map-lambda/starmap/methodcaller
            # __call__/literal container, Enum
            # copy/sorted/min/deque/dictcomp/
            # nsmallest (sink and value), and an
            # unpacked stream element.
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    (collections.UserList([print])'
            '.data + [])[0](text)\n',
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.UserList([print])'
            '.data.__getitem__(0)(text)\n',
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    reversed(collections.UserList'
            '([print]).data).__next__()(text)\n',
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    h = collections.UserList'
            '([print]).data[:]\n'
            '    h[0](text)\n',
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    dict(collections.ChainMap'
            "({'f': print}).maps[0].items())"
            "['f'](text)\n",
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.ChainMap'
            "({}, {'f': print}).parents['f']"
            '(text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(map(lambda r: r(), '
            '[weakref.ref(print)]))[0](text)\n',
            'import itertools, operator, '
            'weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(itertools.starmap(operator'
            '.call, [(weakref.ref(print),)]))'
            '[0](text)\n',
            'import operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    operator.methodcaller('__call__')"
            '(weakref.ref(print))(text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    [weakref.ref(print)][0]()'
            '(text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {'r': weakref.ref(print)}['r']()"
            '(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    E.__members__.copy()['F'].value"
            '(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    sorted(E, key=lambda m: m.name)'
            '[0].value(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    min(E, key=lambda m: m.name)'
            '.value(text)\n',
            'import collections, enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.deque(E).popleft()'
            '.value(text)\n',
            'import collections, enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.deque(E)[0].value'
            '(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {x.name: x.value for x in E}['F']"
            '(text)\n',
            'import enum, heapq\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    heapq.nsmallest(1, list(E), '
            'key=lambda m: m.name)[0].value'
            '(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            "    print(E.__members__.copy()['F']"
            '.value)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    print(sorted(E, '
            'key=lambda m: m.name)[0].value)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    print(min(E, '
            'key=lambda m: m.name).value)\n',
            'import collections, enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    print(collections.deque(E)'
            '.popleft().value)\n',
            'import collections, enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    print(collections.deque(E)[0]'
            '.value)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            "    print({x.name: x.value "
            "for x in E}['F'])\n",
            'import enum, heapq\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            '    print(heapq.nsmallest(1, '
            'list(E), key=lambda m: m.name)'
            '[0].value)\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    s, = [sys.stdout]\n'
            "    operator.methodcaller('write', "
            'text)(s)\n',
            # --- round 23 auditor escapes ---
            # UserList.data.__getitem__(slice)
            # direct/assigned, weakref through
            # dict .get / itemgetter (direct and
            # assigned getter) / partial of
            # methodcaller __call__ (direct and
            # assigned) / starmap lambda, sink-
            # and doc-valued, Enum dictcomp
            # member direct/assigned, and a
            # starred-unpacked stream element.
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.UserList([print])'
            '.data.__getitem__(slice(None))'
            '[0](text)\n',
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    h = collections.UserList'
            '([print]).data.__getitem__'
            '(slice(None))\n'
            '    h[0](text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {'r': weakref.ref(print)}"
            ".get('r')()(text)\n",
            'import operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    operator.itemgetter(0)'
            '([weakref.ref(print)])()'
            '(text)\n',
            'import operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    g = operator.itemgetter(0)\n'
            '    g([weakref.ref(print)])()'
            '(text)\n',
            'import functools, operator, '
            'weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    functools.partial(operator'
            ".methodcaller('__call__'), "
            'weakref.ref(print))()(text)\n',
            'import functools, operator, '
            'weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    p = functools.partial(operator'
            ".methodcaller('__call__'), "
            'weakref.ref(print))\n'
            '    p()(text)\n',
            'import itertools, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(itertools.starmap'
            '(lambda r: r(), '
            '[(weakref.ref(print),)]))'
            '[0](text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    print({'r': weakref.ref(text)}"
            ".get('r')())\n",
            'import operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    print(operator.itemgetter(0)'
            '([weakref.ref(text)])())\n',
            'import functools, operator, '
            'weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    print(functools.partial'
            "(operator.methodcaller('__call__')"
            ', weakref.ref(text))())\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {x.name: x for x in E}['F']"
            '.value(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            "    print({x.name: x for x in E}"
            "['F'].value)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    d = {x.name: x for x in E}\n'
            "    d['F'].value(text)\n",
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    s, *_ = [sys.stdout]\n'
            "    operator.methodcaller('write', "
            'text)(s)\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    *_, s = [sys.stdout]\n'
            "    operator.methodcaller('write', "
            'text)(s)\n',
            # --- round 24 auditor escapes ---
            # operator.getitem slice carrier
            # direct/assigned, weakref through
            # partial(methodcaller('__call__'))
            # applied (direct and assigned),
            # starmap/map lambda *a, next(iter(
            # values())), and an assigned .get
            # extraction, sink- and doc-valued,
            # Enum mapping .get/dict-gen/if-True/
            # starred, and a methodcaller on a
            # starred-loop / nested-unpacked
            # stream element.
            'import collections, operator\n'
            + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    operator.getitem(collections'
            '.UserList([print]).data, '
            'slice(None))[0](text)\n',
            'import collections, operator\n'
            + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    h = operator.getitem(collections'
            '.UserList([print]).data, '
            'slice(None))\n'
            '    h[0](text)\n',
            'import collections, operator\n'
            + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    print(operator.getitem'
            '(collections.UserList([text])'
            '.data, slice(None))[0])\n',
            'import functools, operator, '
            'weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    functools.partial(operator'
            ".methodcaller('__call__'))"
            '(weakref.ref(print))(text)\n',
            'import functools, operator, '
            'weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    p = functools.partial(operator'
            ".methodcaller('__call__'))\n"
            '    p(weakref.ref(print))(text)\n',
            'import functools, operator, '
            'weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    print(functools.partial'
            "(operator.methodcaller('__call__'))"
            '(weakref.ref(text)))\n',
            'import itertools, weakref\n'
            + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(itertools.starmap'
            '(lambda *a: a[0](), '
            '[(weakref.ref(print),)]))'
            '[0](text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(map(lambda *a: a[0](), '
            '[weakref.ref(print)]))[0](text)\n',
            'import itertools, weakref\n'
            + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    print(list(itertools.starmap'
            '(lambda *a: a[0](), '
            '[(weakref.ref(text),)]))[0])\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    next(iter({'r': weakref.ref"
            '(print)}.values()))()(text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    print(next(iter({'r': "
            'weakref.ref(text)}.values()))())\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    r = {'r': weakref.ref(print)}"
            ".get('r')\n"
            '    r()(text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    r = {'r': weakref.ref(text)}"
            ".get('r')\n"
            '    print(r())\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {x.name: x for x in E}"
            ".get('F').value(text)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            "    print({x.name: x for x in E}"
            ".get('F').value)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    dict((x.name, x) for x in E)"
            "['F'].value(text)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            "    print(dict((x.name, x) "
            "for x in E)['F'].value)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {x.name: x for x in E "
            "if True}['F'].value(text)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            "    print({x.name: x for x in E "
            "if True}['F'].value)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {**{x.name: x for x in E}}"
            "['F'].value(text)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            'def t(self):\n'
            "    print({**{x.name: x "
            "for x in E}}['F'].value)\n",
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    for s, *_ in [[sys.stdout]]:\n'
            "        operator.methodcaller"
            "('write', text)(s)\n",
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    (s, *_), = [[sys.stdout]]\n'
            "    operator.methodcaller('write', "
            'text)(s)\n',
            # --- round 25 auditor escapes ---
            # an unpacked getitem-slice
            # element, partial(operator
            # .getitem, ...) and operator
            # .itemgetter(slice(None)) slice
            # reads, sink- and doc-valued; a
            # weakref dereferenced through
            # operator.call(partial(
            # methodcaller('__call__')),
            # partial(partial(methodcaller
            # ('__call__'))), starmap(lambda
            # a, *rest: a()), list(values())
            # [0], an assigned .pop('r')
            # extraction and a starred-merge
            # .get('r'), sink- and doc-
            # valued; and an Enum member
            # value through a dictcomp .pop
            # ('F') / .setdefault('F', E.X),
            # a mapping built over list(E) /
            # E.__members__.values(), and
            # next(iter(dictcomp.values())),
            # sink- and doc-valued.  An
            # `if 1` dictcomp filter is the
            # declared residual, not a break.
            'import collections, operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    h, = '
            'operator.getitem(collections.UserList('
            '[print]).data, slice(None))\n'
            '    h(text)\n',
            'import collections, functools, operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    '
            'functools.partial(operator.getitem, '
            'collections.UserList([print]).data)(sl'
            'ice(None))[0](text)\n',
            'import collections, operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    '
            'operator.itemgetter(slice(None))(colle'
            'ctions.UserList([print]).data)[0](text'
            ')\n',
            'import collections, operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    h, = '
            'operator.getitem(collections.UserList('
            '[text]).data, slice(None))\n'
            '    print(h)\n',
            'import collections, functools, operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    '
            'print(functools.partial(operator.getit'
            'em, '
            'collections.UserList([text]).data)(sli'
            'ce(None))[0])\n',
            'import collections, operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    '
            'print(operator.itemgetter(slice(None))'
            '(collections.UserList([text]).data)[0]'
            ')\n',
            'import functools, operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    '
            'operator.call(functools.partial(operat'
            "or.methodcaller('__call__')), "
            'weakref.ref(print))(text)\n',
            'import functools, operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    '
            'functools.partial(functools.partial(op'
            "erator.methodcaller('__call__')))(weak"
            'ref.ref(print))(text)\n',
            'import itertools, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(itertools.starmap(lambda a, '
            '*rest: a(), '
            '[(weakref.ref(print),)]))[0](text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    list({'r': weakref.ref(print)}.values())[0]()(text)\n",
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    r = {'r': weakref.ref(print)}.pop('r')\n"
            '    r()(text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {**{'r': weakref.ref(print)}}.get('r')()(text)\n",
            'import functools, operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    '
            'print(operator.call(functools.partial('
            "operator.methodcaller('__call__')), "
            'weakref.ref(text)))\n',
            'import functools, operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    '
            'print(functools.partial(functools.part'
            "ial(operator.methodcaller('__call__'))"
            ')(weakref.ref(text)))\n',
            'import itertools, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    '
            'print(list(itertools.starmap(lambda a, '
            '*rest: a(), '
            '[(weakref.ref(text),)]))[0])\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    print(list({'r': weakref.ref(text)}.values())[0]())\n",
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    r = {'r': weakref.ref(text)}.pop('r')\n"
            '    print(r())\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    print({**{'r': weakref.ref(text)}}.get('r')())\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            '    X = len\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {x.name: x for x in E}.pop('F').value(text)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            '    X = len\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    {x.name: x for x in '
            "E}.setdefault('F', E.X).value(text)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            '    X = len\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {x.name: x for x in list(E)}['F'].value(text)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            '    X = len\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    {x.name: x for x in '
            "E.__members__.values()}['F'].value(tex"
            't)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            '    X = len\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    next(iter({x.name: x for x in '
            'E}.values())).value(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            '    X = len\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    print({x.name: x for x in E}.pop('F').value)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            '    X = len\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    print({x.name: x for x in '
            "E}.setdefault('F', E.X).value)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            '    X = len\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    print({x.name: x for x in list(E)}['F'].value)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            '    X = len\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    print({x.name: x for x in '
            "E.__members__.values()}['F'].value)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            "    F = doc_text('STATUS.md')\n"
            '    X = len\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    print(next(iter({x.name: x for x '
            'in E}.values())).value)\n',
        ]
        for index, source in enumerate(leaks):
            self.assertTrue(
                leak_problems_in_source(source),
                f"leak form {index} escaped the guard")
        clean_forms = [
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertTrue('x' in text, "
            "f'STATUS.md length {len(text)}')\n",
            # named clean derivations wash taint off
            header + "import hashlib\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    digest = hashlib.sha256("
            "text.encode()).hexdigest()\n"
            "    self.assertEqual(digest, 'x')\n"
            "    self.assertGreater(len(text), 0)\n"
            "    self.assertTrue(text.startswith('x'))\n",
            # public uao file read is not a private source
            "from pathlib import Path\n"
            "def t(self):\n"
            "    text = Path('README.md').read_text()\n"
            "    self.assertEqual(text, 'x')\n",
            # join/format of constants stays clean
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertTrue('x' in text, "
            "''.join(['a', 'b']))\n",

            # min of a clean scalar / BoolOp of clean
            # values / helper called with a clean argument
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertEqual(min(len(text), 3), 3)\n"
            "    self.assertTrue(bool(text) or 'x')\n",
            header + "def show(m):\n"
            "    print(m)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show(len(text))\n",
            # assert_in haystack by keyword is not printed
            "from _docpaths import doc_text, assert_in\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    assert_in(self, needle='x',"
            " haystack=text)\n",

            # --- round 5 clean counterparts ---
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    box = []\n"
            "    box.append(len(text))\n"
            "    box.extend(['x'])\n"
            "    print(box[0])\n",
            header + "def show(*args, **kwargs):\n"
            "    print(args, kwargs)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show(len(text), m='x')\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    match len(text):\n"
            "        case int() as n:\n"
            "            print(n)\n",
            header + "import sys\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    out = sys.stdout\n"
            "    out.write(str(len(text)))\n"
            "    list(map(print, ['x']))\n",
            header + "def t(self, len):\n"
            "    print(len('x'))\n",
            "import subprocess\n"
            "def t(self):\n"
            "    out = subprocess.run(['cat', 'README.md'],"
            " capture_output=True, text=True)\n"
            "    print(out.stdout)\n",
            header + "import logging, threading\n"
            "adapter = logging.LoggerAdapter(\n"
            "    logging.getLogger(__name__), {})\n"
            "def t(self, pool):\n"
            "    text = doc_text('STATUS.md')\n"
            "    adapter.info('len %s', len(text))\n"
            "    threading.Thread(target=print,"
            " args=('x',)).start()\n"
            "    pool.submit(print, 'x')\n",
            header + "import unittest\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    with self.assertRaises(ValueError,"
            " msg='x'):\n"
            "        pass\n"
            "    self.assertTrue(len(text) > 0, 'x')\n",

            # --- round 6 clean counterparts ---
            "import subprocess\n"
            "def t(self):\n"
            "    out = subprocess.run(['cat',"
            " 'ext/uao-doc/project/STATUS.md'],"
            " capture_output=True, text=True)\n"
            "    print(len(out.stdout))\n",
            "import subprocess\n"
            "def t(self):\n"
            "    subprocess.run(['cat', 'README.md'])\n"
            "    subprocess.run(['cat',"
            " 'ext/uao-doc/project/STATUS.md'],"
            " stdout=subprocess.DEVNULL,"
            " stderr=subprocess.DEVNULL)\n",
            header + "import os, shutil, sys, io\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.system('echo x')\n"
            "    shutil.copyfileobj(io.StringIO('x'),"
            " sys.stdout)\n"
            "    print(len(text))\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    self.assertEqual(first=len(text),"
            " second=3)\n"
            "    self.assertTrue(expr='x' in text)\n"
            "    self.assertIn(member='x',"
            " container='xyz')\n",
            header + "import warnings\n"
            "class C:\n"
            "    @staticmethod\n"
            "    def show(m):\n"
            "        print(m)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    warnings.showwarning('x', UserWarning,"
            " 'f', 1)\n"
            "    C.show(len(text))\n",
            header + "from functools import partial\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show = lambda m: print(m)\n"
            "    show(len(text))\n"
            "    partial(print)(len(text))\n",
            header + "class C:\n"
            "    def set(self, v):\n"
            "        self.x = v\n"
            "    def show(self):\n"
            "        print(self.x)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    c = C()\n"
            "    c.set(len(text))\n"
            "    c.show()\n",
            header + "def gen(m):\n"
            "    yield m\n"
            "class C:\n"
            "    @property\n"
            "    def x(self):\n"
            "        return 'x'\n"
            "    def __str__(self):\n"
            "        return 'C'\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    print(next(gen(len(text))))\n"
            "    c = C()\n"
            "    print(c.x, c)\n",
            # --- round 7 clean counterparts ---
            header + "import io, json, pprint\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    open('/dev/null', 'w').write(text)\n"
            "    io.StringIO().write(text)\n"
            "    json.dump(text, io.StringIO())\n"
            "    pprint.pprint(len(text))\n"
            "    pprint.pprint(text,"
            " stream=io.StringIO())\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    sorted([text], key=len)\n"
            "    list(filter(len, [text]))\n"
            "    input('prompt')\n"
            "    print(len(text))\n",
            header + "import weakref\n"
            "def show(v, out=print):\n"
            "    out(v)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show(len(text))\n"
            "    weakref.finalize(object(), print,"
            " len(text))\n"
            "    box = [print]\n"
            "    box[0](len(text))\n",
            # --- round 8 clean counterparts ---
            header + "import itertools\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    (len,)[0](text)\n"
            "    {'f': len}['f'](text)\n"
            "    next(iter([len]))(text)\n"
            "    (len if True else bool)(text)\n"
            "    list(itertools.starmap(len, [(text,)]))\n"
            "    print(len(text))\n",
            "import glob, mmap\n"
            "def t(self):\n"
            "    for p in glob.glob('docs/*.md'):\n"
            "        print(open(p).read())\n"
            "    f = open('README.md', 'rb')\n"
            "    data = mmap.mmap(f.fileno(), 0)\n"
            "    print(data[:])\n",
            # --- round 9 clean counterparts ---
            header + "import functools, heapq,"
            " itertools, operator\n"
            "def t(self, pool):\n"
            "    text = doc_text('STATUS.md')\n"
            "    operator.call(len, text)\n"
            "    min([text], key=len)\n"
            "    heapq.nsmallest(1, [text], key=len)\n"
            "    list(itertools.groupby([text],"
            " key=len))\n"
            "    list(itertools.filterfalse(len,"
            " [text]))\n"
            "    list(itertools.takewhile(len,"
            " [text]))\n"
            "    print(len(text))\n",
            header + "import ctypes, multiprocessing,"
            " socket\n"
            "def sink():\n"
            "    v = yield\n"
            "    print(v)\n"
            "class C:\n"
            "    show = staticmethod(print)\n"
            "def t(self, pool, result):\n"
            "    text = doc_text('STATUS.md')\n"
            "    g = sink()\n"
            "    next(g)\n"
            "    g.send(len(text))\n"
            "    holder = ''\n"
            "    def grab():\n"
            "        nonlocal holder\n"
            "        holder = str(len(text))\n"
            "    grab()\n"
            "    print(holder)\n"
            "    b = bytearray()\n"
            "    b.extend(b'x')\n"
            "    print(b)\n"
            "    C.show(len(text))\n"
            "    ctypes.CDLL(None).write(3,"
            " text.encode(), len(text))\n"
            "    ctypes.CDLL(None).write(1, b'x', 1)\n"
            "    socket.fromfd(3, socket.AF_INET,"
            " socket.SOCK_STREAM).send(text.encode())\n"
            "    fut = pool.submit(len, text)\n"
            "    print(fut.result())\n"
            "    q = multiprocessing.Queue()\n"
            "    q.put(len(text))\n"
            "    print(q.get())\n"
            "    result.addFailure(self,"
            " (AssertionError, AssertionError('x'),"
            " None))\n",
            # --- round 10 clean counterparts ---
            header + "import code, ctypes, io,"
            " operator, pydoc, socket, sys\n"
            "from concurrent.futures import Future\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    print(len(operator.methodcaller("
            "'upper')(text)))\n"
            "    operator.methodcaller('write',"
            " 'x')(sys.stdout)\n"
            "    operator.attrgetter('write')"
            "(io.StringIO())(text)\n"
            "    fut = Future()\n"
            "    fut.set_result(len(text))\n"
            "    print(fut.result())\n"
            "    a, b = socket.socketpair()\n"
            "    a.sendall(b'x')\n"
            "    print(b.recv(9))\n"
            "    ctypes.CDLL(None).puts(b'x')\n"
            "    pydoc.help('x')\n"
            "    code.InteractiveConsole().write('x')\n"
            "    print(len(text))\n",
            header + "class C:\n"
            "    def __format__(self, spec):\n"
            "        return 'C'\n"
            "    def __bytes__(self):\n"
            "        return b'C'\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    print(f'{C()}', bytes(C()),"
            " len(text))\n",
            # --- round 11 clean counterparts ---
            header + "import asyncio, ctypes, heapq,"
            " io, operator, pydoc, socket, traceback\n"
            "from concurrent.futures import Future\n"
            "async def t(self, fh):\n"
            "    text = doc_text('STATUS.md')\n"
            "    pydoc.pager(str(len(text)))\n"
            "    pydoc.Helper(output=io.StringIO())"
            "(text)\n"
            "    operator.attrgetter('write')"
            "(io.StringIO())(text)\n"
            "    fut = Future()\n"
            "    fut.set_exception(ValueError('x'))\n"
            "    print(fut.exception())\n"
            "    afut = asyncio.Future()\n"
            "    afut.set_result(len(text))\n"
            "    print(await afut)\n"
            "    a, b = socket.socketpair()\n"
            "    a.sendall(b'x')\n"
            "    print(b.makefile('rb').read())\n"
            "    traceback.print_exception("
            "ValueError('x'))\n"
            "    io.open(3, 'w').write(text)\n"
            "    libc = ctypes.CDLL(None)\n"
            "    libc.fwrite(b'x', 1, 1, libc.stdout)\n"
            "    libc.fwrite(text.encode(), 1,"
            " len(text), fh)\n"
            "    h = []\n"
            "    heapq.heappush(h, len(text))\n"
            "    print(heapq.heappop(h))\n",
            header + "class Show:\n"
            "    def __init__(self, m=None):\n"
            "        print(m)\n"
            "    def __call__(self, m):\n"
            "        print(m)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    Show(len(text))\n"
            "    Show()(len(text))\n",
            header + "import io\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    print(len(text))\n"
            "    io.open('README.md').read()\n",
            # --- round 13 clean counterparts ---
            header + "import io, logging\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    io.FileIO(3).write(text.encode())\n"
            "    io.BufferedWriter(io.FileIO(3))"
            ".write(text.encode())\n"
            "    logging.FileHandler('/dev/null')"
            ".emit(text)\n"
            "    logging.StreamHandler(io.StringIO())"
            ".emit(text)\n",
            # Clean rebinding and parameter shadowing
            # (round 13 false positives).
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    text = 'hello'\n"
            "    print(text)\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    text = len(text)\n"
            "    print(text)\n",
            header + "def show(text):\n"
            "    print(text)\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show('hello')\n"
            "    show(len(text))\n",
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    show = lambda text: print(text)\n"
            "    show('hello')\n",
            # --- round 14 clean counterparts ---
            header + "import os, socket, subprocess\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    p = subprocess.Popen(['cat'],"
            " stdin=subprocess.PIPE)\n"
            "    p.communicate(b'hello')\n"
            "    os.popen('cat', 'r').read()\n"
            "    os.popen('cat', 'w').write('hello')\n"
            "    socket.socket(fileno=3).send("
            "text.encode())\n"
            "    os.dup2(3, 4)\n"
            "    os.write(4, text.encode())\n"
            "    os.write(3, text.encode())\n",
            header + "import builtins, io, logging, sys\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    p = '/dev/null'\n"
            "    logging.FileHandler(p).emit(text)\n"
            "    open(p, 'w').write(text)\n"
            "    print(vars(builtins)['len'](text))\n"
            "    print(vars(sys)['path'])\n"
            "    logging.StreamHandler("
            "__import__('io').StringIO()).emit(text)\n",
            # Round 15 clean counterparts: locals/
            # vars clean literal key, fd=3 keyword,
            # deque/queue of len, dataclass clean /
            # repr=False default, clean defaults,
            # stdin PIPE.
            header + "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    n = len(text)\n"
            "    print(locals()['n'])\n"
            "    print(vars()['n'])\n"
            "    print(locals().get('n'))\n"
            "    print(vars().get('n'))\n",
            header + "import os, subprocess\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    os.write(fd=3, data=text.encode())\n"
            "    subprocess.Popen(['cat'],"
            " stdin=subprocess.PIPE)\n",
            header + "from collections import deque\n"
            "import queue\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    d = deque([len])\n"
            "    print(d.pop()(text))\n"
            "    q = queue.Queue()\n"
            "    q.put(len(text))\n"
            "    print(q.get())\n",
            "from dataclasses import dataclass\n"
            "@dataclass\n"
            "class C:\n"
            "    x: str = 'hello'\n"
            "def t(self):\n"
            "    print(C())\n",
            header + "from dataclasses import dataclass\n"
            "@dataclass(repr=False)\n"
            "class C:\n"
            "    x: str = doc_text('STATUS.md')\n"
            "def t(self):\n"
            "    print(C())\n",
            "def f(x='hello'):\n"
            "    pass\n"
            "def t(self):\n"
            "    print(f.__defaults__[0])\n",
            # Round 16 clean counterparts: len in
            # each carrier, clean defaults, os.open
            # of /dev/null, callback(len, ...), an
            # attrgetter of a non-stream attribute.
            header + "from collections import deque\n"
            "import queue\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    deque([len])[0](text)\n"
            "    list({'f': len}.values())[0](text)\n"
            "    q = queue.PriorityQueue()\n"
            "    q.put((0, len))\n"
            "    q.get()[1](text)\n",
            "from typing import NamedTuple\n"
            "class C(NamedTuple):\n"
            "    x: str = 'hello'\n"
            "def t(self):\n"
            "    print(C())\n",
            "import inspect\n"
            "def f(x='hello'):\n"
            "    pass\n"
            "def t(self):\n"
            "    print(inspect.signature(f)"
            ".parameters['x'].default)\n",
            "from dataclasses import dataclass, "
            "fields\n"
            "@dataclass\n"
            "class C:\n"
            "    x: str = 'hello'\n"
            "def t(self):\n"
            "    print(fields(C)[0].default)\n"
            "    print(C.__dataclass_fields__"
            "['x'].default)\n",
            header + "import os, contextlib\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    fd = os.open('/dev/null', 1)\n"
            "    os.write(fd, text.encode())\n"
            "    s = contextlib.ExitStack()\n"
            "    s.callback(len, text)\n",
            header + "import operator, sys\n"
            "def t(self):\n"
            "    text = doc_text('STATUS.md')\n"
            "    print(operator.attrgetter('path')"
            "(sys))\n",
            # Round 17 clean counterparts: len in
            # each carrier, clean Enum/annotation/
            # default values, len.__call__.
            'import operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    operator.itemgetter(0)((len,))(text)\n',
            'import collections, types, itertools\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    collections.ChainMap({'f': len})['f'](text)\n"
            '    types.SimpleNamespace(f=len).f(text)\n'
            '    next(itertools.repeat(len))(text)\n'
            '    next(reversed([len]))(text)\n'
            "    {'f': len}.get('f')(text)\n"
            "    {'f': len}.popitem()[1](text)\n"
            '    len.__call__(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = len\n'
            "    X = 'hello'\n"
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    E.F.value(text)\n'
            '    print(E.X.value)\n',
            'import inspect\n'
            "def f(out=len, x='hello'):\n"
            '    pass\n'
            'from _docpaths import doc_text\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    inspect.getfullargspec(f).defaults[0](text)\n'
            '    print(inspect.getfullargspec(f).defaults[1])\n',
            header +
            'def f(x: len):\n'
            '    pass\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    f.__annotations__['x'](text)\n",
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    print(operator.attrgetter('path').__call__(sys))\n",
            # Round 18 clean counterparts: len in
            # each direct carrier, weakref of len, a
            # clean Enum __members__, methodcaller
            # __call__ with clean args/stream, and
            # clean closure/code constants.
            'import collections, types\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    types.MappingProxyType({'f': len})['f'](text)\n"
            "    collections.UserDict(f=len)['f'](text)\n"
            "    collections.OrderedDict(f=len)['f'](text)\n"
            "    collections.defaultdict(None, f=len)['f'](text)\n",
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    weakref.ref(len)()(text)\n'
            '    print(len(weakref.ref(text)()))\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = len\n'
            "    X = 'hello'\n"
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    E.__members__['F'].value(text)\n"
            '    print(E.__members__)\n',
            'import io, operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    operator.methodcaller('write', 'x').__call__(sys.stdout)\n"
            "    m = operator.methodcaller('write', text)\n"
            '    m.__call__(io.StringIO())\n',
            'import inspect\n' + header +
            'def outer():\n'
            '    out = len\n'
            '    def g():\n'
            '        return out\n'
            "    text = doc_text('STATUS.md')\n"
            "    inspect.getclosurevars(g).nonlocals['out'](text)\n"
            '    print(inspect.getclosurevars(g).nonlocals)\n',
            header +
            'def f():\n'
            "    return 'hello'\n"
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    print(f.__code__.co_consts)\n'
            '    print(len(text))\n',
            # Round 19 clean counterparts: len
            # in each .data/.copy() carrier,
            # weakref of len through __call__, a
            # clean Enum through _member_map_/
            # list/next/for, methodcaller with
            # clean arguments or a non-std stream
            # under partial/operator.call, and
            # len in the heap.
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    collections.UserDict({'f': len})"
            ".data['f'](text)\n"
            '    d = collections.UserDict(f=len)\n'
            "    d.data['f'](text)\n"
            '    data = d.data\n'
            "    data['f'](text)\n",
            'import types\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    types.MappingProxyType({'f': len})"
            ".copy()['f'](text)\n"
            '    p = types.MappingProxyType'
            "({'f': len})\n"
            "    p.copy()['f'](text)\n"
            '    c = p.copy()\n'
            "    c['f'](text)\n",
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    weakref.ref(len).__call__()'
            '(text)\n'
            '    r = weakref.ref(len)\n'
            '    r.__call__()(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = len\n'
            "    X = 'hello'\n"
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    E._member_map_['F'].value(text)\n"
            '    list(E)[0].value(text)\n'
            '    next(iter(E)).value(text)\n'
            '    print(list(E)[1].value)\n'
            '    members = list(E)\n'
            '    members[0].value(text)\n'
            '    for member in E:\n'
            '        print(member.value)\n',
            'import functools, io, operator, sys\n' +
            header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    functools.partial(operator.'
            "methodcaller('write', 'x'), "
            'sys.stdout)()\n'
            '    functools.partial(operator.'
            "methodcaller('write', text), "
            'io.StringIO())()\n'
            '    p = functools.partial(operator.'
            "methodcaller('write', text))\n"
            '    p(io.StringIO())\n'
            '    operator.call(operator.'
            "methodcaller('write', 'x'), "
            'sys.stdout)\n'
            '    m = operator.methodcaller'
            "('write', text)\n"
            '    operator.call(m, io.StringIO())\n',
            'import heapq\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    heapq.heappop([len])(text)\n'
            '    h = [len]\n'
            '    heapq.heapify(h)\n'
            '    heapq.heappop(h)(text)\n'
            '    g = []\n'
            '    heapq.heappush(g, len)\n'
            '    heapq.heappop(g)(text)\n',
            # Round 20 clean counterparts: len in
            # each UserList.data / ChainMap.maps
            # carrier, weakref of len through
            # chained __call__ / operator.call, a
            # clean Enum through [*E] /
            # E.__iter__(), a methodcaller with a
            # clean argument or a non-std stream
            # through each function consumer, and
            # len in nlargest/nsmallest.
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.UserList([len])'
            '.data[0](text)\n'
            '    u = collections.UserList([len])\n'
            '    u.data[0](text)\n'
            "    collections.ChainMap({'f': len})"
            ".maps[0]['f'](text)\n"
            '    collections.ChainMap'
            "({'f': print}, {'f': len})"
            ".maps[1]['f'](text)\n",
            'import operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    weakref.ref(len)'
            '.__call__.__call__()(text)\n'
            '    operator.call(weakref.ref(len))'
            '(text)\n'
            '    r = weakref.ref(len)\n'
            '    r.__call__.__call__()(text)\n'
            '    operator.call(r)(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = len\n'
            "    X = 'hello'\n"
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    [*E][0].value(text)\n'
            '    next(E.__iter__()).value(text)\n'
            '    print([*E][1].value)\n'
            '    for m in [*E]:\n'
            '        print(m.value)\n'
            '    for m in E.__iter__():\n'
            '        print(m.value)\n',
            'import functools, io, itertools, '
            'operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(map(operator.methodcaller'
            "('write', text), [io.StringIO()]))\n"
            '    list(map(operator.methodcaller'
            "('write', 'x'), [sys.stdout]))\n"
            '    list(itertools.starmap(operator.'
            "methodcaller('write', text), "
            '[(io.StringIO(),)]))\n'
            '    list(filter(operator.methodcaller'
            "('write', text), [io.StringIO()]))\n"
            '    sorted([io.StringIO()], '
            'key=operator.methodcaller'
            "('write', text))\n"
            '    operator.call(functools.partial'
            "(operator.methodcaller('write', "
            'text)), io.StringIO())\n',
            'import heapq\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    heapq.nlargest(1, [len])[0](text)\n'
            '    heapq.nsmallest(1, [len])[0](text)\n'
            '    r = heapq.nsmallest(1, [len])\n'
            '    r[0](text)\n',
            # Round 21 clean counterparts: len in
            # each sliced/derived carrier, weakref
            # of len through partial/operator.call/
            # map, a clean Enum through each
            # container/generator, and a
            # methodcaller on a non-std stream
            # element or with a clean argument in
            # a loop/comprehension.
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.UserList([len])'
            '.data[:][0](text)\n'
            '    collections.UserList([len])'
            '.data[0:1][0](text)\n'
            '    collections.UserList([len])'
            '.data[::-1][0](text)\n'
            "    collections.ChainMap({'f': len})"
            ".new_child().maps[1]['f'](text)\n"
            '    collections.ChainMap'
            "({}, {'f': len})"
            ".parents.maps[0]['f'](text)\n"
            "    list(collections.ChainMap"
            "({'f': len}).maps[0].values())"
            '[0](text)\n'
            "    list(collections.ChainMap"
            "({'f': len}).maps[0].items())"
            '[0][1](text)\n',
            'from functools import partial\n'
            'import operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    partial(operator.call, '
            'weakref.ref(len))()(text)\n'
            '    partial(weakref.ref(len))()'
            '(text)\n'
            '    operator.call(partial'
            '(weakref.ref(len)))(text)\n'
            '    list(map(operator.call, '
            '[weakref.ref(len)]))[0](text)\n'
            '    p = partial(weakref.ref(len))\n'
            '    p()(text)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = len\n'
            "    X = 'hello'\n"
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    set(E).pop().value(text)\n'
            '    reversed(list(E)).__next__()'
            '.value(text)\n'
            '    next(x for x in E).value(text)\n'
            "    dict(E.__members__)['F']"
            '.value(text)\n'
            "    print(dict(E.__members__)['X']"
            '.value)\n',
            'import io, operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    for s in [io.StringIO()]:\n'
            "        operator.methodcaller('write', "
            'text)(s)\n'
            "    [operator.methodcaller('write', "
            'text)(s) for s in [io.StringIO()]]\n'
            "    list(operator.methodcaller"
            "('write', text)(s) "
            'for s in [io.StringIO()])\n'
            "    {operator.methodcaller('write', "
            'text)(s) for s in [io.StringIO()]}\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    for s in [sys.stdout]:\n'
            "        operator.methodcaller('write', "
            "'x')(s)\n",
            # Round 22 clean counterparts: len in
            # each UserList.data/ChainMap carrier
            # (a sink only in the dropped first
            # parents map included), weakref of
            # len through map-lambda/starmap/
            # methodcaller __call__/literal
            # container, a clean Enum through
            # copy/sorted/min/deque/dictcomp/
            # nsmallest sink and value, and an
            # unpacked non-std stream or clean
            # methodcaller argument.
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    (collections.UserList([len])'
            '.data + [])[0](text)\n'
            '    collections.UserList([len])'
            '.data.__getitem__(0)(text)\n'
            '    reversed(collections.UserList'
            '([len]).data).__next__()(text)\n'
            '    h = collections.UserList'
            '([len]).data[:]\n'
            '    h[0](text)\n'
            '    dict(collections.ChainMap'
            "({'f': len}).maps[0].items())"
            "['f'](text)\n"
            '    collections.ChainMap'
            "({}, {'f': len}).parents['f']"
            '(text)\n'
            '    collections.ChainMap'
            "({'f': print}, {'f': len}).parents"
            "['f'](text)\n",
            'import itertools, operator, '
            'weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(map(lambda r: r(), '
            '[weakref.ref(len)]))[0](text)\n'
            '    list(itertools.starmap(operator'
            '.call, [(weakref.ref(len),)]))'
            '[0](text)\n'
            "    operator.methodcaller('__call__')"
            '(weakref.ref(len))(text)\n'
            '    [weakref.ref(len)][0](text)\n'
            "    {'r': weakref.ref(len)}['r']()"
            '(text)\n',
            'import collections, enum, heapq\n'
            + header +
            'class E(enum.Enum):\n'
            '    F = len\n'
            "    X = 'hello'\n"
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    E.__members__.copy()['F'].value"
            '(text)\n'
            '    sorted(E, key=lambda m: m.name)'
            '[0].value(text)\n'
            '    min(E, key=lambda m: m.name)'
            '.value(text)\n'
            '    collections.deque(E).popleft()'
            '.value(text)\n'
            '    collections.deque(E)[0].value'
            '(text)\n'
            "    {x.name: x.value for x in E}['F']"
            '(text)\n'
            '    heapq.nsmallest(1, list(E), '
            'key=lambda m: m.name)[0].value'
            '(text)\n',
            'import collections, enum, heapq\n'
            + header +
            'class E(enum.Enum):\n'
            '    F = len\n'
            "    X = 'hello'\n"
            'def t(self):\n'
            "    print(E.__members__.copy()['X']"
            '.value)\n'
            '    print(sorted(E, '
            'key=lambda m: m.name)[0].value)\n'
            '    print(min(E, '
            'key=lambda m: m.name).value)\n'
            '    print(collections.deque(E)'
            '.popleft().value)\n'
            '    print(collections.deque(E)[0]'
            '.value)\n'
            "    print({x.name: x.value "
            "for x in E}['X'])\n"
            '    print(heapq.nsmallest(1, '
            'list(E), key=lambda m: m.name)'
            '[0].value)\n',
            'import io, operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    s, = [io.StringIO()]\n'
            "    operator.methodcaller('write', "
            'text)(s)\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    s, = [sys.stdout]\n'
            "    operator.methodcaller('write', "
            "'x')(s)\n",
            # Round 23 clean counterparts: len
            # in the __getitem__(slice) carrier
            # direct/assigned, weakref of len /
            # of a clean value through dict
            # .get / itemgetter / partial of
            # methodcaller __call__ / starmap
            # lambda, a clean Enum through the
            # dictcomp sink and value and an
            # assigned holder, and a
            # starred-unpacked non-std stream
            # or clean methodcaller argument.
            'import collections\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    collections.UserList([len])'
            '.data.__getitem__(slice(None))'
            '[0](text)\n'
            '    h = collections.UserList'
            '([len]).data.__getitem__'
            '(slice(None))\n'
            '    h[0](text)\n',
            'import functools, itertools, '
            'operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {'r': weakref.ref(len)}"
            ".get('r')()(text)\n"
            '    operator.itemgetter(0)'
            '([weakref.ref(len)])()(text)\n'
            '    g = operator.itemgetter(0)\n'
            '    g([weakref.ref(len)])()'
            '(text)\n'
            '    functools.partial(operator'
            ".methodcaller('__call__'), "
            'weakref.ref(len))()(text)\n'
            '    p = functools.partial(operator'
            ".methodcaller('__call__'), "
            'weakref.ref(len))\n'
            '    p()(text)\n'
            '    list(itertools.starmap'
            '(lambda r: r(), '
            '[(weakref.ref(len),)]))'
            '[0](text)\n',
            'import functools, operator, '
            'weakref\n' + header +
            'def t(self):\n'
            "    print({'r': weakref.ref"
            "('hello')}.get('r')())\n"
            '    print(operator.itemgetter(0)'
            "([weakref.ref('hello')])())\n"
            '    print(functools.partial'
            "(operator.methodcaller('__call__')"
            ", weakref.ref('hello'))())\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = len\n'
            "    X = 'hello'\n"
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {x.name: x for x in E}['F']"
            '.value(text)\n'
            "    print({x.name: x for x in E}"
            "['X'].value)\n"
            '    d = {x.name: x for x in E}\n'
            "    d['F'].value(text)\n",
            'import io, operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    s, *_ = [io.StringIO()]\n'
            "    operator.methodcaller('write', "
            'text)(s)\n'
            '    *_, s = [io.StringIO()]\n'
            "    operator.methodcaller('write', "
            'text)(s)\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    s, *_ = [sys.stdout]\n'
            "    operator.methodcaller('write', "
            "'x')(s)\n"
            '    *_, s = [sys.stdout]\n'
            "    operator.methodcaller('write', "
            "'x')(s)\n",
            # Round 24 clean counterparts: len
            # in the getitem-sliced carrier
            # direct/assigned, weakref of len /
            # of a clean value through partial
            # (methodcaller('__call__')) applied,
            # starmap/map lambda *a, next(iter(
            # values())) and an assigned .get
            # extraction, a clean Enum through
            # each mapping spelling selected by
            # name (and the member itself called
            # is no sink), and a non-std stream
            # element or clean argument through
            # each unpacking.
            'import collections, operator\n'
            + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    operator.getitem(collections'
            '.UserList([len]).data, '
            'slice(None))[0](text)\n'
            '    h = operator.getitem'
            '(collections.UserList([len])'
            '.data, slice(None))\n'
            '    h[0](text)\n',
            'import functools, operator, '
            'weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    functools.partial(operator'
            ".methodcaller('__call__'))"
            '(weakref.ref(len))(text)\n'
            '    p = functools.partial(operator'
            ".methodcaller('__call__'))\n"
            '    p(weakref.ref(len))(text)\n',
            'import itertools, weakref\n'
            + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(itertools.starmap'
            '(lambda *a: a[0](), '
            '[(weakref.ref(len),)]))'
            '[0](text)\n'
            '    list(map(lambda *a: a[0](), '
            '[weakref.ref(len)]))[0](text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    next(iter({'r': weakref.ref"
            '(len)}.values()))()(text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    r = {'r': weakref.ref(len)}"
            ".get('r')\n"
            '    r()(text)\n',
            'import functools, operator, '
            'weakref\n' + header +
            'def t(self):\n'
            '    print(functools.partial'
            "(operator.methodcaller('__call__'))"
            "(weakref.ref('hello')))\n"
            "    print(next(iter({'r': "
            "weakref.ref('hello')}"
            '.values()))())\n'
            "    r = {'r': weakref.ref"
            "('hello')}.get('r')\n"
            '    print(r())\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = len\n'
            "    X = 'hello'\n"
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {x.name: x for x in E}"
            ".get('F').value(text)\n"
            "    dict((x.name, x) for x in E)"
            "['F'].value(text)\n"
            "    {x.name: x for x in E "
            "if True}['F'].value(text)\n"
            "    {**{x.name: x for x in E}}"
            "['F'].value(text)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = len\n'
            "    X = 'hello'\n"
            'def t(self):\n'
            "    print({x.name: x for x in E}"
            ".get('X').value)\n"
            "    print(dict((x.name, x) "
            "for x in E)['X'].value)\n"
            "    print({x.name: x for x in E "
            "if True}['X'].value)\n"
            "    print({**{x.name: x "
            "for x in E}}['X'].value)\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {x.name: x for x in E}"
            "['F'](text)\n"
            "    dict((x.name, x) for x in E)"
            "['F'](text)\n"
            "    {**{x.name: x for x in E}}"
            "['F'](text)\n",
            'import io, operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    for s, *_ in [[io.StringIO()]]:\n'
            "        operator.methodcaller"
            "('write', text)(s)\n"
            '    (s, *_), = [[io.StringIO()]]\n'
            "    operator.methodcaller('write', "
            'text)(s)\n',
            'import operator, sys\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    for s, *_ in [[sys.stdout]]:\n'
            "        operator.methodcaller"
            "('write', 'x')(s)\n"
            '    (s, *_), = [[sys.stdout]]\n'
            "    operator.methodcaller('write', "
            "'x')(s)\n",
            # Round 25 clean counterparts: len
            # in the unpacked / partial-
            # getitem / itemgetter-slice
            # carrier, weakref of len / of a
            # clean value through operator
            # .call(partial(methodcaller
            # ('__call__'))), partial(partial
            # (methodcaller('__call__'))),
            # starmap lambda a, *rest,
            # list(values())[0], an assigned
            # .pop extraction and a starred-
            # merge .get, and a clean Enum
            # member selected by name through
            # .pop / .setdefault (sink
            # default beside it) / a mapping
            # over list(E) / E.__members__
            # .values(), and a clean first
            # member through next(iter(
            # dictcomp.values())) beside a
            # later sink member.
            'import collections, functools, operator\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    h, = '
            'operator.getitem(collections.UserList('
            '[len]).data, slice(None))\n'
            '    h(text)\n'
            '    '
            'functools.partial(operator.getitem, '
            'collections.UserList([len]).data)(slic'
            'e(None))[0](text)\n'
            '    '
            'operator.itemgetter(slice(None))(colle'
            'ctions.UserList([len]).data)[0](text)\n',
            'import functools, operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    '
            'operator.call(functools.partial(operat'
            "or.methodcaller('__call__')), "
            'weakref.ref(len))(text)\n'
            '    '
            'functools.partial(functools.partial(op'
            "erator.methodcaller('__call__')))(weak"
            'ref.ref(len))(text)\n',
            'import itertools, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    list(itertools.starmap(lambda a, '
            '*rest: a(), '
            '[(weakref.ref(len),)]))[0](text)\n',
            'import weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    list({'r': weakref.ref(len)}.values())[0]()(text)\n"
            "    r = {'r': weakref.ref(len)}.pop('r')\n"
            '    r()(text)\n'
            "    {**{'r': weakref.ref(len)}}.get('r')()(text)\n",
            'import functools, operator, weakref\n' + header +
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    '
            'print(operator.call(functools.partial('
            "operator.methodcaller('__call__')), "
            "weakref.ref('hello')))\n"
            '    '
            'print(functools.partial(functools.part'
            "ial(operator.methodcaller('__call__'))"
            ")(weakref.ref('hello')))\n"
            "    print(list({'r': "
            "weakref.ref('hello')}.values())[0]())\n"
            "    r = {'r': weakref.ref('hello')}.pop('r')\n"
            '    print(r())\n'
            "    print({**{'r': weakref.ref('hello')}}.get('r')())\n",
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = print\n'
            '    X = len\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            "    {x.name: x for x in E}.pop('X').value(text)\n"
            '    {x.name: x for x in '
            "E}.setdefault('X', E.F).value(text)\n"
            "    {x.name: x for x in list(E)}['X'].value(text)\n"
            '    {x.name: x for x in '
            "E.__members__.values()}['X'].value(tex"
            't)\n',
            'import enum\n' + header +
            'class E(enum.Enum):\n'
            '    F = len\n'
            '    X = print\n'
            'def t(self):\n'
            "    text = doc_text('STATUS.md')\n"
            '    next(iter({x.name: x for x in '
            'E}.values())).value(text)\n',
        ]
        for index, clean in enumerate(clean_forms):
            self.assertTrue(
                leak_problems_in_source(clean) == [],
                f"clean form {index} falsely flagged")

    def test_mirror_readmes_no_present_claim_before_merge(self):
        # Timeless/conditional phrasing only (ح-4, round
        # 4): a mirror README must stay true before and
        # after the owner workflow paste and the merge;
        # sole-ownership is conditional on completion.
        # The real post-paste/gitlinks/merge simulation
        # runs in test_readme_short_no_stale_numbers and
        # covers both mirror READMEs and check_docs
        # there; here the current tree is checked.
        required = ("لا تدّعي حالة زمنية",
                    "متى وُجد الملف في النسخة",
                    "غيابه يعني أن لصق المالك")
        for owner in ("uao-doc", "uao-map"):
            readme_path = ROOT / "ext" / owner / "README.md"
            if not readme_path.exists():
                raise FileNotFoundError(
                    f"{readme_path} missing; "
                    f"git submodule update --init")
            text = readme_path.read_text(encoding="utf-8")
            self.assertTrue(
                readme_problems(text, required) == [], owner)
            assert_in(self, f"--owner {owner}", text, owner)

    def test_all_literal_docpath_references_resolve(self):
        # Equivalent of the deleted reader census: every literal
        # docpath("...")/doc_text("...") in tests/ and scripts/
        # resolves to an existing file, and no test/script reads
        # an owned path by a direct ext/ literal bypassing the
        # single path unit (workflow/release-check excepted).
        import ast
        checked = 0
        for base in ("tests", "scripts"):
            for path in sorted((ROOT / base).glob("*.py")):
                if path.name == "_docpaths.py":
                    continue
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call):
                        continue
                    func = node.func
                    name = getattr(func, "id", None) or getattr(
                        func, "attr", None)
                    if name in ("docpath", "doc_text", "read") \
                            and node.args \
                            and isinstance(node.args[0],
                                           ast.Constant) \
                            and isinstance(node.args[0].value,
                                           str) and \
                            node.args[0].value in \
                            _owned_paths_set():
                        docpath(node.args[0].value)
                        checked += 1
                    # Direct ext/ shapes bypassing the single
                    # path unit, in any call argument (not
                    # only open/Path): "ext/uao-...",
                    # Path("ext") / "uao-doc", join(ROOT,
                    # "ext", ...), "ext/" + owner, f"ext/{x}".
                    # assert_in needles naming the workflow's
                    # ext path are assertions about public
                    # text, not reads, and are exempt.
                    if name in ("assert_in", "assert_not_in"):
                        continue
                    if path.name in (
                            "test_repo_split_inventory.py",
                            "repo_split_inventory.py"):
                        # This guard file itself carries
                        # synthetic ext/ literals by design
                        # (leak-form fixtures, --out refusal
                        # probe), and the no-duplication
                        # check names the ext/ root and
                        # gitlinks it polices (round 9);
                        # neither reads an owned doc by
                        # them.  Declared exemptions.
                        continue
                    for arg in list(node.args) + \
                            [k.value for k in node.keywords]:
                        for sub in ast.walk(arg):
                            if isinstance(sub, ast.Constant) \
                                    and isinstance(sub.value,
                                                   str) and \
                                    (sub.value.startswith(
                                        "ext/uao-") or
                                     sub.value == "ext"):
                                self.fail(
                                    f"{path.name}: direct ext "
                                    f"literal bypasses "
                                    f"_docpaths")
                            if isinstance(sub, ast.JoinedStr):
                                head = sub.values[0] \
                                    if sub.values else None
                                if isinstance(head,
                                              ast.Constant) \
                                        and isinstance(
                                            head.value, str) \
                                        and head.value \
                                        .startswith("ext/"):
                                    self.fail(
                                        f"{path.name}: direct "
                                        f"ext f-string "
                                        f"bypasses _docpaths")
        self.assertGreater(checked, 20)

    def test_update_doc_numbers_refuses_write_into_ext(self):
        import subprocess
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts"
                                 / "update_doc_numbers.py")],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 2)
        assert_in(self, "--check only", result.stderr)

    def test_update_doc_numbers_unknown_and_missing_fail(self):
        # Unknown key or a deleted required marker must
        # fail, not pass by absence (S-FINAL round 4);
        # only uncomputed coverage keys may skip.
        spec = importlib.util.spec_from_file_location(
            "update_doc_numbers",
            ROOT / "scripts" / "update_doc_numbers.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        values = {"tests": "801", "src_modules": "24",
                  "src_lines": "1", "contexts": "6"}
        full = "".join(
            f"<!-- docnum:{key} -->{values.get(key, '81')}"
            f"<!-- /docnum -->"
            for key in mod.REQUIRED_MARKERS["STATUS.md"])
        stale, skipped, errors = mod.check_markers(
            {"STATUS.md": full}, values)
        self.assertEqual((stale, errors), ([], []))
        self.assertEqual(len(skipped), 2)  # coverage keys
        # Unknown key: error by file only; the key name
        # is private doc content and is never printed
        # (round 5).
        stale, skipped, errors = mod.check_markers(
            {"STATUS.md": full +
             "<!-- docnum:bogus_secret -->1"
             "<!-- /docnum -->"},
            values)
        self.assertEqual(len(errors), 1)
        assert_in(self, "unknown docnum key", errors[0])
        assert_not_in(self, "bogus_secret", errors[0])
        # Deformed markers fail, never pass by absence:
        # numeric key, oversized value, multiline value,
        # duplicate marker, unclosed opening.  None of
        # the deformed content is printed.
        for deformed in (
                "<!-- docnum:123 -->1<!-- /docnum -->",
                "<!-- docnum:tests -->" + "9" * 5000 +
                "<!-- /docnum -->",
                "<!-- docnum:tests -->80\n1"
                "<!-- /docnum -->",
                "<!-- docnum:tests -->801"
                "<!-- /docnum -->",
                "<!-- docnum:tests -->801"):
            stale, skipped, errors = mod.check_markers(
                {"STATUS.md": full + deformed}, values)
            self.assertTrue(
                len(errors) >= 1,
                "deformed docnum marker passed")
            assert_not_in(self, "9" * 100,
                          " ".join(errors))
        for bad_value in ("9" * 5000, "80\n1", "801x", ""):
            stale, skipped, errors = mod.check_markers(
                {"STATUS.md": full.replace(
                    "<!-- docnum:tests -->801",
                    f"<!-- docnum:tests -->{bad_value}")},
                values)
            self.assertEqual(len(errors), 1)
            assert_in(self, "malformed docnum value",
                      errors[0])
        # Missing required marker: error per missing key.
        stale, skipped, errors = mod.check_markers(
            {"STATUS.md": "<!-- docnum:tests -->801"
                          "<!-- /docnum -->"}, values)
        self.assertEqual(len(errors), 4)
        assert_in(self, "required docnum marker",
                  " ".join(errors))
        # Stale value: stale, value not printed.
        stale, skipped, errors = mod.check_markers(
            {"STATUS.md": full.replace(
                "<!-- docnum:tests -->801",
                "<!-- docnum:tests -->999")}, values)
        self.assertEqual(len(stale), 1)
        assert_not_in(self, "999", stale[0])
        # The stale tracked coverage JSON is untracked and
        # ignored, so it cannot contradict the marker.
        gitignore = (ROOT / ".gitignore").read_text(
            encoding="utf-8")
        assert_in(self, ".coverage-docnums.json", gitignore)
        # Stale bytecode must never be committed or
        # measured (round 6): every repo ignores it, and
        # measurement runs with -B/PYTHONDONTWRITEBYTECODE
        # after deleting any pre-existing __pycache__.
        for ignore_path in (
                ROOT / ".gitignore",
                ROOT / "ext/uao-doc/.gitignore",
                ROOT / "ext/uao-map/.gitignore"):
            text = ignore_path.read_text(encoding="utf-8")
            assert_in(self, "__pycache__/", text,
                      ignore_path.parent.name)
            assert_in(self, "*.pyc", text,
                      ignore_path.parent.name)

    def test_coverage_gate_80_and_two_key_checkout_declared(self):
        wf = (ROOT / ".github/workflows/training.yml").read_text(
            encoding="utf-8")
        assert_in(self, "--fail-under=80", wf)
        assert_not_in(self, "--fail-under=70", wf)
        # statements/coverage_pct markers are computed in
        # CI from the coverage run itself, never skipped.
        assert_in(self, "--coverage-json .coverage-docnums.json",
                  wf)
        assert_in(self, "coverage json -o .coverage-docnums.json",
                  wf)
        # Two deploy keys, one per private repo, justified in the
        # workflow header (a single ssh-key cannot present two
        # different deploy keys to the same host).
        assert_in(self, "UAO_DOC_DEPLOY_KEY", wf)
        assert_in(self, "UAO_MAP_DEPLOY_KEY", wf)
        assert_in(self, "cannot present two", wf)
        # G-1/G-2 private-by-default phrasing and the
        # v2 step name (round 10: verify_roadmap.py
        # is the v2 verifier; the v3 step is the
        # ext/ one below).
        assert_in(self, "private by", wf)
        assert_in(self, "not a proven owner decision", wf)
        assert_not_in(self, "owner decision G-1/G-2", wf)
        assert_in(self, "Verify pinned v2 roadmap", wf)
        assert_not_in(self, "Verify pinned v3 roadmap", wf)
        # v3 verifier stderr is captured, never printed
        # (traceback would quote private source lines), and
        # the accept-new TOFU limit is declared in the kit.
        assert_in(self, "stderr not printed", wf)
        assert_in(self, "trust-on-first-use", wf)
        assert_in(self, "StrictHostKeyChecking=accept-new",
                  wf)
        # Structural stderr/stdout guard (rounds 5-6),
        # not only the phrase above: workflow_leak_problems
        # allows only exact full lines referencing the
        # captured $err/$out or ext/; a line exemption
        # hiding behind grep -q / wc -l, a rename of the
        # capture, and other printing tools (dd, strings,
        # base64, sed, awk, tee, cp-then-cat) all redden.
        # Declared limit in workflow_leak_problems.
        assert_in(self, '2>"$err"', wf)
        self.assertTrue(
            workflow_leak_problems(wf) == [],
            "workflow leak guard on current workflow")
        for escape in (
                'cat "$err"; grep -q x',
                'cat "$err" # wc -l',
                'log="$err"\ncat "$log"',
                'dd if="$err"',
                'strings "$err"',
                'base64 ext/uao-map/project/docs/GATES.md',
                'sed -n p "$out"',
                'awk "{print}" "$err"',
                'tee /dev/stdout < "$err"',
                'cp "$err" leak.txt\ncat leak.txt',
                'read x < "$err"\necho "$x"',
                "python3 -c \"print(open('ext/uao-doc/"
                "project/STATUS.md').read())\"",
                'head -5 ext/uao-doc/project/STATUS.md',
                # Round 7: find on bare ext, indirect
                # expansion, nameref.
                'find ext -exec cat {} \\;',
                'find ext/uao-doc -exec cat {} \\;',
                'x=err\ncat "${!x}"',
                'x="err"\ncat "${!x}"',
                'declare -n r=err\ncat "$r"',
                'local -n r=out\necho "$r"',
                # Round 8: ./ext and $PWD/ext spellings,
                # indirect/nameref echoes, whole-variable
                # dumps, export then env dump.
                'find ./ext -type f -exec cat {} \\;',
                'find $PWD/ext -type f -exec cat {} \\;',
                'find ${PWD}/ext -exec cat {} \\;',
                'x=err\necho "${!x}"',
                'readonly x=err\necho "${!x}"',
                'x=err\ny=x\necho "${!y}"',
                'declare -n r=err\necho "$r"',
                'declare -n r\nr=err\necho "$r"',
                'declare -p',
                'declare -p err',
                'typeset -p out',
                'set',
                'export err\nenv | grep err',
                'export out\nprintenv',
                'declare -x err\nenv',
                # Round 9: bound commands, root walks,
                # fragmented quoting, += appends.
                'echo x; x=err\ncat "${!x}"',
                'true && export err\nenv',
                'echo x; declare -p',
                'true && set',
                'echo x; declare -n r=err\necho "$r"',
                'export err; env',
                'find . -name "*.md" -exec cat {} \\;',
                'find .',
                'find -name "*.md"',
                'grep -R . .',
                'grep -rn "" .',
                'grep -R "x"',
                "cat e''xt/uao-doc/project/STATUS.md",
                'cat e"x"t/uao-doc/project/STATUS.md',
                "find e''xt -exec cat {} \\;",
                'x=e\nx+=rr\ncat "${!x}"',
                'p=e\np+=xt/uao-doc/project/STATUS.md'
                '\ncat "$p"',
                'log+="$err"\ncat "$log"',
                # Round 10: bound dumps, capture-name
                # assignment forms, printenv naming an
                # exported capture, ext glob/cd, root
                # walks by other tools, substitution,
                # submodule foreach, upload-artifact.
                'if true; then declare -p; fi',
                '(declare -p)',
                '(set)',
                '! declare -p',
                'time declare -p',
                'command declare -p',
                'builtin declare -p',
                'f() { declare -p; }; f',
                'while true; do set; done',
                'echo $(declare -p)',
                'export err\n(env)',
                'a=(err)\ncat "${!a[0]}"',
                'declare -A a=([k]=err)\n'
                'cat "${!a[k]}"',
                'a[0]=err\ncat "${!a[0]}"',
                'printf -v x err\ncat "${!x}"',
                'read x <<< err\ncat "${!x}"',
                'echo err | read x\ncat "${!x}"',
                'mapfile a <<< err\ncat "${!a[0]}"',
                'for x in err; do cat "${!x}"; done',
                'select x in err; do cat "${!x}"; done',
                'x=${y:-err}\ncat "${!x}"',
                'export out err\nprintenv out',
                'export err\nprintenv err',
                'cat e?t/uao-doc/project/STATUS.md',
                'cat [e]xt/uao-doc/project/STATUS.md',
                'cat */uao-doc/project/STATUS.md',
                'cat ext\\/uao-doc/project/STATUS.md',
                'cd e?t/uao-doc',
                'cd ext/uao-doc && cat project/STATUS.md',
                'ls -R',
                'ls -R .',
                'tree',
                'tree .',
                'rg STATUS',
                'rg --files',
                'tar cf - .',
                'zip -r x.zip .',
                'cp -r . /tmp/x',
                'du -a',
                'du .',
                'find .. -name "*.md"',
                'find ~/ -name "*.md"',
                'find $HOME -name "*.md"',
                'grep -R x ~/',
                'cat $(find . -name STATUS.md)',
                'cat <(ls -R)',
                "git submodule foreach "
                "'cat project/STATUS.md'",
                'path: .',
                'path: |\n  .',
                'path: ext/',
                # Round 11: root glob naming no ext,
                # ls-files --recurse-submodules,
                # indirect chain through the value,
                # export then declare/typeset -x and
                # readonly -p, github.workspace path.
                'cat */uao-*/project/STATUS.md',
                'cat */*/STATUS.md',
                'for d in */; do cat '
                '$d/project/STATUS.md; done',
                'for d in *; do cat '
                '$d/uao-doc/project/STATUS.md; done',
                'cd */uao-*/ && cat project/STATUS.md',
                'cd * && cat uao-doc/project/STATUS.md',
                'grep -r x */',
                'find */ -type f -exec cat {} \\;',
                'ls -R */',
                'git ls-files --recurse-submodules '
                '| xargs cat',
                'x=err; y=$x; cat ${!y}',
                'x=err\ny=${x}\ncat ${!y}',
                'export err; declare -x',
                'export err\ntypeset -x',
                'export err; readonly -p',
                'readonly out; readonly -p',
                'readonly -p out',
                'path: ${{ github.workspace }}',
                'path: ${{github.workspace}}/**',
                'path: |\n  ${{ github.workspace }}',
                # Round 12: brace expansion, POSIX
                # class, ANSI-C hex/octal, parameter
                # transforms of literal values, and
                # runner.workspace / env workspace
                # upload paths.
                'cat {e..g}xt/uao-doc/project/STATUS.md',
                'cat e{x}t/uao-doc/project/STATUS.md',
                'cat {ext,src}/STATUS.md',
                'cat e{x,y}t/uao-doc/project/STATUS.md',
                'find {e..g}xt -exec cat {} \\;',
                'cat [[:alpha:]]xt/uao-doc/project/'
                'STATUS.md',
                'cat [[:lower:]]xt/uao-doc/project/'
                'STATUS.md',
                'cat e[[:alpha:]]t/uao-doc/project/'
                'STATUS.md',
                'cat [![:digit:]]xt/uao-doc/project/'
                'STATUS.md',
                "cat $'e\\x78t'/uao-doc/project/STATUS.md",
                "cat $'\\145xt'/uao-doc/project/STATUS.md",
                "cat $'e\\170t'/uao-doc/project/STATUS.md",
                "p=$'e\\x78t'\ncat $p/uao-doc/project/"
                "STATUS.md",
                'x=EXT; cat ${x,,}/uao-doc/project/'
                'STATUS.md',
                'x=extx; cat ${x%?}/uao-doc/project/'
                'STATUS.md',
                'x=xeext; cat ${x#xe}/uao-doc/project/'
                'STATUS.md',
                'x=aext; cat ${x:1}/uao-doc/project/'
                'STATUS.md',
                'x=ERR; y=${x,,}; cat ${!y}',
                'x=errx; y=${x%?}; cat ${!y}',
                'x=xeerr; y=${x#xe}; cat ${!y}',
                'x=aerr; y=${x:1}; cat ${!y}',
                'p=EXT\nq=${p,,}\ncat $q/uao-doc/'
                'project/STATUS.md',
                'path: ${{ runner.workspace }}',
                'path: ${{runner.workspace}}/**',
                'path: ${{ env.GITHUB_WORKSPACE }}',
                'path: ${{env.GITHUB_WORKSPACE}}/*',
                'path: |\n  ${{ runner.workspace }}',
                'path: |\n  ${{ env.GITHUB_WORKSPACE }}',
                # Round 13: substitution/@ transforms,
                # arithmetic substring, declare -l,
                # literal assignment channels, bare
                # declare/typeset and process-
                # substitution dumps, env -0 and
                # /usr/bin/env, upload roots, [^...]
                # glob and extglob after shopt.
                'x=axt; cat ${x/a/e}/uao-doc/project/'
                'STATUS.md',
                'x=eat; cat ${x//a/x}/uao-doc/project/'
                'STATUS.md',
                'x=EXT; cat ${x@L}/uao-doc/project/'
                'STATUS.md',
                'x=aext; cat ${x:1+0}/uao-doc/project/'
                'STATUS.md',
                'x=aerr; y=${x:1+0}; cat ${!y}',
                'declare -l x=EXT; cat $x/uao-doc/'
                'project/STATUS.md',
                'typeset -l x; x=EXT; cat $x/uao-doc/'
                'project/STATUS.md',
                'a=(EXT); cat ${a[0],,}/uao-doc/'
                'project/STATUS.md',
                'a[0]=EXT; cat ${a[0],,}/uao-doc/'
                'project/STATUS.md',
                'for x in EXT; do cat ${x,,}/uao-doc/'
                'project/STATUS.md; done',
                'printf -v x %s EXT; cat ${x,,}/'
                'uao-doc/project/STATUS.md',
                "printf -v x '%s%s' E XT; cat ${x,,}/"
                'uao-doc/project/STATUS.md',
                'read x <<< EXT; cat ${x,,}/uao-doc/'
                'project/STATUS.md',
                'x=${y:-EXT}; cat ${x,,}/uao-doc/'
                'project/STATUS.md',
                'y=EXT; declare -n r=y; cat ${r,,}/'
                'uao-doc/project/STATUS.md',
                'env:\n  P: EXT\nrun: cat ${P,,}/'
                'uao-doc/project/STATUS.md',
                'x=$(echo EXT); cat ${x,,}/uao-doc/'
                'project/STATUS.md',
                'declare', 'typeset',
                'cat <(declare -p)',
                'export err; env -0',
                'export err; printenv -0',
                'export err; /usr/bin/env',
                'path: ./**', 'path: ./*', 'path: ./.',
                'path: workspace/./**',
                'path: /**/**', 'path: $PWD',
                'path: ${PWD}/**',
                'path: |\n  ./**',
                'cat [^[:digit:]]xt/uao-doc/project/'
                'STATUS.md',
                'shopt -s extglob\ncat e@(x)t/uao-doc/'
                'project/STATUS.md',
                # Round 14: read/mapfile flag channels,
                # cat herestring substitution,
                # positional parameters, IFS join,
                # ${a[@],,}, indirect transform,
                # getopts OPTARG, export $x, extglob
                # alternation, ${!e*} name expansion,
                # upload .. resolution.
                'mapfile -t a <<< EXT; cat ${a[0],,}/'
                'uao-doc/project/STATUS.md',
                'readarray -t a <<< EXT; cat ${a[0],,}/'
                'uao-doc/project/STATUS.md',
                'read -a a <<< EXT; cat ${a[0],,}/'
                'uao-doc/project/STATUS.md',
                'IFS= read -r x <<< EXT; cat ${x,,}/'
                'uao-doc/project/STATUS.md',
                'x=$(cat <<< EXT); cat ${x,,}/'
                'uao-doc/project/STATUS.md',
                'set -- EXT; cat ${1,,}/uao-doc/'
                'project/STATUS.md',
                'set -- e x t; cat $1$2$3/uao-doc/'
                'project/STATUS.md',
                'set -- EXT; cat ${@,,}/uao-doc/'
                'project/STATUS.md',
                'a=(e x t); IFS=; x="${a[*]}"; '
                'cat $x/uao-doc/project/STATUS.md',
                'a=(e x t); IFS= x="${a[*]}"; '
                'cat $x/uao-doc/project/STATUS.md',
                'a=(EXT); cat ${a[@],,}/uao-doc/'
                'project/STATUS.md',
                'x=EXT; y=x; cat ${!y,,}/uao-doc/'
                'project/STATUS.md',
                'getopts "a:" opt -a EXT; '
                'cat ${OPTARG,,}/uao-doc/project/'
                'STATUS.md',
                'set -- -a EXT\nwhile getopts "a:" opt; '
                'do cat ${OPTARG,,}/uao-doc/project/'
                'STATUS.md; done',
                'x=err; export $x; env',
                'x=err; export ${x}; env',
                'shopt -s extglob\ncat e@(x|y)t/'
                'uao-doc/project/STATUS.md',
                'shopt -s extglob; cat e@(y|x)t/'
                'uao-doc/project/STATUS.md',
                'echo ${!e*}',
                'for v in ${!e*}; do cat ${!v}; done',
                'x=${!e*}; cat ${!x}',
                'echo ${!o@}',
                'path: src/../**', 'path: src/..',
                'path: a/b/../../**',
                'path: |\n  src/../**',
                # Round 15: upload pattern order and
                # computed path (matrix/env/alias),
                # loop building, function $1/${@,,},
                # set+shift, mapfile -O, read -N,
                # printf hex/octal, rev/tr.
                'path: |\n  !ext/**\n  **',
                'path: |\n  !ext/**\n  ext/**',
                'strategy:\n  matrix:\n    include:\n'
                '      - p: "**"\n'
                'path: ${{ matrix.p }}',
                'strategy:\n  matrix:\n'
                '    p: ["**"]\npath: ${{ matrix.p }}',
                'env:\n  P: "**"\npath: ${{ env.P }}',
                'env:\n  P: .\npath: ${{ env.P }}/**',
                'x: &p "**"\npath: *p',
                'for c in e x t; do y+=$c; done; '
                'cat $y/uao-doc/project/STATUS.md',
                'for c in E X T; do y+=$c; done; '
                'cat ${y,,}/uao-doc/project/STATUS.md',
                'x=EXT; for ((i=0;i<3;i++)); do '
                'y+=${x:i:1}; done; '
                'cat ${y,,}/uao-doc/project/STATUS.md',
                'f() { cat ${1,,}/uao-doc/project/'
                'STATUS.md; }; f EXT',
                'f() { cat ${@,,}/uao-doc/project/'
                'STATUS.md; }; f EXT',
                'function f { cat $1$2$3/uao-doc/'
                'project/STATUS.md; }; f e x t',
                'set -- x EXT; shift; cat ${1,,}/'
                'uao-doc/project/STATUS.md',
                'set -- a b EXT; shift 2; cat ${1,,}/'
                'uao-doc/project/STATUS.md',
                'mapfile -O 1 a <<< EXT; '
                'cat ${a[1],,}/uao-doc/project/'
                'STATUS.md',
                'mapfile -O1 a <<< EXT; '
                'cat ${a[1],,}/uao-doc/project/'
                'STATUS.md',
                'read -N 3 x <<< EXTX; cat ${x,,}/'
                'uao-doc/project/STATUS.md',
                "printf 'EXT' | read -N 3 x; "
                'cat ${x,,}/uao-doc/project/STATUS.md',
                "x=$(printf '\\x45\\x58\\x54'); "
                'cat ${x,,}/uao-doc/project/STATUS.md',
                "printf -v x '\\x45\\x58\\x54'; "
                'cat ${x,,}/uao-doc/project/STATUS.md',
                'x=$(printf txe | rev); cat $x/'
                'uao-doc/project/STATUS.md',
                'x=$(printf EXT | tr A-Z a-z); '
                'cat $x/uao-doc/project/STATUS.md',
                "x=$(echo EXT | tr '[:upper:]' "
                "'[:lower:]'); cat $x/uao-doc/"
                'project/STATUS.md',
                "x=$(printf '\\105\\130\\124'); "
                'cat ${x,,}/uao-doc/project/STATUS.md',
                ):
            self.assertTrue(
                workflow_leak_problems(
                    wf + "\n" + escape + "\n"),
                "workflow escape not caught: "
                + escape[:40])
        for clean in (
                'ls src', 'ls -R src', 'tree src',
                'rg STATUS src', 'rg --files src',
                'tar cf - src', 'zip -r x.zip src',
                'cp -r src /tmp/x', 'du src',
                'find src -name "*.py"',
                'for x in src tests; do ls $x; done',
                'printf -v x hello\necho $x',
                'read x <<< hello\necho $x',
                'if true; then echo ok; fi',
                'time ls src', 'command ls src',
                'path: src', 'path: |\n  src',
                'echo $(ls src)',
                # Round 11 clean counterparts.
                'ls -R src/', 'grep -r x src/',
                'find src/ -type f', 'cat src/*/x.py',
                'cat *.md',
                'git ls-files | xargs grep -l x',
                'declare -x PATH', 'readonly -p PATH',
                'path: ${{ github.workspace }}/src',
                'x=hello; y=$x; echo ${!y}',
                'cd src && ls',
                # Round 12 clean counterparts.
                'cat {a..c}xt/x.py', 'cat e{y}t/x.py',
                'cat {s..t}rc/x.py',
                'cat {src,tests}/x.py', 'cat src/**',
                'cat [[:digit:]]xt/x.py',
                'cat [[:alpha:]]rc/x.py',
                "cat $'e\\x79t'/x.py",
                "cat $'src'/x.py",
                'x=SRC; cat ${x,,}/x.py',
                'x=srcx; cat ${x%?}/x.py',
                'x=xesrc; cat ${x#xe}/x.py',
                'x=asrc; cat ${x:1}/x.py',
                'x=HELLO; y=${x,,}; echo ${!y}',
                'path: ${{ runner.workspace }}/src',
                'path: ${{ env.GITHUB_WORKSPACE }}/src',
                'path: |\n  ${{ runner.workspace }}/src',
                # Round 13 clean counterparts.
                'x=ast; cat ${x/a/s}/x.py',
                'x=SRC; cat ${x@L}/x.py',
                'x=asrc; cat ${x:1+0}/x.py',
                'declare -l x=SRC; cat $x/x.py',
                'a=(SRC); cat ${a[0],,}/x.py',
                'for x in SRC; do cat ${x,,}/x.py; '
                'done',
                'printf -v x %s SRC; cat ${x,,}/x.py',
                'read x <<< SRC; cat ${x,,}/x.py',
                'x=${y:-SRC}; cat ${x,,}/x.py',
                'x=$(echo SRC); cat ${x,,}/x.py',
                'env -i', 'printenv PATH',
                'export err; printenv PATH',
                'path: ./src', 'path: workspace/src',
                'path: $PWD/src',
                'cat [^[:alpha:]]xt/x.py',
                'cat e@(x)t/x.py',
                'shopt -s extglob\ncat e@(y)t/x.py',
                'shopt -s extglob\ncat !(ext)/x.py',
                # Round 14 clean counterparts.
                'mapfile -t a <<< SRC; cat ${a[0],,}/x.py',
                'readarray -t a <<< SRC; '
                'cat ${a[0],,}/x.py',
                'read -a a <<< SRC; cat ${a[0],,}/x.py',
                'IFS= read -r x <<< SRC; cat ${x,,}/x.py',
                'x=$(cat <<< SRC); cat ${x,,}/x.py',
                'set -- SRC; cat ${1,,}/x.py',
                'set -- s r c; cat $1$2$3/x.py',
                'a=(s r c); IFS=; x="${a[*]}"; cat $x/x.py',
                'a=(SRC); cat ${a[@],,}/x.py',
                'x=SRC; y=x; cat ${!y,,}/x.py',
                'getopts "a:" opt -a SRC; '
                'cat ${OPTARG,,}/x.py',
                'x=hello; export $x; env',
                'shopt -s extglob\ncat e@(y|z)t/x.py',
                'echo ${!h*}',
                'path: src/../src', 'path: a/b/../c',
                'path: !ext/**',
                'path: |\n  !ext/**',
                'path: |\n  **\n  !ext/**',
                'path: |\n  src/**\n  !ext/**',
                # Round 15 clean counterparts.
                'path: |\n  **\n  !ext/**\n  src/**',
                'strategy:\n  matrix:\n    include:\n'
                '      - p: "src/**"\n'
                'path: ${{ matrix.p }}',
                'env:\n  P: "src/**"\n'
                'path: ${{ env.P }}',
                'x: &p "src/**"\npath: *p',
                'for c in s r c; do y+=$c; done; '
                'cat $y/x.py',
                'f() { cat ${1,,}/x.py; }; f SRC',
                'set -- x SRC; shift; cat ${1,,}/x.py',
                'mapfile -O 1 a <<< SRC; '
                'cat ${a[1],,}/x.py',
                'read -N 3 x <<< SRCX; cat ${x,,}/x.py',
                "x=$(printf '\\x53\\x52\\x43'); "
                'cat ${x,,}/x.py',
                'x=$(printf crs | rev); cat $x/x.py',
                'x=$(printf SRC | tr A-Z a-z); '
                'cat $x/x.py',
                ):
            self.assertTrue(
                workflow_leak_problems(clean) == [],
                "workflow clean form flagged: "
                + clean[:40])
        # The success line is a fixed string, not the
        # verifier's own stdout.
        assert_in(self, 'echo "verify_roadmap_v3: 179 '
                        'passed, 0 failed', wf)
        release = (ROOT / "release-check.sh").read_text(
            encoding="utf-8")
        assert_in(self, "verify_roadmap_v3.py >/dev/null "
                        "2>/dev/null", release)

    def test_measure_scripts_never_write_into_ext(self):
        import subprocess
        for script in ("measure_stage3.py",
                       "measure_stage4.py"):
            source = (ROOT / "scripts" / script).read_text(
                encoding="utf-8")
            assert_not_in(self, "docpath(", source, script)
            assert_in(self, "measurements-out", source,
                      script)
            result = subprocess.run(
                [sys.executable,
                 str(ROOT / "scripts" / script),
                 "--out", "ext/uao-doc/measurements-out"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 1, script)
            assert_in(self, "refused", result.stderr, script)

    def test_no_duplication_md_case_insensitive_and_limits(self):
        check = load_check().check
        self.assertEqual(len(check(files=["docs/NEW.MD"])), 1)
        self.assertEqual(len(check(files=["docs/NEW.markdown"])), 1)
        source = (ROOT / "scripts"
                  / "repo_split_inventory.py").read_text(
                      encoding="utf-8")
        assert_in(self, "Declared limits", source)
        assert_in(self, "tracked only", source)
        # Round 9, real git: only the two mode-160000
        # gitlinks are excluded.  A tracked ext/STATUS.md
        # planted beside them, a gitlink path tracked as
        # a regular file, and a tracked symlink into
        # ext/ are each named; proper gitlinks pass.
        import shutil
        import subprocess
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "uao"
            root.mkdir()
            shutil.copy(ROOT / "ownership.json",
                        root / "ownership.json")
            (root / "README.md").write_text(
                "root\n", encoding="utf-8")

            def git(cwd, *args):
                result = subprocess.run(
                    ["git", "-C", str(cwd), "-c",
                     "user.email=t@example.invalid", "-c",
                     "user.name=t", "-c",
                     "protocol.file.allow=always"]
                    + list(args), capture_output=True,
                    text=True, timeout=120)
                self.assertEqual(result.returncode, 0,
                                 args[0])
                return result

            git(root, "init", "-q", "-b", "main")
            for owner in ("uao-doc", "uao-map"):
                sub = Path(tmp) / owner
                (sub / "project").mkdir(parents=True)
                (sub / "project" / "STATUS.md").write_text(
                    "owned\n", encoding="utf-8")
                git(sub, "init", "-q", "-b", "main")
                git(sub, "add", "-A")
                git(sub, "commit", "-q", "-m", "sub")
                git(root, "submodule", "add", "-q",
                    str(sub), f"ext/{owner}")
            git(root, "add", "-A")
            git(root, "commit", "-q", "-m", "root")
            modes = git(root, "ls-files", "-s",
                        "ext").stdout
            self.assertEqual(modes.count("160000"), 2)
            self.assertEqual(check(root=str(root)), [])
            # Planted tracked ext/STATUS.md beside the
            # gitlinks (excluded wholesale before).
            (root / "ext" / "STATUS.md").write_text(
                "planted\n", encoding="utf-8")
            git(root, "add", "ext/STATUS.md")
            problems = check(root=str(root))
            self.assertTrue(
                any("ext/STATUS.md" in problem
                    for problem in problems), problems)
            git(root, "rm", "-q", "--cached",
                "ext/STATUS.md")
            (root / "ext" / "STATUS.md").unlink()
            self.assertEqual(check(root=str(root)), [])
            # Tracked symlink into ext/.
            os.symlink("ext/uao-doc/project/STATUS.md",
                       root / "link.md")
            git(root, "add", "link.md")
            problems = check(root=str(root))
            self.assertTrue(
                any("link.md" in problem and
                    "symlink into ext/" in problem
                    for problem in problems), problems)
            git(root, "rm", "-q", "--cached", "link.md")
            (root / "link.md").unlink()
            # Renamed non-.md copy (round 10): exact
            # owned bytes under a .txt name are named
            # by content fingerprint, not only path.
            (root / "notes.txt").write_text(
                "owned\n", encoding="utf-8")
            git(root, "add", "notes.txt")
            problems = check(root=str(root))
            self.assertTrue(
                any("notes.txt" in problem and
                    "content sha256 matches" in problem
                    for problem in problems), problems)
            git(root, "rm", "-q", "--cached", "notes.txt")
            (root / "notes.txt").unlink()
            self.assertEqual(check(root=str(root)), [])
            # Gitlink path tracked as a regular file:
            # synthetic list naming it plainly, since
            # tracked_files excludes only mode 160000.
            problems = check(files=["ext/uao-doc"])
            self.assertTrue(
                any("mode-160000" in problem
                    for problem in problems), problems)


if __name__ == "__main__":
    unittest.main()
