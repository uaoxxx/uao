#!/usr/bin/env python3
# Source attribution (N-05, audit ed.5 sec.10): copied verbatim below this
# header from tools/verify_roadmap_v3.py (287 lines) inside the owner-
# supplied roadmap v3 package uaoxxx-roadmap-v3-clean_1.zip
# (zip sha256 c61d5d997eda0c2b06b42f0d2f0c526a5edd0c5e0025fc3b8b3a278e6072af76).
# It verifies the v3 roadmap PACKAGE (18 docs + schemas + fixtures),
# not this repository's product code. The 18 v3 docs are NOT in this
# repo, so running it here is expected to FAIL; that failure is the
# recorded result (docs/GATES.md), not something to green by copying
# the 18 docs in. Reproduce: .venv/bin/python scripts/verify_roadmap_v3.py
"""
Strict automated verifier for uaoxxx-roadmap-v3.

What this tool ACTUALLY verifies:
1. Completeness of all 18 Markdown specification documents.
2. JSON Schema Draft 2020-12 meta-schema validity of all 6 contract schemas.
3. Positive AND negative validation of all 24 test fixtures against schemas
   PLUS semantic cryptographic/governance invariants:
   - Self-contained delegation attenuation (P_child <= P_parent, risk, calls, budget, expiry, caveats)
   - Separation of Duties by distinct human_identity_id (Sybil resistance)
   - Real kernel SHA-256 binary equality (expected == observed) on shell mutations
4. Single-Source-of-Truth numeric consistency across docs against schemas/metrics-manifest.json
   AND absence of known legacy contradictions.
5. Acyclicity (0 cycles) AND phase monotonicity (phase(dep) <= phase(node)) of schemas/dependencies-dag.json.
6. Glossary completeness for every mandatory normative term (R0..R3, L1..L4, Learning Window, etc.).
7. Cross-reference integrity (all referenced *.schema.json exist; Phases 0..8, M0..M8, RSK-01..RSK-22 present).

What this tool DOES NOT verify:
- Product runtime code execution (this package is a specification & roadmap with 0 lines of runtime product code).
"""

import json
import re
import sys
from pathlib import Path

try:
    from jsonschema import Draft202012Validator, FormatChecker
except ImportError:
    print("[FATAL] Missing required package 'jsonschema'. Install with: pip install jsonschema")
    sys.exit(2)

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_DOCS = [
    "00_README.md",
    "01_WHAT_IS_UAOXXX.md",
    "02_CURRENT_STATE.md",
    "03_GAPS_AND_SCOPE.md",
    "04_LEARNING_AND_EVOLUTION.md",
    "05_KERNEL_LEARNING_AND_CRYPTO.md",
    "06_SHELL_LEARNING_AND_MUTATION.md",
    "07_KERNEL_SHELL_FEEDBACK.md",
    "08_GOVERNANCE_AND_ACTOR_DESIGN.md",
    "09_ROADMAP_PHASES.md",
    "10_MILESTONES.md",
    "11_METRICS.md",
    "12_RISKS.md",
    "13_WHAT_WE_WILL_NOT_DO.md",
    "14_DEPENDENCIES.md",
    "15_OPEN_QUESTIONS.md",
    "16_GLOSSARY.md",
    "17_CHANGELOG.md",
]

CONTRACT_SCHEMAS = [
    "actor-identity.schema.json",
    "capability-manifest.schema.json",
    "delegation-token.schema.json",
    "learning-record.schema.json",
    "shell-mutation.schema.json",
    "unknown-outcome-receipt.schema.json",
]

RISK_ORDER = {"R0": 0, "R1": 1, "R2": 2, "R3": 3}


def semantic_check_delegation(token: dict) -> list[str]:
    errors = []
    chain = token.get("delegation_chain", [])
    for idx, link in enumerate(chain):
        if link["link_index"] != idx:
            errors.append(f"link_index mismatch at {idx}: got {link['link_index']}")
        if idx > 0:
            parent = chain[idx - 1]
            if link["issuer_pubkey_ed25519"] != parent["subject_pubkey_ed25519"]:
                errors.append(f"chain broken at link {idx}: issuer != parent subject")
            if not set(link["allowed_capabilities"]).issubset(set(parent["allowed_capabilities"])):
                errors.append(f"capability expansion at link {idx}")
            if not set(link["allowed_effect_classes"]).issubset(set(parent["allowed_effect_classes"])):
                errors.append(f"effect_class expansion at link {idx}")
            if RISK_ORDER[link["max_risk_tier"]] > RISK_ORDER[parent["max_risk_tier"]]:
                errors.append(f"risk_tier expansion at link {idx}")
            if link["max_calls"] > parent["max_calls"]:
                errors.append(f"max_calls expansion at link {idx}")
            if link["max_budget_units"] > parent["max_budget_units"]:
                errors.append(f"max_budget_units expansion at link {idx}")
            if not set(link["allowed_environments"]).issubset(set(parent["allowed_environments"])):
                errors.append(f"environment expansion at link {idx}")
            if link["expires_at"] > parent["expires_at"]:
                errors.append(f"expiry expansion at link {idx}")
            parent_caveats = {json.dumps(c, sort_keys=True) for c in parent["caveats"]}
            child_caveats = {json.dumps(c, sort_keys=True) for c in link["caveats"]}
            if not parent_caveats.issubset(child_caveats):
                errors.append(f"caveat removal at link {idx}")
    return errors


def semantic_check_capability(cap: dict) -> list[str]:
    errors = []
    if cap["inbox_state"] in ("APPROVED", "ACTIVE"):
        if cap["submitter_human_id"] == cap["approver_human_id"]:
            errors.append("Separation of Duties violation: submitter_human_id == approver_human_id")
    tb = cap["timeout_bounds_ms"]
    if not (tb["min_ms"] <= tb["default_ms"] <= tb["max_ms"]):
        errors.append("timeout_bounds_ms ordering invalid")
    return errors


def semantic_check_shell_mutation(mut: dict) -> list[str]:
    errors = []
    if mut["expected_kernel_binary_sha256"] != mut["observed_kernel_binary_sha256"]:
        errors.append("Kernel binary SHA-256 mismatch: expected != observed")
    return errors


def semantic_check_learning(rec: dict) -> list[str]:
    errors = []
    sigs = rec.get("approver_signatures", [])
    human_ids = [s["human_identity_id"] for s in sigs]
    if len(human_ids) != len(set(human_ids)):
        errors.append("Duplicate human_identity_id in approver_signatures")
    if rec.get("proposer_id") in human_ids:
        errors.append("Separation of Duties violation: proposer signed own lesson")
    return errors


SEMANTIC_CHECKS = {
    "delegation-token": semantic_check_delegation,
    "capability-manifest": semantic_check_capability,
    "shell-mutation": semantic_check_shell_mutation,
    "learning-record": semantic_check_learning,
}


def main() -> int:
    passed = 0
    failures = []

    def check(cond: bool, msg: str):
        nonlocal passed
        if cond:
            print(f"[PASS] {msg}")
            passed += 1
        else:
            print(f"[FAIL] {msg}")
            failures.append(msg)

    # 1. Check all 18 docs exist and are substantive
    docs_text = {}
    for doc in REQUIRED_DOCS:
        p = ROOT / doc
        ok = p.is_file() and p.stat().st_size > 1500
        check(ok, f"Document exists and is substantive: {doc}")
        if p.is_file():
            docs_text[doc] = p.read_text(encoding="utf-8")

    # 2. Validate all 6 JSON schemas against Draft 2020-12 meta-schema
    validators = {}
    for sc_name in CONTRACT_SCHEMAS:
        p = ROOT / "schemas" / sc_name
        try:
            schema = json.loads(p.read_text(encoding="utf-8"))
            Draft202012Validator.check_schema(schema)
            validators[sc_name.replace(".schema.json", "")] = Draft202012Validator(
                schema, format_checker=FormatChecker()
            )
            check(schema.get("additionalProperties") is False, f"Valid Draft 2020-12 strict schema: {sc_name}")
        except Exception as e:
            check(False, f"Schema error in {sc_name}: {e}")

    # 3. Run all positive & negative test fixtures (JSON Schema + Semantic invariants)
    fixtures_dir = ROOT / "tests" / "fixtures"
    fixture_files = sorted(fixtures_dir.glob("*.json"))
    check(len(fixture_files) >= 20, f"Substantive fixture suite present ({len(fixture_files)} fixtures)")

    for fx in fixture_files:
        prefix = fx.name.split(".")[0]
        is_valid_expected = ".valid" in fx.name
        data = json.loads(fx.read_text(encoding="utf-8"))
        val = validators.get(prefix)
        if val is None:
            check(False, f"Unknown schema prefix for fixture {fx.name}")
            continue
        schema_errs = [e.message for e in val.iter_errors(data)]
        sem_errs = SEMANTIC_CHECKS[prefix](data) if prefix in SEMANTIC_CHECKS else []
        all_errs = schema_errs + sem_errs
        if is_valid_expected:
            check(len(all_errs) == 0, f"Positive fixture passes schema+semantics: {fx.name}" + (f" (errs={all_errs})" if all_errs else ""))
        else:
            check(len(all_errs) > 0, f"Negative fixture properly rejected: {fx.name}")

    # 4. Cross-document numeric consistency against schemas/metrics-manifest.json
    manifest = json.loads((ROOT / "schemas" / "metrics-manifest.json").read_text(encoding="utf-8"))
    metrics_doc = docs_text.get("11_METRICS.md", "")
    for key, spec in manifest["metrics"].items():
        for field in ("target", "failure"):
            val_str = spec[field]
            check(val_str in metrics_doc, f"11_METRICS.md matches metrics-manifest [{key}.{field} = {val_str}]")

    # Verify key shared metrics also match in 04_LEARNING_AND_EVOLUTION.md
    doc04 = docs_text.get("04_LEARNING_AND_EVOLUTION.md", "")
    for key in ("preventable_error_reduction_rate", "transfer_rate", "retention_rate", "polymorphic_gap_closure_rate"):
        check(manifest["metrics"][key]["target"] in doc04, f"04 matches manifest target [{key}]")
        check(manifest["metrics"][key]["failure"] in doc04, f"04 matches manifest failure [{key}]")

    # Check ZERO legacy contradictions across all docs (excluding 17_CHANGELOG.md which documents historical v2 fixes)
    for bad in manifest["forbidden_legacy_contradictions"]:
        offenders = [d for d, txt in docs_text.items() if d != "17_CHANGELOG.md" and bad in txt]
        check(len(offenders) == 0, f"No forbidden legacy contradiction '{bad}' in active docs (found in: {offenders})")

    # 5. DAG acyclicity & phase monotonicity on schemas/dependencies-dag.json
    dag = json.loads((ROOT / "schemas" / "dependencies-dag.json").read_text(encoding="utf-8"))
    nodes = {n["id"]: n for n in dag["nodes"]}
    # Cycle detection via DFS
    WHITE, GRAY, BLACK = 0, 1, 2
    color = {nid: WHITE for nid in nodes}
    cycles = []

    def dfs(u, path):
        color[u] = GRAY
        for dep in nodes[u]["depends_on"]:
            if dep not in nodes:
                cycles.append(f"Missing node {dep}")
                continue
            if color[dep] == GRAY:
                cycles.append(f"Cycle involving {u} -> {dep}")
            elif color[dep] == WHITE:
                dfs(dep, path + [dep])
        color[u] = BLACK

    for nid in nodes:
        if color[nid] == WHITE:
            dfs(nid, [nid])
    check(len(cycles) == 0, f"Dependencies DAG has 0 cycles (found: {cycles})")

    # Phase monotonicity: phase(dep) <= phase(node)
    phase_violations = []
    for nid, n in nodes.items():
        for dep in n["depends_on"]:
            if dep in nodes and nodes[dep]["phase"] > n["phase"]:
                phase_violations.append(f"{nid}(P{n['phase']}) depends on {dep}(P{nodes[dep]['phase']})")
    check(len(phase_violations) == 0, f"Dependencies DAG is phase-monotonic (violations: {phase_violations})")

    # 6. Glossary completeness for all normative terms
    glossary = docs_text.get("16_GLOSSARY.md", "")
    required_terms = [
        "`R0`", "`R1`", "`R2`", "`R3`",
        "`L1`", "`L2`", "`L3`", "`L4`",
        "Learning Window", "Cold-Start Mode", "Typed Rule DSL",
        "Environment Fingerprint", "Golden Benchmark Set",
        "Blue-Green Cutover", "Kernel Egress Enforcer",
        "human_identity_id", "Crypto-Shredding", "Key Succession"
    ]
    for term in required_terms:
        check(term in glossary, f"Glossary defines mandatory term: {term}")

    # 7. Cross-reference integrity: referenced schemas, Phases 0..8, M0..M8, RSK-01..RSK-22
    all_text = "\n".join(docs_text.values())
    referenced_schemas = set(re.findall(r"[a-z0-9-]+\.schema\.json", all_text))
    for rs in sorted(referenced_schemas):
        check((ROOT / "schemas" / rs).is_file(), f"Referenced schema file exists: schemas/{rs}")

    phases_doc = docs_text.get("09_ROADMAP_PHASES.md", "")
    for i in range(9):
        check(f"## المرحلة {i}" in phases_doc, f"09_ROADMAP_PHASES.md defines المرحلة {i}")

    milestones_doc = docs_text.get("10_MILESTONES.md", "")
    for i in range(9):
        check(f"**M{i}**" in milestones_doc, f"10_MILESTONES.md defines milestone M{i}")

    risks_doc = docs_text.get("12_RISKS.md", "")
    for i in range(1, 23):
        rid = f"RSK-{i:02d}"
        check(f"**{rid}**" in risks_doc, f"12_RISKS.md defines {rid}")

    print(f"\n=== SUMMARY: {passed} passed, {len(failures)} failed ===")
    if failures:
        print("Failed checks:")
        for f in failures:
            print("  -", f)
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
