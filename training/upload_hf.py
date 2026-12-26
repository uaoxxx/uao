"""Upload candidate artifacts to Hugging Face.

Dry-run by default: without --execute nothing is uploaded and no token is
needed. Real upload requires --execute AND HF_TOKEN in the environment
(never in code/logs). Fails closed and clearly without a token. Creates
uaoxxx/model + uaoxxx/dataset as private, exist_ok. Uploads candidates +
manifests only; latest/ is always excluded (promotion is a separate,
explicit owner step -- see training.pipeline.promote_to_latest).
"""
from __future__ import annotations
import argparse, json, os, sys

ROOT = os.path.join(os.path.dirname(__file__), "..")
LATEST_IGNORE = ["latest/**", "**/latest/**"]


def plan(root: str | None = None) -> list[tuple[str, str, str]]:
    """(repo_id, repo_type, local_dir); root injectable for tests."""
    base = os.path.join(root or ROOT, "artifacts", "hf")
    return [("uaoxxx/model", "model", os.path.join(base, "model")),
            ("uaoxxx/dataset", "dataset", os.path.join(base, "dataset"))]


def _is_latest(relpath: str) -> bool:
    return "latest" in relpath.split(os.sep)


def commit_message(root: str | None = None, candidate: str | None = None,
                   cycle: int | None = None) -> str:
    """T-07: dynamic message from the newest preserved cycle manifest,
    never a hard-coded candidate. Explicit --candidate/--cycle win."""
    if candidate is None or cycle is None:
        manifests = os.path.join(root or ROOT, "artifacts", "hf", "model",
                                 "manifests")
        cycles = []
        if os.path.isdir(manifests):
            for name in os.listdir(manifests):
                if name.startswith("cycle-") and name[6:].isdigit():
                    cycles.append(int(name[6:]))
        if cycles:
            found_cycle = max(cycles)
            bundle_path = os.path.join(
                manifests, f"cycle-{found_cycle:04d}",
                "bundle_signature.json")
            if os.path.exists(bundle_path):
                with open(bundle_path) as f:
                    bundle = json.load(f)
                candidate = candidate or bundle.get("candidate")
                cycle = cycle if cycle is not None else bundle.get("cycle")
    if candidate and cycle is not None:
        return f"{candidate}: joint training cycle {cycle} (candidates + manifests)"
    if candidate:
        return f"{candidate}: joint training candidate (candidates + manifests)"
    # H-08: the published flat layout has manifests/ but no per-cycle
    # directory. Never claim "no cycle manifest" when manifests exist;
    # derive candidate/cycle from the flat manifests when possible.
    manifests = os.path.join(root or ROOT, "artifacts", "hf", "model",
                             "manifests")
    flat = []
    if os.path.isdir(manifests):
        flat = [n for n in sorted(os.listdir(manifests))
                if n.endswith(".json")]
    # training_report names the newest candidate being uploaded;
    # promotion.json names latest (candidate-0004), a different thing.
    for name in ("training_report.json",
                 "published_bundle_signature.json", "promotion.json"):
        if name in flat:
            try:
                with open(os.path.join(manifests, name)) as f:
                    obj = json.load(f)
            except (OSError, ValueError):
                continue
            cand, cyc = obj.get("candidate"), obj.get("cycle")
            if cand and cyc is not None:
                return (f"{cand}: joint training cycle {cyc} "
                        "(candidates + manifests, flat published layout)")
            if cand:
                return (f"{cand}: joint training candidate "
                        "(candidates + manifests, flat published layout)")
    if flat:
        return ("training candidates + manifests "
                "(flat published manifest layout)")
    return "training candidates + manifests (no manifest found)"


def main(argv=None, root: str | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--execute", action="store_true",
                    help="actually upload (default: dry-run, no upload)")
    ap.add_argument("--candidate", default=None,
                    help="candidate id for the commit message "
                         "(default: newest cycle manifest)")
    ap.add_argument("--cycle", type=int, default=None,
                    help="cycle number for the commit message "
                         "(default: newest cycle manifest)")
    args = ap.parse_args(argv)
    message = commit_message(root, candidate=args.candidate, cycle=args.cycle)
    for repo_id, repo_type, local in plan(root):
        files, excluded = [], []
        for dirpath, _, names in os.walk(local):
            for n in sorted(names):
                rel = os.path.relpath(os.path.join(dirpath, n), local)
                (excluded if _is_latest(rel) else files).append(rel)
        print(f"{repo_id} ({repo_type}, private) <- {local}: "
              f"{len(files)} files")
        for f in files:
            print(f"  {f}")
        for f in excluded:
            print(f"  EXCLUDED (latest/ never uploaded here): {f}")
    print(f"commit message: {message}")
    if not args.execute:
        print("dry-run only; nothing uploaded. Pass --execute with "
              "HF_TOKEN set to upload.")
        return 0
    token = os.environ.get("HF_TOKEN")
    if not token:
        print("REFUSED: HF_TOKEN not set in environment; failing closed. "
              "Inject it via GitHub Secrets / Secure Vault, never in code.",
              file=sys.stderr)
        return 2
    try:
        from huggingface_hub import HfApi
    except ImportError:
        print("REFUSED: huggingface_hub not installed in this environment",
              file=sys.stderr)
        return 2
    api = HfApi(token=token)
    print("whoami:", api.whoami().get("name"))
    for repo_id, repo_type, local in plan(root):
        api.create_repo(repo_id, repo_type=repo_type, private=True,
                        exist_ok=True)
        api.upload_folder(repo_id=repo_id, repo_type=repo_type,
                          folder_path=local, commit_message=message,
                          ignore_patterns=LATEST_IGNORE)
        print(f"uploaded candidates to {repo_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
