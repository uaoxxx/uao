"""Upload candidate artifacts to Hugging Face.

Dry-run by default. Real upload requires --execute AND HF_TOKEN in the
environment (never in code/logs). Fails closed and clearly without a
token. Creates uaoxxx/model + uaoxxx/dataset as private, exist_ok.
Uploads candidates + manifests only; never touches latest/.
"""
from __future__ import annotations
import argparse, os, sys

ROOT = os.path.join(os.path.dirname(__file__), "..")

def plan() -> list[tuple[str, str, str]]:
    """(repo_id, repo_type, local_dir)"""
    base = os.path.join(ROOT, "artifacts", "hf")
    return [("uaoxxx/model", "model", os.path.join(base, "model")),
            ("uaoxxx/dataset", "dataset", os.path.join(base, "dataset"))]

def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--execute", action="store_true",
                    help="actually upload (default: dry-run)")
    args = ap.parse_args(argv)
    for repo_id, repo_type, local in plan():
        files = []
        for dirpath, _, names in os.walk(local):
            for n in sorted(names):
                files.append(os.path.relpath(os.path.join(dirpath, n), local))
        print(f"{repo_id} ({repo_type}, private) <- {local}: {len(files)} files")
        for f in files:
            print(f"  {f}")
        if "latest" in files or any(f.startswith("latest/") for f in files):
            print("REFUSED: latest/ must never be uploaded by this script",
                  file=sys.stderr)
            return 2
    if not args.execute:
        print("dry-run only; pass --execute with HF_TOKEN set to upload")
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
    for repo_id, repo_type, local in plan():
        api.create_repo(repo_id, repo_type=repo_type, private=True, exist_ok=True)
        api.upload_folder(repo_id=repo_id, repo_type=repo_type, folder_path=local,
                          commit_message="candidate-0001: joint training cycle 1 (seed)")
        print(f"uploaded candidates to {repo_id}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
