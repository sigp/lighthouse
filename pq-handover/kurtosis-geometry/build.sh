#!/usr/bin/env bash
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_dir=$(git -C "$script_dir" rev-parse --show-toplevel)
build_dir=$(mktemp -d "${TMPDIR:-/tmp}/lighthouse-geometry-build.XXXXXX")
build_dir=$(cd -- "$build_dir" && pwd -P)
source_revision=${SOURCE_REVISION:-$(git -C "$repo_dir" rev-parse HEAD)}
if [[ -z "${SOURCE_REVISION:-}" ]] && [[ -n "$(git -C "$repo_dir" status --porcelain)" ]]; then
    source_revision="$source_revision-worktree"
fi

# Copy the current tracked contents (including local modifications), plus new
# Rust workspace files, without uploading old simulations or benchmark fixtures.
python3 - "$repo_dir" "$build_dir" <<'PY'
from pathlib import Path
import shutil
import subprocess
import sys

repo, dest = map(Path, sys.argv[1:])
tracked = subprocess.check_output(["git", "-C", str(repo), "ls-files", "-z"]).split(b"\0")
untracked = subprocess.check_output([
    "git", "-C", str(repo), "ls-files", "--others", "--exclude-standard", "-z"
]).split(b"\0")
workspace_dirs = {
    "account_manager", "beacon_node", "boot_node", "common", "consensus",
    "crypto", "database_manager", "lcli", "lighthouse", "scripts", "slasher",
    "testing", "validator_client", "validator_manager", ".cargo",
}
excluded = {"pq-handover", "pq-bench-1", "notes", "simulator_runs", ".claude"}
count = 0
for raw in sorted(set(tracked + untracked)):
    if not raw:
        continue
    rel = Path(raw.decode())
    if rel.parts[0] in excluded or rel.parts[0].startswith("pq-reports"):
        continue
    if raw not in tracked and rel.parts[0] not in workspace_dirs:
        continue
    src = repo / rel
    if not src.is_file() and not src.is_symlink():
        continue
    target = dest / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, target, follow_symlinks=False)
    count += 1
shutil.copy2(repo / "pq-handover/kurtosis-geometry/Dockerfile", dest / "Dockerfile.geometry")
print(f"Prepared {count} source files in {dest}")
PY

echo "Building native image ${PQ_IMAGE:-lighthouse-pq:rotating-geometry} from $source_revision"
exec docker build --file "$build_dir/Dockerfile.geometry" \
    --build-arg "SOURCE_REVISION=$source_revision" \
    --tag "${PQ_IMAGE:-lighthouse-pq:rotating-geometry}" "$@" "$build_dir"
