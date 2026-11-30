#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    cat <<'EOF'
Usage: launch.sh [kurtosis run options]

Launch a fresh 128-validator minimal-preset geometry test with two Lighthouse
nodes. Requires the local image lighthouse-pq:rotating-geometry (spec-minimal).
The pinned package is downloaded and patched; network.yaml alone is insufficient.

  launch.sh                         Launch enclave lighthouse-pq-geometry
  launch.sh --dry-run               Validate the package plan without running it
  PQ_ENCLAVE=geometry-2 launch.sh   Choose a fresh enclave name

Existing enclaves are never stopped or deleted. Use a new name for each run.
EOF
    exit 0
fi

for command_name in curl tar patch kurtosis; do
    command -v "$command_name" >/dev/null || { echo "Missing command: $command_name" >&2; exit 1; }
done
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
package_revision=85e0a8c83ca2cd9512c3a11915a6f863e3dfcf78
run_dir=$(mktemp -d "${TMPDIR:-/tmp}/lighthouse-pq-geometry.XXXXXX")
# Kurtosis archives require a canonical path (macOS TMPDIR ends in a slash).
run_dir=$(cd -- "$run_dir" && pwd -P)
package_dir="$run_dir/ethereum-package"
mkdir "$package_dir"
echo "Preparing pinned PQ package at $package_dir"
curl --fail --location --retry 3 --silent --show-error \
    "https://api.github.com/repos/ethpandaops/ethereum-package/tarball/$package_revision" \
    -o "$run_dir/package.tar.gz"
tar -xzf "$run_dir/package.tar.gz" --strip-components=1 -C "$package_dir"
patch --directory "$package_dir" -p1 --batch < "$script_dir/rotating-geometry.patch"

exec kurtosis run \
    --enclave "${PQ_ENCLAVE:-lighthouse-pq-geometry}" \
    --image-download missing \
    --args-file "$script_dir/network.yaml" \
    "$@" "$package_dir"
