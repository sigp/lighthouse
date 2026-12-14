#!/usr/bin/env bash
# Generate the reference tests of fork `pq` for one runner package (minimal preset by default).
#
#   gen.sh <label> <pkg> [extra pytest args...]
#
# <label>  name of the log files under logs/ (e.g. "operations", "fork_choice.retry")
# <pkg>    name of the test package directory that maps to the runner
#          (block_processing -> operations; the others are named like the runner)
#
# Environment:
#   WORKERS       xdist workers (default 6)
#   WALL          wall-clock limit of the whole run, as understood by timeout(1) (default 45m)
#   TEST_TIMEOUT  per-test limit in seconds, enforced by pytest-timeout (default 900)
#   OUT           output directory (default <here>/out)
#   PRESET        preset (default minimal; the xmss runner needs general)
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
SPEC="$HERE/consensus-specs"
LOGS="$HERE/logs"
OUT="${OUT:-$HERE/out}"
WORKERS="${WORKERS:-6}"
WALL="${WALL:-45m}"
TEST_TIMEOUT="${TEST_TIMEOUT:-900}"
PRESET="${PRESET:-minimal}"

label="$1"; pkg="$2"; shift 2
mkdir -p "$LOGS" "$OUT"
cd "$SPEC" || exit 2

# A label is run once; FORCE=1 runs it again (and overwrites its log).
if [ -e "$LOGS/$label.lock" ] && [ "${FORCE:-0}" != 1 ]; then
  echo "$label: already started (logs/$label.lock), skipping; set FORCE=1 to run it again" >&2
  exit 0
fi
date -u +%FT%TZ > "$LOGS/$label.lock"

# Every directory named <pkg> below the test tree, except the unit tests (they emit no vectors).
mapfile -t paths < <(find tests/core/pyspec/eth_consensus_specs/test -type d -name "$pkg" -not -path '*/unittests/*' | sort)
if [ "${#paths[@]}" -eq 0 ]; then echo "no test directory named $pkg" >&2; exit 2; fi

log="$LOGS/$label.log"
start=$(date +%s)
{
  echo "### $(date -u +%FT%TZ) label=$label pkg=$pkg workers=$WORKERS wall=$WALL test_timeout=$TEST_TIMEOUT extra=$*"
  echo "### paths: ${paths[*]}"
} > "$log"

timeout --signal=INT --kill-after=120 "$WALL" \
  uv run --no-sync --with pytest-timeout pytest \
    -p no:sugar -p no:cacheprovider \
    -n "$WORKERS" --dist=worksteal \
    -v -rfEs --tb=short \
    --durations=30 --durations-min=5 \
    --timeout="$TEST_TIMEOUT" \
    --junitxml="$LOGS/$label.xml" \
    --fork=pq --preset="$PRESET" \
    --reftests --reftests-output="$OUT" \
    "$@" "${paths[@]}" >> "$log" 2>&1
rc=$?
end=$(date +%s)
echo "### $(date -u +%FT%TZ) label=$label exit=$rc wall_seconds=$((end - start))" >> "$log"
echo "$label exit=$rc wall_seconds=$((end - start))" >> "$LOGS/SUMMARY.txt"
exit $rc
