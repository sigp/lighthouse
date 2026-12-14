#!/usr/bin/env bash
# Regenerate the minimal/pq vectors at a new spec commit.
#
#   regen.sh <commit>
#
# Keeps the vectors and logs of the commit that was checked out before as out.<short> and
# logs.<short>, checks out <commit>, rebuilds the pyspec and runs every runner package through
# gen.sh. Does not install anything: run install.sh afterwards.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
SPEC="$HERE/consensus-specs"
new="$1"

if [ -n "$(git -C "$SPEC" status --porcelain)" ]; then
  echo "spec checkout is not clean" >&2; exit 2
fi
old_short="$(git -C "$SPEC" rev-parse --short=7 HEAD)"
new_full="$(git -C "$SPEC" rev-parse "$new^{commit}")" || exit 2
if [ "$(git -C "$SPEC" rev-parse HEAD)" != "$new_full" ]; then
  for dir in out logs; do
    if [ -e "$HERE/$dir" ]; then mv "$HERE/$dir" "$HERE/$dir.$old_short" || exit 2; fi
  done
  rm -rf "$HERE/out-check"
  git -C "$SPEC" checkout --quiet "$new_full" || exit 2
fi
mkdir -p "$HERE/logs"
(cd "$SPEC" && make build) > "$HERE/logs/build.log" 2>&1 || { echo "make build failed, see logs/build.log" >&2; exit 2; }

export WORKERS="${WORKERS:-6}" TEST_TIMEOUT="${TEST_TIMEOUT:-900}"
WALL=45m "$HERE/gen.sh" ssz_static ssz_static
WALL=45m "$HERE/gen.sh" operations block_processing
WALL=45m "$HERE/gen.sh" epoch_processing epoch_processing
WALL=45m "$HERE/gen.sh" sanity sanity
WALL=45m "$HERE/gen.sh" rewards rewards
WALL=45m "$HERE/gen.sh" finality finality
WALL=45m "$HERE/gen.sh" networking networking
WALL=45m "$HERE/gen.sh" fork fork
WALL=45m "$HERE/gen.sh" transition transition
WALL=45m "$HERE/gen.sh" random random
PRESET=general WALL=45m "$HERE/gen.sh" xmss xmss
WALL=45m "$HERE/gen.sh" fork_choice fork_choice
WALL=90m "$HERE/gen.sh" fast_confirmation fast_confirmation
echo "### done $(date -u +%FT%TZ)"
cat "$HERE/logs/SUMMARY.txt"
