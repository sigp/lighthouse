#!/usr/bin/env bash
# Install the generated minimal/pq vectors where the ef_tests harness expects them.
#
# testing/ef_tests/consensus-spec-tests becomes a real directory tree in which everything is a
# symlink into the old vectors (OLD), except tests/minimal/pq, which is a real directory holding a
# copy of out/minimal/pq. Nothing below OLD is modified or deleted.
#
#   install.sh            build the tree in stage/ and swap it in
#   install.sh --dry-run  build the tree in stage/ only
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
DEST="$REPO/testing/ef_tests/consensus-spec-tests"
OLD="${OLD:-/home/daniel/CLionProjects/lighthouse/testing/ef_tests/consensus-spec-tests}"
NEW="$HERE/out/minimal/pq"
STAGE="$HERE/stage/consensus-spec-tests"
SPEC="$HERE/consensus-specs"

[ -d "$NEW" ] || { echo "no generated vectors at $NEW" >&2; exit 1; }
[ -d "$OLD/tests/minimal" ] || { echo "old vectors not found at $OLD" >&2; exit 1; }
OLD="$(realpath "$OLD")"          # link to the real location, never through DEST itself
case "$OLD/" in "$(realpath -s "$DEST")"/*) echo "OLD is inside DEST" >&2; exit 1;; esac

rm -rf "$HERE/stage"
mkdir -p "$STAGE/tests/minimal"

# Top-level entries other than tests/ (e.g. bls12-381-tests), tests/<preset> other than minimal,
# and tests/minimal/<fork> other than pq: symlinks into the old location.
link_all() { # <old dir> <new dir> <name to skip>
  local entry name
  for entry in "$1"/* "$1"/.[!.]*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    name="$(basename "$entry")"
    [ "$name" = "$3" ] && continue
    ln -s "$entry" "$2/$name"
  done
}
link_all "$OLD" "$STAGE" tests
link_all "$OLD/tests" "$STAGE/tests" minimal
link_all "$OLD/tests/minimal" "$STAGE/tests/minimal" pq

cp -a --reflink=auto "$NEW" "$STAGE/tests/minimal/pq"
{
  git -C "$SPEC" log -1 --format='%H'
  git -C "$SPEC" log -1 --format='commit date: %cI'
  echo "generated: $(date -u +%FT%TZ)"
  echo "source: https://github.com/ethereum/consensus-specs (branch pq-orbit), fork pq, preset minimal"
} > "$STAGE/tests/minimal/pq/SPEC_COMMIT"

if [ "${1:-}" = "--dry-run" ]; then echo "staged at $STAGE"; exit 0; fi

if [ -L "$DEST" ]; then
  rm "$DEST"                      # the symlink only
elif [ -e "$DEST" ]; then
  # A tree installed earlier by this script: only its pq directory is real data.
  [ -L "$DEST/tests/minimal/phase0" ] || { echo "$DEST is a real tree not made by this script; not touching it" >&2; exit 1; }
  mv "$DEST" "$HERE/previous-install.$(date +%s)"
fi
mv "$STAGE" "$DEST"
rmdir "$HERE/stage"
echo "installed at $DEST"
