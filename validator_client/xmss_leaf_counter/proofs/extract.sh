#!/usr/bin/env bash
# Translates `../src/lib.rs` to `LeafCounterProofs/Generated.lean` with Charon and Aeneas.
# Set CHARON_DIR and AENEAS_DIR if the tools are not in ~/verif. Charon must be the commit that
# the Aeneas rev in lakefile.toml expects (aeneas/charon-pin).
set -euo pipefail

proofs=$(cd "$(dirname "$0")" && pwd)
charon_dir=${CHARON_DIR:-$HOME/verif/charon}
aeneas_dir=${AENEAS_DIR:-$HOME/verif/aeneas}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

(cd "$proofs/.." && PATH=$charon_dir/bin:$PATH charon cargo --preset=aeneas \
    --dest-file="$out/xmss_leaf_counter.llbc" -- --lib < /dev/null)
"$aeneas_dir/bin/aeneas" -backend lean "$out/xmss_leaf_counter.llbc" -dest "$out" < /dev/null
mv "$out/XmssLeafCounter.lean" "$proofs/LeafCounterProofs/Generated.lean"

# An axiom means Aeneas didn't know a function. A sorry means it couldn't translate a body.
if grep -nw 'axiom\|sorry' "$proofs/LeafCounterProofs/Generated.lean"; then
    echo "error: Generated.lean has an axiom or a sorry" >&2
    exit 1
fi

# The hash of the Rust the Lean came from, so CI can catch a Rust change with no new Lean.
sha256sum "$proofs/../src/lib.rs" | cut -d' ' -f1 > "$proofs/LeafCounterProofs/Source.sha256"
