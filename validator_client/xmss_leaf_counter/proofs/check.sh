#!/usr/bin/env bash
# Checks that `Generated.lean` matches the Rust, builds the proofs, and checks their axioms.
# CI runs this. Needs Charon and Aeneas (see extract.sh) and elan.
set -euo pipefail

proofs=$(cd "$(dirname "$0")" && pwd)
cd "$proofs"

# A stale Generated.lean means the theorems are about old Rust.
./extract.sh > /dev/null
if ! git diff --exit-code HEAD -- LeafCounterProofs/Generated.lean; then
    echo "error: Generated.lean is stale. Run extract.sh and commit it." >&2
    exit 1
fi

# The hand-written files must not skip or weaken a proof.
if grep -nwE 'sorry|admit|axiom|implemented_by|extern|unsafe|skipKernelTC|native_decide' \
    $(ls LeafCounterProofs/*.lean | grep -v Generated.lean) LeafCounterProofs.lean \
    | grep -vE '^LeafCounterProofs/Axioms.lean:[0-9]+:(--|#print axioms)'; then
    echo "error: a hand-written file uses a forbidden word" >&2
    exit 1
fi

lake build 2>&1 | tee build.log
# Lean only warns on a sorry, so the build passes with one.
if grep -n 'LeafCounterProofs/.*declaration uses' build.log; then
    echo "error: a proof uses sorry" >&2
    exit 1
fi

# Every theorem in Headline.lean and NonVacuity.lean must be in Axioms.lean.
for name in $(sed -nE 's/^(@\[[^]]*\] *)?((private|protected) +)?(theorem|lemma) +([^ :({]+).*/\5/p' \
    LeafCounterProofs/Headline.lean LeafCounterProofs/NonVacuity.lean); do
    if ! grep -qx "#print axioms LeafCounterProofs.$name" LeafCounterProofs/Axioms.lean; then
        echo "error: $name is missing from Axioms.lean" >&2
        exit 1
    fi
done

# Every theorem in Axioms.lean must report, and name only the three standard axioms.
lake lean LeafCounterProofs/Axioms.lean 2>&1 | tee axioms.log
want=$(grep -c '^#print axioms' LeafCounterProofs/Axioms.lean)
got=$(grep -cE 'depends on axioms|does not depend on any axioms' axioms.log || true)
if [ "$got" -ne "$want" ]; then
    echo "error: Axioms.lean has $want theorems but $got reported" >&2
    exit 1
fi
extra=$(tr '\n' ' ' < axioms.log | grep -o 'depends on axioms: \[[^]]*\]' \
    | sed 's/.*\[\(.*\)\]/\1/' | tr ',' '\n' | tr -d ' ' \
    | grep -vxE 'propext|Classical.choice|Quot.sound' || true)
if [ -n "$extra" ]; then
    echo "error: a theorem depends on another axiom: $extra" >&2
    exit 1
fi
rm -f build.log axioms.log
