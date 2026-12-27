import LeafCounterProofs.Invariant

/-!
# The headline theorems

Take a node that starts with `Start` and runs any sequence of signs, restores and imports
(`Run`, in `Model.lean`). Then:

- `no_leaf_signed_twice`: the next leaf it signs with has never been signed before, on this
  machine or any other.
- `every_leaf_is_in_the_key`: that leaf is in the key.
- `signed_leaves_are_on_disk`: the counter on disk is past every signed leaf, so a crash can't
  hand one out again.

The first three are safe for a node that never signs. `out_of_leaves_iff` rules that out:
`reserve_leaf` returns `none` only when the key has no leaf left. `NonVacuity.lean` shows a new
key signs leaves 1, 2 and 3.

The assumptions are in `Assumptions.lean`.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs

variable {leaves : KeyLeaves} {n₀ n : Node}

theorem no_leaf_signed_twice {r : Reservation}
    (hstart : Start n₀) (hrun : Run leaves n₀ n)
    (hsign : reserve_leaf n.counter leaves = ok (some r)) :
    r.leaf.val ∉ n.signed := by
  have hs := inv_run hstart hrun
  obtain ⟨-, hl, -⟩ := post_of_ok (reserve_leaf_spec _ _) hsign
  intro hmem
  have := hs _ hmem
  omega

theorem every_leaf_is_in_the_key {r : Reservation}
    (hsign : reserve_leaf n.counter leaves = ok (some r)) :
    r.leaf.val < leaves.val := by
  obtain ⟨hlt, hl, -⟩ := post_of_ok (reserve_leaf_spec _ _) hsign
  omega

theorem signed_leaves_are_on_disk (hstart : Start n₀) (hrun : Run leaves n₀ n) :
    ∀ l ∈ n.signed, l < n.counter.val :=
  inv_run hstart hrun

theorem out_of_leaves_iff (counter : U64) :
    reserve_leaf counter leaves = ok none ↔ min leaves.val (2 ^ 32) ≤ counter.val := by
  obtain ⟨y, hy, hp⟩ := WP.spec_imp_exists (reserve_leaf_spec counter leaves)
  rw [hy]
  cases y with
  | none => simpa using hp
  | some r =>
    constructor
    · intro h; cases h
    · intro h; omega

end LeafCounterProofs
