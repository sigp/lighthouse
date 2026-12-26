import LeafCounterProofs.Invariant

/-!
# The headline theorems

Take a node that starts with `Start` and runs any sequence of signs, reserves, crashes, restores
and imports (`Run`, in `Model.lean`). Then:

- `no_leaf_signed_twice`: the next leaf it signs with has never been signed before, on this
  machine or any other.
- `every_leaf_is_in_the_window`: that leaf is inside the window.
- `signed_leaves_are_on_disk`: the counter on disk is past every signed leaf, so a crash can't
  hand one out again.

The first three are safe for a node that never signs. The last two rule that out:

- `reserve_gives_a_leaf`: after a reserve of at least one leaf, the next sign gets a leaf.
- `out_of_leaves_iff`: `reserve_batch` returns `none` only when the window has no leaf left.

The assumptions are in `Assumptions.lean`.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs

variable {window : Window} {n₀ n : Node}

theorem no_leaf_signed_twice {leaf : U32} {b : Batch}
    (hstart : Start n₀) (hrun : Run window n₀ n)
    (hsign : next_leaf n.batch = ok (some leaf, b)) :
    leaf.val ∉ n.signed := by
  obtain ⟨hs, -, -, -⟩ := inv_run hstart hrun
  have hp := post_of_ok (next_leaf_spec _) hsign
  simp only [WP.uncurry'] at hp
  split_ifs at hp
  · obtain ⟨⟨l, hl, hlv⟩, -, -⟩ := hp
    cases hl
    intro hmem
    have := hs _ hmem
    omega
  · simp at hp

theorem every_leaf_is_in_the_window {leaf : U32} {b : Batch}
    (hstart : Start n₀) (hrun : Run window n₀ n)
    (hsign : next_leaf n.batch = ok (some leaf, b)) :
    window.first.val ≤ leaf.val ∧ leaf.val < window.limit.val := by
  obtain ⟨-, -, -, hw⟩ := inv_run hstart hrun
  have hp := post_of_ok (next_leaf_spec _) hsign
  simp only [WP.uncurry'] at hp
  split_ifs at hp with hlt
  · obtain ⟨⟨l, hl, hlv⟩, -, -⟩ := hp
    cases hl
    have := hw hlt.1
    omega
  · simp at hp

theorem signed_leaves_are_on_disk (hstart : Start n₀) (hrun : Run window n₀ n) :
    ∀ l ∈ n.signed, l < n.counter.val := by
  obtain ⟨hs, hne, hec, -⟩ := inv_run hstart hrun
  intro l hl
  have := hs l hl
  omega

theorem reserve_gives_a_leaf {size : U64} {r : Reservation} {b : Batch}
    (hstart : Start n₀) (hrun : Run window n₀ n) (hsize : 0 < size.val)
    (hr : reserve_batch n.counter size window = ok (some r))
    (hl : load_batch n.batch n.counter r window = ok b) :
    ∃ leaf b', next_leaf b = ok (some leaf, b') := by
  obtain ⟨-, hne, hec, -⟩ := inv_run hstart hrun
  have hpr := post_of_ok (reserve_batch_spec _ _ _) hr
  simp only at hpr
  obtain ⟨hfrom, hrv⟩ := hpr
  obtain ⟨hbn, hbe⟩ := post_of_ok (load_batch_spec _ _ _ _) hl
  obtain ⟨⟨leaf, b'⟩, hy, hp⟩ := WP.spec_imp_exists (next_leaf_spec b)
  simp only [WP.uncurry'] at hp
  have hlt : b.next.val < b.end.val ∧ b.next.val < 2 ^ 32 := by
    omega
  rw [if_pos hlt] at hp
  obtain ⟨⟨l, rfl, -⟩, -, -⟩ := hp
  exact ⟨l, b', hy⟩

theorem out_of_leaves_iff (counter size : U64) :
    reserve_batch counter size window = ok none ↔
      min window.limit.val (2 ^ 32) ≤ max counter.val window.first.val := by
  obtain ⟨y, hy, hp⟩ := WP.spec_imp_exists (reserve_batch_spec counter size window)
  rw [hy]
  cases y with
  | none => simpa using hp
  | some r =>
    constructor
    · intro h; cases h
    · intro h; omega

/-- `Start` holds for a new key. -/
theorem new_key_starts :
    Start { counter := 1#u64, batch := { next := 1#u64, «end» := 1#u64 }, signed := [0] } := by
  refine ⟨rfl, rfl, ?_⟩
  intro l hl
  simp at hl
  simp [hl]

end LeafCounterProofs
