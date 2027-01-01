import LeafCounterProofs.Invariant

/-!
# The headline theorems

Take a world that starts with `Start` and runs any sequence of signs, disables, imports, raises,
restores and deletes, on any machines (`Run`, in `Model.lean`). Each import and restore meets
the conditions in `Assumptions.lean`. Then:

- `no_leaf_signed_twice`: no leaf is in the signed list twice.
- `next_leaf_is_new`: the next leaf any machine reserves has never been signed.
- `one_machine_enabled`: at most one machine has the key enabled.
- `signed_leaves_are_on_disk`: that machine's counter on disk is past every signed leaf.
- `stale_export_refused`: a machine where the key is disabled refuses its own exports as a
  floor. An import may use one of them by mistake, and the run stays safe because of this.
- `export_is_a_floor`: right after `disable_key` on the machine that has the key enabled, its
  counter is a floor that meets the import conditions on any machine.
- `export_is_past_the_import_floor`: `disable_key` right after an import returns a counter past
  the import's floor. So a key that moves away and back without signing isn't refused.
- `disabled_key_never_signs`, `every_leaf_is_in_the_key` and `out_of_leaves_iff` are about one
  call to `reserve_leaf`.

`NonVacuity.lean` shows a key that signs, moves to another machine, signs there, and comes back.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs

variable {leaves : KeyLeaves} {w₀ w : World}

theorem next_leaf_is_new {i : Nat} {s : KeyState} {r : Reservation}
    (hstart : Start w₀) (hrun : Run leaves w₀ w) (hm : w.machines i = some s)
    (hsign : reserve_leaf s leaves = ok (.Ok r)) :
    r.leaf.val ∉ w.signed := by
  obtain ⟨hen, -, hl, -⟩ := post_of_ok (reserve_leaf_spec _ _) hsign
  intro hmem
  have := (inv_run hstart hrun).above i s hm hen _ hmem
  omega

theorem no_leaf_signed_twice (hstart : Start w₀) (hnodup : w₀.signed.Nodup)
    (hrun : Run leaves w₀ w) : w.signed.Nodup := by
  induction hrun with
  | refl => exact hnodup
  | @tail w₁ w₂ hrun₁ hstep ih =>
    cases hstep with
    | sign hm h => exact List.nodup_cons.mpr ⟨next_leaf_is_new hstart hrun₁ hm h, ih⟩
    | disable => exact ih
    | register => exact ih
    | raise => exact ih
    | restore => exact ih
    | delete => exact ih

theorem one_machine_enabled {i j : Nat} (hstart : Start w₀) (hrun : Run leaves w₀ w)
    (hi : Enabled w i) (hj : Enabled w j) : i = j :=
  (inv_run hstart hrun).unique i j hi hj

theorem signed_leaves_are_on_disk {i : Nat} {s : KeyState} (hstart : Start w₀)
    (hrun : Run leaves w₀ w) (hm : w.machines i = some s) (hen : s.enabled = true) :
    ∀ l ∈ w.signed, l < s.counter.val :=
  (inv_run hstart hrun).above i s hm hen

/-- A machine where the key is disabled refuses a floor at or below any of its own exports since
its last restore or delete. -/
theorem stale_export_refused {i : Nat} {s : KeyState} {e : Nat} {floor : U64}
    (hstart : Start w₀) (hrun : Run leaves w₀ w) (he : e ∈ w.exports i)
    (hm : w.machines i = some s) (hdis : s.enabled = false) (hle : floor.val ≤ e) :
    ∃ err, register_key (w.machines i) floor = ok (.Err err) := by
  obtain ⟨k, hk, hek⟩ := (inv_run hstart hrun).exports_below i e he
  rw [hm] at hk; cases hk
  rw [hm]
  obtain ⟨y, hy, hp⟩ := WP.spec_imp_exists (register_key_spec (some s) floor)
  cases y with
  | Ok t =>
    obtain ⟨-, -, hlt⟩ := hp
    have := hlt hdis
    omega
  | Err err => exact ⟨err, hy⟩

/-- Disable the key on the machine that has it enabled. Then the next step can import it on any
machine `j` with the returned counter as the floor: no machine has the key enabled, and the floor
is past every signed leaf. These are the conditions of `Step.register`. -/
theorem export_is_a_floor {i : Nat} {s s' : KeyState} (hstart : Start w₀)
    (hrun : Run leaves w₀ w) (hm : w.machines i = some s) (hen : s.enabled = true)
    (hdis : disable_key s = ok s') :
    (∀ j, OnlyEnabled (w.set i (some s')) j) ∧ FloorAboveSigned w.signed s'.counter.val := by
  have hinv := inv_run hstart hrun
  obtain ⟨hdis', hle, -⟩ := post_of_ok (disable_key_spec _) hdis
  refine ⟨?_, ?_⟩
  · intro j k hk
    rcases enabled_set hk with ⟨-, t, ht, he⟩ | ⟨hki, hk⟩
    · cases ht; simp [hdis'] at he
    · exact absurd (hinv.unique k i hk ⟨s, hm, hen⟩) hki
  · intro l hl
    have := hinv.above i s hm hen l hl
    omega

/-- Import with `floor`, then disable. The returned counter is past `floor`, so the machine the
key came from accepts it, even if the key signed nothing in between. This is why `disable_key`
skips a leaf. -/
theorem export_is_past_the_import_floor {key : Option KeyState} {floor : U64} {s s' : KeyState}
    (hreg : register_key key floor = ok (.Ok s)) (hdis : disable_key s = ok s')
    (hmax : s.counter.val < U64.max) : floor.val < s'.counter.val := by
  obtain ⟨hen, hc⟩ := post_of_ok (register_key_spec _ _) hreg
  obtain ⟨-, -, -, hinc⟩ := post_of_ok (disable_key_spec _) hdis
  have := hinc hen hmax
  cases key with
  | none => simp only at hc; omega
  | some k => obtain ⟨hc, -⟩ := hc; omega

/-- A disabled key gets no leaf. -/
theorem disabled_key_never_signs {s : KeyState} {r : Reservation}
    (hsign : reserve_leaf s leaves = ok (.Ok r)) : s.enabled = true :=
  (post_of_ok (reserve_leaf_spec _ _) hsign).1

theorem every_leaf_is_in_the_key {s : KeyState} {r : Reservation}
    (hsign : reserve_leaf s leaves = ok (.Ok r)) :
    r.leaf.val < leaves.val ∧ r.leaf.val < 2 ^ 32 := by
  obtain ⟨-, hlt, hl, -⟩ := post_of_ok (reserve_leaf_spec _ _) hsign
  omega

/-- An enabled key is out of leaves when its counter reaches the key's leaf count, or 2^32,
whichever is smaller. -/
theorem out_of_leaves_iff (s : KeyState) :
    reserve_leaf s leaves = ok (.Err .OutOfLeaves) ↔
      s.enabled = true ∧ min leaves.val (2 ^ 32) ≤ s.counter.val := by
  obtain ⟨y, hy, hp⟩ := WP.spec_imp_exists (reserve_leaf_spec s leaves)
  rw [hy]
  rcases y with r | e
  · constructor
    · intro h; cases h
    · intro h; obtain ⟨-, hlt, -⟩ := hp; omega
  · cases e with
    | Disabled =>
      constructor
      · intro h; cases h
      · intro h; simp [hp] at h
    | OutOfLeaves => simpa using hp

end LeafCounterProofs
