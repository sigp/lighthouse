import LeafCounterProofs.Generated

/-!
# What each function does

One spec per function in `../src/lib.rs`, stated over `Nat` values. Each spec also says the
function never fails, so no add overflows. `reserve_leaf_spec` says the leaf equals the counter,
so the cast to `u32` doesn't truncate.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs

/-- The number of leaves in a `KeyLeaves`. -/
def KeyLeaves.val (k : KeyLeaves) : Nat := UScalar.val (show U64 from k)

@[step]
theorem leaves_spec : LEAVES ⦃ x => x.val = 2 ^ 32 ⦄ := by
  unfold LEAVES
  step*

@[step]
theorem max_spec (x y : U64) :
    core.cmp.max core.cmp.OrdU64 x y ⦃ r => r.val = max x.val y.val ⦄ := by
  simp [core.cmp.max, liftFun2]

@[step]
theorem min_spec (x y : U64) :
    core.cmp.min core.cmp.OrdU64 x y ⦃ r => r.val = min x.val y.val ⦄ := by
  simp [core.cmp.min, liftFun2]

/-- A disabled key gets no leaf. An enabled key at or past its last leaf is out of leaves.
Otherwise the key gets the leaf at its counter, and the counter one past it. -/
theorem reserve_leaf_spec (key : KeyState) (leaves : KeyLeaves) :
    reserve_leaf key leaves ⦃ r =>
      match r with
      | .Err .Disabled => key.enabled = false
      | .Err .OutOfLeaves => key.enabled = true ∧ min leaves.val (2 ^ 32) ≤ key.counter.val
      | .Ok r =>
        key.enabled = true ∧ key.counter.val < min leaves.val (2 ^ 32) ∧
          r.leaf.val = key.counter.val ∧ r.counter.val = key.counter.val + 1 ⦄ := by
  unfold reserve_leaf
  step*

/-- A machine without the key starts at `floor`. A machine with the key raises its counter to
`floor`, unless the key is disabled and `floor` is at or below its counter. -/
theorem register_key_spec (key : Option KeyState) (floor : U64) :
    register_key key floor ⦃ r =>
      match r with
      | .Ok s =>
        s.enabled = true ∧
          match key with
          | none => s.counter.val = floor.val
          | some k =>
            s.counter.val = max k.counter.val floor.val ∧
              (k.enabled = false → k.counter.val < floor.val)
      | .Err e =>
        ∃ k, key = some k ∧ k.enabled = false ∧ floor.val ≤ k.counter.val ∧
          e.counter = k.counter ⦄ := by
  unfold register_key
  step*

/-- Disabling leaves a disabled key as it is. It disables an enabled key and moves its counter
up by one, unless the counter is at `u64::MAX`. The counter never goes down. -/
theorem disable_key_spec (key : KeyState) :
    disable_key key ⦃ s =>
      s.enabled = false ∧ key.counter.val ≤ s.counter.val ∧
        (key.enabled = false → s = key) ∧
        (key.enabled = true → key.counter.val < U64.max → s.counter.val = key.counter.val + 1) ⦄ := by
  unfold disable_key
  step*
  all_goals
    have : (core.num.U64.MAX).val = U64.max := by simp [U64.max, U64.rMax, U64.numBits]
    scalar_tac

theorem raise_counter_spec (key : KeyState) (floor : U64) :
    raise_counter key floor ⦃ s =>
      s.counter.val = max key.counter.val floor.val ∧ s.enabled = key.enabled ⦄ := by
  unfold raise_counter
  step*

/-- Reads a spec at a result we already have. -/
theorem post_of_ok {α} {m : Result α} {P : α → Prop} {x : α}
    (h : m ⦃ y => P y ⦄) (hx : m = ok x) : P x := by
  obtain ⟨y, hy, hp⟩ := WP.spec_imp_exists h
  rw [hx] at hy
  cases hy
  exact hp

end LeafCounterProofs
