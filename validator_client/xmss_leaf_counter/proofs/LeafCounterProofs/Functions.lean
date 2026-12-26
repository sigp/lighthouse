import LeafCounterProofs.Generated

/-!
# What each function does

One spec per function in `../src/lib.rs`, stated over `Nat` values. Each spec also says the
function never fails, so no add overflows.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs

/-- The counter inside a `Reservation`. -/
def Reservation.val (r : Reservation) : Nat := UScalar.val (show U64 from r)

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

theorem empty_batch_spec (counter : U64) :
    empty_batch counter ⦃ b => b.next = counter ∧ b.end = counter ⦄ := by
  unfold empty_batch
  simp

/-- Returns `none` if the window has no leaf at or past the counter. Otherwise returns the new
counter: `size` leaves past the start, capped at the end of the window. -/
theorem reserve_batch_spec (counter size : U64) (window : Window) :
    reserve_batch counter size window ⦃ r =>
      match r with
      | none => min window.limit.val (2 ^ 32) ≤ max counter.val window.first.val
      | some n =>
        max counter.val window.first.val < min window.limit.val (2 ^ 32) ∧
          n.val = min (max counter.val window.first.val + size.val)
            (min window.limit.val (2 ^ 32)) ⦄ := by
  unfold reserve_batch
  step*

theorem load_batch_spec (batch : Batch) (counter : U64) (r : Reservation) (window : Window) :
    load_batch batch counter r window ⦃ b =>
      b.next.val = max (max batch.next.val counter.val) window.first.val ∧
        b.end.val = max r.val b.next.val ⦄ := by
  unfold load_batch
  step*

/-- Returns the next leaf if the batch has one, and moves past it. Otherwise changes nothing. -/
theorem next_leaf_spec (batch : Batch) :
    next_leaf batch ⦃ leaf b =>
      if batch.next.val < batch.end.val ∧ batch.next.val < 2 ^ 32 then
        (∃ l, leaf = some l ∧ l.val = batch.next.val) ∧
          b.next.val = batch.next.val + 1 ∧ b.end = batch.end
      else leaf = none ∧ b = batch ⦄ := by
  unfold next_leaf
  step*
  · have hi : i.val = 2 ^ 32 - 1 := by simp [i_post]; decide
    have hl : leaf.val = batch.next.val := by
      rw [leaf_post]; simp [UScalar.cast_val_eq]; scalar_tac
    have : batch.next.val < batch.end.val := by scalar_tac
    have : batch.next.val < 2 ^ 32 := by scalar_tac
    simp_all
  · have hi : i.val = 2 ^ 32 - 1 := by simp [i_post]; decide
    have : ¬ batch.next.val < 2 ^ 32 := by scalar_tac
    simp_all

theorem raise_counter_spec (counter floor : U64) :
    raise_counter counter floor ⦃ c => c.val = max counter.val floor.val ⦄ := by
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
