import LeafCounterProofs.Model

/-!
# The invariant

Every signed leaf is below the counter on disk. Every step keeps this.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs

def Inv (n : Node) : Prop :=
  ∀ l ∈ n.signed, l < n.counter.val

theorem inv_step {leaves : KeyLeaves} {n n' : Node} (hinv : Inv n)
    (hstep : Step leaves n n') : Inv n' := by
  cases hstep with
  | sign h =>
    obtain ⟨-, hl, hc⟩ := post_of_ok (reserve_leaf_spec _ _) h
    intro x hx
    dsimp only at hx ⊢
    simp only [List.mem_cons] at hx
    rcases hx with rfl | hx
    · omega
    · have := hinv x hx; omega
  | restore backup floor hf hc =>
    have := post_of_ok (raise_counter_spec _ _) hc
    intro x hx; have := hf x hx; dsimp only; omega
  | importKey others floor hf hc =>
    have := post_of_ok (raise_counter_spec _ _) hc
    intro x hx; have := hf x hx; dsimp only; omega

theorem inv_run {leaves : KeyLeaves} {n₀ n : Node} (hstart : Start n₀)
    (hrun : Run leaves n₀ n) : Inv n := by
  induction hrun with
  | refl => exact hstart
  | tail _ hstep ih => exact inv_step ih hstep

end LeafCounterProofs
