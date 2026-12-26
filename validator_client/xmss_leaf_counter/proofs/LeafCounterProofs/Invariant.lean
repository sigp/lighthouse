import LeafCounterProofs.Model

/-!
# The invariant

Every signed leaf is below the batch, the batch is below the counter on disk, and a non-empty
batch is inside the window. Every step keeps this.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs

def Inv (window : Window) (n : Node) : Prop :=
  (∀ l ∈ n.signed, l < n.batch.next.val) ∧
  n.batch.next.val ≤ n.batch.end.val ∧
  n.batch.end.val ≤ n.counter.val ∧
  (n.batch.next.val < n.batch.end.val →
    window.first.val ≤ n.batch.next.val ∧ n.batch.end.val ≤ window.limit.val)

theorem inv_start {window : Window} {n : Node} (h : Start n) : Inv window n := by
  obtain ⟨hn, he, hs⟩ := h
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro l hl; rw [hn]; exact hs l hl
  · rw [hn, he]
  · rw [he]
  · intro hlt; rw [hn, he] at hlt; omega

theorem inv_step {window : Window} {n n' : Node} (hinv : Inv window n)
    (hstep : Step window n n') : Inv window n' := by
  obtain ⟨hs, hne, hec, hw⟩ := hinv
  cases hstep with
  | sign h =>
    rename_i leaf b
    have hp := post_of_ok (next_leaf_spec _) h
    simp only [WP.uncurry'] at hp
    split_ifs at hp with hlt
    · obtain ⟨⟨l, hl, hlv⟩, hbn, hbe⟩ := hp
      cases hl
      unfold Inv; dsimp only
      refine ⟨?_, ?_, ?_, ?_⟩
      · intro x hx
        simp only [List.mem_cons] at hx
        rcases hx with rfl | hx
        · simp only [hbn, hlv]; omega
        · have := hs x hx; simp only [hbn]; omega
      · simp only [hbn, hbe]; omega
      · simp only [hbe]; omega
      · intro _; have := hw hlt.1; simp only [hbn, hbe]; omega
    · simp at hp
  | reserve hr hl =>
    have hpr := post_of_ok (reserve_batch_spec _ _ _) hr
    have hpl := post_of_ok (load_batch_spec _ _ _ _) hl
    simp only at hpr
    obtain ⟨hfrom, hrv⟩ := hpr
    obtain ⟨hbn, hbe⟩ := hpl
    unfold Inv; dsimp only
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro x hx; have := hs x hx; simp only [hbn]; omega
    · omega
    · omega
    · intro _; omega
  | crash h =>
    have hp := post_of_ok (empty_batch_spec _) h
    obtain ⟨hbn, hbe⟩ := hp
    unfold Inv; dsimp only
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro x hx; have := hs x hx; simp only [hbn]; omega
    · simp only [hbn, hbe]; omega
    · simp only [hbe]; omega
    · intro hlt; simp only [hbn, hbe] at hlt; omega
  | restore backup floor hf hc hb =>
    have hpc := post_of_ok (raise_counter_spec _ _) hc
    obtain ⟨hbn, hbe⟩ := post_of_ok (empty_batch_spec _) hb
    unfold Inv; dsimp only
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro x hx; have := hf x hx; simp only [hbn]; omega
    · simp only [hbn, hbe]; omega
    · simp only [hbe]; omega
    · intro hlt; simp only [hbn, hbe] at hlt; omega
  | importKey others floor hf hc hb =>
    have hpc := post_of_ok (raise_counter_spec _ _) hc
    obtain ⟨hbn, hbe⟩ := post_of_ok (empty_batch_spec _) hb
    unfold Inv; dsimp only
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro x hx; have := hf x hx; simp only [hbn]; omega
    · simp only [hbn, hbe]; omega
    · simp only [hbe]; omega
    · intro hlt; simp only [hbn, hbe] at hlt; omega

theorem inv_run {window : Window} {n₀ n : Node} (hstart : Start n₀) (hrun : Run window n₀ n) :
    Inv window n := by
  induction hrun with
  | refl => exact inv_start hstart
  | tail _ hstep ih => exact inv_step ih hstep

end LeafCounterProofs
