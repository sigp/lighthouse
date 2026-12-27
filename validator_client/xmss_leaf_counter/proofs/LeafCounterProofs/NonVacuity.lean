import LeafCounterProofs.Headline

/-!
# A node can sign

The theorems in `Headline.lean` are true for a node that never signs. This file shows a new key
signs leaves 1, 2 and 3, so the steps of `Model.lean` can happen.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs

/-- A key with 2^32 leaves. -/
def fullKey : KeyLeaves := 4294967296#u64

/-- A new key: leaf 0 signs the registration, so it's signed and the counter is 1. -/
def newKey : Node := { counter := 1#u64, signed := [0] }

theorem new_key_starts : Start newKey := by
  intro l hl
  simp [newKey] at hl
  simp [newKey, hl]

/-- A node with counter `c` below 2^32 can sign leaf `c`. -/
theorem can_sign (n : Node) (h : n.counter.val < 2 ^ 32) :
    ∃ r, reserve_leaf n.counter fullKey = ok (some r) ∧
      r.leaf.val = n.counter.val ∧ r.counter.val = n.counter.val + 1 := by
  obtain ⟨y, hy, hp⟩ := WP.spec_imp_exists (reserve_leaf_spec n.counter fullKey)
  cases y with
  | none => simp [fullKey] at hp; omega
  | some r => exact ⟨r, hy, hp.2⟩

/-- A new key signs leaves 1, 2 and 3. -/
theorem a_new_key_signs : ∃ n, Run fullKey newKey n ∧ n.signed = [3, 2, 1, 0] := by
  obtain ⟨r1, h1, hl1, hc1⟩ := can_sign newKey (by simp [newKey])
  let n1 : Node := { counter := r1.counter, signed := r1.leaf.val :: newKey.signed }
  obtain ⟨r2, h2, hl2, hc2⟩ := can_sign n1 (by simp [n1, newKey] at hc1 ⊢; omega)
  let n2 : Node := { counter := r2.counter, signed := r2.leaf.val :: n1.signed }
  obtain ⟨r3, h3, hl3, -⟩ := can_sign n2 (by simp [n2, n1, newKey] at hc1 hc2 ⊢; omega)
  let n3 : Node := { counter := r3.counter, signed := r3.leaf.val :: n2.signed }
  refine ⟨n3, ?_, ?_⟩
  · exact (((Relation.ReflTransGen.single (Step.sign h1)).tail (Step.sign h2)).tail
      (Step.sign h3))
  · simp only [n3, n2, n1, newKey] at hl1 hl2 hl3 hc1 hc2 ⊢
    simp only [hl1, hl2, hl3]
    simp_all

end LeafCounterProofs
