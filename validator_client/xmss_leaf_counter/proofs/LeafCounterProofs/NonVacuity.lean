import LeafCounterProofs.Headline

/-!
# A node can sign

The theorems in `Headline.lean` are true for a node that never signs. This file shows a new key
reserves a batch and signs leaves 1, 2 and 3, so the steps of `Model.lean` can happen.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs

/-- Leaf 0 signs the registration, so the window starts at leaf 1. -/
def fullWindow : Window := { first := 1#u64, limit := 4294967296#u64 }

/-- A new key: leaf 0 is signed, and the counter is 1. -/
def newKey : Node := { counter := 1#u64, batch := { next := 1#u64, «end» := 1#u64 }, signed := [0] }

theorem new_key_starts : Start newKey := by
  refine ⟨rfl, rfl, ?_⟩
  intro l hl
  simp [newKey] at hl
  simp [newKey, hl]

/-- A new key reserves 3 leaves, then signs leaves 1, 2 and 3. -/
theorem a_new_key_signs : ∃ n, Run fullWindow newKey n ∧ n.signed = [3, 2, 1, 0] := by
  -- Reserve 3 leaves: the new counter is 4, and the batch is leaves 1 to 3.
  obtain ⟨r, hr, hpr⟩ := WP.spec_imp_exists (reserve_batch_spec 1#u64 3#u64 fullWindow)
  cases r with
  | none => simp [fullWindow] at hpr
  | some r =>
  simp only [fullWindow] at hpr
  obtain ⟨-, hrv⟩ := hpr
  obtain ⟨b1, hl, hb1n, hb1e⟩ :=
    WP.spec_imp_exists (load_batch_spec newKey.batch newKey.counter r fullWindow)
  -- Sign three times.
  have hsign : ∀ b : Batch, b.next.val < b.end.val → b.next.val < 2 ^ 32 →
      ∃ l b', next_leaf b = ok (some l, b') ∧ l.val = b.next.val ∧
        b'.next.val = b.next.val + 1 ∧ b'.end = b.end := by
    intro b h1 h2
    obtain ⟨⟨l, b'⟩, hy, hp⟩ := WP.spec_imp_exists (next_leaf_spec b)
    simp only [WP.uncurry'] at hp
    rw [if_pos ⟨h1, h2⟩] at hp
    obtain ⟨⟨l, rfl, hlv⟩, hn, he⟩ := hp
    exact ⟨l, b', hy, hlv, hn, he⟩
  simp only [newKey, fullWindow] at hb1n hb1e hl hr
  obtain ⟨l1, b2, h1, hl1, hb2n, hb2e⟩ := hsign b1 (by simp_all) (by simp_all)
  obtain ⟨l2, b3, h2, hl2, hb3n, hb3e⟩ := hsign b2 (by simp_all) (by simp_all)
  obtain ⟨l3, b4, h3, hl3, -, -⟩ := hsign b3 (by simp_all) (by simp_all)
  let n1 : Node := { counter := r, batch := b1, signed := [0] }
  let n2 : Node := { n1 with batch := b2, signed := l1.val :: n1.signed }
  let n3 : Node := { n2 with batch := b3, signed := l2.val :: n2.signed }
  let n4 : Node := { n3 with batch := b4, signed := l3.val :: n3.signed }
  refine ⟨n4, ?_, ?_⟩
  · have s1 : Step fullWindow newKey n1 := Step.reserve (size := 3#u64) hr hl
    have s2 : Step fullWindow n1 n2 := Step.sign h1
    have s3 : Step fullWindow n2 n3 := Step.sign h2
    have s4 : Step fullWindow n3 n4 := Step.sign h3
    exact (((Relation.ReflTransGen.single s1).tail s2).tail s3).tail s4
  · simp only [n4, n3, n2, n1, hl1, hl2, hl3]
    simp_all

end LeafCounterProofs
