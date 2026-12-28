import LeafCounterProofs.Headline

/-!
# A key can sign, move and come back

The theorems in `Headline.lean` are true for a world that never signs. This file shows that each
kind of step can happen. A new key signs on machine 0 and moves to machine 1 with machine 0's
export as the floor. It signs there and comes back to machine 0 the same way. On the way back,
machine 0 refuses its own old export. Then machine 1 restores a disabled backup, machine 2
deletes its DB, machine 0 raises its counter and restores an enabled backup.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs

/-- A key with 2^32 leaves. -/
def fullKey : KeyLeaves := 4294967296#u64

/-- A new key: leaf 0 signs the registration, and no machine has the key yet. -/
def newKey : World := { machines := fun _ => none, signed := [0], exports := fun _ => [] }

theorem new_key_starts : Start newKey where
  unique := by rintro i j ⟨s, hs, -⟩; simp [newKey] at hs
  above := by intro i s hs; simp [newKey] at hs
  exports_below := by intro i e he; simp [newKey] at he

theorem can_sign (s : KeyState) (hen : s.enabled = true) (h : s.counter.val < 2 ^ 32) :
    ∃ r, reserve_leaf s fullKey = ok (.Ok r) ∧
      r.leaf.val = s.counter.val ∧ r.counter.val = s.counter.val + 1 := by
  obtain ⟨y, hy, hp⟩ := WP.spec_imp_exists (reserve_leaf_spec s fullKey)
  rcases y with r | e
  · exact ⟨r, hy, hp.2.2⟩
  · cases e with
    | Disabled => simp [hen] at hp
    | OutOfLeaves => simp [fullKey] at hp; omega

theorem can_register (key : Option KeyState) (floor : U64)
    (h : ∀ k, key = some k → k.enabled = false → k.counter.val < floor.val) :
    ∃ s, register_key key floor = ok (.Ok s) ∧ s.enabled = true ∧
      s.counter.val = max (key.elim 0 (fun k => k.counter.val)) floor.val := by
  obtain ⟨y, hy, hp⟩ := WP.spec_imp_exists (register_key_spec key floor)
  rcases y with s | e
  · refine ⟨s, hy, hp.1, ?_⟩
    obtain ⟨-, hc⟩ := hp
    cases key with
    | none => simp at hc ⊢; omega
    | some k => simpa using hc.1
  · obtain ⟨k, rfl, hdis, hle, -⟩ := hp
    have := h k rfl hdis
    omega

theorem can_disable (s : KeyState) (hen : s.enabled = true) (h : s.counter.val < U64.max) :
    ∃ s', disable_key s = ok s' ∧ s'.enabled = false ∧ s'.counter.val = s.counter.val + 1 := by
  obtain ⟨y, hy, hp⟩ := WP.spec_imp_exists (disable_key_spec s)
  exact ⟨y, hy, hp.1, hp.2.2.2 hen h⟩

theorem can_raise (s : KeyState) (floor : U64) :
    ∃ s', raise_counter s floor = ok s' ∧ s'.counter.val = max s.counter.val floor.val ∧
      s'.enabled = s.enabled := by
  obtain ⟨y, hy, hp⟩ := WP.spec_imp_exists (raise_counter_spec s floor)
  exact ⟨y, hy, hp⟩

theorem set_self (w : World) (i : Nat) (s : Option KeyState) : (w.set i s).machines i = s := by
  simp [World.set]

/-- A new key signs leaf 1 on machine 0, moves to machine 1 and signs leaf 3, then comes back
to machine 0 and signs leaf 5. In the middle world `w₁`, machine 0 refuses its own export. After
that, machine 1 restores a disabled backup, machine 2 deletes its DB, and machine 0 raises its
counter and restores an enabled backup. -/
theorem a_key_moves_and_comes_back :
    ∃ w₁ w, Run fullKey newKey w₁ ∧ Run fullKey w₁ w ∧
      (∃ e : U64, e.val ∈ w₁.exports 0 ∧ ∃ err, register_key (w₁.machines 0) e = ok (.Err err)) ∧
      w.signed = [5, 3, 1, 0] ∧ Enabled w 0 := by
  obtain ⟨s1, h1, he1, hc1⟩ := can_register (newKey.machines 0) 1#u64 (by simp [newKey])
  have hc1' : s1.counter.val = 1 := by simpa [newKey] using hc1
  let w1 := newKey.set 0 (some s1)
  have r1 : Run fullKey newKey w1 := Relation.ReflTransGen.single
    (Step.register 1#u64 (fun j ⟨t, ht, _⟩ => by simp [newKey] at ht)
      (Or.inl fun l hl => by simp [newKey] at hl; simp [hl]) h1)
  obtain ⟨q1, hq1, hl1, hn1⟩ := can_sign s1 he1 (by omega)
  let w2 : World := { (w1.set 0 (some { s1 with counter := q1.counter })) with
    signed := q1.leaf.val :: w1.signed }
  have r2 : Run fullKey newKey w2 := r1.tail (Step.sign (set_self _ _ _) hq1)
  let s2 : KeyState := { s1 with counter := q1.counter }
  have hm2 : w2.machines 0 = some s2 := set_self w1 0 _
  obtain ⟨s3, hd3, hdis3, hc3⟩ := can_disable s2 he1 (by simp [s2, U64.max, U64.numBits]; omega)
  let w3 : World := { (w2.set 0 (some s3)) with
    exports := Function.update w2.exports 0 (s3.counter.val :: w2.exports 0) }
  have r3 : Run fullKey newKey w3 := r2.tail (Step.disable hm2 hd3)
  obtain ⟨hfree3, habove3⟩ := export_is_a_floor new_key_starts r2 hm2 he1 hd3
  have hnone3 : w3.machines 1 = none := by
    simp [w3, w2, w1, World.set, newKey]
  obtain ⟨s4, h4, he4, hc4⟩ := can_register (w3.machines 1) s3.counter
    (by intro k hk; simp [hnone3] at hk)
  let w4 := w3.set 1 (some s4)
  have r4 : Run fullKey newKey w4 :=
    r3.tail (Step.register s3.counter (hfree3 1) (Or.inl habove3) h4)
  have hc4' : s4.counter.val = s3.counter.val := by simpa [hnone3] using hc4
  obtain ⟨q4, hq4, hl4, hn4⟩ := can_sign s4 he4 (by simp [s2] at hc3; omega)
  let w5 : World := { (w4.set 1 (some { s4 with counter := q4.counter })) with
    signed := q4.leaf.val :: w4.signed }
  have r5 : Run fullKey newKey w5 := r4.tail (Step.sign (set_self _ _ _) hq4)
  let s5 : KeyState := { s4 with counter := q4.counter }
  have hm5 : w5.machines 1 = some s5 := set_self w4 1 _
  obtain ⟨s6, hd6, hdis6, hc6⟩ := can_disable s5 he4
    (by simp [s5, s2, U64.max, U64.numBits] at hc3 ⊢; omega)
  let w6 : World := { (w5.set 1 (some s6)) with
    exports := Function.update w5.exports 1 (s6.counter.val :: w5.exports 1) }
  have r6 : Run fullKey newKey w6 := r5.tail (Step.disable hm5 hd6)
  obtain ⟨hfree6, habove6⟩ := export_is_a_floor new_key_starts r5 hm5 he4 hd6
  have hm6 : w6.machines 0 = some s3 := by
    simp [w6, w5, w4, w3, World.set]
  have hexp6 : s3.counter.val ∈ w6.exports 0 := by
    simp [w6, w5, w4, w3, World.set]
  have hstale := stale_export_refused new_key_starts r6 hexp6 hm6 hdis3 (le_refl _)
  obtain ⟨s7, h7, he7, hc7⟩ := can_register (w6.machines 0) s6.counter
    (by intro k hk _; rw [hm6] at hk; cases hk; simp [s5, s2] at hc3 hc6; omega)
  let w7 := w6.set 0 (some s7)
  have r7 : Run fullKey w6 w7 := Relation.ReflTransGen.single
    (Step.register s6.counter (hfree6 0) (Or.inl habove6) h7)
  have hc7' : s7.counter.val = s6.counter.val := by
    rw [hm6] at hc7; simp [s5, s2] at hc3 hc6 hc7 ⊢; omega
  obtain ⟨q7, hq7, hl7, hn7⟩ := can_sign s7 he7 (by simp [s5, s2] at hc3 hc6; omega)
  let w8 : World := { (w7.set 0 (some { s7 with counter := q7.counter })) with
    signed := q7.leaf.val :: w7.signed }
  have r8 : Run fullKey w6 w8 := r7.tail (Step.sign (set_self _ _ _) hq7)
  have hm8 : w8.machines 0 = some { s7 with counter := q7.counter } := set_self w7 0 _
  have habove8 := signed_leaves_are_on_disk new_key_starts (r6.trans r8) hm8 he7
  obtain ⟨s9, h9, -, -⟩ := can_raise s6 q7.counter
  let w9 := (w8.set 1 (some s9)).forget 1
  have r9 : Run fullKey w6 w9 := r8.tail
    (Step.restore s6 q7.counter (fun h => by simp [hdis6] at h) (fun _ => habove8) h9)
  let w10 := (w9.set 2 none).forget 2
  have r10 : Run fullKey w6 w10 := r9.tail (Step.delete 2)
  have hm10 : w10.machines 0 = some { s7 with counter := q7.counter } := by
    show (w9.set 2 none).machines 0 = _
    rw [set_apply, if_neg (by decide)]
    show (w8.set 1 (some s9)).machines 0 = _
    rw [set_apply, if_neg (by decide)]
    exact hm8
  obtain ⟨s11, h11, -, he11⟩ := can_raise { s7 with counter := q7.counter } q7.counter
  let w11 := w10.set 0 (some s11)
  have r11 : Run fullKey w6 w11 := r10.tail (Step.raise q7.counter hm10 h11)
  have he11' : s11.enabled = true := by rw [he11]; exact he7
  obtain ⟨s12, h12, -, he12⟩ := can_raise s11 q7.counter
  let w12 := (w11.set 0 (some s12)).forget 0
  have r12 : Run fullKey w6 w12 := r11.tail
    (Step.restore s11 q7.counter
      (fun _ j hj => one_machine_enabled new_key_starts (r6.trans r11) hj
        ⟨s11, set_self w10 0 _, he11'⟩)
      (fun _ => habove8) h12)
  refine ⟨w6, w12, r6, r12, ⟨s3.counter, hexp6, hstale⟩, ?_,
    ⟨s12, set_self w11 0 _, by rw [he12]; exact he11'⟩⟩
  simp only [w12, w11, w10, w9, w8, w7, w6, w5, w4, w3, w2, w1, World.set, World.forget, newKey]
  simp [s5, s2] at hc3 hc6
  simp only [List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_⟩ <;> scalar_tac

end LeafCounterProofs
