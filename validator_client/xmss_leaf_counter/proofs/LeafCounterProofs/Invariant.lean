import LeafCounterProofs.Model

/-!
# The invariant

`Start` holds after every step:

- At most one machine has the key enabled, and its counter is past every signed leaf. Disabled
  machines can have any counter: they can't sign.
- Each machine's exports are at or below its counter. So a machine where the key is disabled
  refuses its own exports, and `Step.register` can take one as its floor.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs

/-- The first two parts of `Start`. They only read `machines` and `signed`. -/
def Safe (w : World) : Prop :=
  (∀ i j, Enabled w i → Enabled w j → i = j) ∧
    ∀ i s, w.machines i = some s → s.enabled = true → FloorAboveSigned w.signed s.counter.val

/-- The third part of `Start`. -/
def ExportsBelow (w : World) : Prop :=
  ∀ i e, e ∈ w.exports i → ∃ s, w.machines i = some s ∧ e ≤ s.counter.val

theorem start_iff (w : World) : Start w ↔ Safe w ∧ ExportsBelow w :=
  ⟨fun h => ⟨⟨h.unique, h.above⟩, h.exports_below⟩, fun ⟨⟨a, b⟩, c⟩ => ⟨a, b, c⟩⟩

theorem set_apply (w : World) (i j : Nat) (s : Option KeyState) :
    (w.set i s).machines j = if j = i then s else w.machines j := by
  simp [World.set, Function.update_apply]

/-- After machine `i`'s row changes to `s`, a machine with the key enabled is `i`, if `s` is
enabled, or a machine that had it enabled before. -/
theorem enabled_set {w : World} {i j : Nat} {s : Option KeyState}
    (h : Enabled (w.set i s) j) :
    (j = i ∧ ∃ t, s = some t ∧ t.enabled = true) ∨ (j ≠ i ∧ Enabled w j) := by
  obtain ⟨t, ht, he⟩ := h
  rw [set_apply] at ht
  by_cases hji : j = i
  · simp only [hji, if_true] at ht
    exact Or.inl ⟨hji, t, ht, he⟩
  · simp only [hji, if_false] at ht
    exact Or.inr ⟨hji, t, ht, he⟩

/-- Setting machine `i` to a disabled row or no row keeps `Safe`. -/
theorem safe_set_disabled {w : World} {i : Nat} {s : Option KeyState} (hsafe : Safe w)
    (hs : ∀ t, s = some t → t.enabled = false) : Safe (w.set i s) := by
  obtain ⟨huniq, habove⟩ := hsafe
  refine ⟨?_, ?_⟩
  · intro a b ha hb
    rcases enabled_set ha with ⟨-, t, ht, he⟩ | ⟨-, ha⟩
    · simp [hs t ht] at he
    rcases enabled_set hb with ⟨-, t, ht, he⟩ | ⟨-, hb⟩
    · simp [hs t ht] at he
    exact huniq a b ha hb
  · intro j t ht he
    rw [set_apply] at ht
    split at ht
    · subst ht; simp [hs t rfl] at he
    · exact habove j t ht he

/-- Setting machine `i` to an enabled row keeps `Safe` if no other machine has the key enabled
and the new counter is past every signed leaf. -/
theorem safe_set_enabled {w : World} {i : Nat} {s : KeyState} (hsafe : Safe w)
    (hother : OnlyEnabled w i) (habove' : FloorAboveSigned w.signed s.counter.val) :
    Safe (w.set i (some s)) := by
  obtain ⟨-, habove⟩ := hsafe
  refine ⟨?_, ?_⟩
  · intro a b ha hb
    have ha' : a = i := by
      rcases enabled_set ha with ⟨h, -⟩ | ⟨-, h⟩
      · exact h
      · exact hother a h
    have hb' : b = i := by
      rcases enabled_set hb with ⟨h, -⟩ | ⟨-, h⟩
      · exact h
      · exact hother b h
    rw [ha', hb']
  · intro j t ht he
    rw [set_apply] at ht
    split at ht
    · cases ht; exact habove'
    · exact habove j t ht he

/-- Setting machine `i` to a row whose counter is at or above its exports keeps
`ExportsBelow`. -/
theorem exports_below_set {w : World} {i : Nat} {t : KeyState} (h : ExportsBelow w)
    (ht : ∀ e ∈ w.exports i, e ≤ t.counter.val) : ExportsBelow (w.set i (some t)) := by
  intro j e he
  rw [set_apply]
  by_cases hji : j = i
  · subst hji; exact ⟨t, by simp, ht e he⟩
  · simp only [hji, if_false]; exact h j e he

/-- A new DB on machine `i` keeps `ExportsBelow`: its exports are gone. -/
theorem exports_below_forget {w : World} {i : Nat} {s : Option KeyState} (h : ExportsBelow w) :
    ExportsBelow ((w.set i s).forget i) := by
  intro j e he
  by_cases hji : j = i
  · subst hji; simp [World.forget] at he
  · simp only [World.forget, Function.update_of_ne hji] at he
    obtain ⟨t, ht, hle⟩ := h j e he
    exact ⟨t, by rw [show ((w.set i s).forget i).machines j = (w.set i s).machines j from rfl,
      set_apply, if_neg hji, ht], hle⟩

theorem inv_step {leaves : KeyLeaves} {w w' : World} (hinv : Start w)
    (hstep : Step leaves w w') : Start w' := by
  rw [start_iff] at hinv ⊢
  obtain ⟨hsafe, hexp⟩ := hinv
  cases hstep with
  | @sign i s r hm h =>
    obtain ⟨hen, -, hl, hc⟩ := post_of_ok (reserve_leaf_spec _ _) h
    have hother : OnlyEnabled w i := fun j hj => hsafe.1 j i hj ⟨s, hm, hen⟩
    have hold := hsafe.2 i s hm hen
    have h' := safe_set_enabled (s := { s with counter := r.counter }) hsafe hother
      (fun l hl' => by have := hold l hl'; simp only; omega)
    refine ⟨⟨h'.1, ?_⟩, ?_⟩
    · intro j t ht he l hl'
      simp only [List.mem_cons] at hl'
      have := h'.2 j t ht he
      rw [set_apply] at ht
      split at ht
      · cases ht
        rcases hl' with rfl | hl'
        · simp only; omega
        · exact this l hl'
      · exact absurd (hsafe.1 j i ⟨t, ht, he⟩ ⟨s, hm, hen⟩) (by assumption)
    · refine exports_below_set (t := { s with counter := r.counter }) hexp ?_
      intro e he
      obtain ⟨k, hk, hle⟩ := hexp i e he
      rw [hm] at hk; cases hk
      simp only; omega
  | @disable i s s' hm h =>
    obtain ⟨hdis, hle, -⟩ := post_of_ok (disable_key_spec _) h
    refine ⟨safe_set_disabled hsafe (fun t ht => by cases ht; exact hdis), ?_⟩
    intro j e he
    by_cases hji : j = i
    · subst hji
      simp only [Function.update_self, List.mem_cons] at he
      refine ⟨s', by simp [World.set], ?_⟩
      rcases he with rfl | he
      · exact le_refl _
      · obtain ⟨k, hk, hle'⟩ := hexp j e he
        rw [hm] at hk; cases hk; omega
    · simp only [Function.update_of_ne hji] at he
      obtain ⟨t, ht, hle'⟩ := hexp j e he
      exact ⟨t, by simp [World.set, Function.update_of_ne hji, ht], hle'⟩
  | @register i s floor hother hf h =>
    obtain ⟨hen, hc⟩ := post_of_ok (register_key_spec _ _) h
    refine ⟨safe_set_enabled hsafe hother ?_, exports_below_set hexp ?_⟩
    · rcases hf with hf | hf
      · intro l hl
        have := hf l hl
        revert hc
        cases w.machines i <;> intro hc
        · simp only at hc; omega
        · simp only at hc; omega
      · obtain ⟨k, hk, hle⟩ := hexp i _ hf
        rw [hk] at hc
        obtain ⟨hc, hlt⟩ := hc
        cases hke : k.enabled
        · have := hlt hke; omega
        · intro l hl
          have := hsafe.2 i k hk hke l hl
          omega
    · intro e he
      obtain ⟨k, hk, hle⟩ := hexp i e he
      rw [hk] at hc
      omega
  | @raise i s s' floor hm h =>
    obtain ⟨hc, he⟩ := post_of_ok (raise_counter_spec _ _) h
    refine ⟨?_, exports_below_set hexp ?_⟩
    · by_cases hen : s'.enabled = true
      · have hsen : s.enabled = true := he ▸ hen
        refine safe_set_enabled hsafe (fun j hj => hsafe.1 j i hj ⟨s, hm, hsen⟩) ?_
        intro l hl
        have := hsafe.2 i s hm hsen l hl
        omega
      · exact safe_set_disabled hsafe (fun t ht => by cases ht; simpa using hen)
    · intro e he'
      obtain ⟨k, hk, hle⟩ := hexp i e he'
      rw [hm] at hk; cases hk; omega
  | @restore i s backup floor hother hf h =>
    obtain ⟨hc, he⟩ := post_of_ok (raise_counter_spec _ _) h
    refine ⟨?_, exports_below_forget hexp⟩
    by_cases hen : s.enabled = true
    · exact safe_set_enabled hsafe (hother (he ▸ hen))
        (fun l hl => by have := hf (he ▸ hen) l hl; omega)
    · exact safe_set_disabled hsafe (fun t ht => by cases ht; simpa using hen)
  | delete i =>
    exact ⟨safe_set_disabled hsafe (fun t ht => by cases ht), exports_below_forget hexp⟩

theorem inv_run {leaves : KeyLeaves} {w₀ w : World} (hstart : Start w₀)
    (hrun : Run leaves w₀ w) : Start w := by
  induction hrun with
  | refl => exact hstart
  | tail _ hstep ih => exact inv_step ih hstep

end LeafCounterProofs
