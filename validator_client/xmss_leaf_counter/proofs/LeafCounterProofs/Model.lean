import LeafCounterProofs.Functions
import LeafCounterProofs.Assumptions
import Mathlib.Logic.Relation
import Mathlib.Logic.Function.Basic

/-!
# Validator clients that share one XMSS key

Each machine has a slashing protection DB with a row for the key, or no row. The row is a
`KeyState`: a counter and whether the key is enabled. The world also lists every leaf the key
has signed on any machine, and the counters each machine's `disable_key` returned since its last
restore or delete. Nothing is kept in memory.

Each step is one DB transaction: read the row, call a function in `../src/lib.rs`, write the
result. A crash before the commit is no step. A run is any sequence of steps.

The fields named `hother` and `hf` are what the operator must get right. `Assumptions.lean`
explains them.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs

structure World where
  /-- The key's row in each machine's DB, or `none` if the DB has no row. -/
  machines : Nat → Option KeyState
  /-- Every leaf the key has signed, on any machine. -/
  signed : List Nat
  /-- The counters each machine's `disable_key` returned since its last restore or delete. -/
  exports : Nat → List Nat

/-- Machine `i` has the key enabled. -/
def Enabled (w : World) (i : Nat) : Prop :=
  ∃ s, w.machines i = some s ∧ s.enabled = true

/-- No machine other than `i` has the key enabled. -/
def OnlyEnabled (w : World) (i : Nat) : Prop :=
  ∀ j, Enabled w j → j = i

/-- Machine `i`'s row is now `s`. -/
def World.set (w : World) (i : Nat) (s : Option KeyState) : World :=
  { w with machines := Function.update w.machines i s }

/-- Machine `i` has a new DB, so its old exports no longer apply to it. -/
def World.forget (w : World) (i : Nat) : World :=
  { w with exports := Function.update w.exports i [] }

inductive Step (leaves : KeyLeaves) : World → World → Prop
  /-- Reserve a leaf on machine `i`, commit the new counter with the slashing protection
  record, then sign. A crash after the commit counts the leaf as signed. -/
  | sign {w : World} {i : Nat} {s : KeyState} {r : Reservation}
      (hm : w.machines i = some s)
      (h : reserve_leaf s leaves = ok (.Ok r)) :
      Step leaves w
        { (w.set i (some { s with counter := r.counter })) with
          signed := r.leaf.val :: w.signed }
  /-- Disable the key on machine `i`, and hand its counter to the operator. -/
  | disable {w : World} {i : Nat} {s s' : KeyState}
      (hm : w.machines i = some s)
      (h : disable_key s = ok s') :
      Step leaves w
        { (w.set i (some s')) with
          exports := Function.update w.exports i (s'.counter.val :: w.exports i) }
  /-- Import the key on machine `i` with `floor`. The floor is past every signed leaf, or it is
  one of this machine's own exports. A refused import is no step. -/
  | register {w : World} {i : Nat} {s : KeyState} (floor : U64)
      (hother : OnlyEnabled w i)
      (hf : FloorAboveSigned w.signed floor.val ∨ floor.val ∈ w.exports i)
      (h : register_key (w.machines i) floor = ok (.Ok s)) :
      Step leaves w (w.set i (some s))
  /-- Raise the counter of machine `i` to any `floor`. -/
  | raise {w : World} {i : Nat} {s s' : KeyState} (floor : U64)
      (hm : w.machines i = some s)
      (h : raise_counter s floor = ok s') :
      Step leaves w (w.set i (some s'))
  /-- Replace machine `i`'s DB with a backup, whose row is `backup`, and raise its counter to
  `floor` before the validator client starts. A disabled backup needs no particular floor. -/
  | restore {w : World} {i : Nat} {s : KeyState} (backup : KeyState) (floor : U64)
      (hother : backup.enabled = true → OnlyEnabled w i)
      (hf : backup.enabled = true → FloorAboveSigned w.signed floor.val)
      (h : raise_counter backup floor = ok s) :
      Step leaves w ((w.set i (some s)).forget i)
  /-- Delete machine `i`'s DB, or restore a backup without the key. -/
  | delete {w : World} (i : Nat) :
      Step leaves w ((w.set i none).forget i)

/-- Any sequence of steps. -/
def Run (leaves : KeyLeaves) : World → World → Prop :=
  Relation.ReflTransGen (Step leaves)

/-- A world to start from. -/
structure Start (w : World) : Prop where
  /-- At most one machine has the key enabled. -/
  unique : ∀ i j, Enabled w i → Enabled w j → i = j
  /-- Its counter is past every signed leaf. -/
  above : ∀ i s, w.machines i = some s → s.enabled = true → FloorAboveSigned w.signed s.counter.val
  /-- Each machine's exports are at or below its counter. -/
  exports_below : ∀ i e, e ∈ w.exports i → ∃ s, w.machines i = some s ∧ e ≤ s.counter.val

end LeafCounterProofs
