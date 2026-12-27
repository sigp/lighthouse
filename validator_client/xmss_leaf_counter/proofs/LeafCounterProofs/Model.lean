import LeafCounterProofs.Functions
import LeafCounterProofs.Assumptions
import Mathlib.Logic.Relation

/-!
# A validator client with one XMSS key

A node has a counter on disk and a list of every leaf the key has signed. That list includes
leaves signed by other machines, which show up through `importKey`. Nothing is kept in memory,
so a crash changes nothing.

Each step calls the functions in `../src/lib.rs` the way the validator client does. A run is
any sequence of steps.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs

structure Node where
  /-- The counter on disk. -/
  counter : U64
  /-- Every leaf the key has signed, on this machine or another. -/
  signed : List Nat

/-- A node on startup: the counter is past every signed leaf. A new key starts with counter 1,
because leaf 0 signs the registration. -/
def Start (n : Node) : Prop :=
  ∀ l ∈ n.signed, l < n.counter.val

inductive Step (leaves : KeyLeaves) : Node → Node → Prop
  /-- Reserve a leaf, commit the new counter with the slashing protection record, then sign.
  A crash before the commit is no step. A crash after it counts the leaf as signed. -/
  | sign {n : Node} {r : Reservation}
      (h : reserve_leaf n.counter leaves = ok (some r)) :
      Step leaves n { counter := r.counter, signed := r.leaf.val :: n.signed }
  /-- Restore the database from a backup with counter `backup`, then raise it to `floor`. -/
  | restore {n : Node} {c : U64} (backup floor : U64)
      (hf : FloorAboveSigned n.signed floor.val)
      (hc : raise_counter backup floor = ok c) :
      Step leaves n { n with counter := c }
  /-- Import the key after other machines signed leaves `others` with it, and raise the counter
  to `floor`. -/
  | importKey {n : Node} {c : U64} (others : List Nat) (floor : U64)
      (hf : FloorAboveSigned (others ++ n.signed) floor.val)
      (hc : raise_counter n.counter floor = ok c) :
      Step leaves n { counter := c, signed := others ++ n.signed }

/-- Any sequence of steps. -/
def Run (leaves : KeyLeaves) : Node → Node → Prop :=
  Relation.ReflTransGen (Step leaves)

end LeafCounterProofs
