import LeafCounterProofs.Functions
import LeafCounterProofs.Assumptions
import Mathlib.Logic.Relation

/-!
# A validator client with one XMSS key

A node has a counter on disk, a batch in memory, and a list of every leaf the key has signed.
That list includes leaves signed by other machines, which show up through `importKey`.

Each step calls the functions in `../src/lib.rs` the way the validator client does. A run is
any sequence of steps.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs

structure Node where
  /-- The counter on disk. -/
  counter : U64
  /-- The batch in memory. -/
  batch : Batch
  /-- Every leaf the key has signed, on this machine or another. -/
  signed : List Nat

/-- A node on startup: an empty batch, and the counter is past every signed leaf. A new key
starts with counter 1, because leaf 0 signs the registration. -/
def Start (n : Node) : Prop :=
  n.batch.next = n.counter ∧ n.batch.end = n.counter ∧ ∀ l ∈ n.signed, l < n.counter.val

-- TODO: test that the slashing protection DB follows these steps, with a stateful proptest.
inductive Step (window : Window) : Node → Node → Prop
  /-- Sign with the next leaf of the batch. -/
  | sign {n : Node} {leaf : U32} {b : Batch}
      (h : next_leaf n.batch = ok (some leaf, b)) :
      Step window n { n with batch := b, signed := leaf.val :: n.signed }
  /-- Reserve a batch, write the new counter to disk, then load the batch. A crash before the
  write is a plain `crash`. A crash after the write is `reserve` then `crash`. -/
  | reserve {n : Node} {size : U64} {r : Reservation} {b : Batch}
      (hr : reserve_batch n.counter size window = ok (some r))
      (hl : load_batch n.batch n.counter r window = ok b) :
      Step window n { n with counter := r, batch := b }
  /-- Crash and restart. The batch is lost. The counter on disk survives. -/
  | crash {n : Node} {b : Batch}
      (h : empty_batch n.counter = ok b) :
      Step window n { n with batch := b }
  /-- Restore the database from a backup with counter `backup`, then raise it to `floor`. -/
  | restore {n : Node} {c : U64} {b : Batch} (backup floor : U64)
      (hf : FloorAboveSigned n.signed floor.val)
      (hc : raise_counter backup floor = ok c)
      (hb : empty_batch c = ok b) :
      Step window n { n with counter := c, batch := b }
  /-- Import the key after other machines signed leaves `others` with it, and raise the counter
  to `floor`. The batch is dropped. -/
  | importKey {n : Node} {c : U64} {b : Batch} (others : List Nat) (floor : U64)
      (hf : FloorAboveSigned (others ++ n.signed) floor.val)
      (hc : raise_counter n.counter floor = ok c)
      (hb : empty_batch c = ok b) :
      Step window n { counter := c, batch := b, signed := others ++ n.signed }

/-- Any sequence of steps. -/
def Run (window : Window) : Node → Node → Prop :=
  Relation.ReflTransGen (Step window)

end LeafCounterProofs
