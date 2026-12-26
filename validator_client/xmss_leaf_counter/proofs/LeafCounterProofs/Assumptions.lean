/-!
# What the proofs assume

The theorems in `Headline.lean` take these on trust.

- The disk is durable. Once the counter is written, a crash can't lower it. SQLite with
  `synchronous=FULL` gives us this. `Model.lean` writes it into the `crash` step: a crash keeps
  the counter.
- The caller calls the functions in the order of the steps in `Model.lean`. In particular, it
  writes the new counter to disk before it calls `load_batch`.
- On restore or import, the floor is past every leaf the key has signed (`FloorAboveSigned`).
- Charon and Aeneas translate the Rust faithfully, and the Lean kernel is sound.
-/

namespace LeafCounterProofs

/-- Every leaf in `signed` is below `floor`. -/
def FloorAboveSigned (signed : List Nat) (floor : Nat) : Prop :=
  ∀ l ∈ signed, l < floor

end LeafCounterProofs
