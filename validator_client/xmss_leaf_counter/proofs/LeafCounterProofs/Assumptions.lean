/-!
# What the proofs assume

The theorems in `Headline.lean` take these on trust.

- The disk is durable. Once the counter is committed, a crash can't lower it. SQLite with
  `synchronous=FULL` gives us this.
- The caller signs only after the new counter from `reserve_leaf` is committed.
- On restore or import, the floor is past every leaf the key has signed (`FloorAboveSigned`).
- Charon and Aeneas translate the Rust faithfully, and the Lean kernel is sound.
-/

namespace LeafCounterProofs

/-- Every leaf in `signed` is below `floor`. -/
def FloorAboveSigned (signed : List Nat) (floor : Nat) : Prop :=
  ∀ l ∈ signed, l < floor

end LeafCounterProofs
