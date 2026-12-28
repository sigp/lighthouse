/-!
# What the proofs assume

The theorems in `Headline.lean` take these on trust.

Facts about the system:

- Every signature with the key comes from `reserve_leaf` on a machine in the model, except the
  leaves a world starts with, such as leaf 0, which signs the registration.
- Each DB change is one SQLite transaction. Transactions don't interleave: the DB takes an
  exclusive lock. Once committed, a crash can't undo one: the DB sets `synchronous=EXTRA` and
  `fullfsync`.
- The caller signs only after the new counter from `reserve_leaf` is committed. It signs with the
  leaf it got back, once.
- Every call for the key passes the same `KeyLeaves`, the key's leaf count.
- Charon and Aeneas translate the Rust faithfully, and Lean checks proofs correctly.

What the operator must get right. These are the fields named `hother` and `hf` in
`Model.lean`:

- `Step.register`: no other machine has the key enabled. The floor is past every signed leaf, or
  it is one of this machine's own exports since its last restore or delete.
  `export_is_a_floor` proves the first case holds right after `disable_key` on the machine that
  had the key. In the second case, `register_key` refuses the floor if the key is disabled.
- `Step.restore`: the floor is past every signed leaf. If the backup has the key enabled, no
  other machine has it enabled. The validator client doesn't run between copying the backup and
  raising its counter.
-/

namespace LeafCounterProofs

/-- Every leaf in `signed` is below `floor`. -/
def FloorAboveSigned (signed : List Nat) (floor : Nat) : Prop :=
  ∀ l ∈ signed, l < floor

end LeafCounterProofs
