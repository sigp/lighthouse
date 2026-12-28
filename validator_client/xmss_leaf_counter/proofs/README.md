# XMSS leaf counter proofs

Lean proofs that no XMSS leaf signs twice, on any machine whose slashing protection DB holds
the key. They cover any sequence of signs, key moves, raises, restores and DB deletes, when the
operator meets the conditions under "Assumptions". The code can't see other machines, so safety
across machines rests on those conditions. The code itself refuses one common operator mistake:
importing a key on a machine with that machine's own old export.

Charon and Aeneas translate `../src/lib.rs` to `LeafCounterProofs/Generated.lean`. Those
functions make every decision about the counter: `reserve_leaf`, `register_key`, `disable_key`
and `raise_counter`. The slashing protection DB reads the key's row, calls one of them and writes
the result in one transaction.

## The theorems

The statements are in `LeafCounterProofs/Headline.lean`. Each one takes a world that starts with
`Start` and reaches `w` by any `Run`.

| Theorem | Says |
|---|---|
| `no_leaf_signed_twice` | No leaf is in the signed list twice. |
| `next_leaf_is_new` | The next leaf any machine reserves has never been signed. |
| `one_machine_enabled` | At most one machine has the key enabled. This follows from the import condition. |
| `signed_leaves_are_on_disk` | That machine's counter on disk is past every signed leaf. |
| `stale_export_refused` | A machine where the key is disabled refuses its own exports as a floor. |
| `export_is_a_floor` | Right after `disable_key` on the machine with the key, its counter is a valid floor on any machine. |
| `export_is_past_the_import_floor` | `disable_key` right after an import returns a counter past the import's floor. |
| `disabled_key_never_signs` | `reserve_leaf` gives no leaf to a disabled key. |
| `every_leaf_is_in_the_key` | A reserved leaf is below the key's leaf count and 2^32. |
| `out_of_leaves_iff` | An enabled key runs out when its counter reaches the leaf count or 2^32. |

The safety proof uses the refusal in `register_key`: an import may use one of the machine's own
exports, and the proof needs the refusal to stay safe. `export_is_past_the_import_floor` is why
`disable_key` skips a leaf: a key that moves away and back without signing isn't refused.

A world that never signs satisfies the first four. `LeafCounterProofs/NonVacuity.lean` rules that
out. In `a_key_moves_and_comes_back`, a new key signs on machine 0 and moves to machine 1 with
the export as the floor. It signs there and comes back. On the way, machine 0 refuses its own
export. Then machine 1 restores a backup and machine 2 deletes its DB.

## The model

`LeafCounterProofs/Model.lean` describes a world: the key's row in each machine's DB, every leaf
the key has signed, and each machine's exports since its last restore or delete. Each step is one
transaction:

- `sign`: `reserve_leaf`, commit the new counter with the slashing protection record, then sign.
  A crash after the commit counts the leaf as signed.
- `disable`: `disable_key`, and hand the counter to the operator.
- `register`: `register_key` on import. A refused import is no step.
- `raise`: `raise_counter` to any floor.
- `restore`: copy a backup over the DB, then `raise_counter`.
- `delete`: remove the DB, or restore a backup without the key.

## Assumptions

Listed in `LeafCounterProofs/Assumptions.lean`. Facts about the system:

- Every signature with the key comes from `reserve_leaf` on a machine in the model, except the
  leaves the world starts with, such as leaf 0, which signs the registration.
- Each DB change is one SQLite transaction, under an exclusive lock. A crash never undoes a
  commit (`synchronous=EXTRA`, `fullfsync`).
- The caller signs only after the new counter is committed, once, with the leaf it got back.
- `every_leaf_is_in_the_key` needs the caller to pass the key's own `KeyLeaves`. No safety
  theorem needs it.
- Charon, Aeneas and Lean are correct.

What the operator must get right (the `hother` and `hf` fields in `Model.lean`):

- On import, no other machine has the key enabled. The floor is past every signed leaf, or it is
  one of this machine's own exports since its last restore or delete. The counter from
  `disable_key` on the machine that had the key is a valid floor (`export_is_a_floor`).
- On restore of a backup with the key enabled, the floor is past every signed leaf, and no other
  machine has the key enabled. The validator client doesn't run until the counter is raised.

## Not covered

- Operator mistakes the code can't see. A stale export from another machine can reuse a leaf. So
  can an export from before this machine's last restore or delete: after a restore, use only a
  new export.
- The signing path. No caller in the validator client uses these functions yet.
- The SQL in `slashing_protection` that reads and writes the row. Its proptest
  `no_leaf_twice_across_machines` runs every step against three real DBs. After each call it
  checks the row and the return value against the Rust functions.
- Making that caller sign only after the commit.

## Building

```sh
cd validator_client/xmss_leaf_counter/proofs
lake exe cache get
lake build
```

`LeafCounterProofs/Axioms.lean` prints the axioms of each theorem. Each must list only
`propext`, `Classical.choice` and `Quot.sound`. A `sorry` shows up there as `sorryAx`.

`check.sh` regenerates `Generated.lean` and fails if it differs from the commit. It fails on
`sorry`, `axiom` and similar words in the hand-written files, and on a theorem missing from
`Axioms.lean`. Then it builds and checks the axioms. CI runs it when anything in
`validator_client/xmss_leaf_counter` changes.

## After a change to `../src/lib.rs`

```sh
./extract.sh
lake build
```

`extract.sh` writes `Generated.lean`. Commit it. It needs the Charon and Aeneas commits that
match the Aeneas rev in `lakefile.toml`. Charon is `fea3fc68d445181cf4ce094855a43a17192a2b12`.

The Rust stays in the subset Aeneas supports: no closures, no iterators, no `?`, no add that can
overflow. Use `std::cmp::max`, not `a.max(b)`. The method form doesn't build in Lean at this
Aeneas rev.
