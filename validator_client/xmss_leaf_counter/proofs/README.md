# XMSS leaf counter proofs

Lean proofs that the validator client never signs with the same XMSS leaf twice. They cover
any sequence of signs, reserves, crashes, restores and imports.

Charon and Aeneas translate `../src/lib.rs` to `LeafCounterProofs/Generated.lean`.

## The theorems

The statements are in `LeafCounterProofs/Headline.lean`. Each one takes a node that starts with
`Start` and reaches `n` by any `Run`.

| Theorem | Says |
|---|---|
| `no_leaf_signed_twice` | The next leaf `n` signs with has never been signed, on this machine or another. |
| `every_leaf_is_in_the_window` | That leaf is inside the window. |
| `signed_leaves_are_on_disk` | The counter on disk is past every signed leaf. A crash can't reuse one. |
| `reserve_gives_a_leaf` | After a reserve of at least one leaf, the next sign gets a leaf. |
| `out_of_leaves_iff` | `reserve_batch` returns `None` only when the window has no leaf left. |
| `new_key_starts` | `Start` holds for a new key. |
| `a_new_key_signs` | A new key reserves a batch and signs leaves 1, 2 and 3. |

A node that never signs satisfies the first three. The rest rule that out. The last two are in
`LeafCounterProofs/NonVacuity.lean`.

## The model

`LeafCounterProofs/Model.lean` describes a node: a counter on disk, a batch in memory, and every
leaf the key has signed. Each step calls the Rust functions the way the validator client will:

- `sign`: `next_leaf`.
- `reserve`: `reserve_batch`, write the counter to disk, then `load_batch`.
- `crash`: drop the batch and keep the counter. A crash during a reserve is `crash` before the
  write, or `reserve` then `crash` after it.
- `restore`: load a backup, then `raise_counter` to a floor.
- `importKey`: add the leaves other machines signed, `raise_counter` to a floor, and drop the
  batch.

## Assumptions

Listed in `LeafCounterProofs/Assumptions.lean`:

- The disk is durable. A crash never lowers the counter once it's written.
- The caller writes the new counter to disk before it calls `load_batch`.
- On restore or import, the floor is past every leaf the key has signed.
- Charon, Aeneas and the Lean kernel are correct.

## Not covered

- Storing the counter in SQLite. That comes in a later PR.
- Making the caller follow the order of the steps. `load_batch` has a TODO for this.

## Building

```sh
cd validator_client/xmss_leaf_counter/proofs
lake exe cache get
lake build
```

`LeafCounterProofs/Axioms.lean` prints the axioms of each theorem. Each must list only
`propext`, `Classical.choice` and `Quot.sound`. A `sorry` shows up there as `sorryAx`.

`check.sh` regenerates `Generated.lean` and fails if it changed. Then it builds and checks the
axioms. CI runs it when anything in `validator_client/xmss_leaf_counter` changes.

## After a change to `../src/lib.rs`

```sh
./extract.sh
lake build
```

`extract.sh` writes `Generated.lean`. Commit it. It needs the Charon and
Aeneas commits that match the Aeneas rev in `lakefile.toml`. Charon is
`fea3fc68d445181cf4ce094855a43a17192a2b12`.

The Rust stays in the subset Aeneas supports: no closures, no iterators, no `?`, no add that
can overflow. Use `std::cmp::max`, not `a.max(b)`. The method form doesn't build in Lean at
this Aeneas rev.
