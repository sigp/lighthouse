# XMSS leaf counter proofs

Lean proofs that the validator client never signs with the same XMSS leaf twice. They cover
any sequence of signs, crashes, restores and imports.

Charon and Aeneas translate `../src/lib.rs` to `LeafCounterProofs/Generated.lean`.

## The theorems

The statements are in `LeafCounterProofs/Headline.lean`. Each one takes a node that starts with
`Start` and reaches `n` by any `Run`.

| Theorem | Says |
|---|---|
| `no_leaf_signed_twice` | The next leaf `n` signs with has never been signed, on this machine or another. |
| `every_leaf_is_in_the_key` | That leaf is in the key. |
| `signed_leaves_are_on_disk` | The counter on disk is past every signed leaf. A crash can't reuse one. |
| `out_of_leaves_iff` | `reserve_leaf` returns `None` only when the key has no leaf left. |
| `new_key_starts` | `Start` holds for a new key. |
| `a_new_key_signs` | A new key signs leaves 1, 2 and 3. |

A node that never signs satisfies the first three. The rest rule that out. The last two are in
`LeafCounterProofs/NonVacuity.lean`.

## The model

`LeafCounterProofs/Model.lean` describes a node: a counter on disk and every leaf the key has
signed. Nothing is in memory, so a crash changes nothing. Each step calls the Rust functions the
way the validator client does:

- `sign`: `reserve_leaf`, commit the new counter with the slashing protection record, then sign.
  A crash after the commit counts the leaf as signed.
- `restore`: load a backup, then `raise_counter` to a floor.
- `importKey`: add the leaves other machines signed, then `raise_counter` to a floor.

## Assumptions

Listed in `LeafCounterProofs/Assumptions.lean`:

- The disk is durable. A crash never lowers the counter once it's committed.
- The caller signs only after the new counter is committed.
- On restore or import, the floor is past every leaf the key has signed.
- Charon, Aeneas and the Lean kernel are correct.

## Not covered

- The SQLite code in `slashing_protection`. Its proptest runs the same steps against a real DB.
- Making the caller sign only after the commit.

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
