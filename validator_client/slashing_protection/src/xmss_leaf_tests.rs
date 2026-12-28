//! Tests for the XMSS leaf counter in the slashing protection DB.
#![cfg(test)]

use crate::test_utils::pubkey;
use crate::*;
use proptest::prelude::*;
use rayon::prelude::*;
use std::collections::HashSet;
use std::path::Path;
use tempfile::tempdir;
use types::{Epoch, Slot};
use xmss::XmssPublicKey;
use xmss_leaf_counter::{KeyLeaves, LeafIndex};

const FULL_KEY: KeyLeaves = KeyLeaves(1 << 32);

fn key(i: u8) -> XmssPublicKey {
    XmssPublicKey::from_bytes(&[i; xmss::XMSS_PUBLIC_KEY_BYTES_LEN]).unwrap()
}

fn counter(db: &SlashingDatabase, key: &XmssPublicKey) -> u64 {
    db.with_transaction(|txn| db.get_xmss_leaf_counter_in_txn(txn, key))
        .unwrap()
}

fn sign(db: &SlashingDatabase, key: &XmssPublicKey) -> Result<LeafIndex, NotSafe> {
    db.reserve_xmss_leaf(key, FULL_KEY)
}

/// A new DB with keys 0 and 1 registered. Leaf 0 signs the registration, so they start at 1.
fn new_db(path: &Path) -> SlashingDatabase {
    let db = SlashingDatabase::create(path).unwrap();
    for i in 0..2 {
        db.register_xmss_key(&key(i), 1).unwrap();
    }
    db
}

#[test]
fn reserves_leaves_in_order() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let k = key(0);

    for expected in 1..6 {
        assert_eq!(sign(&db, &k), Ok(expected));
    }
    assert_eq!(counter(&db, &k), 6);
}

#[test]
fn keys_have_their_own_counters() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));

    assert_eq!(sign(&db, &key(0)), Ok(1));
    assert_eq!(sign(&db, &key(1)), Ok(1));
    assert_eq!(sign(&db, &key(0)), Ok(2));
}

#[test]
fn restart_keeps_the_counter() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("db.sqlite");
    let k = key(0);
    {
        let db = new_db(&path);
        assert_eq!(sign(&db, &k), Ok(1));
    }

    let db = SlashingDatabase::open(&path).unwrap();
    assert_eq!(sign(&db, &k), Ok(2));
}

#[test]
fn out_of_leaves() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let k = key(0);

    for expected in 1..3 {
        assert_eq!(db.reserve_xmss_leaf(&k, KeyLeaves(3)), Ok(expected));
    }
    assert_eq!(
        db.reserve_xmss_leaf(&k, KeyLeaves(3)),
        Err(NotSafe::XmssKeyOutOfLeaves(k))
    );
    assert_eq!(counter(&db, &k), 3);
}

#[test]
fn out_of_leaves_records_no_block() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let validator = pubkey(0);
    db.register_validator(validator).unwrap();

    let sign_block = |leaves: KeyLeaves| {
        db.with_transaction(|txn| {
            let safe = db.check_and_insert_block_signing_root_txn(
                &validator,
                Slot::new(1),
                Hash256::repeat_byte(1).into(),
                txn,
            )?;
            let leaf = db.reserve_xmss_leaf_in_txn(txn, &key(0), leaves)?;
            Ok::<_, NotSafe>((safe, leaf))
        })
    };
    assert_eq!(
        sign_block(KeyLeaves(1)),
        Err(NotSafe::XmssKeyOutOfLeaves(key(0)))
    );
    // `Valid` and not `SameData`: the refused block left no record.
    assert_eq!(sign_block(FULL_KEY), Ok((Safe::Valid, 1)));
}

#[test]
fn disabled_key_gives_no_leaf() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("db.sqlite");
    let k = key(0);
    {
        let db = new_db(&path);
        assert_eq!(sign(&db, &k), Ok(1));
        assert_eq!(db.disable_xmss_key(&k), Ok(3));
        assert_eq!(db.disable_xmss_key(&k), Ok(3));
    }

    let db = SlashingDatabase::open(&path).unwrap();
    assert_eq!(sign(&db, &k), Err(NotSafe::DisabledXmssKey(k)));
    assert_eq!(sign(&db, &key(1)), Ok(1));

    // Raising the counter doesn't enable the key.
    assert_eq!(db.raise_xmss_leaf_counter(&k, 5), Ok(5));
    assert_eq!(sign(&db, &k), Err(NotSafe::DisabledXmssKey(k)));

    // Neither does importing the floor from when it was disabled.
    for floor in [1, 5] {
        assert_eq!(
            db.register_xmss_key(&k, floor),
            Err(NotSafe::XmssFloorTooLow {
                key: k,
                floor,
                counter: 5
            })
        );
    }
    assert_eq!(sign(&db, &k), Err(NotSafe::DisabledXmssKey(k)));

    assert_eq!(db.register_xmss_key(&k, 9), Ok(9));
    assert_eq!(sign(&db, &k), Ok(9));
}

#[test]
fn key_moves_and_returns_without_signing() {
    let dir = tempdir().unwrap();
    let old = new_db(&dir.path().join("old.sqlite"));
    let new = SlashingDatabase::create(&dir.path().join("new.sqlite")).unwrap();
    let k = key(0);

    for _ in 0..2 {
        let old_floor = old.disable_xmss_key(&k).unwrap();
        new.register_xmss_key(&k, old_floor).unwrap();
        let new_floor = new.disable_xmss_key(&k).unwrap();

        // The old export is still refused.
        assert!(old.register_xmss_key(&k, old_floor).is_err());
        assert_eq!(old.register_xmss_key(&k, new_floor), Ok(new_floor));
        assert_eq!(sign(&old, &k).map(u64::from), Ok(new_floor));
    }
}

#[test]
fn raise_counter_never_lowers() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let k = key(0);

    assert_eq!(db.raise_xmss_leaf_counter(&k, 100), Ok(100));
    assert_eq!(sign(&db, &k), Ok(100));
    assert_eq!(db.raise_xmss_leaf_counter(&k, 5), Ok(101));
    assert_eq!(db.register_xmss_key(&k, 5), Ok(101));
}

#[test]
fn refused_block_costs_no_leaf() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let validator = pubkey(0);
    let k = key(0);
    db.register_validator(validator).unwrap();

    let sign_block = |root: u8| {
        db.with_transaction(|txn| {
            db.check_and_insert_block_signing_root_txn(
                &validator,
                Slot::new(1),
                Hash256::repeat_byte(root).into(),
                txn,
            )?;
            db.reserve_xmss_leaf_in_txn(txn, &k, FULL_KEY)
        })
    };
    assert_eq!(sign_block(1), Ok(1));

    // A second block at the same slot is slashable, so the transaction rolls back.
    assert!(sign_block(2).is_err());
    assert_eq!(counter(&db, &k), 2);
    assert_eq!(sign(&db, &k), Ok(2));
}

#[test]
fn attestation_batch_skips_refused_votes() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    for i in 0..2 {
        db.register_validator(pubkey(i)).unwrap();
    }

    // Votes are (validator, block root, leaves in the key), all for the same target.
    let sign_batch = |votes: &[(u8, u8, KeyLeaves)]| {
        db.with_transaction(|txn| {
            let results = votes.iter().map(|&(i, root, leaves)| {
                let safe = db.check_and_insert_attestation_signing_root(
                    &pubkey(i.into()),
                    Epoch::new(0),
                    Epoch::new(1),
                    Hash256::repeat_byte(root).into(),
                    txn,
                )?;
                Ok((safe, db.reserve_xmss_leaf_in_txn(txn, &key(i), leaves)?))
            });
            Ok::<Vec<Result<_, NotSafe>>, NotSafe>(results.collect())
        })
        .unwrap()
    };

    let results = sign_batch(&[(1, 1, KeyLeaves(1)), (0, 1, FULL_KEY), (0, 2, FULL_KEY)]);
    assert_eq!(results[0], Err(NotSafe::XmssKeyOutOfLeaves(key(1))));
    assert_eq!(results[1], Ok((Safe::Valid, 1)));
    assert!(results[2].is_err());
    assert_eq!(counter(&db, &key(0)), 2);
    assert_eq!(counter(&db, &key(1)), 1);

    // A vote that was recorded but never signed, as after a crash, can still be signed.
    assert_eq!(
        sign_batch(&[(1, 1, FULL_KEY)]),
        vec![Ok((Safe::SameData, 1))]
    );
}

#[test]
fn failed_counter_write_gives_no_leaf() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let k = key(0);
    assert_eq!(sign(&db, &k), Ok(1));

    // Make every counter write fail.
    db.with_transaction(|txn| {
        txn.execute_batch(
            "CREATE TRIGGER fail_write BEFORE UPDATE ON xmss_leaf_counters
            BEGIN SELECT RAISE(ABORT, 'disk full'); END",
        )
        .map_err(NotSafe::from)
    })
    .unwrap();
    assert!(sign(&db, &k).is_err());
    assert_eq!(counter(&db, &k), 2);

    db.with_transaction(|txn| {
        txn.execute_batch("DROP TRIGGER fail_write")
            .map_err(NotSafe::from)
    })
    .unwrap();
    assert_eq!(sign(&db, &k), Ok(2));
}

#[test]
fn unregistered_key_is_an_error() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let k = key(9);

    assert_eq!(sign(&db, &k), Err(NotSafe::UnregisteredXmssKey(k)));
    assert_eq!(
        db.raise_xmss_leaf_counter(&k, 10),
        Err(NotSafe::UnregisteredXmssKey(k))
    );
}

#[test]
fn failed_registration_leaves_no_key() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let k = key(9);

    // The caller handles the error and commits.
    db.with_transaction(|txn| {
        assert!(db.register_xmss_key_in_txn(txn, &k, u64::MAX).is_err());
        Ok::<_, NotSafe>(())
    })
    .unwrap();
    assert_eq!(sign(&db, &k), Err(NotSafe::UnregisteredXmssKey(k)));
}

#[test]
fn deleted_db_is_an_error() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("db.sqlite");
    let k = key(0);
    {
        let db = new_db(&path);
        assert_eq!(sign(&db, &k), Ok(1));
    }

    // A fresh DB doesn't know the key, so it must not start it at 0.
    std::fs::remove_file(&path).unwrap();
    let db = SlashingDatabase::create(&path).unwrap();
    assert_eq!(sign(&db, &k), Err(NotSafe::UnregisteredXmssKey(k)));
}

#[test]
fn parallel_signs_get_different_leaves() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let num_signs = 200;

    let reserved = (0..num_signs)
        .into_par_iter()
        .map(|i| {
            let k = key((i % 2) as u8);
            // A slow disk can time out the wait for the connection. That reserves nothing.
            loop {
                match sign(&db, &k) {
                    Err(NotSafe::SQLPoolError(_)) => continue,
                    result => return (k, result.unwrap()),
                }
            }
        })
        .collect::<Vec<_>>();

    let unique = reserved.iter().collect::<HashSet<_>>();
    assert_eq!(unique.len(), num_signs);
    assert_eq!(
        counter(&db, &key(0)) + counter(&db, &key(1)),
        2 + num_signs as u64
    );
}

#[derive(Clone, Debug)]
enum Step {
    Sign,
    Reopen,
    Backup,
    Restore(usize, u64),
    Import(u64),
    /// Moves the key to another machine that signs this many times, and back.
    Move(u64),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        10 => Just(Step::Sign),
        2 => Just(Step::Reopen),
        1 => Just(Step::Backup),
        1 => (any::<usize>(), 0..10u64).prop_map(|(i, extra)| Step::Restore(i, extra)),
        1 => (0..10u64).prop_map(Step::Import),
        1 => (0..10u64).prop_map(Step::Move),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Random sequences of signs, reopens, restores, imports and moves against a real DB never
    /// reserve a leaf twice, or a leaf that isn't on disk.
    #[test]
    fn no_leaf_twice(
        start in 0..4u64,
        len in 0..100u64,
        steps in prop::collection::vec(step(), 0..100),
    ) {
        let dir = tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let k = key(0);
        let key_leaves = KeyLeaves(start + len);
        let mut db = Some(SlashingDatabase::create(&path).unwrap());
        db.as_ref().unwrap().register_xmss_key(&k, start).unwrap();
        let mut backups = vec![];
        let mut used = HashSet::new();
        let mut above_used = 0;

        for step in steps {
            match step {
                Step::Sign => {
                    let db = db.as_ref().unwrap();
                    match db.reserve_xmss_leaf(&k, key_leaves) {
                        Ok(leaf) => {
                            let leaf = u64::from(leaf);
                            prop_assert!(used.insert(leaf), "leaf {leaf} reserved twice");
                            prop_assert!(start <= leaf && leaf < key_leaves.0);
                            prop_assert!(leaf < counter(db, &k), "leaf {leaf} is not on disk");
                            above_used = above_used.max(leaf + 1);
                        }
                        Err(e) => {
                            prop_assert_eq!(e, NotSafe::XmssKeyOutOfLeaves(k));
                            prop_assert!(counter(db, &k) >= key_leaves.0);
                        }
                    }
                }
                Step::Reopen => {
                    drop(db.take());
                    db = Some(SlashingDatabase::open(&path).unwrap());
                }
                Step::Backup => {
                    let backup = dir.path().join(format!("backup-{}.sqlite", backups.len()));
                    // Close the DB to copy it, like a backup of a stopped node.
                    drop(db.take());
                    std::fs::copy(&path, &backup).unwrap();
                    db = Some(SlashingDatabase::open(&path).unwrap());
                    backups.push(backup);
                }
                Step::Restore(i, extra) => {
                    if backups.is_empty() {
                        continue;
                    }
                    drop(db.take());
                    std::fs::copy(&backups[i % backups.len()], &path).unwrap();
                    let restored = SlashingDatabase::open(&path).unwrap();
                    restored.raise_xmss_leaf_counter(&k, above_used + extra).unwrap();
                    db = Some(restored);
                }
                Step::Import(extra) => {
                    let db = db.as_ref().unwrap();
                    let before = counter(db, &k);
                    db.raise_xmss_leaf_counter(&k, above_used + extra).unwrap();
                    prop_assert!(counter(db, &k) >= before);
                }
                Step::Move(signs) => {
                    let db = db.as_ref().unwrap();
                    let floor = db.disable_xmss_key(&k).unwrap();
                    prop_assert_eq!(sign(db, &k), Err(NotSafe::DisabledXmssKey(k)));
                    for leaf in floor..floor + signs {
                        prop_assert!(used.insert(leaf), "leaf {leaf} reserved twice");
                        above_used = leaf + 1;
                    }
                    prop_assert!(db.register_xmss_key(&k, floor).is_err());
                    db.register_xmss_key(&k, above_used.max(floor + 1)).unwrap();
                }
            }
        }
    }
}
