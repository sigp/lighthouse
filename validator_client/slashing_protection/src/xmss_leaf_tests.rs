//! Tests for the XMSS leaf counter in the slashing protection DB.
#![cfg(test)]

use crate::*;
use proptest::prelude::*;
use rayon::prelude::*;
use std::collections::HashSet;
use std::num::NonZeroU64;
use std::path::Path;
use tempfile::tempdir;
use xmss::XmssPublicKey;
use xmss_leaf_counter::KeyLeaves;

const FULL_KEY: KeyLeaves = KeyLeaves(1 << 32);

fn key(i: u8) -> XmssPublicKey {
    XmssPublicKey::from_bytes(&[i; xmss::XMSS_PUBLIC_KEY_BYTES_LEN]).unwrap()
}

fn batch_size(size: u64) -> NonZeroU64 {
    NonZeroU64::new(size).unwrap()
}

fn counter(db: &SlashingDatabase, key: &XmssPublicKey) -> u64 {
    db.with_transaction(|txn| db.xmss_leaf_counter_in_txn(txn, key))
        .unwrap()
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
fn allocates_leaves_in_order() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let k = key(0);

    for expected in 1..6 {
        assert_eq!(
            db.next_xmss_leaf(&k, FULL_KEY, batch_size(2)),
            Ok(Some(expected))
        );
    }
    assert_eq!(counter(&db, &k), 7);
}

#[test]
fn keys_have_their_own_counters() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));

    assert_eq!(
        db.next_xmss_leaf(&key(0), FULL_KEY, batch_size(4)),
        Ok(Some(1))
    );
    assert_eq!(
        db.next_xmss_leaf(&key(1), FULL_KEY, batch_size(4)),
        Ok(Some(1))
    );
    assert_eq!(
        db.next_xmss_leaf(&key(0), FULL_KEY, batch_size(4)),
        Ok(Some(2))
    );
}

#[test]
fn restart_skips_the_rest_of_the_batch() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("db.sqlite");
    let k = key(0);
    {
        let db = new_db(&path);
        assert_eq!(db.next_xmss_leaf(&k, FULL_KEY, batch_size(64)), Ok(Some(1)));
    }

    let db = SlashingDatabase::open(&path).unwrap();
    assert_eq!(
        db.next_xmss_leaf(&k, FULL_KEY, batch_size(64)),
        Ok(Some(65))
    );
}

#[test]
fn out_of_leaves() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let k = key(0);

    for expected in 1..3 {
        assert_eq!(
            db.next_xmss_leaf(&k, KeyLeaves(3), batch_size(64)),
            Ok(Some(expected))
        );
    }
    assert_eq!(
        db.next_xmss_leaf(&k, KeyLeaves(3), batch_size(64)),
        Ok(None)
    );
    assert_eq!(counter(&db, &k), 3);
}

#[test]
fn raise_counter_drops_the_batch() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let k = key(0);

    assert_eq!(db.next_xmss_leaf(&k, FULL_KEY, batch_size(64)), Ok(Some(1)));
    db.raise_xmss_leaf_counter(&k, 100).unwrap();
    assert_eq!(
        db.next_xmss_leaf(&k, FULL_KEY, batch_size(64)),
        Ok(Some(100))
    );

    // A floor below the counter keeps the counter.
    db.raise_xmss_leaf_counter(&k, 5).unwrap();
    assert_eq!(counter(&db, &k), 164);
    assert_eq!(
        db.next_xmss_leaf(&k, FULL_KEY, batch_size(64)),
        Ok(Some(164))
    );
}

#[test]
fn failed_counter_write_gives_no_leaf() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let k = key(0);
    assert_eq!(db.next_xmss_leaf(&k, FULL_KEY, batch_size(2)), Ok(Some(1)));
    assert_eq!(db.next_xmss_leaf(&k, FULL_KEY, batch_size(2)), Ok(Some(2)));

    // Make every counter write fail.
    db.with_transaction(|txn| {
        txn.execute_batch(
            "CREATE TRIGGER fail_write BEFORE UPDATE ON xmss_leaf_counters
            BEGIN SELECT RAISE(ABORT, 'disk full'); END",
        )
        .map_err(NotSafe::from)
    })
    .unwrap();
    assert!(db.next_xmss_leaf(&k, FULL_KEY, batch_size(2)).is_err());
    assert_eq!(counter(&db, &k), 3);

    db.with_transaction(|txn| {
        txn.execute_batch("DROP TRIGGER fail_write")
            .map_err(NotSafe::from)
    })
    .unwrap();
    assert_eq!(db.next_xmss_leaf(&k, FULL_KEY, batch_size(2)), Ok(Some(3)));
}

#[test]
fn db_behind_memory_is_an_error() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let k = key(0);
    for expected in 1..5 {
        assert_eq!(
            db.next_xmss_leaf(&k, FULL_KEY, batch_size(4)),
            Ok(Some(expected))
        );
    }

    // Lower the counter behind the batch's back. It must not report the key as used up.
    db.with_transaction(|txn| {
        txn.execute_batch("UPDATE xmss_leaf_counters SET counter = 1")
            .map_err(NotSafe::from)
    })
    .unwrap();
    assert_eq!(
        db.next_xmss_leaf(&k, FULL_KEY, batch_size(4)),
        Err(NotSafe::ConsistencyError)
    );
}

#[test]
fn clones_share_batches() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let clone = db.clone();
    let k = key(0);

    assert_eq!(db.next_xmss_leaf(&k, FULL_KEY, batch_size(4)), Ok(Some(1)));
    assert_eq!(
        clone.next_xmss_leaf(&k, FULL_KEY, batch_size(4)),
        Ok(Some(2))
    );
    clone.raise_xmss_leaf_counter(&k, 100).unwrap();
    assert_eq!(
        db.next_xmss_leaf(&k, FULL_KEY, batch_size(4)),
        Ok(Some(100))
    );
}

#[test]
fn register_drops_the_batch() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let k = key(0);

    assert_eq!(db.next_xmss_leaf(&k, FULL_KEY, batch_size(64)), Ok(Some(1)));
    db.register_xmss_key(&k, 30).unwrap();
    assert_eq!(
        db.next_xmss_leaf(&k, FULL_KEY, batch_size(64)),
        Ok(Some(65))
    );
}

#[test]
fn unregistered_key_is_an_error() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let k = key(9);

    assert_eq!(
        db.next_xmss_leaf(&k, FULL_KEY, batch_size(4)),
        Err(NotSafe::UnregisteredXmssKey(k))
    );
    assert_eq!(
        db.raise_xmss_leaf_counter(&k, 10),
        Err(NotSafe::UnregisteredXmssKey(k))
    );
}

#[test]
fn deleted_db_is_an_error() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("db.sqlite");
    let k = key(0);
    {
        let db = new_db(&path);
        assert_eq!(db.next_xmss_leaf(&k, FULL_KEY, batch_size(4)), Ok(Some(1)));
    }

    // A fresh DB doesn't know the key, so it must not start it at 0.
    std::fs::remove_file(&path).unwrap();
    let db = SlashingDatabase::create(&path).unwrap();
    assert_eq!(
        db.next_xmss_leaf(&k, FULL_KEY, batch_size(4)),
        Err(NotSafe::UnregisteredXmssKey(k))
    );
}

#[test]
fn register_never_lowers_the_counter() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let k = key(0);

    assert_eq!(db.register_xmss_key(&k, 50), Ok(50));
    assert_eq!(db.register_xmss_key(&k, 1), Ok(50));
    assert_eq!(counter(&db, &k), 50);
}

#[test]
fn parallel_signs_get_different_leaves() {
    let dir = tempdir().unwrap();
    let db = new_db(&dir.path().join("db.sqlite"));
    let num_signs = 1000;

    let allocated = (0..num_signs)
        .into_par_iter()
        .map(|i| {
            let k = key((i % 2) as u8);
            let leaf = db
                .next_xmss_leaf(&k, FULL_KEY, batch_size(3))
                .unwrap()
                .unwrap();
            (k, leaf)
        })
        .collect::<Vec<_>>();

    let unique = allocated.iter().collect::<HashSet<_>>();
    assert_eq!(unique.len(), num_signs);
    for (k, leaf) in &allocated {
        assert!(u64::from(*leaf) < counter(&db, k));
    }
}

#[derive(Clone, Debug)]
enum Step {
    Sign,
    Crash,
    Backup,
    Restore(usize, u64),
    Import(u64),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        10 => Just(Step::Sign),
        2 => Just(Step::Crash),
        1 => Just(Step::Backup),
        1 => (any::<usize>(), 0..10u64).prop_map(|(i, extra)| Step::Restore(i, extra)),
        1 => (0..10u64).prop_map(Step::Import),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Random sequences of signs, crashes, restores and imports against a real DB never
    /// allocate a leaf twice, or a leaf that isn't on disk.
    #[test]
    fn no_leaf_twice(
        size in 1..8u64,
        start in 0..4u64,
        len in 0..200u64,
        steps in prop::collection::vec(step(), 0..200),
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
                    match db.next_xmss_leaf(&k, key_leaves, batch_size(size)).unwrap() {
                        Some(leaf) => {
                            let leaf = u64::from(leaf);
                            prop_assert!(used.insert(leaf), "leaf {leaf} allocated twice");
                            prop_assert!(start <= leaf && leaf < key_leaves.0);
                            prop_assert!(leaf < counter(db, &k), "leaf {leaf} is not on disk");
                            above_used = above_used.max(leaf + 1);
                        }
                        None => prop_assert!(counter(db, &k) >= key_leaves.0),
                    }
                }
                Step::Crash => {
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
            }
        }
    }
}
