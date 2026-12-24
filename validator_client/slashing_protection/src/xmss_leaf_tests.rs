//! Tests of the leaf counters of XMSS keys: the record of the leaves that the keys have signed
//! at.
#![cfg(test)]

use crate::test_utils::pubkey;
use crate::*;
use std::ops::RangeInclusive;
use tempfile::tempdir;
use types::{Slot, XmssPublicKey};

/// The leaves of a key that signs its registration at leaf 0.
const LEAVES: RangeInclusive<u32> = 1..=(1 << 15) - 1;

fn xmss_key(byte: u8) -> XmssPublicKey {
    XmssPublicKey::from([byte; 40])
}

fn root(byte: u8) -> Hash256 {
    Hash256::repeat_byte(byte)
}

fn start_counter(db: &SlashingDatabase, key: &XmssPublicKey, first_leaf: u32) {
    db.with_transaction(|txn| db.start_xmss_leaf_counter(txn, key, first_leaf))
        .unwrap();
}

fn has_counter(db: &SlashingDatabase, key: &XmssPublicKey) -> bool {
    db.with_transaction(|txn| db.has_xmss_leaf_counter(txn, key))
        .unwrap()
}

fn next_leaf(
    db: &SlashingDatabase,
    validator: &PublicKeyBytes,
    key: &XmssPublicKey,
    leaves: RangeInclusive<u32>,
    signing_root: Hash256,
) -> Result<u32, NotSafe> {
    db.with_transaction(|txn| db.next_xmss_leaf(txn, validator, key, leaves, signing_root))
}

#[test]
fn every_message_takes_the_next_leaf_and_keeps_it() {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("slashing_protection.sqlite")).unwrap();
    let validator = pubkey(0);
    let key = xmss_key(1);
    db.register_validator(validator).unwrap();
    start_counter(&db, &key, 1);
    start_counter(&db, &xmss_key(2), 1);

    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(1)), Ok(1));
    // The same message again, as after a signature that was never released.
    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(1)), Ok(1));
    // Another message takes another leaf, and each message keeps its own.
    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(2)), Ok(2));
    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(3)), Ok(3));
    for (byte, leaf) in [(2, 2), (1, 1), (3, 3)] {
        assert_eq!(
            next_leaf(&db, &validator, &key, LEAVES, root(byte)),
            Ok(leaf)
        );
    }
    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(4)), Ok(4));

    // Another key has its own counter.
    assert_eq!(
        next_leaf(&db, &validator, &xmss_key(2), LEAVES, root(4)),
        Ok(1)
    );
}

#[test]
fn the_counter_stays_inside_the_leaves_of_the_key() {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("slashing_protection.sqlite")).unwrap();
    let validator = pubkey(0);
    let key = xmss_key(1);
    db.register_validator(validator).unwrap();
    start_counter(&db, &key, 1);
    start_counter(&db, &xmss_key(2), 1);

    // The first leaf is the first of the key, and the leaf after the last is never handed out.
    let leaves = 1 << 15..=(1 << 15) + 1;
    assert_eq!(
        next_leaf(&db, &validator, &key, leaves.clone(), root(1)),
        Ok(1 << 15)
    );
    assert_eq!(
        next_leaf(&db, &validator, &key, leaves.clone(), root(2)),
        Ok((1 << 15) + 1)
    );
    for _ in 0..2 {
        assert_eq!(
            next_leaf(&db, &validator, &key, leaves.clone(), root(3)),
            Err(NotSafe::XmssLeavesExhausted {
                last_leaf: (1 << 15) + 1
            })
        );
    }
    // A key without a leaf left still finds the leaves of the messages that it signed.
    assert_eq!(
        next_leaf(&db, &validator, &key, leaves, root(2)),
        Ok((1 << 15) + 1)
    );

    // The last leaf that a key can have.
    let key = xmss_key(2);
    let leaves = u32::MAX..=u32::MAX;
    assert_eq!(
        next_leaf(&db, &validator, &key, leaves.clone(), root(1)),
        Ok(u32::MAX)
    );
    assert_eq!(
        next_leaf(&db, &validator, &key, leaves, root(2)),
        Err(NotSafe::XmssLeavesExhausted {
            last_leaf: u32::MAX
        })
    );
}

#[test]
fn a_key_signs_only_once_its_counter_is_started() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("slashing_protection.sqlite");
    let db = SlashingDatabase::create(&path).unwrap();
    let validator = pubkey(0);
    let key = xmss_key(1);
    db.register_validator(validator).unwrap();

    // A database that has no record of the key hands out no leaf, however often it is asked.
    assert!(!has_counter(&db, &key));
    for _ in 0..2 {
        assert_eq!(
            next_leaf(&db, &validator, &key, LEAVES, root(1)),
            Err(NotSafe::XmssLeafCounterNotStarted)
        );
    }
    assert!(!has_counter(&db, &key));

    // The counter starts where it is told to, also above the first leaf of the key.
    start_counter(&db, &key, 100);
    assert!(has_counter(&db, &key));
    assert!(!has_counter(&db, &xmss_key(2)));
    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(1)), Ok(100));
    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(2)), Ok(101));

    // Starting it again raises it, and never lowers it.
    start_counter(&db, &key, 5);
    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(3)), Ok(102));
    start_counter(&db, &key, 200);
    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(4)), Ok(200));
    start_counter(&db, &key, 150);
    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(5)), Ok(201));
    // The messages that were signed keep their leaves.
    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(2)), Ok(101));

    // The counter is kept when the database is opened again.
    drop(db);
    let db = SlashingDatabase::open(&path).unwrap();
    assert!(has_counter(&db, &key));
    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(5)), Ok(201));

    // A start beyond the leaves of the key leaves it without a leaf.
    start_counter(&db, &key, 1 << 15);
    assert_eq!(
        next_leaf(&db, &validator, &key, LEAVES, root(6)),
        Err(NotSafe::XmssLeavesExhausted {
            last_leaf: (1 << 15) - 1
        })
    );
}

#[test]
fn a_missing_counter_blocks_signing_even_with_partial_history() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("slashing_protection.sqlite");
    let db = SlashingDatabase::create(&path).unwrap();
    let validator = pubkey(0);
    let key = xmss_key(1);
    db.register_validator(validator).unwrap();
    start_counter(&db, &key, 1);
    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(1)), Ok(1));

    // As such a database is: the record of the leaf, and no row for the counter.
    db.with_transaction(|txn| {
        txn.execute("DELETE FROM xmss_leaf_counters", [])?;
        Ok::<_, NotSafe>(())
    })
    .unwrap();
    assert!(!has_counter(&db, &key));
    assert_eq!(
        next_leaf(&db, &validator, &key, LEAVES, root(2)),
        Err(NotSafe::XmssLeafCounterNotStarted)
    );
}

#[test]
fn the_counter_belongs_to_its_key_whichever_validator_it_signs_for() {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("slashing_protection.sqlite")).unwrap();
    let (first, second) = (pubkey(0), pubkey(1));
    let key = xmss_key(1);
    db.register_validators([first, second].iter()).unwrap();
    start_counter(&db, &key, 1);

    assert_eq!(next_leaf(&db, &first, &key, LEAVES, root(1)), Ok(1));
    assert_eq!(next_leaf(&db, &second, &key, LEAVES, root(2)), Ok(2));
    assert_eq!(next_leaf(&db, &second, &key, LEAVES, root(1)), Ok(1));
}

#[test]
fn unregistered_and_disabled_validators_take_no_leaf() {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("slashing_protection.sqlite")).unwrap();
    let validator = pubkey(0);
    let key = xmss_key(1);
    start_counter(&db, &key, 1);

    assert_eq!(
        next_leaf(&db, &validator, &key, LEAVES, root(1)),
        Err(NotSafe::UnregisteredValidator(validator))
    );

    db.register_validator(validator).unwrap();
    db.with_transaction(|txn| {
        let validator_id = db.get_validator_id_in_txn(txn, &validator)?;
        db.update_validator_status(txn, validator_id, false)
    })
    .unwrap();
    assert_eq!(
        next_leaf(&db, &validator, &key, LEAVES, root(1)),
        Err(NotSafe::DisabledValidator(validator))
    );

    // Neither attempt used a leaf.
    db.register_validator(validator).unwrap();
    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(2)), Ok(1));
}

#[test]
fn a_leaf_taken_in_a_transaction_that_fails_is_not_used() {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("slashing_protection.sqlite")).unwrap();
    let validator = pubkey(0);
    let key = xmss_key(1);
    db.register_validator(validator).unwrap();
    start_counter(&db, &key, 1);

    let result: Result<u32, NotSafe> = db.with_transaction(|txn| {
        assert_eq!(
            db.next_xmss_leaf(txn, &validator, &key, LEAVES, root(1)),
            Ok(1)
        );
        Err(NotSafe::ConsistencyError)
    });
    assert_eq!(result, Err(NotSafe::ConsistencyError));
    // No signature was made at the leaf, so the next message takes it.
    assert_eq!(next_leaf(&db, &validator, &key, LEAVES, root(2)), Ok(1));
}

#[test]
fn validators_with_leaves_are_not_exported() {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("slashing_protection.sqlite")).unwrap();
    let (with_leaves, without_leaves) = (pubkey(0), pubkey(1));
    db.register_validators([with_leaves, without_leaves].iter())
        .unwrap();
    assert_eq!(
        db.export_all_interchange_info(Hash256::ZERO)
            .unwrap()
            .data
            .len(),
        2
    );

    start_counter(&db, &xmss_key(1), 1);
    next_leaf(&db, &with_leaves, &xmss_key(1), LEAVES, root(1)).unwrap();

    assert!(matches!(
        db.export_all_interchange_info(Hash256::ZERO),
        Err(InterchangeError::XmssLeavesNotRepresentable(key)) if key == with_leaves
    ));
    assert!(matches!(
        db.export_interchange_info(Hash256::ZERO, Some(&[without_leaves, with_leaves])),
        Err(InterchangeError::XmssLeavesNotRepresentable(key)) if key == with_leaves
    ));
    let interchange = db
        .export_interchange_info(Hash256::ZERO, Some(&[without_leaves]))
        .unwrap();
    assert_eq!(interchange.data.len(), 1);
    assert_eq!(interchange.data[0].pubkey, without_leaves);
}

#[test]
fn block_and_leaf_reservations_commit_together_before_signing() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("slashing_protection.sqlite");
    let db = SlashingDatabase::create(&path).unwrap();
    let validator = pubkey(0);
    let key = xmss_key(1);
    db.register_validator(validator).unwrap();
    let reserve = |db: &SlashingDatabase, slot: Slot, root: Hash256| {
        db.with_transaction(|txn| {
            db.check_and_insert_block_signing_root_txn(&validator, slot, root.into(), txn)?;
            db.next_xmss_leaf(txn, &validator, &key, LEAVES, root)
        })
    };
    // Missing counter rolls back the block too.
    assert_eq!(
        reserve(&db, Slot::new(2), root(1)),
        Err(NotSafe::XmssLeafCounterNotStarted)
    );
    start_counter(&db, &key, 1);
    assert_eq!(reserve(&db, Slot::new(2), root(2)), Ok(1));
    // Restart before the signer receives the reserved leaf.
    drop(db);
    let db = SlashingDatabase::open(&path).unwrap();
    assert_eq!(reserve(&db, Slot::new(2), root(2)), Ok(1));
    assert!(matches!(
        reserve(&db, Slot::new(2), root(3)),
        Err(NotSafe::InvalidBlock(_))
    ));
    assert_eq!(reserve(&db, Slot::new(3), root(4)), Ok(2));
    assert_eq!(
        next_leaf(&db, &validator, &key, 5..=8, root(4)),
        Err(NotSafe::ConsistencyError)
    );
    // A lost trailing reservation must not make its leaf reusable.
    db.with_transaction(|txn| {
        txn.execute("DELETE FROM signed_leaves WHERE leaf_index=2", [])?;
        Ok::<_, NotSafe>(())
    })
    .unwrap();
    assert_eq!(reserve(&db, Slot::new(4), root(5)), Ok(3));
}
