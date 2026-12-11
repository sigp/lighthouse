//! Tests of the record of the leaves that XMSS keys have signed at.
#![cfg(test)]

use crate::test_utils::pubkey;
use crate::*;
use tempfile::tempdir;
use types::XmssPublicKey;

const LEAF: u32 = 1 << 15;

fn xmss_key(byte: u8) -> XmssPublicKey {
    XmssPublicKey::from([byte; 36])
}

fn root(byte: u8) -> Hash256 {
    Hash256::repeat_byte(byte)
}

fn reserve(
    db: &SlashingDatabase,
    validator: &PublicKeyBytes,
    key: &XmssPublicKey,
    leaf: u32,
    signing_root: Hash256,
) -> Result<Safe, NotSafe> {
    db.with_transaction(|txn| db.reserve_xmss_leaf(txn, validator, key, leaf, signing_root))
}

#[test]
fn a_leaf_signs_one_message_only() {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("slashing_protection.sqlite")).unwrap();
    let validator = pubkey(0);
    let key = xmss_key(1);
    db.register_validator(validator).unwrap();

    assert_eq!(
        reserve(&db, &validator, &key, LEAF, root(1)),
        Ok(Safe::Valid)
    );
    // The same message again, as after a signature that was never released.
    assert_eq!(
        reserve(&db, &validator, &key, LEAF, root(1)),
        Ok(Safe::SameData)
    );
    // Another message at the leaf is refused, however often it is tried, and the record of
    // the first message is kept.
    for _ in 0..2 {
        assert_eq!(
            reserve(&db, &validator, &key, LEAF, root(2)),
            Err(NotSafe::ConflictingXmssLeaf(LEAF))
        );
    }
    assert_eq!(
        reserve(&db, &validator, &key, LEAF, root(1)),
        Ok(Safe::SameData)
    );

    // Another leaf of the key, and the same leaf of another key, are free.
    assert_eq!(
        reserve(&db, &validator, &key, LEAF + 1, root(2)),
        Ok(Safe::Valid)
    );
    assert_eq!(
        reserve(&db, &validator, &xmss_key(2), LEAF, root(2)),
        Ok(Safe::Valid)
    );
    // The first and the last leaf of a key.
    for leaf in [0, u32::MAX] {
        assert_eq!(
            reserve(&db, &validator, &key, leaf, root(3)),
            Ok(Safe::Valid)
        );
        assert_eq!(
            reserve(&db, &validator, &key, leaf, root(4)),
            Err(NotSafe::ConflictingXmssLeaf(leaf))
        );
    }
}

#[test]
fn a_leaf_belongs_to_its_key_whichever_validator_it_signs_for() {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("slashing_protection.sqlite")).unwrap();
    let (first, second) = (pubkey(0), pubkey(1));
    let key = xmss_key(1);
    db.register_validators([first, second].iter()).unwrap();

    assert_eq!(reserve(&db, &first, &key, LEAF, root(1)), Ok(Safe::Valid));
    assert_eq!(
        reserve(&db, &second, &key, LEAF, root(2)),
        Err(NotSafe::ConflictingXmssLeaf(LEAF))
    );
    assert_eq!(
        reserve(&db, &second, &key, LEAF, root(1)),
        Ok(Safe::SameData)
    );
}

#[test]
fn unregistered_and_disabled_validators_reserve_no_leaf() {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("slashing_protection.sqlite")).unwrap();
    let validator = pubkey(0);
    let key = xmss_key(1);

    assert_eq!(
        reserve(&db, &validator, &key, LEAF, root(1)),
        Err(NotSafe::UnregisteredValidator(validator))
    );

    db.register_validator(validator).unwrap();
    db.with_transaction(|txn| {
        let validator_id = db.get_validator_id_in_txn(txn, &validator)?;
        db.update_validator_status(txn, validator_id, false)
    })
    .unwrap();
    assert_eq!(
        reserve(&db, &validator, &key, LEAF, root(1)),
        Err(NotSafe::DisabledValidator(validator))
    );

    // Neither attempt recorded the leaf.
    db.register_validator(validator).unwrap();
    assert_eq!(
        reserve(&db, &validator, &key, LEAF, root(2)),
        Ok(Safe::Valid)
    );
}

#[test]
fn a_reservation_in_a_transaction_that_fails_is_not_recorded() {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("slashing_protection.sqlite")).unwrap();
    let validator = pubkey(0);
    let key = xmss_key(1);
    db.register_validator(validator).unwrap();

    let result: Result<Safe, NotSafe> = db.with_transaction(|txn| {
        db.reserve_xmss_leaf(txn, &validator, &key, LEAF, root(1))?;
        Err(NotSafe::ConsistencyError)
    });
    assert_eq!(result, Err(NotSafe::ConsistencyError));
    assert_eq!(
        reserve(&db, &validator, &key, LEAF, root(2)),
        Ok(Safe::Valid)
    );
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

    reserve(&db, &with_leaves, &xmss_key(1), LEAF, root(1)).unwrap();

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
