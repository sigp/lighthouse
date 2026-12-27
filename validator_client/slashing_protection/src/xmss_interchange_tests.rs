//! Tests of the EIP-8559 interchange format.
#![cfg(test)]

use crate::interchange::{Interchange, InterchangeV5, InterchangeV6};
use crate::test_utils::{DEFAULT_GENESIS_VALIDATORS_ROOT, pubkey};
use crate::*;
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};
use types::{Epoch, Slot};
use xmss_leaf_counter::{KeyLeaves, LeafIndex};

const GVR: Hash256 = DEFAULT_GENESIS_VALIDATORS_ROOT;
const FULL_KEY: KeyLeaves = KeyLeaves(1 << 32);

fn new_db() -> (TempDir, SlashingDatabase) {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("slashing_protection.sqlite")).unwrap();
    (dir, db)
}

fn key(byte: u8) -> XmssPublicKey {
    XmssPublicKey::from([byte; 40])
}

fn record(key: XmssPublicKey, ranges: &[(u32, u32)], blocks: Value, attestations: Value) -> Value {
    let ranges = ranges
        .iter()
        .map(|(first, last)| json!({"first": first.to_string(), "last": last.to_string()}))
        .collect::<Vec<_>>();
    json!({
        "pubkey": key,
        "used_leaf_ranges": ranges,
        "signed_blocks": blocks,
        "signed_attestations": attestations,
    })
}

/// The record of a key that signed no block and no attestation.
fn leaves(key: XmssPublicKey, ranges: &[(u32, u32)]) -> Value {
    record(key, ranges, json!([]), json!([]))
}

fn file(version: u64, genesis_validators_root: Hash256, data: Vec<Value>) -> String {
    json!({
        "metadata": {
            "interchange_format_version": version.to_string(),
            "genesis_validators_root": genesis_validators_root,
        },
        "data": data,
    })
    .to_string()
}

fn import(db: &SlashingDatabase, data: Vec<Value>) -> Result<(), InterchangeError> {
    let interchange = serde_json::from_str::<InterchangeV6>(&file(6, GVR, data)).unwrap();
    db.import_xmss_interchange_info(interchange, GVR)
        .map(|_| ())
}

fn export(db: &SlashingDatabase, keys: Option<&[XmssPublicKey]>) -> Value {
    let interchange = db.export_xmss_interchange_info(GVR, keys).unwrap();
    serde_json::to_value(interchange).unwrap()
}

fn expected(data: Vec<Value>) -> Value {
    serde_json::from_str(&file(6, GVR, data)).unwrap()
}

fn next_leaf(db: &SlashingDatabase, key: &XmssPublicKey) -> Result<Option<LeafIndex>, NotSafe> {
    db.reserve_xmss_leaf(key, FULL_KEY)
}

#[test]
fn export_and_import_again() {
    let (_dir, db) = new_db();
    // The example in EIP-8559, but with 40-byte keys.
    let example = record(
        key(1),
        &[(0, 0), (32768, 35776), (1610645504, 1611415504)],
        json!([{"slot": "96250", "signing_root": Hash256::repeat_byte(1)}]),
        json!([
            {"source_epoch": "3005", "target_epoch": "3006", "signing_root": Hash256::repeat_byte(2)},
            {"source_epoch": "3007", "target_epoch": "3008"},
        ]),
    );
    import(&db, vec![example, leaves(key(2), &[])]).unwrap();
    assert_eq!(next_leaf(&db, &key(1)), Ok(Some(1611415505)));

    let used = record(
        key(1),
        &[(0, 1611415505)],
        json!([{"slot": "96250"}]),
        json!([{"source_epoch": "3007", "target_epoch": "3008"}]),
    );
    let exported = export(&db, None);
    assert_eq!(exported, expected(vec![used.clone(), leaves(key(2), &[])]));

    let (_dir, new_db) = new_db();
    let interchange = serde_json::from_str::<InterchangeV6>(&exported.to_string()).unwrap();
    new_db
        .import_xmss_interchange_info(interchange, GVR)
        .unwrap();
    assert_eq!(export(&new_db, None), exported);
    assert_eq!(export(&new_db, Some(&[key(1)])), expected(vec![used]));
    assert_eq!(next_leaf(&new_db, &key(1)), Ok(Some(1611415506)));
    assert_eq!(next_leaf(&new_db, &key(2)), Ok(Some(0)));
    let Err(InterchangeError::NotSafe(NotSafe::UnregisteredXmssKey(unknown))) =
        new_db.export_xmss_interchange_info(GVR, Some(&[key(3)]))
    else {
        panic!("an unknown key must not be exported");
    };
    assert_eq!(unknown, key(3));
}

#[test]
fn import_raises_the_counter_and_never_lowers_it() {
    let (_dir, db) = new_db();
    // Ranges can overlap and come in any order.
    import(
        &db,
        vec![leaves(key(1), &[(50, 60), (0, 0), (55, 100), (10, 20)])],
    )
    .unwrap();
    assert_eq!(next_leaf(&db, &key(1)), Ok(Some(101)));
    import(&db, vec![leaves(key(1), &[(0, 9)]), leaves(key(1), &[])]).unwrap();
    assert_eq!(next_leaf(&db, &key(1)), Ok(Some(102)));
    import(
        &db,
        vec![leaves(key(1), &[(0, 200)]), leaves(key(1), &[(5, 5)])],
    )
    .unwrap();
    assert_eq!(next_leaf(&db, &key(1)), Ok(Some(201)));
}

#[test]
fn imported_blocks_and_attestations_are_not_contradicted() {
    let (_dir, db) = new_db();
    let blocks = json!([{"slot": "10", "signing_root": Hash256::repeat_byte(1)}]);
    let attestations = json!([{"source_epoch": "3", "target_epoch": "6"}]);
    import(&db, vec![record(key(1), &[(0, 6)], blocks, attestations)]).unwrap();

    let sign_block = |slot: u64| {
        db.with_transaction(|txn| {
            let root = Hash256::repeat_byte(1).into();
            db.check_and_insert_block_signing_root_txn(&key(1), Slot::new(slot), root, txn)?;
            db.reserve_xmss_leaf_in_txn(txn, &key(1), FULL_KEY)
        })
    };
    let sign_attestation = |source: u64, target: u64| {
        db.with_transaction(|txn| {
            let (source, target) = (Epoch::new(source), Epoch::new(target));
            let root = Hash256::repeat_byte(1).into();
            db.check_and_insert_attestation_signing_root(&key(1), source, target, root, txn)?;
            db.reserve_xmss_leaf_in_txn(txn, &key(1), FULL_KEY)
        })
    };
    for slot in [9, 10] {
        let Err(NotSafe::InvalidBlock(_)) = sign_block(slot) else {
            panic!("block at slot {slot} must be refused");
        };
    }
    // A double vote, a vote that the imported one surrounds, and one that surrounds it.
    for (source, target) in [(3, 6), (4, 5), (2, 7)] {
        let Err(NotSafe::InvalidAttestation(_)) = sign_attestation(source, target) else {
            panic!("attestation {source} => {target} must be refused");
        };
    }
    // None of them took a leaf.
    assert_eq!(sign_block(11), Ok(Some(7)));
    assert_eq!(sign_attestation(6, 7), Ok(Some(8)));
}

#[test]
fn a_refused_file_changes_nothing() {
    let (_dir, db) = new_db();
    let valid = |last: u32| {
        let blocks = json!([{"slot": last.to_string()}]);
        let attestations = json!([{"source_epoch": "0", "target_epoch": last.to_string()}]);
        record(key(1), &[(0, last)], blocks, attestations)
    };
    import(&db, vec![valid(6)]).unwrap();
    let before = export(&db, None);

    let Err(InterchangeError::XmssLeavesExhausted(refused)) = import(
        &db,
        vec![valid(10), leaves(key(2), &[(0, 0), (10, u32::MAX)])],
    ) else {
        panic!("a key that used its last leaf must be refused");
    };
    assert_eq!(refused, key(2));

    let Err(InterchangeError::InvalidLeafRange(refused, _)) =
        import(&db, vec![valid(10), leaves(key(2), &[(5, 4)])])
    else {
        panic!("a range that ends before it starts must be refused");
    };
    assert_eq!(refused, key(2));

    let import_file =
        |json: &str| db.import_xmss_interchange_info(serde_json::from_str(json).unwrap(), GVR);
    let Err(InterchangeError::GenesisValidatorsMismatch { .. }) =
        import_file(&file(6, Hash256::repeat_byte(1), vec![valid(10)]))
    else {
        panic!("a file of another chain must be refused");
    };
    let Err(InterchangeError::UnsupportedVersion(5)) = import_file(&file(5, GVR, vec![valid(10)]))
    else {
        panic!("a version 5 file must be refused");
    };

    assert_eq!(export(&db, None), before);
}

#[test]
fn versions_5_and_6_do_not_mix() {
    let (_dir, db) = new_db();
    db.register_validator(pubkey(0)).unwrap();
    import(&db, vec![leaves(key(1), &[(0, 6)])]).unwrap();

    let bls = db.export_all_interchange_info(GVR).unwrap();
    assert_eq!(bls.data.len(), 1);
    assert_eq!(bls.data[0].pubkey, pubkey(0));
    assert_eq!(export(&db, None), expected(vec![leaves(key(1), &[(0, 6)])]));

    let bls = Interchange::V5(bls);
    let bls_json = serde_json::to_string(&bls).unwrap();
    assert_eq!(Interchange::from_json_str(&bls_json).unwrap(), bls);
    let xmss = file(6, GVR, vec![leaves(key(1), &[(0, 6)])]);
    let Interchange::V6(_) = Interchange::from_json_str(&xmss).unwrap() else {
        panic!("a version 6 file must be parsed as version 6");
    };
    // Neither is parsed as the other, whatever version it claims.
    let as_version_5 = file(5, GVR, vec![leaves(key(1), &[(0, 6)])]);
    assert!(Interchange::from_json_str(&as_version_5).is_err());
    assert!(serde_json::from_str::<InterchangeV5>(&xmss).is_err());
    assert!(serde_json::from_str::<InterchangeV6>(&bls_json).is_err());
}

#[test]
fn a_key_that_used_its_last_leaf_is_exported() {
    let (_dir, db) = new_db();
    import(&db, vec![leaves(key(1), &[(0, u32::MAX - 1)])]).unwrap();
    assert_eq!(next_leaf(&db, &key(1)), Ok(Some(u32::MAX)));
    assert_eq!(next_leaf(&db, &key(1)), Ok(None));
    assert_eq!(
        export(&db, None),
        expected(vec![leaves(key(1), &[(0, u32::MAX)])])
    );
}

#[test]
fn signed_blocks_and_leaves_are_exported() {
    let (_dir, db) = new_db();
    db.register_xmss_key(&key(1), 1).unwrap();
    db.with_transaction(|txn| {
        let root = Hash256::repeat_byte(1).into();
        db.check_and_insert_block_signing_root_txn(&key(1), Slot::new(2), root, txn)?;
        db.reserve_xmss_leaf_in_txn(txn, &key(1), FULL_KEY)
    })
    .unwrap();
    let blocks = json!([{"slot": "2", "signing_root": Hash256::repeat_byte(1)}]);
    assert_eq!(
        export(&db, None),
        expected(vec![record(key(1), &[(0, 1)], blocks, json!([]))])
    );
}

#[test]
fn a_disabled_key_takes_no_leaf() {
    let (_dir, db) = new_db();
    db.register_xmss_key(&key(1), 1).unwrap();
    db.with_transaction(|txn| {
        let id = db.get_validator_id_in_txn(txn, &key(1))?;
        db.update_validator_status(txn, id, false)
    })
    .unwrap();
    assert_eq!(
        next_leaf(&db, &key(1)),
        Err(NotSafe::DisabledXmssKey(key(1)))
    );
}

#[test]
fn a_counter_without_a_validator_is_not_left_out_of_the_export() {
    let (_dir, db) = new_db();
    db.register_xmss_key(&key(1), 1).unwrap();
    db.with_transaction(|txn| {
        txn.execute("DELETE FROM validators", [])
            .map_err(NotSafe::from)
    })
    .unwrap();
    let Err(InterchangeError::NotSafe(NotSafe::UnregisteredXmssKey(unregistered))) =
        db.export_xmss_interchange_info(GVR, None)
    else {
        panic!("the export must fail");
    };
    assert_eq!(unregistered, key(1));
}
