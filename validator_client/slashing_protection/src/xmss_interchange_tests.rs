//! Tests of the EIP-8559 interchange format.
#![cfg(test)]

use crate::interchange::{Interchange, InterchangeMetadata, InterchangeV6};
use crate::test_utils::{DEFAULT_GENESIS_VALIDATORS_ROOT as GVR, pubkey};
use crate::*;
use eip_3076::{InterchangeDataV6, LeafRange};
use serde_json::json;
use tempfile::{TempDir, tempdir};
use types::{Epoch, Slot};
use xmss_leaf_counter::KeyLeaves;

const FULL_KEY: KeyLeaves = KeyLeaves(1 << 32);

fn new_db() -> (TempDir, SlashingDatabase) {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("db.sqlite")).unwrap();
    (dir, db)
}

fn key(i: u8) -> XmssPublicKey {
    XmssPublicKey::from([i; 40])
}

/// A file with the leaf ranges of key 0, key 1, and so on.
fn file(keys: &[&[(u32, u32)]]) -> InterchangeV6 {
    let record = |(ranges, i): (&&[(u32, u32)], u8)| InterchangeDataV6 {
        pubkey: key(i),
        used_leaf_ranges: ranges
            .iter()
            .map(|&(first, last)| LeafRange { first, last })
            .collect(),
        signed_blocks: vec![],
        signed_attestations: vec![],
    };
    InterchangeV6 {
        metadata: InterchangeMetadata {
            interchange_format_version: 6,
            genesis_validators_root: GVR,
        },
        data: keys.iter().zip(0..).map(record).collect(),
    }
}

fn export(db: &SlashingDatabase) -> InterchangeV6 {
    db.export_xmss_interchange_info(GVR, None).unwrap()
}

/// The example in EIP-8559, but with a 40-byte key.
#[test]
fn import_sign_export() {
    let (_dir, db) = new_db();
    let metadata = json!({"interchange_format_version": "6", "genesis_validators_root": GVR});
    let root = Hash256::repeat_byte(1);
    let example = json!({"metadata": metadata, "data": [{
        "pubkey": key(0),
        "used_leaf_ranges": [
            {"first": "0", "last": "0"},
            {"first": "32768", "last": "35776"},
            {"first": "1610645504", "last": "1611415504"},
        ],
        "signed_blocks": [{"slot": "96250", "signing_root": root}],
        "signed_attestations": [
            {"source_epoch": "3005", "target_epoch": "3006", "signing_root": root},
            {"source_epoch": "3007", "target_epoch": "3008"},
        ],
    }]});
    db.import_xmss_interchange_info(serde_json::from_value(example).unwrap(), GVR)
        .unwrap();

    let sign_block = |slot| {
        db.with_transaction(|txn| {
            db.check_and_insert_block_signing_root_txn(&key(0), slot, root.into(), txn)?;
            db.reserve_xmss_leaf_in_txn(txn, &key(0), FULL_KEY)
        })
    };
    sign_block(Slot::new(96250)).unwrap_err();
    db.with_transaction(|txn| {
        let (source, target) = (Epoch::new(3006), Epoch::new(3009));
        db.check_and_insert_attestation_signing_root(&key(0), source, target, root.into(), txn)
    })
    .unwrap_err();
    assert_eq!(sign_block(Slot::new(96251)), Ok(1611415505));

    // The export disables the key, which skips a leaf.
    let expected = json!({"metadata": metadata, "data": [{
        "pubkey": key(0),
        "used_leaf_ranges": [{"first": "0", "last": "1611415506"}],
        "signed_blocks": [{"slot": "96250"}, {"slot": "96251", "signing_root": root}],
        "signed_attestations": [{"source_epoch": "3007", "target_epoch": "3008"}],
    }]});
    assert_eq!(serde_json::to_value(export(&db)).unwrap(), expected);
}

#[test]
fn prunes_the_history_of_an_xmss_key() {
    let (_dir, db) = new_db();
    db.register_xmss_key(&key(0), 0).unwrap();
    let root = Hash256::repeat_byte(1).into();
    db.with_transaction(|txn| {
        for i in 1..4 {
            let (source, target) = (Epoch::new(i - 1), Epoch::new(i));
            db.check_and_insert_block_signing_root_txn(&key(0), Slot::new(i), root, txn)?;
            db.check_and_insert_attestation_signing_root(&key(0), source, target, root, txn)?;
        }
        Ok::<_, NotSafe>(())
    })
    .unwrap();

    db.prune_all_signed_blocks([key(0)].iter(), Slot::new(3))
        .unwrap();
    db.prune_all_signed_attestations([key(0)].iter(), Epoch::new(3))
        .unwrap();
    let record = &export(&db).data[0];
    assert_eq!(record.signed_blocks.len(), 1);
    assert_eq!(record.signed_blocks[0].slot, 3);
    assert_eq!(record.signed_attestations.len(), 1);
    assert_eq!(record.signed_attestations[0].target_epoch, 3);
}

#[test]
fn import_only_raises_the_counter() {
    let (_dir, db) = new_db();
    let imports: [(&[(u32, u32)], u64); 5] = [
        (&[], 0),
        (&[(50, 60), (0, 100), (10, 20)], 101),
        (&[(0, 9)], 101),
        (&[], 101),
        (&[(0, u32::MAX - 1)], u64::from(u32::MAX)),
    ];
    for (ranges, expected) in imports {
        let imported = db.import_xmss_interchange_info(file(&[ranges]), GVR);
        assert_eq!(imported.unwrap()[0].1, expected, "{ranges:?}");
    }
    assert_eq!(db.reserve_xmss_leaf(&key(0), FULL_KEY), Ok(u32::MAX));
    // This moves the counter past the number of leaves.
    assert_eq!(export(&db), file(&[&[(0, u32::MAX)]]));
}

#[test]
fn import_of_the_last_leaf_stops_the_key() {
    let (_dir, db) = new_db();
    db.register_xmss_key(&key(0), 1).unwrap();
    db.import_xmss_interchange_info(file(&[&[(u32::MAX, u32::MAX)], &[(0, 5)]]), GVR)
        .unwrap();
    let leaf = db.reserve_xmss_leaf(&key(0), FULL_KEY);
    assert_eq!(leaf, Err(NotSafe::XmssKeyOutOfLeaves(key(0))));
    assert_eq!(db.reserve_xmss_leaf(&key(1), FULL_KEY), Ok(6));
}

#[test]
fn a_refused_file_changes_nothing() {
    let (_dir, db) = new_db();
    let good = file(&[&[(0, 10)], &[(0, 0)]]);
    let faults: [fn(&mut InterchangeV6); 3] = [
        |file| file.metadata.interchange_format_version = 5,
        |file| file.metadata.genesis_validators_root = Hash256::repeat_byte(1),
        |file| file.data[1].used_leaf_ranges[0].first = 1,
    ];
    for (i, add_fault) in faults.iter().enumerate() {
        let mut bad = good.clone();
        add_fault(&mut bad);
        let imported = db.import_xmss_interchange_info(bad, GVR);
        assert!(imported.is_err(), "fault {i}");
        assert_eq!(export(&db), file(&[]), "fault {i}");
    }
    db.import_xmss_interchange_info(good, GVR).unwrap();
    assert_eq!(export(&db), file(&[&[(0, 11)], &[(0, 1)]]));
}

#[test]
fn each_version_has_its_own_keys() {
    let (_dir, db) = new_db();
    db.register_validator(pubkey(0)).unwrap();
    db.register_xmss_key(&key(0), 0).unwrap();

    let bls = db.export_all_interchange_info(GVR).unwrap();
    assert_eq!(bls.data.len(), 1);
    assert_eq!(export(&db), file(&[&[(0, 0)]]));

    for interchange in [Interchange::V5(bls), Interchange::V6(export(&db))] {
        let json = serde_json::to_string(&interchange).unwrap();
        assert_eq!(Interchange::from_json_str(&json).unwrap(), interchange);
    }
    let mut wrong_version = export(&db);
    wrong_version.metadata.interchange_format_version = 5;
    Interchange::from_json_str(&serde_json::to_string(&wrong_version).unwrap()).unwrap_err();
}

#[test]
fn an_exported_key_only_signs_where_it_moved() {
    let (_old_dir, old) = new_db();
    let (_new_dir, new) = new_db();
    old.register_xmss_key(&key(0), 1).unwrap();

    // A failed export does not disable the key.
    old.export_xmss_interchange_info(GVR, Some(&[key(0), key(9)]))
        .unwrap_err();
    assert_eq!(old.reserve_xmss_leaf(&key(0), FULL_KEY), Ok(1));

    let moved = export(&old);
    // A lost file can be exported again.
    assert_eq!(export(&old), moved);

    old.import_xmss_interchange_info(moved.clone(), GVR)
        .unwrap_err();
    let leaf = old.reserve_xmss_leaf(&key(0), FULL_KEY);
    assert_eq!(leaf, Err(NotSafe::DisabledXmssKey(key(0))));

    new.import_xmss_interchange_info(moved, GVR).unwrap();
    assert_eq!(new.reserve_xmss_leaf(&key(0), FULL_KEY), Ok(3));
}
