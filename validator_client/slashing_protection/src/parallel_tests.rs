//! Tests that stress the concurrency safety of the slashing protection DB.
#![cfg(test)]

use crate::attestation_tests::attestation_data_builder;
use crate::block_tests::block;
use crate::test_utils::*;
use crate::*;
use rayon::prelude::*;
use tempfile::tempdir;
use types::XmssPublicKey;

#[test]
fn xmss_leaf_counter_survives_races_and_restarts() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("slashing_protection.sqlite");
    let db = SlashingDatabase::create(&path).unwrap();
    let pubkey = pubkey(0);
    let xmss_key = XmssPublicKey::from([7; 36]);
    let leaves = 1..=u32::MAX;
    db.register_validator(pubkey).unwrap();
    db.with_transaction(|txn| db.start_xmss_leaf_counter(txn, &xmss_key, 1))
        .unwrap();

    // Messages that are signed at the same time, each of them twice.
    let roots = (0..16).map(Hash256::with_last_byte).collect::<Vec<_>>();
    let requests = roots.iter().chain(&roots).copied().collect::<Vec<_>>();
    let barrier = std::sync::Barrier::new(requests.len());
    let leaf_of_root = std::thread::scope(|scope| {
        let (db, barrier, xmss_key, leaves) = (&db, &barrier, &xmss_key, &leaves);
        let workers = requests
            .iter()
            .map(|&root| {
                scope.spawn(move || {
                    barrier.wait();
                    let leaf = db
                        .with_transaction(|txn| {
                            db.next_xmss_leaf(txn, &pubkey, xmss_key, leaves.clone(), root)
                        })
                        .unwrap();
                    (root, leaf)
                })
            })
            .collect::<Vec<_>>();
        let mut leaf_of_root = std::collections::HashMap::new();
        for worker in workers {
            let (root, leaf) = worker.join().unwrap();
            // Both requests for a message get the same leaf.
            assert_eq!(*leaf_of_root.entry(root).or_insert(leaf), leaf);
        }
        leaf_of_root
    });

    // No two messages share a leaf, and no leaf was skipped.
    let mut used = leaf_of_root.values().copied().collect::<Vec<_>>();
    used.sort_unstable();
    assert_eq!(used, (1..=roots.len() as u32).collect::<Vec<_>>());

    drop(db);
    let db = SlashingDatabase::open(&path).unwrap();
    assert!(matches!(
        db.export_all_interchange_info(Hash256::ZERO),
        Err(InterchangeError::XmssLeavesNotRepresentable(key)) if key == pubkey
    ));
    let next_leaf = |root| {
        db.with_transaction(|txn| db.next_xmss_leaf(txn, &pubkey, &xmss_key, leaves.clone(), root))
    };
    for root in &roots {
        assert_eq!(next_leaf(*root), Ok(leaf_of_root[root]));
    }
    // The counter goes on after the last leaf used before the restart.
    assert_eq!(
        next_leaf(Hash256::repeat_byte(0xff)),
        Ok(roots.len() as u32 + 1)
    );
}

#[test]
fn block_same_slot() {
    let dir = tempdir().unwrap();
    let slashing_db_file = dir.path().join("slashing_protection.sqlite");
    let slashing_db = SlashingDatabase::create(&slashing_db_file).unwrap();

    let pk = pubkey(0);

    slashing_db.register_validator(pk).unwrap();

    // A stream of blocks all with the same slot.
    let num_blocks = 10;
    let results = (0..num_blocks)
        .into_par_iter()
        .map(|_| slashing_db.check_and_insert_block_proposal(&pk, &block(1), DEFAULT_DOMAIN))
        .collect::<Vec<_>>();

    let num_successes = results.iter().filter(|res| res.is_ok()).count();
    assert_eq!(num_successes, 1);
}

#[test]
fn attestation_same_target() {
    let dir = tempdir().unwrap();
    let slashing_db_file = dir.path().join("slashing_protection.sqlite");
    let slashing_db = SlashingDatabase::create(&slashing_db_file).unwrap();

    let pk = pubkey(0);

    slashing_db.register_validator(pk).unwrap();

    // A stream of attestations all with the same target.
    let num_attestations = 10;
    let results = (0..num_attestations)
        .into_par_iter()
        .map(|i| {
            slashing_db.with_transaction(|txn| {
                slashing_db.check_and_insert_attestation(
                    &pk,
                    &attestation_data_builder(i, num_attestations),
                    DEFAULT_DOMAIN,
                    txn,
                )
            })
        })
        .collect::<Vec<_>>();

    let num_successes = results.iter().filter(|res| res.is_ok()).count();
    assert_eq!(num_successes, 1);
}

#[test]
fn attestation_surround_fest() {
    let dir = tempdir().unwrap();
    let slashing_db_file = dir.path().join("slashing_protection.sqlite");
    let slashing_db = SlashingDatabase::create(&slashing_db_file).unwrap();

    let pk = pubkey(0);

    slashing_db.register_validator(pk).unwrap();

    // A stream of attestations that all surround each other.
    let num_attestations = 10;

    let results = (0..num_attestations)
        .into_par_iter()
        .map(|i| {
            let att = attestation_data_builder(i, 2 * num_attestations - i);
            slashing_db.with_transaction(|txn| {
                slashing_db.check_and_insert_attestation(&pk, &att, DEFAULT_DOMAIN, txn)
            })
        })
        .collect::<Vec<_>>();

    let num_successes = results.iter().filter(|res| res.is_ok()).count();
    assert_eq!(num_successes, 1);
}
