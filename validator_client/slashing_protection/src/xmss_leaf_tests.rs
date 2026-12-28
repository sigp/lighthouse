//! Tests for the XMSS leaf counter in the slashing protection DB.
#![cfg(test)]

use crate::test_utils::pubkey;
use crate::*;
use proptest::prelude::*;
use rayon::prelude::*;
use rusqlite::OptionalExtension;
use std::collections::HashSet;
use std::fmt::Debug;
use std::path::{Path, PathBuf};
use tempfile::tempdir;
use types::{Epoch, Slot};
use xmss::XmssPublicKey;
use xmss_leaf_counter::{
    FloorTooLow, KeyLeaves, KeyState, LeafIndex, ReserveError, disable_key, raise_counter,
    register_key, reserve_leaf,
};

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

const MACHINES: usize = 3;

/// The key's row on a machine, or `None` if there is no row.
fn row(db: &SlashingDatabase, key: &XmssPublicKey) -> Option<KeyState> {
    db.with_transaction(|txn| {
        txn.query_row(
            "SELECT counter, enabled FROM xmss_leaf_counters WHERE public_key = ?1",
            rusqlite::params![key.as_bytes().as_slice()],
            |row| Ok((row.get::<_, i64>(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(NotSafe::from)
    })
    .unwrap()
    .map(|(counter, enabled)| KeyState {
        counter: u64::try_from(counter).unwrap(),
        enabled,
    })
}

/// Runs `call` on `db` and checks it against `model`, the pure function for the same
/// operation. `model` gets the row before, and gives the result and the row after. An error
/// must leave the row as it was.
fn lockstep<T: Debug + PartialEq>(
    db: &SlashingDatabase,
    key: &XmssPublicKey,
    call: impl FnOnce(&SlashingDatabase) -> Result<T, NotSafe>,
    model: impl FnOnce(Option<KeyState>) -> Result<(T, KeyState), NotSafe>,
) -> Result<Result<T, NotSafe>, TestCaseError> {
    let before = row(db, key);
    let result = call(db);
    let after = row(db, key);
    match model(before) {
        Ok((value, state)) => {
            prop_assert_eq!(&result, &Ok(value));
            prop_assert_eq!(after, Some(state));
        }
        Err(e) => {
            prop_assert_eq!(&result, &Err(e));
            prop_assert_eq!(after, before);
        }
    }
    Ok(result)
}

/// [`reserve_leaf`] as `reserve_xmss_leaf` sees it.
fn sign_model(
    key: &XmssPublicKey,
    leaves: KeyLeaves,
    before: Option<KeyState>,
) -> Result<(LeafIndex, KeyState), NotSafe> {
    let state = before.ok_or(NotSafe::UnregisteredXmssKey(*key))?;
    let reservation = reserve_leaf(state, leaves).map_err(|e| match e {
        ReserveError::Disabled => NotSafe::DisabledXmssKey(*key),
        ReserveError::OutOfLeaves => NotSafe::XmssKeyOutOfLeaves(*key),
    })?;
    Ok((
        reservation.leaf(),
        KeyState {
            counter: reservation.counter(),
            enabled: state.enabled,
        },
    ))
}

/// [`register_key`] as `register_xmss_key` sees it.
fn register_model(
    key: &XmssPublicKey,
    floor: u64,
    before: Option<KeyState>,
) -> Result<(u64, KeyState), NotSafe> {
    let state = register_key(before, floor).map_err(|FloorTooLow { counter }| {
        NotSafe::XmssFloorTooLow {
            key: *key,
            floor,
            counter,
        }
    })?;
    Ok((state.counter, state))
}

/// [`disable_key`] as `disable_xmss_key` sees it.
fn disable_model(
    key: &XmssPublicKey,
    before: Option<KeyState>,
) -> Result<(u64, KeyState), NotSafe> {
    let state = disable_key(before.ok_or(NotSafe::UnregisteredXmssKey(*key))?);
    Ok((state.counter, state))
}

/// [`raise_counter`] as `raise_xmss_leaf_counter` sees it.
fn raise_model(
    key: &XmssPublicKey,
    floor: u64,
    before: Option<KeyState>,
) -> Result<(u64, KeyState), NotSafe> {
    let state = raise_counter(before.ok_or(NotSafe::UnregisteredXmssKey(*key))?, floor);
    Ok((state.counter, state))
}

#[derive(Clone, Debug)]
enum MachineStep {
    Sign(usize),
    /// Moves the key from the enabled machine to another one. Skipped if no machine has it
    /// enabled, and never targets the machine it leaves.
    Move(usize),
    /// Imports a stale floor, at or below the counter, on a machine with the key disabled.
    StaleImport(usize, u64),
    Reopen(usize),
    /// Raises the counter to a floor near it, from 3 below to 4 above.
    Raise(usize, u64),
    /// Closes the DB, copies its file and reopens it.
    Backup(usize),
    /// Skipped if the backup has the key enabled while another machine has it enabled.
    Restore(usize, usize),
    /// Replaces the DB with a new empty one.
    Delete(usize),
    /// Registers the key with a floor past every used leaf. Skipped if a machine has it enabled.
    Import(usize, u64),
}

fn machine_step() -> impl Strategy<Value = MachineStep> {
    prop_oneof![
        10 => (0..MACHINES).prop_map(MachineStep::Sign),
        3 => (1..MACHINES).prop_map(MachineStep::Move),
        2 => (0..MACHINES, any::<u64>()).prop_map(|(i, back)| MachineStep::StaleImport(i, back)),
        2 => (0..MACHINES).prop_map(MachineStep::Reopen),
        2 => (0..MACHINES, 0..8u64).prop_map(|(i, offset)| MachineStep::Raise(i, offset)),
        1 => (0..MACHINES).prop_map(MachineStep::Backup),
        2 => (0..MACHINES, any::<usize>()).prop_map(|(i, b)| MachineStep::Restore(i, b)),
        1 => (0..MACHINES).prop_map(MachineStep::Delete),
        2 => (0..MACHINES, 0..10u64).prop_map(|(i, extra)| MachineStep::Import(i, extra)),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Random steps across several real DBs that share one key never sign a leaf twice, and
    /// never leave the key enabled on two machines. Each DB call matches the pure function for
    /// it in `xmss_leaf_counter`, in its result and in the row it writes.
    #[test]
    fn no_leaf_twice_across_machines(
        len in 0..60u64,
        steps in prop::collection::vec(machine_step(), 0..300),
    ) {
        let dir = tempdir().unwrap();
        let paths = (0..MACHINES)
            .map(|i| dir.path().join(format!("machine-{i}.sqlite")))
            .collect::<Vec<_>>();
        let mut dbs = paths
            .iter()
            .map(|path| Some(SlashingDatabase::create(path).unwrap()))
            .collect::<Vec<_>>();
        let k = key(0);
        let key_leaves = KeyLeaves(1 + len);
        lockstep(
            dbs[0].as_ref().unwrap(),
            &k,
            |db| db.register_xmss_key(&k, 1),
            |before| register_model(&k, 1, before),
        )?
        .unwrap();
        let mut enabled_on = Some(0);
        let mut used = HashSet::from([0u64]);
        let mut backups: Vec<Vec<(PathBuf, Option<KeyState>)>> = vec![vec![]; MACHINES];

        for step in steps {
            let above_used = used.iter().max().map_or(0, |leaf| leaf + 1);
            match step {
                MachineStep::Sign(i) => {
                    let db = dbs[i].as_ref().unwrap();
                    let result = lockstep(
                        db,
                        &k,
                        |db| db.reserve_xmss_leaf(&k, key_leaves),
                        |before| sign_model(&k, key_leaves, before),
                    )?;
                    if let Ok(leaf) = result {
                        let leaf = u64::from(leaf);
                        prop_assert_eq!(enabled_on, Some(i));
                        prop_assert!(used.insert(leaf), "leaf {leaf} signed twice");
                    }
                }
                MachineStep::Move(offset) => {
                    let Some(source) = enabled_on else {
                        continue;
                    };
                    let target = (source + offset) % MACHINES;
                    let source_db = dbs[source].as_ref().unwrap();
                    let floor = lockstep(
                        source_db,
                        &k,
                        |db| db.disable_xmss_key(&k),
                        |before| disable_model(&k, before),
                    )?
                    .unwrap();
                    let back = lockstep(
                        source_db,
                        &k,
                        |db| db.register_xmss_key(&k, floor),
                        |before| register_model(&k, floor, before),
                    )?;
                    prop_assert!(back.is_err());
                    let registered = lockstep(
                        dbs[target].as_ref().unwrap(),
                        &k,
                        |db| db.register_xmss_key(&k, floor),
                        |before| register_model(&k, floor, before),
                    )?;
                    enabled_on = registered.is_ok().then_some(target);
                }
                MachineStep::StaleImport(i, back) => {
                    let db = dbs[i].as_ref().unwrap();
                    let Some(KeyState { counter, enabled: false }) = row(db, &k) else {
                        continue;
                    };
                    let floor = counter.saturating_sub(back % (counter + 1));
                    let result = lockstep(
                        db,
                        &k,
                        |db| db.register_xmss_key(&k, floor),
                        |before| register_model(&k, floor, before),
                    )?;
                    prop_assert!(result.is_err());
                }
                MachineStep::Reopen(i) => {
                    drop(dbs[i].take());
                    dbs[i] = Some(SlashingDatabase::open(&paths[i]).unwrap());
                }
                MachineStep::Raise(i, offset) => {
                    let db = dbs[i].as_ref().unwrap();
                    let base = row(db, &k).map_or(above_used, |state| state.counter);
                    let floor = base.saturating_sub(3) + offset;
                    let _ = lockstep(
                        db,
                        &k,
                        |db| db.raise_xmss_leaf_counter(&k, floor),
                        |before| raise_model(&k, floor, before),
                    )?;
                }
                MachineStep::Backup(i) => {
                    let snapshot = row(dbs[i].as_ref().unwrap(), &k);
                    let backup = dir
                        .path()
                        .join(format!("backup-{i}-{}.sqlite", backups[i].len()));
                    drop(dbs[i].take());
                    std::fs::copy(&paths[i], &backup).unwrap();
                    dbs[i] = Some(SlashingDatabase::open(&paths[i]).unwrap());
                    backups[i].push((backup, snapshot));
                }
                MachineStep::Restore(i, b) => {
                    if backups[i].is_empty() {
                        continue;
                    }
                    let (backup, snapshot) = &backups[i][b % backups[i].len()];
                    let snapshot_enabled = snapshot.is_some_and(|state| state.enabled);
                    if snapshot_enabled && enabled_on.is_some_and(|j| j != i) {
                        continue;
                    }
                    drop(dbs[i].take());
                    std::fs::copy(backup, &paths[i]).unwrap();
                    let db = SlashingDatabase::open(&paths[i]).unwrap();
                    prop_assert_eq!(row(&db, &k), *snapshot);
                    let result = lockstep(
                        &db,
                        &k,
                        |db| db.raise_xmss_leaf_counter(&k, above_used),
                        |before| raise_model(&k, above_used, before),
                    )?;
                    if snapshot.is_none() {
                        prop_assert_eq!(result, Err(NotSafe::UnregisteredXmssKey(k)));
                    }
                    dbs[i] = Some(db);
                    if snapshot_enabled {
                        enabled_on = Some(i);
                    } else if enabled_on == Some(i) {
                        enabled_on = None;
                    }
                }
                MachineStep::Delete(i) => {
                    drop(dbs[i].take());
                    std::fs::remove_file(&paths[i]).unwrap();
                    let db = SlashingDatabase::create(&paths[i]).unwrap();
                    prop_assert_eq!(row(&db, &k), None);
                    dbs[i] = Some(db);
                    if enabled_on == Some(i) {
                        enabled_on = None;
                    }
                }
                MachineStep::Import(i, extra) => {
                    if enabled_on.is_some() {
                        continue;
                    }
                    let db = dbs[i].as_ref().unwrap();
                    let disabled_floor = row(db, &k).map_or(0, |state| state.counter + 1);
                    let floor = above_used.max(disabled_floor) + extra;
                    let result = lockstep(
                        db,
                        &k,
                        |db| db.register_xmss_key(&k, floor),
                        |before| register_model(&k, floor, before),
                    )?;
                    prop_assert!(result.is_ok());
                    enabled_on = Some(i);
                }
            }

            let rows = dbs
                .iter()
                .map(|db| row(db.as_ref().unwrap(), &k))
                .collect::<Vec<_>>();
            let enabled = (0..MACHINES)
                .filter(|&i| rows[i].is_some_and(|state| state.enabled))
                .collect::<Vec<_>>();
            prop_assert_eq!(enabled, enabled_on.into_iter().collect::<Vec<_>>());
            if let Some(Some(state)) = enabled_on.map(|i| rows[i]) {
                prop_assert!(used.iter().all(|&leaf| leaf < state.counter));
            }
        }
    }
}
