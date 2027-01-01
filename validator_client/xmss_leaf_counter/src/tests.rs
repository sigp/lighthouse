use super::*;
use proptest::prelude::*;
use std::collections::HashSet;

/// Fails to compile if `LeafIndex` stops matching the `xmss` crate.
#[allow(dead_code)]
fn same_leaf_index(leaf: xmss::LeafIndex) -> LeafIndex {
    leaf
}

const FULL_KEY: KeyLeaves = KeyLeaves(LEAVES);

fn enabled(counter: u64) -> KeyState {
    KeyState {
        counter,
        enabled: true,
    }
}

fn disabled(counter: u64) -> KeyState {
    KeyState {
        counter,
        enabled: false,
    }
}

/// Reserves a leaf and writes the new counter to disk.
fn sign(counter: &mut u64, leaves: KeyLeaves) -> Option<LeafIndex> {
    let reservation = reserve_leaf(enabled(*counter), leaves).ok()?;
    *counter = reservation.counter();
    Some(reservation.leaf())
}

#[test]
fn reserves_leaves_in_order() {
    // Leaf 0 signs the registration, so we start at leaf 1.
    let mut counter = 1;
    assert_eq!(sign(&mut counter, FULL_KEY), Some(1));
    assert_eq!(sign(&mut counter, FULL_KEY), Some(2));
    assert_eq!(sign(&mut counter, FULL_KEY), Some(3));
    assert_eq!(counter, 4);
}

#[test]
fn stops_at_the_last_leaf() {
    let mut counter = u64::from(LeafIndex::MAX) - 1;
    assert_eq!(sign(&mut counter, FULL_KEY), Some(LeafIndex::MAX - 1));
    assert_eq!(sign(&mut counter, FULL_KEY), Some(LeafIndex::MAX));
    assert_eq!(counter, LEAVES);
    assert_eq!(
        reserve_leaf(enabled(counter), FULL_KEY),
        Err(ReserveError::OutOfLeaves)
    );
}

#[test]
fn out_of_leaves() {
    let leaves = KeyLeaves(4);
    assert_eq!(
        reserve_leaf(enabled(3), leaves),
        Ok(Reservation {
            leaf: 3,
            counter: 4
        })
    );
    assert_eq!(
        reserve_leaf(enabled(4), leaves),
        Err(ReserveError::OutOfLeaves)
    );
    assert_eq!(
        reserve_leaf(enabled(u64::MAX), leaves),
        Err(ReserveError::OutOfLeaves)
    );
}

#[test]
fn out_of_leaves_past_a_full_key() {
    let leaves = KeyLeaves(1 << 33);
    assert_eq!(
        reserve_leaf(enabled(LEAVES - 1), leaves).map(|r| r.counter()),
        Ok(LEAVES)
    );
    assert_eq!(
        reserve_leaf(enabled(LEAVES), leaves),
        Err(ReserveError::OutOfLeaves)
    );
}

#[test]
fn never_lowers_the_counter() {
    assert_eq!(raise_counter(enabled(100), 50), enabled(100));
    assert_eq!(raise_counter(enabled(100), 150), enabled(150));
    assert_eq!(raise_counter(disabled(100), 150), disabled(150));
}

#[test]
fn disabled_key_gives_no_leaf() {
    assert_eq!(
        reserve_leaf(disabled(1), FULL_KEY),
        Err(ReserveError::Disabled)
    );
}

#[test]
fn new_key_starts_at_the_floor() {
    assert_eq!(register_key(None, 7), Ok(enabled(7)));
}

#[test]
fn register_raises_an_enabled_key() {
    assert_eq!(register_key(Some(enabled(10)), 4), Ok(enabled(10)));
    assert_eq!(register_key(Some(enabled(10)), 12), Ok(enabled(12)));
}

#[test]
fn disabled_key_needs_a_floor_past_its_counter() {
    assert_eq!(
        register_key(Some(disabled(10)), 10),
        Err(FloorTooLow { counter: 10 })
    );
    assert_eq!(register_key(Some(disabled(10)), 11), Ok(enabled(11)));
}

#[test]
fn disable_skips_a_leaf() {
    assert_eq!(disable_key(enabled(10)), disabled(11));
    assert_eq!(disable_key(disabled(11)), disabled(11));
    assert_eq!(disable_key(enabled(u64::MAX)), disabled(u64::MAX));
}

#[test]
fn key_returns_through_another_machine() {
    let here = disable_key(enabled(10));
    assert_eq!(
        register_key(Some(here), here.counter),
        Err(FloorTooLow { counter: 11 })
    );

    let there = register_key(None, here.counter).unwrap();
    let there = disable_key(there);
    assert_eq!(register_key(Some(here), there.counter), Ok(enabled(12)));
}

#[test]
fn restore_with_a_low_floor_reuses_a_leaf() {
    let mut counter = 1;
    let backup = counter;
    let used = sign(&mut counter, FULL_KEY).unwrap();

    // The floor is below a used leaf, so that leaf gets reused.
    let mut counter = raise_counter(enabled(backup), 0).counter;
    assert_eq!(sign(&mut counter, FULL_KEY), Some(used));
}

#[derive(Clone, Debug)]
enum Step {
    Sign,
    Backup,
    Restore(usize, u64),
    Import(u64),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        8 => Just(Step::Sign),
        1 => Just(Step::Backup),
        1 => (any::<usize>(), 0..10u64).prop_map(|(i, extra)| Step::Restore(i, extra)),
        1 => (0..10u64).prop_map(Step::Import),
    ]
}

proptest! {
    /// Random sequences of signs, restores and imports never reserve a leaf twice or past
    /// the key's last leaf.
    #[test]
    fn no_leaf_twice(
        start in 0..4u64,
        len in 0..300u64,
        steps in prop::collection::vec(step(), 0..400),
    ) {
        let leaves = KeyLeaves(start + len);
        let mut counter = start;
        let mut backups = vec![counter];
        let mut used = HashSet::new();
        let mut above_used = 0;

        for step in steps {
            match step {
                Step::Sign => match sign(&mut counter, leaves) {
                    Some(leaf) => {
                        let leaf = u64::from(leaf);
                        prop_assert!(used.insert(leaf), "leaf {leaf} reserved twice");
                        prop_assert!(start <= leaf && leaf < leaves.0);
                        prop_assert!(leaf < counter, "leaf {leaf} is not on disk");
                        above_used = max(above_used, leaf + 1);
                    }
                    None => prop_assert!(counter >= leaves.0),
                },
                Step::Backup => backups.push(counter),
                Step::Restore(i, extra) => {
                    let backup = backups[i % backups.len()];
                    counter = raise_counter(enabled(backup), above_used + extra).counter;
                }
                Step::Import(extra) => {
                    let raised = raise_counter(enabled(counter), above_used + extra).counter;
                    prop_assert!(raised >= counter);
                    counter = raised;
                }
            }
        }
    }
}
