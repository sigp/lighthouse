use super::*;
use proptest::prelude::*;
use std::collections::HashSet;

/// Fails to compile if `LeafIndex` stops matching the `xmss` crate.
#[allow(dead_code)]
fn same_leaf_index(leaf: xmss::LeafIndex) -> LeafIndex {
    leaf
}

const FULL_KEY: KeyLeaves = KeyLeaves(LEAVES);

/// Reserves a batch, writes the counter to disk and loads the batch.
fn reserve_and_load(batch: &mut Batch, counter: u64, size: u64, leaves: KeyLeaves) -> Option<u64> {
    let reservation = reserve_batch(counter, size, leaves)?;
    let new_counter = reservation.counter();
    *batch = load_batch(batch, counter, reservation);
    Some(new_counter)
}

#[test]
fn allocates_leaves_in_order() {
    // Leaf 0 signs the registration, so we start at leaf 1.
    let mut batch = empty_batch(1);
    let counter = reserve_and_load(&mut batch, 1, 3, FULL_KEY).unwrap();
    assert_eq!(counter, 4);
    assert_eq!(next_leaf(&mut batch), Some(1));
    assert_eq!(next_leaf(&mut batch), Some(2));
    assert_eq!(next_leaf(&mut batch), Some(3));
    assert_eq!(next_leaf(&mut batch), None);
}

#[test]
fn crash_skips_the_rest_of_the_batch() {
    let mut batch = empty_batch(1);
    let counter = reserve_and_load(&mut batch, 1, 64, FULL_KEY).unwrap();
    assert_eq!(next_leaf(&mut batch), Some(1));

    let mut batch = empty_batch(counter);
    assert_eq!(next_leaf(&mut batch), None);
    reserve_and_load(&mut batch, counter, 64, FULL_KEY).unwrap();
    assert_eq!(next_leaf(&mut batch), Some(65));
}

#[test]
fn stops_at_the_last_leaf() {
    let start = u64::from(LeafIndex::MAX) - 1;
    let mut batch = empty_batch(start);
    let counter = reserve_and_load(&mut batch, start, 64, FULL_KEY).unwrap();
    assert_eq!(counter, LEAVES);
    assert_eq!(next_leaf(&mut batch), Some(LeafIndex::MAX - 1));
    assert_eq!(next_leaf(&mut batch), Some(LeafIndex::MAX));
    assert_eq!(next_leaf(&mut batch), None);
    assert_eq!(reserve_batch(counter, 64, FULL_KEY), None);
}

#[test]
fn out_of_leaves() {
    let leaves = KeyLeaves(4);
    assert_eq!(reserve_batch(1, 64, leaves), Some(Reservation(4)));
    assert_eq!(reserve_batch(4, 64, leaves), None);
    assert_eq!(reserve_batch(u64::MAX, 64, leaves), None);
}

#[test]
fn out_of_leaves_past_a_full_key() {
    let leaves = KeyLeaves(1 << 33);
    assert_eq!(
        reserve_batch(LEAVES - 1, 64, leaves),
        Some(Reservation(LEAVES))
    );
    assert_eq!(reserve_batch(LEAVES, 64, leaves), None);
}

#[test]
fn never_lowers_the_counter() {
    assert_eq!(reserve_batch(100, 0, FULL_KEY), Some(Reservation(100)));
    assert_eq!(raise_counter(100, 50), 100);
    let batch = Batch { next: 90, end: 95 };
    assert_eq!(
        load_batch(&batch, 10, Reservation(20)),
        Batch { next: 90, end: 90 }
    );
}

#[test]
fn restore_with_a_low_floor_reuses_a_leaf() {
    let mut batch = empty_batch(0);
    let backup = reserve_and_load(&mut batch, 0, 4, FULL_KEY).unwrap();
    let counter = reserve_and_load(&mut batch, backup, 4, FULL_KEY).unwrap();
    let mut used = HashSet::new();
    while let Some(leaf) = next_leaf(&mut batch) {
        used.insert(leaf);
    }
    assert!(counter > backup);

    // The floor is below a used leaf, so that leaf gets reused.
    let counter = raise_counter(backup, 0);
    let mut batch = empty_batch(counter);
    reserve_and_load(&mut batch, counter, 4, FULL_KEY).unwrap();
    assert!(used.contains(&next_leaf(&mut batch).unwrap()));
}

#[derive(Clone, Debug)]
enum Step {
    Sign,
    Reserve(u64),
    Crash,
    Backup,
    Restore(usize, u64),
    Import(u64),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        8 => Just(Step::Sign),
        3 => (0..20u64).prop_map(Step::Reserve),
        2 => Just(Step::Crash),
        1 => Just(Step::Backup),
        1 => (any::<usize>(), 0..10u64).prop_map(|(i, extra)| Step::Restore(i, extra)),
        1 => (0..10u64).prop_map(Step::Import),
    ]
}

proptest! {
    /// Random sequences of signs, reserves, crashes, restores and imports never allocate a
    /// leaf twice or past the key's last leaf.
    #[test]
    fn no_leaf_twice(
        start in 0..4u64,
        len in 0..300u64,
        steps in prop::collection::vec(step(), 0..400),
    ) {
        let leaves = KeyLeaves(start + len);
        let mut counter = start;
        let mut batch = empty_batch(counter);
        let mut backups = vec![counter];
        let mut used = HashSet::new();
        let mut above_used = 0;

        for step in steps {
            match step {
                Step::Sign => {
                    if let Some(leaf) = next_leaf(&mut batch) {
                        let leaf = u64::from(leaf);
                        prop_assert!(used.insert(leaf), "leaf {leaf} allocated twice");
                        prop_assert!(start <= leaf && leaf < leaves.0);
                        prop_assert!(leaf < counter, "leaf {leaf} is not on disk");
                        above_used = max(above_used, leaf + 1);
                    }
                }
                Step::Reserve(size) => {
                    match reserve_and_load(&mut batch, counter, size, leaves) {
                        Some(reserved) => {
                            prop_assert!(reserved >= counter);
                            if size > 0 {
                                prop_assert!(batch.next < batch.end, "no leaf reserved");
                            }
                            counter = reserved;
                        }
                        None => prop_assert!(counter >= leaves.0),
                    }
                }
                Step::Crash => batch = empty_batch(counter),
                Step::Backup => backups.push(counter),
                Step::Restore(i, extra) => {
                    let backup = backups[i % backups.len()];
                    counter = raise_counter(backup, above_used + extra);
                    batch = empty_batch(counter);
                }
                Step::Import(extra) => {
                    let raised = raise_counter(counter, above_used + extra);
                    prop_assert!(raised >= counter);
                    counter = raised;
                }
            }
        }
    }
}
