use super::*;
use proptest::prelude::*;
use std::collections::HashSet;

/// Leaf 0 signs the registration, so we start at leaf 1.
const WINDOW: Window = Window {
    first: 1,
    limit: 1 << 32,
};

/// Reserves a batch, writes the counter to disk and loads the batch.
fn reserve_and_load(batch: &mut Batch, counter: u64, size: u64, window: &Window) -> Option<u64> {
    let reservation = reserve_batch(counter, size, window)?;
    let new_counter = reservation.counter();
    *batch = load_batch(batch, counter, reservation, window);
    Some(new_counter)
}

#[test]
fn allocates_leaves_in_order() {
    let mut batch = empty_batch(0);
    let counter = reserve_and_load(&mut batch, 0, 3, &WINDOW).unwrap();
    assert_eq!(counter, 4);
    assert_eq!(next_leaf(&mut batch), Some(1));
    assert_eq!(next_leaf(&mut batch), Some(2));
    assert_eq!(next_leaf(&mut batch), Some(3));
    assert_eq!(next_leaf(&mut batch), None);
}

#[test]
fn crash_skips_the_rest_of_the_batch() {
    let mut batch = empty_batch(0);
    let counter = reserve_and_load(&mut batch, 0, 64, &WINDOW).unwrap();
    assert_eq!(next_leaf(&mut batch), Some(1));

    let mut batch = empty_batch(counter);
    assert_eq!(next_leaf(&mut batch), None);
    reserve_and_load(&mut batch, counter, 64, &WINDOW).unwrap();
    assert_eq!(next_leaf(&mut batch), Some(65));
}

#[test]
fn stops_at_the_end_of_the_window() {
    let window = Window {
        first: u64::from(LeafIndex::MAX) - 1,
        limit: 1 << 32,
    };
    let mut batch = empty_batch(0);
    let counter = reserve_and_load(&mut batch, 0, 64, &window).unwrap();
    assert_eq!(counter, window.limit);
    assert_eq!(next_leaf(&mut batch), Some(LeafIndex::MAX - 1));
    assert_eq!(next_leaf(&mut batch), Some(LeafIndex::MAX));
    assert_eq!(next_leaf(&mut batch), None);
    assert_eq!(reserve_batch(counter, 64, &window), None);
}

#[test]
fn out_of_leaves() {
    let window = Window { first: 1, limit: 4 };
    assert_eq!(reserve_batch(1, 64, &window), Some(Reservation(4)));
    assert_eq!(reserve_batch(4, 64, &window), None);
    assert_eq!(reserve_batch(u64::MAX, 64, &window), None);
}

#[test]
fn out_of_leaves_past_a_full_key() {
    let window = Window {
        first: 1,
        limit: 1 << 33,
    };
    assert_eq!(
        reserve_batch(LEAVES - 1, 64, &window),
        Some(Reservation(LEAVES))
    );
    assert_eq!(reserve_batch(LEAVES, 64, &window), None);
}

#[test]
fn never_lowers_the_counter() {
    assert_eq!(reserve_batch(100, 0, &WINDOW), Some(Reservation(100)));
    assert_eq!(raise_counter(100, 50), 100);
    let batch = Batch { next: 90, end: 95 };
    assert_eq!(
        load_batch(&batch, 10, Reservation(20), &WINDOW),
        Batch { next: 90, end: 90 }
    );
}

#[test]
fn restore_with_a_low_floor_reuses_a_leaf() {
    let mut batch = empty_batch(0);
    let backup = reserve_and_load(&mut batch, 0, 4, &WINDOW).unwrap();
    let counter = reserve_and_load(&mut batch, backup, 4, &WINDOW).unwrap();
    let mut used = HashSet::new();
    while let Some(leaf) = next_leaf(&mut batch) {
        used.insert(leaf);
    }
    assert!(counter > backup);

    // The floor is below a used leaf, so that leaf gets reused.
    let counter = raise_counter(backup, 0);
    let mut batch = empty_batch(counter);
    reserve_and_load(&mut batch, counter, 4, &WINDOW).unwrap();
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
    /// leaf twice or outside the window.
    #[test]
    fn no_leaf_twice(
        first in 0..4u64,
        len in 0..300u64,
        steps in prop::collection::vec(step(), 0..400),
    ) {
        let window = Window { first, limit: first + len };
        let mut counter = 0;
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
                        prop_assert!(window.first <= leaf && leaf < window.limit);
                        prop_assert!(leaf < counter, "leaf {leaf} is not on disk");
                        above_used = max(above_used, leaf + 1);
                    }
                }
                Step::Reserve(size) => {
                    match reserve_and_load(&mut batch, counter, size, &window) {
                        Some(reserved) => {
                            prop_assert!(reserved >= counter);
                            if size > 0 {
                                prop_assert!(batch.next < batch.end, "no leaf reserved");
                            }
                            counter = reserved;
                        }
                        None => prop_assert!(max(counter, window.first) >= window.limit),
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
