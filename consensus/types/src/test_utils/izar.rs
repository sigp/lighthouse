use crate::{EthSpec, MinimalEthSpec};
use typenum::Unsigned;

/// A minimal Izar state assembled directly from SSZ field lengths. This fixture
/// tests decoding and storage independently of genesis and the derived encoders.
pub fn empty_izar_state_bytes() -> Vec<u8> {
    type E = MinimalEthSpec;
    let mut bytes = Vec::new();
    let mut offsets = vec![];
    let mut fixed = |size| {
        if size == 0 {
            offsets.push(bytes.len());
        }
        bytes.resize(bytes.len() + if size == 0 { 4 } else { size }, 0u8);
    };
    let roots_len = E::slots_per_historical_root() * 32;
    for size in [
        // Versioning and history
        8,
        32,
        8,
        16,
        112,
        roots_len,
        roots_len,
        0,
        // Validators, balances, randomness, slashings
        0,
        0,
        E::epochs_per_historical_vector() * 32,
        <E as EthSpec>::EpochsPerSlashingsVector::to_usize() * 8,
        // Participation, finality and inactivity
        0,
        0,
        1,
        40,
        40,
        40,
        0,
        // Execution hash, withdrawals and historical summaries
        32,
        8,
        8,
        0,
        // Churn, pending operations and lookahead
        8,
        8,
        8,
        8,
        8,
        0,
        0,
        0,
        E::proposer_lookahead_slots() * 8,
        // Builders, availability, pending payments, withdrawals and bid
        0,
        8,
        E::slots_per_historical_root().div_ceil(8),
        52 * E::builder_pending_payments_limit(),
        0,
        0,
        0,
        // PTC window, attesting sets and core entry balance
        E::ptc_window_length() * E::ptc_size_izar() * 8,
        0,
        8,
    ] {
        fixed(size);
    }
    let fixed_len = bytes.len();
    bytes
        .get_mut(fixed_len - 8..)
        .expect("core entry balance in the SSZ fixture")
        .copy_from_slice(&7u64.to_le_bytes());
    // The bid has one dynamic field, the empty blob commitment list.
    let mut bid = [0u8; 224];
    bid[188..192].copy_from_slice(&224u32.to_le_bytes());
    for (i, offset) in offsets.iter().enumerate() {
        let start = bytes.len() as u32;
        bytes
            .get_mut(*offset..*offset + 4)
            .expect("fixed-width offset in the SSZ fixture")
            .copy_from_slice(&start.to_le_bytes());
        if i == offsets.len() - 3 {
            bytes.extend_from_slice(&bid);
        }
    }
    // Three 24-byte sets, following the vector's three offsets.
    for offset in [12u32, 36, 60] {
        bytes.extend_from_slice(&offset.to_le_bytes());
    }
    for epoch in 0..3u64 {
        bytes.extend_from_slice(&epoch.to_le_bytes());
        bytes.extend_from_slice(&24u32.to_le_bytes());
        bytes.extend_from_slice(&24u32.to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
    }

    bytes
}
