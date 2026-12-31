use super::{EpochProcessingSummary, Error};
use crate::common::update_progressive_balances_cache::{
    initialize_progressive_balances_cache, update_progressive_balances_on_epoch_transition,
};
use crate::epoch_cache::initialize_epoch_cache;
use crate::per_epoch_processing::{
    capella::process_historical_summaries_update,
    historical_roots_update::process_historical_roots_update,
    resets::{process_eth1_data_reset, process_randao_mixes_reset, process_slashings_reset},
};
use crate::per_epoch_processing::{
    izar_attesting_set::process_attesting_set_update,
    single_pass::{
        SinglePassConfig, process_epoch_single_pass, process_proposer_lookahead, process_ptc_window,
    },
};
pub use inactivity_updates::process_inactivity_updates_slow;
pub use justification_and_finalization::process_justification_and_finalization;
pub use participation_flag_updates::process_participation_flag_updates;
pub use rewards_and_penalties::process_rewards_and_penalties_slow;
pub use sync_committee_updates::process_sync_committee_updates;
use types::{BeaconState, ChainSpec, EthSpec, RelativeEpoch};

pub mod inactivity_updates;
pub mod justification_and_finalization;
pub mod participation_flag_updates;
pub mod rewards_and_penalties;
pub mod sync_committee_updates;

pub fn process_epoch<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<EpochProcessingSummary<E>, Error> {
    // Ensure the required caches are built.
    state.build_committee_cache(RelativeEpoch::Previous, spec)?;
    state.build_committee_cache(RelativeEpoch::Current, spec)?;
    state.build_committee_cache(RelativeEpoch::Next, spec)?;
    state.build_total_active_balance_cache(spec)?;
    initialize_epoch_cache(state, spec)?;
    initialize_progressive_balances_cache::<E>(state, spec)?;

    let izar = state.fork_name_unchecked().izar_enabled();
    let sync_committee = if izar {
        None
    } else {
        Some(state.current_sync_committee()?.clone())
    };

    // Justification and finalization.
    let justification_and_finalization_state = process_justification_and_finalization(state, spec)?;
    justification_and_finalization_state.apply_changes_to_state(state);

    // In a single pass:
    // - Inactivity updates
    // - Rewards and penalties
    // - Registry updates
    // - Slashings
    // - Effective balance updates
    //
    // The `process_eth1_data_reset` is not covered in the single pass, but happens afterwards
    // without loss of correctness.
    let current_epoch_progressive_balances = state.progressive_balances_cache().clone();
    let current_epoch_total_active_balance = state.get_total_active_balance()?;
    let epoch_result = process_epoch_single_pass(
        state,
        spec,
        SinglePassConfig {
            proposer_lookahead: !izar,
            ptc_window: !izar,
            ..SinglePassConfig::default()
        },
    )?;
    let participation_summary = epoch_result.summary;

    // EIP-8015 removes Eth1 data votes from Heze states.
    if !state.fork_name_unchecked().heze_enabled() {
        process_eth1_data_reset(state)?;
    }

    // Reset slashings
    process_slashings_reset(state)?;

    // Set randao mix
    process_randao_mixes_reset(state)?;

    // Set historical summaries accumulator
    if state.historical_summaries().is_ok() {
        // Post-Capella.
        process_historical_summaries_update(state)?;
    } else {
        // Pre-Capella
        process_historical_roots_update(state)?;
    }

    // Rotate current/previous epoch participation
    process_participation_flag_updates(state)?;

    let lookahead_committee_cache = if izar {
        process_proposer_lookahead(state, spec)?;
        process_attesting_set_update(state, spec)?;
        Some(process_ptc_window(state, spec)?)
    } else {
        process_sync_committee_updates(state, spec)?;
        epoch_result.lookahead_committee_cache
    };

    // Rotate the epoch caches to suit the epoch transition.
    state.advance_caches()?;

    // Install the lookahead committee cache (built during PTC window processing) as the Next
    // cache. After advance_caches, the lookahead epoch becomes the Next relative epoch.
    if let Some(cache) = lookahead_committee_cache {
        state.set_committee_cache(RelativeEpoch::Next, cache)?;
    }

    update_progressive_balances_on_epoch_transition(state, spec)?;

    Ok(EpochProcessingSummary::Altair {
        progressive_balances: current_epoch_progressive_balances,
        current_epoch_total_active_balance,
        participation: participation_summary.into(),
        sync_committee,
    })
}
