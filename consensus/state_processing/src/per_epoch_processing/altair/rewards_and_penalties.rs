use crate::per_epoch_processing::{
    Error,
    single_pass::{SinglePassConfig, process_epoch_single_pass},
};
use types::{BeaconState, ChainSpec, EthSpec, ForkName};

/// Apply attester and proposer rewards.
///
/// This function should only be used for testing.
pub fn process_rewards_and_penalties_slow<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    process_epoch_single_pass(
        state,
        spec,
        SinglePassConfig {
            rewards_and_penalties: true,
            ..SinglePassConfig::disable_all()
        },
    )?;
    Ok(())
}

/// Get the weight for a `flag_index` from the constant list of all weights of the fork.
pub fn get_flag_weight(flag_index: usize, fork_name: ForkName) -> Result<u64, Error> {
    fork_name
        .participation_flag_weights()
        .get(flag_index)
        .copied()
        .ok_or(Error::InvalidFlagIndex(flag_index))
}
