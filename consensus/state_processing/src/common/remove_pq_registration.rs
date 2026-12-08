use bls::PublicKeyBytes;
use milhouse::ProgressiveList;
use types::{BeaconState, BeaconStateError as Error, EthSpec};

/// Remove the PQ registration of the validator with the given `validator_index`, if any.
pub fn remove_validator_pq_registration<E: EthSpec>(
    state: &mut BeaconState<E>,
    validator_index: usize,
) -> Result<(), Error> {
    let validator_index = validator_index as u64;
    let registrations = state.validator_pq_registrations_mut()?;
    if registrations
        .iter()
        .any(|registration| registration.validator_index == validator_index)
    {
        *registrations = ProgressiveList::try_from_iter(
            registrations
                .iter()
                .filter(|registration| registration.validator_index != validator_index)
                .cloned(),
        )?;
    }
    Ok(())
}

/// Remove the PQ registration of the builder with the given `builder_pubkey`, if any.
pub fn remove_builder_pq_registration<E: EthSpec>(
    state: &mut BeaconState<E>,
    builder_pubkey: &PublicKeyBytes,
) -> Result<(), Error> {
    let registrations = state.builder_pq_registrations_mut()?;
    if registrations
        .iter()
        .any(|registration| registration.builder_pubkey == *builder_pubkey)
    {
        *registrations = ProgressiveList::try_from_iter(
            registrations
                .iter()
                .filter(|registration| registration.builder_pubkey != *builder_pubkey)
                .cloned(),
        )?;
    }
    Ok(())
}
