use bls::PublicKeyBytes;
use milhouse::ProgressiveList;
use safe_arith::SafeArith;
use types::{BeaconState, BeaconStateError as Error, EthSpec};

/// Remove the PQ registration of the validator with the given `validator_index`, if any.
///
/// The last registration is moved into the position of the removed one, so the order is not
/// preserved.
pub fn remove_validator_pq_registration<E: EthSpec>(
    state: &mut BeaconState<E>,
    validator_index: usize,
) -> Result<(), Error> {
    let validator_index = validator_index as u64;
    let registrations = state.validator_pq_registrations_mut()?;
    let Some(i) = registrations
        .iter()
        .position(|registration| registration.validator_index == validator_index)
    else {
        return Ok(());
    };

    let last_index = registrations.len().safe_sub(1)?;
    let last = registrations
        .get(last_index)
        .cloned()
        .ok_or(Error::PqRegistrationOutOfBounds(last_index))?;
    *registrations
        .get_mut(i)
        .ok_or(Error::PqRegistrationOutOfBounds(i))? = last;
    // `ProgressiveList` has no `pop`, so rebuild the list without its last registration.
    *registrations =
        ProgressiveList::try_from_iter(registrations.iter().take(last_index).cloned())?;
    Ok(())
}

/// Remove the PQ registration of the builder with the given `builder_pubkey`, if any.
///
/// The last registration is moved into the position of the removed one, so the order is not
/// preserved.
pub fn remove_builder_pq_registration<E: EthSpec>(
    state: &mut BeaconState<E>,
    builder_pubkey: &PublicKeyBytes,
) -> Result<(), Error> {
    let registrations = state.builder_pq_registrations_mut()?;
    let Some(i) = registrations
        .iter()
        .position(|registration| registration.builder_pubkey == *builder_pubkey)
    else {
        return Ok(());
    };

    let last_index = registrations.len().safe_sub(1)?;
    let last = registrations
        .get(last_index)
        .cloned()
        .ok_or(Error::PqRegistrationOutOfBounds(last_index))?;
    *registrations
        .get_mut(i)
        .ok_or(Error::PqRegistrationOutOfBounds(i))? = last;
    // `ProgressiveList` has no `pop`, so rebuild the list without its last registration.
    *registrations =
        ProgressiveList::try_from_iter(registrations.iter().take(last_index).cloned())?;
    Ok(())
}
