use bls::PublicKeyBytes;
use milhouse::ProgressiveList;
use types::{BeaconState, BeaconStateError as Error, EthSpec};

/// Spec: `remove_validator_pq_registration`.
///
/// Remove the PQ registration of the validator with the given `validator_index`, if any.
pub fn remove_validator_pq_registration<E: EthSpec>(
    state: &mut BeaconState<E>,
    validator_index: usize,
) -> Result<(), Error> {
    let validator_index = validator_index as u64;
    let registrations = state.validator_pq_registrations_mut()?;
    let position = registrations
        .iter()
        .position(|registration| registration.validator_index == validator_index);
    if let Some(index) = position {
        swap_remove(registrations, index)?;
    }
    Ok(())
}

/// Spec: `remove_builder_pq_registration`.
///
/// Remove the PQ registration of the builder with the given `builder_pubkey`, if any.
pub fn remove_builder_pq_registration<E: EthSpec>(
    state: &mut BeaconState<E>,
    builder_pubkey: &PublicKeyBytes,
) -> Result<(), Error> {
    let registrations = state.builder_pq_registrations_mut()?;
    let position = registrations
        .iter()
        .position(|registration| registration.builder_pubkey == *builder_pubkey);
    if let Some(index) = position {
        swap_remove(registrations, index)?;
    }
    Ok(())
}

/// Replace the item at `index` with the last item and drop the last item, as the spec does.
///
/// `ProgressiveList` has no `pop`, so the list is rebuilt without its last item.
fn swap_remove<T: milhouse::Value>(
    list: &mut ProgressiveList<T>,
    index: usize,
) -> Result<(), Error> {
    let last_index = list
        .len()
        .checked_sub(1)
        .ok_or(Error::PqRegistrationOutOfBounds(index))?;
    if index != last_index {
        let last = list
            .get(last_index)
            .cloned()
            .ok_or(Error::PqRegistrationOutOfBounds(last_index))?;
        *list
            .get_mut(index)
            .ok_or(Error::PqRegistrationOutOfBounds(index))? = last;
    }
    list.apply_updates()?;
    *list = ProgressiveList::try_from_iter(list.iter().take(last_index).cloned())?;
    Ok(())
}
