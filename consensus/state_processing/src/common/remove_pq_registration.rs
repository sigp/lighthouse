use bls::PublicKeyBytes;
use milhouse::{ProgressiveList, Value};
use types::{BeaconState, BeaconStateError as Error, EthSpec};

/// Remove the PQ registration of the validator with the given `validator_index`, if any.
pub fn remove_validator_pq_registration<E: EthSpec>(
    state: &mut BeaconState<E>,
    validator_index: usize,
) -> Result<(), Error> {
    let validator_index = validator_index as u64;
    swap_remove_first(state.validator_pq_registrations_mut()?, |registration| {
        registration.validator_index == validator_index
    })
}

/// Remove the PQ registration of the builder with the given `builder_pubkey`, if any.
pub fn remove_builder_pq_registration<E: EthSpec>(
    state: &mut BeaconState<E>,
    builder_pubkey: &PublicKeyBytes,
) -> Result<(), Error> {
    swap_remove_first(state.builder_pq_registrations_mut()?, |registration| {
        registration.builder_pubkey == *builder_pubkey
    })
}

/// Remove the first entry matching `predicate` by moving the last entry into its place and
/// dropping the last entry, as the spec's `registrations[i] = registrations[-1]; pop()` does. The
/// order of the remaining entries is part of the state root.
fn swap_remove_first<T: Value>(
    registrations: &mut ProgressiveList<T>,
    predicate: impl Fn(&T) -> bool,
) -> Result<(), Error> {
    let Some(index) = registrations.iter().position(&predicate) else {
        return Ok(());
    };
    let last_index = registrations.len().saturating_sub(1);
    let last = registrations
        .get(last_index)
        .cloned()
        .ok_or(Error::PqRegistrationOutOfBounds(last_index))?;
    *registrations =
        ProgressiveList::try_from_iter(registrations.iter().take(last_index).enumerate().map(
            |(i, registration)| {
                if i == index {
                    last.clone()
                } else {
                    registration.clone()
                }
            },
        ))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{Bytes72, ValidatorPqRegistration};

    fn indices(registrations: &ProgressiveList<ValidatorPqRegistration>) -> Vec<u64> {
        registrations
            .iter()
            .map(|registration| registration.validator_index)
            .collect()
    }

    fn remove(registrations: &mut ProgressiveList<ValidatorPqRegistration>, validator_index: u64) {
        swap_remove_first(registrations, |registration| {
            registration.validator_index == validator_index
        })
        .unwrap();
    }

    /// The spec moves the last registration into the removed slot instead of keeping the order.
    #[test]
    fn removal_moves_last_registration_into_slot() {
        let mut registrations =
            ProgressiveList::try_from_iter((0..4).map(|validator_index| ValidatorPqRegistration {
                validator_index,
                pq_data: Bytes72::repeat_byte(validator_index as u8),
            }))
            .unwrap();

        remove(&mut registrations, 1);
        assert_eq!(indices(&registrations), vec![0, 3, 2]);

        remove(&mut registrations, 2);
        assert_eq!(indices(&registrations), vec![0, 3]);

        remove(&mut registrations, 7);
        assert_eq!(indices(&registrations), vec![0, 3]);

        remove(&mut registrations, 0);
        remove(&mut registrations, 3);
        assert!(indices(&registrations).is_empty());
    }
}
