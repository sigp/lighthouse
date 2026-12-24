use types::{BeaconState, BeaconStateError as Error, ChainSpec, EthSpec};

/// Izar devnets start from an existing Izar state. A live Heze transition
/// requires registered keys and a separate migration of the validator registry.
pub fn upgrade_to_izar<E: EthSpec>(
    pre_state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    *pre_state = upgrade_state_to_izar(pre_state, spec)?;
    Ok(())
}

pub fn upgrade_state_to_izar<E: EthSpec>(
    pre_state: &mut BeaconState<E>,
    _spec: &ChainSpec,
) -> Result<BeaconState<E>, Error> {
    pre_state.as_heze()?;
    Err(Error::UnsupportedIzarMigration)
}
