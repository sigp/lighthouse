use super::errors::{
    AttesterSlashingInvalid as Invalid, BlockOperationError, IndexedAttestationInvalid,
};
use super::is_valid_indexed_attestation::is_valid_indexed_attestation;
use super::xmss_signature_sets::{XmssSignatureSet, indexed_attestation_xmss_signature_sets};
use crate::per_block_processing::VerifySignatures;
use std::collections::BTreeSet;
use types::*;

type Result<T> = std::result::Result<T, BlockOperationError<Invalid>>;

fn error(reason: Invalid) -> BlockOperationError<Invalid> {
    BlockOperationError::invalid(reason)
}

/// Indicates if an `AttesterSlashing` is valid to be included in a block in the current epoch of
/// the given state.
///
/// Returns `Ok(indices)` with `indices` being a non-empty vec of validator indices in ascending
/// order if the `AttesterSlashing` is valid. Otherwise returns `Err(e)` with the reason for
/// invalidity.
pub fn verify_attester_slashing<E: EthSpec>(
    state: &BeaconState<E>,
    attester_slashing: AttesterSlashingRef<'_, E>,
    verify_signatures: VerifySignatures,
    spec: &ChainSpec,
) -> Result<Vec<u64>> {
    let attestation_1 = attester_slashing.attestation_1();
    let attestation_2 = attester_slashing.attestation_2();

    // Spec: is_slashable_attestation_data
    verify!(
        attestation_1.is_double_vote(attestation_2)
            || attestation_1.is_surround_vote(attestation_2),
        Invalid::NotSlashable
    );

    is_valid_indexed_attestation(state, attestation_1, verify_signatures, spec)
        .map_err(|e| error(Invalid::IndexedAttestation1Invalid(e)))?;
    is_valid_indexed_attestation(state, attestation_2, verify_signatures, spec)
        .map_err(|e| error(Invalid::IndexedAttestation2Invalid(e)))?;

    get_slashable_indices(state, attester_slashing)
}

/// Indicates if the Izar `attester_slashing` is valid to be included in a block in the current
/// epoch of `state`, signatures included, for a slashing that is verified on its own: on gossip,
/// from the API and in block production.
///
/// Where XMSS signatures are verified, this accepts exactly what `verify_attester_slashing`
/// accepts with `VerifySignatures::True`. It differs from it in two ways:
///
/// Validate shared slashable indices and reject unknown validators before checking
/// the signatures serially on the calling thread.
/// Returns the indices that the slashing slashes in `state`, in ascending order.
pub fn verify_attester_slashing_izar_serially<E: EthSpec>(
    state: &BeaconState<E>,
    attester_slashing: &AttesterSlashingIzar<E>,
    spec: &ChainSpec,
) -> Result<Vec<u64>> {
    let slashable_indices = verify_attester_slashing(
        state,
        AttesterSlashingRef::Izar(attester_slashing),
        VerifySignatures::False,
        spec,
    )?;

    let validator_count = state.validators().len() as u64;
    let verify_attestation = |indexed_attestation: &IndexedAttestationIzar<E>| -> std::result::Result<
        (),
        BlockOperationError<IndexedAttestationInvalid>,
    > {
        // The indices are sorted, so the last one is the highest.
        if let Some(&highest_index) = indexed_attestation.attesting_indices.last() {
            verify!(
                highest_index < validator_count,
                IndexedAttestationInvalid::UnknownValidator(highest_index)
            );
        }
        let signature_sets =
            indexed_attestation_xmss_signature_sets(state, indexed_attestation, spec)?;
        verify!(
            signature_sets.iter().all(XmssSignatureSet::verify),
            IndexedAttestationInvalid::BadSignature
        );
        Ok(())
    };
    verify_attestation(&attester_slashing.attestation_1)
        .map_err(|e| error(Invalid::IndexedAttestation1Invalid(e)))?;
    verify_attestation(&attester_slashing.attestation_2)
        .map_err(|e| error(Invalid::IndexedAttestation2Invalid(e)))?;

    Ok(slashable_indices)
}

/// For a given attester slashing, return the indices able to be slashed in ascending order.
///
/// Returns Ok(indices) if `indices.len() > 0`
pub fn get_slashable_indices<E: EthSpec>(
    state: &BeaconState<E>,
    attester_slashing: AttesterSlashingRef<'_, E>,
) -> Result<Vec<u64>> {
    get_slashable_indices_modular(state, attester_slashing, |_, validator| {
        validator.is_slashable_at(state.current_epoch())
    })
}

/// Same as `gather_attester_slashing_indices` but allows the caller to specify the criteria
/// for determining whether a given validator should be considered slashable.
pub fn get_slashable_indices_modular<F, E: EthSpec>(
    state: &BeaconState<E>,
    attester_slashing: AttesterSlashingRef<'_, E>,
    is_slashable: F,
) -> Result<Vec<u64>>
where
    F: Fn(u64, &Validator) -> bool,
{
    let attestation_1 = attester_slashing.attestation_1();
    let attestation_2 = attester_slashing.attestation_2();

    let attesting_indices_1 = attestation_1
        .attesting_indices_iter()
        .cloned()
        .collect::<BTreeSet<_>>();

    let attesting_indices_2 = attestation_2
        .attesting_indices_iter()
        .cloned()
        .collect::<BTreeSet<_>>();

    let mut slashable_indices = vec![];

    for index in &attesting_indices_1 & &attesting_indices_2 {
        let validator = state
            .validators()
            .get(index as usize)
            .ok_or_else(|| error(Invalid::UnknownValidator(index)))?;

        if is_slashable(index, validator) {
            slashable_indices.push(index);
        }
    }

    verify!(!slashable_indices.is_empty(), Invalid::NoSlashableIndices);

    Ok(slashable_indices)
}
