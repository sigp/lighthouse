use super::errors::{BlockOperationError, IndexedAttestationInvalid as Invalid};
use super::signature_sets::{
    Error as SignatureSetError, get_pubkey_from_state, indexed_attestation_signature_set,
};
use super::xmss_signature_sets::{
    indexed_attestation_xmss_signature_sets, verify_xmss_signature_sets,
};
use crate::VerifySignatures;
use itertools::Itertools;
use typenum::Unsigned;
use types::*;

type Result<T> = std::result::Result<T, BlockOperationError<Invalid>>;

fn error(reason: Invalid) -> BlockOperationError<Invalid> {
    BlockOperationError::invalid(reason)
}

/// Verify an `IndexedAttestation`.
pub fn is_valid_indexed_attestation<E: EthSpec>(
    state: &BeaconState<E>,
    indexed_attestation: IndexedAttestationRef<E>,
    verify_signatures: VerifySignatures,
    spec: &ChainSpec,
) -> Result<()> {
    let indices = indexed_attestation.attesting_indices_to_vec();

    // Verify that indices aren't empty
    verify!(!indices.is_empty(), Invalid::IndicesEmpty);

    // [New in Gloas:EIP7688] Gloas attesting indices have no type-level bound, so check the
    // spec's maximum here. Pre-Gloas attestation types already enforce an equal or tighter bound
    // in SSZ.
    verify!(
        indices.len() <= E::MaxValidatorsPerSlot::to_usize(),
        Invalid::IndicesExceedMaxLength {
            length: indices.len(),
            max: E::MaxValidatorsPerSlot::to_usize(),
        }
    );

    // Check that indices are sorted and unique
    let check_sorted = |list: &[u64]| -> Result<()> {
        list.iter()
            .tuple_windows()
            .enumerate()
            .try_for_each(|(i, (x, y))| {
                if x < y {
                    Ok(())
                } else {
                    Err(error(Invalid::BadValidatorIndicesOrdering(i)))
                }
            })?;
        Ok(())
    };
    check_sorted(&indices)?;

    // [Modified in Pq] A Pq attestation has one XMSS signature for each index, in the same
    // order. Their number is checked whether or not `verify_signatures` is set.
    if let IndexedAttestationRef::Pq(indexed_attestation) = indexed_attestation {
        verify!(
            indexed_attestation
                .signatures()
                .is_some_and(|signatures| signatures.len() == indices.len()),
            Invalid::SignatureCountMismatch {
                signature_bytes: indexed_attestation.signature.len(),
                indices: indices.len(),
            }
        );
        if verify_signatures.is_true() {
            let signature_sets =
                indexed_attestation_xmss_signature_sets(state, indexed_attestation, spec)?;
            verify!(
                verify_xmss_signature_sets(&signature_sets),
                Invalid::BadSignature
            );
        }
        return Ok(());
    }

    if verify_signatures.is_true() {
        verify!(
            indexed_attestation_signature_set(
                state,
                |i| get_pubkey_from_state(state, i),
                indexed_attestation
                    .signature()
                    .map_err(|_| SignatureSetError::PqNotImplemented)?,
                indexed_attestation,
                spec
            )?
            .verify(),
            Invalid::BadSignature
        );
    }

    Ok(())
}
