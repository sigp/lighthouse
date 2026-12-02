use std::sync::Arc;

use execution_layer::{NewPayloadRequest, NewPayloadRequestGloas, NewPayloadRequestHeze};
use state_processing::per_block_processing::deneb::kzg_commitment_to_versioned_hash;
use tracing::warn;
use types::{InclusionLists, SignedBeaconBlock, SignedExecutionPayloadEnvelope};

use crate::{
    BeaconChain, BeaconChainError, BeaconChainTypes, NotifyExecutionLayer,
    PayloadVerificationError,
    execution_payload::notify_new_payload,
    inclusion_list_store::empty_inclusion_lists,
    payload_envelope_verification::{EnvelopeError, EnvelopeVerificationOutcome},
};

/// Used to await the result of executing payload with a remote EE.
pub struct PayloadNotifier<T: BeaconChainTypes> {
    pub chain: Arc<BeaconChain<T>>,
    envelope: Arc<SignedExecutionPayloadEnvelope<T::EthSpec>>,
    block: Arc<SignedBeaconBlock<T::EthSpec>>,
    verification_outcome: Option<EnvelopeVerificationOutcome>,
}

impl<T: BeaconChainTypes> PayloadNotifier<T> {
    pub fn new(
        chain: Arc<BeaconChain<T>>,
        envelope: Arc<SignedExecutionPayloadEnvelope<T::EthSpec>>,
        block: Arc<SignedBeaconBlock<T::EthSpec>>,
        notify_execution_layer: NotifyExecutionLayer,
    ) -> Result<Self, EnvelopeError> {
        let verification_outcome = {
            let payload_message = &envelope.message;

            match notify_execution_layer {
                NotifyExecutionLayer::No if chain.config.optimistic_finalized_sync => {
                    // The optimistic checks only cover the block hash and the versioned hashes,
                    // which do not depend on the inclusion lists.
                    let new_payload_request = Self::build_new_payload_request(
                        &chain,
                        &envelope,
                        &block,
                        empty_inclusion_lists::<T::EthSpec>(),
                    )?;
                    // TODO(gloas): check and test RLP block hash calculation post-Gloas
                    if let Err(e) = new_payload_request.perform_optimistic_sync_verifications() {
                        warn!(
                            block_number = ?payload_message.payload.block_number,
                            info = "you can silence this warning with --disable-optimistic-finalized-sync",
                            error = ?e,
                            "Falling back to slow block hash verification"
                        );
                        None
                    } else {
                        Some(EnvelopeVerificationOutcome::optimistic())
                    }
                }
                _ => None,
            }
        };

        Ok(Self {
            chain,
            envelope,
            block,
            verification_outcome,
        })
    }

    pub async fn notify_new_payload(
        self,
    ) -> Result<EnvelopeVerificationOutcome, PayloadVerificationError> {
        if let Some(verification_outcome) = self.verification_outcome {
            Ok(verification_outcome)
        } else {
            // Resolving the inclusion list committee can load a state on a shuffling cache miss,
            // so read the inclusion lists off the async runtime.
            let inclusion_lists = if self
                .chain
                .spec
                .fork_name_at_slot::<T::EthSpec>(self.block.slot())
                .heze_enabled()
            {
                let chain = self.chain.clone();
                let parent_root = self.block.parent_root();
                let inclusion_list_slot = self.block.slot().saturating_sub(1_u64);
                self.chain
                    .spawn_blocking_handle(
                        move || chain.payload_inclusion_lists(parent_root, inclusion_list_slot),
                        "payload_inclusion_lists",
                    )
                    .await??
            } else {
                vec![]
            };
            let request = Self::build_new_payload_request(
                &self.chain,
                &self.envelope,
                &self.block,
                inclusion_lists,
            )?;
            notify_new_payload(&self.chain, self.envelope.slot(), request).await
        }
    }

    fn build_new_payload_request<'a>(
        chain: &BeaconChain<T>,
        envelope: &'a SignedExecutionPayloadEnvelope<T::EthSpec>,
        block: &'a SignedBeaconBlock<T::EthSpec>,
        inclusion_lists: InclusionLists,
    ) -> Result<NewPayloadRequest<'a, T::EthSpec>, PayloadVerificationError> {
        let bid = block
            .message()
            .body()
            .signed_execution_payload_bid()
            .map_err(|e| PayloadVerificationError::BeaconChainError(Box::new(e.into())))?
            .message();

        let versioned_hashes = bid
            .blob_kzg_commitments()
            .iter()
            .map(kzg_commitment_to_versioned_hash)
            .collect();

        if chain
            .spec
            .fork_name_at_slot::<T::EthSpec>(block.slot())
            .heze_enabled()
        {
            // A Heze envelope always carries omission claims. A Gloas envelope at a Heze slot is
            // also rejected by the omission claims root check against the bid.
            let omission_claims = envelope
                .message
                .omission_claims
                .as_ref()
                .ok_or(BeaconChainError::MissingOmissionClaims)?;
            Ok(NewPayloadRequest::Heze(NewPayloadRequestHeze {
                execution_payload: &envelope.message.payload,
                versioned_hashes,
                parent_beacon_block_root: envelope.message.parent_beacon_block_root,
                execution_requests: &envelope.message.execution_requests,
                inclusion_lists,
                omission_claims,
            }))
        } else {
            Ok(NewPayloadRequest::Gloas(NewPayloadRequestGloas {
                execution_payload: &envelope.message.payload,
                versioned_hashes,
                parent_beacon_block_root: envelope.message.parent_beacon_block_root,
                execution_requests: &envelope.message.execution_requests,
            }))
        }
    }
}
