use crate::fork::ForkVersionDecode;
use crate::{
    Address, BeaconState, BeaconStateError, BlockAccessList, ChainSpec, Domain, Epoch, EthSpec,
    ExecutionBlockHash, ExecutionPayloadEnvelope, ExecutionPayloadEnvelopeGloas,
    ExecutionPayloadEnvelopeHeze, ExecutionPayloadGloas, ExecutionRequests, ExecutionRequestsGloas,
    ExecutionRequestsHeze, ExecutionRequestsRef, Fork, ForkName, Hash256, ProgressiveTransactions,
    ProgressiveWithdrawals, SignedRoot, Slot, Uint256, consts::gloas::BUILDER_INDEX_SELF_BUILD,
};
use bls::{PublicKey, Signature};
use context_deserialize::ContextDeserialize;
use educe::Educe;
use serde::{Deserialize, Deserializer, Serialize};
use ssz::{Decode, Encode};
use ssz_derive::{Decode, Encode};
use ssz_types::{FixedVector, VariableList};
use superstruct::superstruct;
use tree_hash_derive::TreeHash;

#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[derive(Debug, Clone, Serialize, Encode, TreeHash, Educe)]
#[educe(PartialEq, Hash(bound(E: EthSpec)))]
#[serde(bound = "E: EthSpec")]
pub struct SignedExecutionPayloadEnvelope<E: EthSpec> {
    pub message: ExecutionPayloadEnvelope<E>,
    pub signature: Signature,
}

/// Decode the signed envelope with the given message variant.
fn decode_signed_envelope<E: EthSpec, M: Decode>(
    bytes: &[u8],
    into_message: impl FnOnce(M) -> ExecutionPayloadEnvelope<E>,
) -> Result<SignedExecutionPayloadEnvelope<E>, ssz::DecodeError> {
    let mut builder = ssz::SszDecoderBuilder::new(bytes);
    builder.register_type::<M>()?;
    builder.register_type::<Signature>()?;
    let mut decoder = builder.build()?;
    let message = decoder.decode_next::<M>()?;
    let signature = decoder.decode_next::<Signature>()?;
    Ok(SignedExecutionPayloadEnvelope {
        message: into_message(message),
        signature,
    })
}

impl<E: EthSpec> ForkVersionDecode for SignedExecutionPayloadEnvelope<E> {
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, ssz::DecodeError> {
        if fork_name.heze_enabled() {
            decode_signed_envelope(bytes, ExecutionPayloadEnvelope::<E>::Heze)
        } else if fork_name.gloas_enabled() {
            decode_signed_envelope(bytes, ExecutionPayloadEnvelope::<E>::Gloas)
        } else {
            Err(ssz::DecodeError::BytesInvalid(format!(
                "unsupported fork for SignedExecutionPayloadEnvelope: {fork_name}"
            )))
        }
    }
}

impl<E: EthSpec> SignedExecutionPayloadEnvelope<E> {
    /// SSZ decode without knowing the fork, checking the decoded type against the fork of its slot.
    ///
    /// The Gloas and Heze encodings never decode as each other, because the first offset of the
    /// `execution_requests` container is its fixed size (20 bytes for Gloas, 28 for Heze).
    pub fn from_ssz_bytes(bytes: &[u8], spec: &ChainSpec) -> Result<Self, ssz::DecodeError> {
        let envelope = Self::from_ssz_bytes_by_fork(bytes, ForkName::Gloas)
            .or_else(|_| Self::from_ssz_bytes_by_fork(bytes, ForkName::Heze))?;
        let expected_fork = spec.fork_name_at_slot::<E>(envelope.slot());
        if envelope.fork_name_unchecked() != expected_fork {
            return Err(ssz::DecodeError::BytesInvalid(format!(
                "{} envelope at slot {} of fork {expected_fork}",
                envelope.fork_name_unchecked(),
                envelope.slot()
            )));
        }
        Ok(envelope)
    }
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for SignedExecutionPayloadEnvelope<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(bound = "")]
        struct Helper {
            message: serde_json::Value,
            signature: Signature,
        }
        let helper = Helper::deserialize(deserializer)?;
        let message = ExecutionPayloadEnvelope::<E>::context_deserialize(helper.message, context)
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            message,
            signature: helper.signature,
        })
    }
}

impl<E: EthSpec> SignedExecutionPayloadEnvelope<E> {
    /// Returns the minimum SSZ-encoded size (all variable-length fields empty).
    pub fn min_size() -> usize {
        // The signature is fixed-size and the message is variable-size, so the signed envelope adds
        // an offset and the signature to the message.
        ExecutionPayloadEnvelope::<E>::min_size()
            .saturating_add(ssz::BYTES_PER_LENGTH_OFFSET)
            .saturating_add(<Signature as Encode>::ssz_fixed_len())
    }

    /// Returns the maximum SSZ-encoded size.
    #[allow(clippy::arithmetic_side_effects)]
    pub fn max_size() -> usize {
        // Signature is fixed-size, so the variable-length delta is entirely from the envelope.
        Self::min_size() + ExecutionPayloadEnvelope::<E>::max_size()
            - ExecutionPayloadEnvelope::<E>::min_size()
    }

    pub fn slot(&self) -> Slot {
        self.message.slot()
    }

    pub fn epoch(&self) -> Epoch {
        self.slot().epoch(E::slots_per_epoch())
    }

    pub fn beacon_block_root(&self) -> Hash256 {
        self.message.beacon_block_root()
    }

    pub fn block_hash(&self) -> ExecutionBlockHash {
        self.message.payload().block_hash
    }

    pub fn fork_name_unchecked(&self) -> ForkName {
        self.message.fork_name_unchecked()
    }

    /// Verify `self.signature`.
    pub fn verify_signature(
        &self,
        pubkey: &PublicKey,
        fork: &Fork,
        genesis_validators_root: Hash256,
        spec: &ChainSpec,
    ) -> bool {
        // Signed envelopes using the new BeaconBuilder domain per the spec:
        // https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.1/specs/gloas/beacon-chain.md#new-verify_execution_payload_envelope_signature
        let domain = spec.get_domain(
            self.epoch(),
            Domain::BeaconBuilder,
            fork,
            genesis_validators_root,
        );

        let message = self.message.signing_root(domain);

        self.signature.verify(pubkey, message)
    }

    /// Verify `self.signature` using keys drawn from the beacon state.
    pub fn verify_signature_with_state(
        &self,
        state: &BeaconState<E>,
        spec: &ChainSpec,
    ) -> Result<bool, BeaconStateError> {
        let builder_index = self.message.builder_index();

        let pubkey_bytes = if builder_index == BUILDER_INDEX_SELF_BUILD {
            let validator_index = state.latest_block_header().proposer_index;
            state.get_validator(validator_index as usize)?.pubkey
        } else {
            state.get_builder(builder_index)?.pubkey
        };

        // TODO(gloas): Could use pubkey cache on state here, but it probably isn't worth
        // it because this function is rarely used. Almost always the envelope should be signature
        // verified prior to consensus code running.
        let pubkey = pubkey_bytes.decompress()?;

        // Ensure the state's epoch matches the message's epoch before determining the Fork.
        if self.epoch() != state.current_epoch() {
            return Err(BeaconStateError::SignedEnvelopeIncorrectEpoch {
                state_epoch: state.current_epoch(),
                envelope_epoch: self.epoch(),
            });
        }

        Ok(self.verify_signature(
            &pubkey,
            &state.fork(),
            state.genesis_validators_root(),
            spec,
        ))
    }
}

/// The fixed fields of a Gloas execution payload.
///
/// Together with the body returned by `engine_getPayloadBodiesByHashV2`, these fields can be used
/// to reconstruct an `ExecutionPayloadGloas` without an additional execution-layer request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode)]
#[serde(bound = "E: EthSpec")]
pub struct ExecutionPayloadHeaderGloas<E: EthSpec> {
    pub parent_hash: ExecutionBlockHash,
    #[serde(with = "serde_utils::address_hex")]
    pub fee_recipient: Address,
    pub state_root: Hash256,
    pub receipts_root: Hash256,
    #[serde(with = "ssz_types::serde_utils::hex_fixed_vec")]
    pub logs_bloom: FixedVector<u8, E::BytesPerLogsBloom>,
    pub prev_randao: Hash256,
    #[serde(with = "serde_utils::quoted_u64")]
    pub block_number: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub gas_limit: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub gas_used: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub timestamp: u64,
    #[serde(with = "ssz_types::serde_utils::hex_var_list")]
    pub extra_data: VariableList<u8, E::MaxExtraDataBytes>,
    #[serde(with = "serde_utils::quoted_u256")]
    pub base_fee_per_gas: Uint256,
    pub block_hash: ExecutionBlockHash,
    #[serde(with = "serde_utils::quoted_u64")]
    pub blob_gas_used: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub excess_blob_gas: u64,
    pub slot_number: Slot,
}

/// The prunable fields of a Gloas execution payload.
///
/// The remaining payload fields are retained in [`ExecutionPayloadHeaderGloas`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode)]
pub struct ExecutionPayloadBody<E: EthSpec> {
    pub transactions: ProgressiveTransactions<E>,
    pub withdrawals: ProgressiveWithdrawals<E>,
    pub block_access_list: BlockAccessList,
}

impl<E: EthSpec> From<&ExecutionPayloadGloas<E>> for ExecutionPayloadBody<E> {
    fn from(payload: &ExecutionPayloadGloas<E>) -> Self {
        Self {
            transactions: payload.transactions.clone(),
            withdrawals: payload.withdrawals.clone(),
            block_access_list: payload.block_access_list.clone(),
        }
    }
}

impl<E: EthSpec> From<&ExecutionPayloadGloas<E>> for ExecutionPayloadHeaderGloas<E> {
    fn from(payload: &ExecutionPayloadGloas<E>) -> Self {
        Self {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom.clone(),
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data.clone(),
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
            slot_number: payload.slot_number,
        }
    }
}

impl<E: EthSpec> ExecutionPayloadHeaderGloas<E> {
    pub fn into_payload(
        self,
        transactions: ProgressiveTransactions<E>,
        withdrawals: ProgressiveWithdrawals<E>,
        block_access_list: BlockAccessList,
    ) -> ExecutionPayloadGloas<E> {
        ExecutionPayloadGloas {
            parent_hash: self.parent_hash,
            fee_recipient: self.fee_recipient,
            state_root: self.state_root,
            receipts_root: self.receipts_root,
            logs_bloom: self.logs_bloom,
            prev_randao: self.prev_randao,
            block_number: self.block_number,
            gas_limit: self.gas_limit,
            gas_used: self.gas_used,
            timestamp: self.timestamp,
            extra_data: self.extra_data,
            base_fee_per_gas: self.base_fee_per_gas,
            block_hash: self.block_hash,
            transactions,
            withdrawals,
            blob_gas_used: self.blob_gas_used,
            excess_blob_gas: self.excess_blob_gas,
            block_access_list,
            slot_number: self.slot_number,
        }
    }
}

/// The persistent fields of a signed execution payload envelope.
///
/// The execution payload body is stored separately and can be pruned after finalization. The
/// summary retains enough information to reconstruct the envelope from a body returned by the EL.
///
/// The Gloas variant encodes exactly as the summary did before Heze, so existing databases still
/// decode. The variants are distinguished on decode by their `execution_requests` container, whose
/// first offset is its fixed size (20 bytes for Gloas, 28 for Heze), so neither encoding decodes as
/// the other variant.
#[superstruct(
    variants(Gloas, Heze),
    variant_attributes(derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode)),
    cast_error(
        ty = "BeaconStateError",
        expr = "BeaconStateError::IncorrectStateVariant"
    ),
    partial_getter_error(
        ty = "BeaconStateError",
        expr = "BeaconStateError::IncorrectStateVariant"
    )
)]
#[derive(Debug, Clone, PartialEq, Serialize, Encode)]
#[serde(untagged)]
#[ssz(enum_behaviour = "transparent")]
pub struct SignedExecutionPayloadEnvelopeSummary<E: EthSpec> {
    pub payload_header: ExecutionPayloadHeaderGloas<E>,
    #[superstruct(only(Gloas), partial_getter(rename = "execution_requests_gloas"))]
    pub execution_requests: ExecutionRequestsGloas<E>,
    #[superstruct(only(Heze), partial_getter(rename = "execution_requests_heze"))]
    pub execution_requests: ExecutionRequestsHeze<E>,
    #[superstruct(getter(copy))]
    pub builder_index: u64,
    #[superstruct(getter(copy))]
    pub beacon_block_root: Hash256,
    #[superstruct(getter(copy))]
    pub parent_beacon_block_root: Hash256,
    pub signature: Signature,
}

impl<E: EthSpec> Decode for SignedExecutionPayloadEnvelopeSummary<E> {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, ssz::DecodeError> {
        match SignedExecutionPayloadEnvelopeSummaryGloas::from_ssz_bytes(bytes) {
            Ok(summary) => Ok(Self::Gloas(summary)),
            Err(gloas_error) => SignedExecutionPayloadEnvelopeSummaryHeze::from_ssz_bytes(bytes)
                .map(Self::Heze)
                .map_err(|heze_error| {
                    ssz::DecodeError::BytesInvalid(format!(
                        "invalid envelope summary: as Gloas {gloas_error:?}, as Heze {heze_error:?}"
                    ))
                }),
        }
    }
}

impl<E: EthSpec> From<&SignedExecutionPayloadEnvelope<E>>
    for SignedExecutionPayloadEnvelopeSummary<E>
{
    fn from(envelope: &SignedExecutionPayloadEnvelope<E>) -> Self {
        let signature = envelope.signature.clone();
        match &envelope.message {
            ExecutionPayloadEnvelope::Gloas(message) => {
                Self::Gloas(SignedExecutionPayloadEnvelopeSummaryGloas {
                    payload_header: (&message.payload).into(),
                    execution_requests: message.execution_requests.clone(),
                    builder_index: message.builder_index,
                    beacon_block_root: message.beacon_block_root,
                    parent_beacon_block_root: message.parent_beacon_block_root,
                    signature,
                })
            }
            ExecutionPayloadEnvelope::Heze(message) => {
                Self::Heze(SignedExecutionPayloadEnvelopeSummaryHeze {
                    payload_header: (&message.payload).into(),
                    execution_requests: message.execution_requests.clone(),
                    builder_index: message.builder_index,
                    beacon_block_root: message.beacon_block_root,
                    parent_beacon_block_root: message.parent_beacon_block_root,
                    signature,
                })
            }
        }
    }
}

impl<E: EthSpec> SignedExecutionPayloadEnvelopeSummary<E> {
    pub fn execution_requests(&self) -> ExecutionRequestsRef<'_, E> {
        match self {
            Self::Gloas(summary) => ExecutionRequestsRef::Gloas(&summary.execution_requests),
            Self::Heze(summary) => ExecutionRequestsRef::Heze(&summary.execution_requests),
        }
    }

    /// A clone of the envelope's execution requests, in the type of the envelope's fork.
    pub fn cloned_execution_requests(&self) -> ExecutionRequests<E> {
        match self {
            Self::Gloas(summary) => ExecutionRequests::Gloas(summary.execution_requests.clone()),
            Self::Heze(summary) => ExecutionRequests::Heze(summary.execution_requests.clone()),
        }
    }

    pub fn block_hash(&self) -> ExecutionBlockHash {
        self.payload_header().block_hash
    }

    pub fn slot(&self) -> Slot {
        self.payload_header().slot_number
    }

    pub fn into_envelope(
        self,
        payload_body: ExecutionPayloadBody<E>,
    ) -> SignedExecutionPayloadEnvelope<E> {
        match self {
            Self::Gloas(summary) => SignedExecutionPayloadEnvelope {
                message: ExecutionPayloadEnvelope::Gloas(ExecutionPayloadEnvelopeGloas {
                    payload: summary.payload_header.into_payload(
                        payload_body.transactions,
                        payload_body.withdrawals,
                        payload_body.block_access_list,
                    ),
                    execution_requests: summary.execution_requests,
                    builder_index: summary.builder_index,
                    beacon_block_root: summary.beacon_block_root,
                    parent_beacon_block_root: summary.parent_beacon_block_root,
                }),
                signature: summary.signature,
            },
            Self::Heze(summary) => SignedExecutionPayloadEnvelope {
                message: ExecutionPayloadEnvelope::Heze(ExecutionPayloadEnvelopeHeze {
                    payload: summary.payload_header.into_payload(
                        payload_body.transactions,
                        payload_body.withdrawals,
                        payload_body.block_access_list,
                    ),
                    execution_requests: summary.execution_requests,
                    builder_index: summary.builder_index,
                    beacon_block_root: summary.beacon_block_root,
                    parent_beacon_block_root: summary.parent_beacon_block_root,
                }),
                signature: summary.signature,
            },
        }
    }

    pub fn into_envelope_from_payload_body(
        self,
        transactions: ProgressiveTransactions<E>,
        withdrawals: ProgressiveWithdrawals<E>,
        block_access_list: BlockAccessList,
    ) -> SignedExecutionPayloadEnvelope<E> {
        self.into_envelope(ExecutionPayloadBody {
            transactions,
            withdrawals,
            block_access_list,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Spec;

    /// Each fork's signed envelope round-trips through SSZ, and a Heze envelope does not decode as
    /// a Gloas one.
    #[test]
    fn signed_envelope_ssz_round_trip_by_fork() {
        for fork_name in [ForkName::Gloas, ForkName::Heze] {
            let mut envelope = SignedExecutionPayloadEnvelope::<Spec> {
                message: ExecutionPayloadEnvelope::empty(fork_name).unwrap(),
                signature: Signature::empty(),
            };
            if let ExecutionPayloadEnvelope::Heze(message) = &mut envelope.message {
                message.builder_index = 7;
            }
            let bytes = envelope.as_ssz_bytes();
            assert_eq!(
                SignedExecutionPayloadEnvelope::from_ssz_bytes_by_fork(&bytes, fork_name).unwrap(),
                envelope
            );
        }
        let heze = SignedExecutionPayloadEnvelope::<Spec> {
            message: ExecutionPayloadEnvelope::empty(ForkName::Heze).unwrap(),
            signature: Signature::empty(),
        };
        assert!(
            SignedExecutionPayloadEnvelope::<Spec>::from_ssz_bytes_by_fork(
                &heze.as_ssz_bytes(),
                ForkName::Gloas
            )
            .is_err()
        );
    }

    /// The summary decodes to the variant it was encoded from.
    #[test]
    fn summary_decodes_to_its_variant() {
        for fork_name in [ForkName::Gloas, ForkName::Heze] {
            let envelope = SignedExecutionPayloadEnvelope::<Spec> {
                message: ExecutionPayloadEnvelope::empty(fork_name).unwrap(),
                signature: Signature::empty(),
            };
            let summary = SignedExecutionPayloadEnvelopeSummary::from(&envelope);
            let decoded = SignedExecutionPayloadEnvelopeSummary::<Spec>::from_ssz_bytes(
                &summary.as_ssz_bytes(),
            )
            .unwrap();
            assert_eq!(decoded, summary);
            assert_eq!(
                decoded.into_envelope(ExecutionPayloadBody {
                    transactions: <_>::default(),
                    withdrawals: <_>::default(),
                    block_access_list: <_>::default(),
                }),
                envelope
            );
        }
    }
}
