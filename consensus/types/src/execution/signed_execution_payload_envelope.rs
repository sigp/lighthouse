use crate::{
    Address, BeaconState, BeaconStateError, BlockAccessList, BlockSignature, ChainSpec, Domain,
    Epoch, EthSpec, ExecutionBlockHash, ExecutionPayloadEnvelope, ExecutionPayloadEnvelopeGloas,
    ExecutionPayloadEnvelopeHeze, ExecutionPayloadEnvelopeIzar, ExecutionPayloadEnvelopeRef,
    ExecutionPayloadEnvelopeRefMut, ExecutionPayloadGloas, ExecutionRequestsGloas,
    ExecutionRequestsHeze, ExecutionRequestsIzar, ExecutionRequestsRef, Fork, ForkName,
    ForkVersionDecode, Hash256, ProgressiveTransactions, ProgressiveWithdrawals, SignedRoot, Slot,
    Uint256, consts::gloas::BUILDER_INDEX_SELF_BUILD,
};
use bls::{PublicKey, Signature};
use context_deserialize::{ContextDeserialize, context_deserialize};
use educe::Educe;
use serde::{Deserialize, Deserializer, Serialize};
use ssz::{Decode, Encode, read_offset};
use ssz_derive::{Decode, Encode};
use ssz_types::{FixedVector, VariableList};
use std::sync::Arc;
use superstruct::superstruct;
use tree_hash_derive::TreeHash;
use xmss::{XmssPublicKey, XmssSignature};

#[superstruct(
    variants(Gloas, Heze, Izar),
    variant_attributes(
        derive(Debug, Clone, Serialize, Deserialize, Encode, Decode, TreeHash, Educe),
        educe(PartialEq, Hash(bound(E: EthSpec))),
        serde(bound = "E: EthSpec"),
        cfg_attr(
            feature = "arbitrary",
            derive(arbitrary::Arbitrary),
            arbitrary(bound = "E: EthSpec"),
        ),
        context_deserialize(ForkName),
    )
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[derive(Debug, Clone, Serialize, Encode, TreeHash, Educe)]
#[educe(PartialEq, Hash(bound(E: EthSpec)))]
#[serde(bound = "E: EthSpec", untagged)]
#[ssz(enum_behaviour = "transparent")]
#[tree_hash(enum_behaviour = "transparent")]
pub struct SignedExecutionPayloadEnvelope<E: EthSpec> {
    #[superstruct(flatten)]
    pub message: ExecutionPayloadEnvelope<E>,
    #[superstruct(only(Gloas, Heze), partial_getter(rename = "signature_bls"))]
    pub signature: Signature,
    #[superstruct(only(Izar), partial_getter(rename = "signature_izar"))]
    pub signature: Arc<XmssSignature>,
}

impl<E: EthSpec> SignedExecutionPayloadEnvelope<E> {
    /// Create a signed envelope, requiring the signature used by the envelope's fork.
    pub fn from_envelope(
        envelope: ExecutionPayloadEnvelope<E>,
        signature: impl Into<BlockSignature>,
    ) -> Result<Self, BeaconStateError> {
        match (envelope, signature.into()) {
            (ExecutionPayloadEnvelope::Gloas(message), BlockSignature::Bls(signature)) => {
                Ok(Self::Gloas(SignedExecutionPayloadEnvelopeGloas {
                    message,
                    signature,
                }))
            }
            (ExecutionPayloadEnvelope::Heze(message), BlockSignature::Bls(signature)) => {
                Ok(Self::Heze(SignedExecutionPayloadEnvelopeHeze {
                    message,
                    signature,
                }))
            }
            (ExecutionPayloadEnvelope::Izar(message), BlockSignature::Xmss(signature)) => {
                Ok(Self::Izar(SignedExecutionPayloadEnvelopeIzar {
                    message,
                    signature,
                }))
            }
            _ => Err(BeaconStateError::IncorrectStateVariant),
        }
    }

    pub fn with_empty_signature(envelope: ExecutionPayloadEnvelope<E>) -> Self {
        match envelope {
            ExecutionPayloadEnvelope::Gloas(message) => {
                Self::Gloas(SignedExecutionPayloadEnvelopeGloas {
                    message,
                    signature: Signature::empty(),
                })
            }
            ExecutionPayloadEnvelope::Heze(message) => {
                Self::Heze(SignedExecutionPayloadEnvelopeHeze {
                    message,
                    signature: Signature::empty(),
                })
            }
            ExecutionPayloadEnvelope::Izar(message) => {
                Self::Izar(SignedExecutionPayloadEnvelopeIzar {
                    message,
                    signature: Arc::new(XmssSignature::empty()),
                })
            }
        }
    }

    /// Destructure into the `ExecutionPayloadEnvelope` and its signature.
    pub fn deconstruct(self) -> (ExecutionPayloadEnvelope<E>, BlockSignature) {
        match self {
            Self::Gloas(inner) => (
                ExecutionPayloadEnvelope::Gloas(inner.message),
                inner.signature.into(),
            ),
            Self::Heze(inner) => (
                ExecutionPayloadEnvelope::Heze(inner.message),
                inner.signature.into(),
            ),
            Self::Izar(inner) => (
                ExecutionPayloadEnvelope::Izar(inner.message),
                inner.signature.into(),
            ),
        }
    }

    /// The envelope message as a fork-agnostic reference.
    pub fn message(&self) -> ExecutionPayloadEnvelopeRef<'_, E> {
        match self {
            Self::Gloas(inner) => ExecutionPayloadEnvelopeRef::Gloas(&inner.message),
            Self::Heze(inner) => ExecutionPayloadEnvelopeRef::Heze(&inner.message),
            Self::Izar(inner) => ExecutionPayloadEnvelopeRef::Izar(&inner.message),
        }
    }

    /// Accessor for the envelope's `message` as a mutable reference (for testing only).
    pub fn message_mut(&mut self) -> ExecutionPayloadEnvelopeRefMut<'_, E> {
        match self {
            Self::Gloas(inner) => ExecutionPayloadEnvelopeRefMut::Gloas(&mut inner.message),
            Self::Heze(inner) => ExecutionPayloadEnvelopeRefMut::Heze(&mut inner.message),
            Self::Izar(inner) => ExecutionPayloadEnvelopeRefMut::Izar(&mut inner.message),
        }
    }

    pub fn payload(&self) -> &ExecutionPayloadGloas<E> {
        self.message().payload()
    }

    pub fn execution_requests(&self) -> ExecutionRequestsRef<'_, E> {
        self.message().execution_requests()
    }

    pub fn builder_index(&self) -> u64 {
        self.message().builder_index()
    }

    pub fn parent_beacon_block_root(&self) -> Hash256 {
        self.message().parent_beacon_block_root()
    }

    /// Returns the minimum SSZ-encoded size of any variant (all variable-length fields empty).
    pub fn min_size() -> usize {
        SignedExecutionPayloadEnvelopeGloas::<E> {
            message: ExecutionPayloadEnvelopeGloas::empty(),
            signature: Signature::empty(),
        }
        .as_ssz_bytes()
        .len()
    }

    /// Returns the maximum SSZ-encoded size of the Gloas variant. The later variants can be slightly
    /// larger, but the network limit is far below this.
    #[allow(clippy::arithmetic_side_effects)]
    pub fn max_size() -> usize {
        // Signature is fixed-size, so the variable-length delta is entirely from the envelope.
        Self::min_size() + ExecutionPayloadEnvelopeGloas::<E>::max_size()
            - ExecutionPayloadEnvelopeGloas::<E>::min_size()
    }

    pub fn slot(&self) -> Slot {
        self.message().slot()
    }

    pub fn epoch(&self) -> Epoch {
        self.slot().epoch(E::slots_per_epoch())
    }

    pub fn beacon_block_root(&self) -> Hash256 {
        self.message().beacon_block_root()
    }

    pub fn block_hash(&self) -> ExecutionBlockHash {
        self.payload().block_hash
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

        let message = self.message().signing_root(domain);

        self.signature_bls()
            .is_ok_and(|signature| signature.verify(pubkey, message))
    }

    pub fn verify_signature_izar(
        &self,
        pubkey: &XmssPublicKey,
        fork: &Fork,
        genesis_validators_root: Hash256,
        spec: &ChainSpec,
    ) -> bool {
        let domain = spec.get_domain(
            self.epoch(),
            Domain::BeaconBuilder,
            fork,
            genesis_validators_root,
        );
        let message = crate::xmss_ext::xmss_message(self.message().signing_root(domain));
        self.signature_izar()
            .is_ok_and(|signature| xmss::verify(pubkey, &message, signature))
    }

    /// Verify `self.signature` using keys drawn from the beacon state.
    pub fn verify_signature_with_state(
        &self,
        state: &BeaconState<E>,
        spec: &ChainSpec,
    ) -> Result<bool, BeaconStateError> {
        let builder_index = self.builder_index();

        if matches!(self, Self::Izar(_)) {
            let pubkey = if builder_index == BUILDER_INDEX_SELF_BUILD {
                let validator_index = state.latest_block_header().proposer_index;
                state
                    .get_validator_record(validator_index as usize)?
                    .pubkey_xmss()?
            } else {
                state
                    .get_builder_record(builder_index)?
                    .pubkey_xmss()
                    .map_err(|_| BeaconStateError::IncorrectStateVariant)?
            };
            return Ok(self.verify_signature_izar(
                pubkey,
                &spec.fork_at_epoch(self.epoch()),
                state.genesis_validators_root(),
                spec,
            ));
        }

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

        Ok(self.verify_signature(
            &pubkey,
            &spec.fork_at_epoch(self.epoch()),
            state.genesis_validators_root(),
            spec,
        ))
    }
}

impl<E: EthSpec> ForkVersionDecode for SignedExecutionPayloadEnvelope<E> {
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, ssz::DecodeError> {
        match fork_name {
            ForkName::Base
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu => Err(ssz::DecodeError::BytesInvalid(format!(
                "unsupported fork for SignedExecutionPayloadEnvelope: {fork_name}"
            ))),
            ForkName::Gloas => {
                SignedExecutionPayloadEnvelopeGloas::from_ssz_bytes(bytes).map(Self::Gloas)
            }
            ForkName::Heze => {
                SignedExecutionPayloadEnvelopeHeze::from_ssz_bytes(bytes).map(Self::Heze)
            }
            ForkName::Izar => {
                SignedExecutionPayloadEnvelopeIzar::from_ssz_bytes(bytes).map(Self::Izar)
            }
        }
    }
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for SignedExecutionPayloadEnvelope<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(match context {
            ForkName::Base
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu => {
                return Err(serde::de::Error::custom(format!(
                    "SignedExecutionPayloadEnvelope failed to deserialize: unsupported fork '{}'",
                    context
                )));
            }
            ForkName::Gloas => Self::Gloas(Deserialize::deserialize(deserializer)?),
            ForkName::Heze => Self::Heze(Deserialize::deserialize(deserializer)?),
            ForkName::Izar => Self::Izar(Deserialize::deserialize(deserializer)?),
        })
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

/// The position of `slot_number` in an SSZ `ExecutionPayloadHeaderGloas`: the size of the fields
/// before it, with 4 bytes for the offset of `extra_data`.
const HEADER_SLOT_OFFSET: usize = 520;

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
#[superstruct(
    variants(Gloas, Heze, Izar),
    variant_attributes(derive(Debug, Clone, PartialEq, Encode, Decode),)
)]
#[derive(Debug, Clone, PartialEq, Encode)]
#[ssz(enum_behaviour = "transparent")]
pub struct SignedExecutionPayloadEnvelopeSummary<E: EthSpec> {
    pub payload_header: ExecutionPayloadHeaderGloas<E>,
    #[superstruct(flatten)]
    pub execution_requests: ExecutionRequests<E>,
    #[superstruct(getter(copy))]
    pub builder_index: u64,
    #[superstruct(getter(copy))]
    pub beacon_block_root: Hash256,
    #[superstruct(getter(copy))]
    pub parent_beacon_block_root: Hash256,
    #[superstruct(only(Gloas, Heze), partial_getter(rename = "signature_bls"))]
    pub signature: Signature,
    #[superstruct(only(Izar), partial_getter(rename = "signature_izar"))]
    pub signature: Arc<XmssSignature>,
}

impl<E: EthSpec> From<&SignedExecutionPayloadEnvelope<E>>
    for SignedExecutionPayloadEnvelopeSummary<E>
{
    fn from(envelope: &SignedExecutionPayloadEnvelope<E>) -> Self {
        match envelope {
            SignedExecutionPayloadEnvelope::Gloas(envelope) => {
                Self::Gloas(SignedExecutionPayloadEnvelopeSummaryGloas {
                    payload_header: (&envelope.message.payload).into(),
                    execution_requests: envelope.message.execution_requests.clone(),
                    builder_index: envelope.message.builder_index,
                    beacon_block_root: envelope.message.beacon_block_root,
                    parent_beacon_block_root: envelope.message.parent_beacon_block_root,
                    signature: envelope.signature.clone(),
                })
            }
            SignedExecutionPayloadEnvelope::Heze(envelope) => {
                Self::Heze(SignedExecutionPayloadEnvelopeSummaryHeze {
                    payload_header: (&envelope.message.payload).into(),
                    execution_requests: envelope.message.execution_requests.clone(),
                    builder_index: envelope.message.builder_index,
                    beacon_block_root: envelope.message.beacon_block_root,
                    parent_beacon_block_root: envelope.message.parent_beacon_block_root,
                    signature: envelope.signature.clone(),
                })
            }
            SignedExecutionPayloadEnvelope::Izar(envelope) => {
                Self::Izar(SignedExecutionPayloadEnvelopeSummaryIzar {
                    payload_header: (&envelope.message.payload).into(),
                    execution_requests: envelope.message.execution_requests.clone(),
                    builder_index: envelope.message.builder_index,
                    beacon_block_root: envelope.message.beacon_block_root,
                    parent_beacon_block_root: envelope.message.parent_beacon_block_root,
                    signature: envelope.signature.clone(),
                })
            }
        }
    }
}

impl<E: EthSpec> SignedExecutionPayloadEnvelopeSummary<E> {
    /// The fork is the one of the slot in the payload header.
    pub fn from_ssz_bytes(bytes: &[u8], spec: &ChainSpec) -> Result<Self, ssz::DecodeError> {
        // The payload header is the first variable-length field, so its offset is first.
        let header_offset = read_offset(bytes)?;
        let slot_bytes = header_offset
            .checked_add(HEADER_SLOT_OFFSET)
            .and_then(|start| bytes.get(start..))
            .and_then(|bytes| bytes.get(..<Slot as Decode>::ssz_fixed_len()))
            .ok_or(ssz::DecodeError::OffsetOutOfBounds(header_offset))?;
        let fork_name = spec.fork_name_at_slot::<E>(Slot::from_ssz_bytes(slot_bytes)?);
        match fork_name {
            ForkName::Base
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu => Err(ssz::DecodeError::BytesInvalid(format!(
                "unsupported fork for SignedExecutionPayloadEnvelopeSummary: {fork_name}"
            ))),
            ForkName::Gloas => {
                SignedExecutionPayloadEnvelopeSummaryGloas::from_ssz_bytes(bytes).map(Self::Gloas)
            }
            ForkName::Heze => {
                SignedExecutionPayloadEnvelopeSummaryHeze::from_ssz_bytes(bytes).map(Self::Heze)
            }
            ForkName::Izar => {
                SignedExecutionPayloadEnvelopeSummaryIzar::from_ssz_bytes(bytes).map(Self::Izar)
            }
        }
    }

    pub fn block_hash(&self) -> ExecutionBlockHash {
        self.payload_header().block_hash
    }

    pub fn slot(&self) -> Slot {
        self.payload_header().slot_number
    }

    pub fn execution_requests(&self) -> ExecutionRequestsRef<'_, E> {
        match self {
            Self::Gloas(inner) => ExecutionRequestsRef::Gloas(&inner.execution_requests),
            Self::Heze(inner) => ExecutionRequestsRef::Heze(&inner.execution_requests),
            Self::Izar(inner) => ExecutionRequestsRef::Izar(&inner.execution_requests),
        }
    }

    pub fn into_envelope(
        self,
        payload_body: ExecutionPayloadBody<E>,
    ) -> SignedExecutionPayloadEnvelope<E> {
        let payload = |header: ExecutionPayloadHeaderGloas<E>| {
            header.into_payload(
                payload_body.transactions,
                payload_body.withdrawals,
                payload_body.block_access_list,
            )
        };
        match self {
            Self::Gloas(summary) => {
                SignedExecutionPayloadEnvelope::Gloas(SignedExecutionPayloadEnvelopeGloas {
                    message: ExecutionPayloadEnvelopeGloas {
                        payload: payload(summary.payload_header),
                        execution_requests: summary.execution_requests,
                        builder_index: summary.builder_index,
                        beacon_block_root: summary.beacon_block_root,
                        parent_beacon_block_root: summary.parent_beacon_block_root,
                    },
                    signature: summary.signature,
                })
            }
            Self::Heze(summary) => {
                SignedExecutionPayloadEnvelope::Heze(SignedExecutionPayloadEnvelopeHeze {
                    message: ExecutionPayloadEnvelopeHeze {
                        payload: payload(summary.payload_header),
                        execution_requests: summary.execution_requests,
                        builder_index: summary.builder_index,
                        beacon_block_root: summary.beacon_block_root,
                        parent_beacon_block_root: summary.parent_beacon_block_root,
                    },
                    signature: summary.signature,
                })
            }
            Self::Izar(summary) => {
                SignedExecutionPayloadEnvelope::Izar(SignedExecutionPayloadEnvelopeIzar {
                    message: ExecutionPayloadEnvelopeIzar {
                        payload: payload(summary.payload_header),
                        execution_requests: summary.execution_requests,
                        builder_index: summary.builder_index,
                        beacon_block_root: summary.beacon_block_root,
                        parent_beacon_block_root: summary.parent_beacon_block_root,
                    },
                    signature: summary.signature,
                })
            }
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

    ssz_and_tree_hash_tests!(SignedExecutionPayloadEnvelopeGloas<Spec>);
}

#[cfg(test)]
mod heze_tests {
    use super::*;
    use crate::Spec;

    ssz_and_tree_hash_tests!(SignedExecutionPayloadEnvelopeHeze<Spec>);
}

#[cfg(test)]
mod izar_tests {
    use super::*;
    use crate::Spec;

    ssz_and_tree_hash_tests!(SignedExecutionPayloadEnvelopeIzar<Spec>);
}

#[cfg(test)]
mod summary_tests {
    use super::*;
    use crate::{ExecutionRequests, MainnetEthSpec};

    type E = MainnetEthSpec;

    /// Fails if a field of the header changes the position of its slot.
    #[test]
    fn round_trip_uses_the_fork_of_the_slot() {
        let mut spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
        spec.heze_fork_epoch = Some(Epoch::new(1));
        spec.izar_fork_epoch = Some(Epoch::new(2));
        for (fork, epoch) in [
            (ForkName::Gloas, 0),
            (ForkName::Heze, 1),
            (ForkName::Izar, 2),
        ] {
            let payload = ExecutionPayloadGloas {
                slot_number: Epoch::new(epoch).start_slot(E::slots_per_epoch()),
                ..Default::default()
            };
            let requests = ExecutionRequests::empty(fork).unwrap();
            let root = Hash256::ZERO;
            let envelope =
                ExecutionPayloadEnvelope::new(fork, payload, requests, 0, root, root).unwrap();
            let envelope = SignedExecutionPayloadEnvelope::<E>::with_empty_signature(envelope);
            let summary = SignedExecutionPayloadEnvelopeSummary::from(&envelope);
            assert_eq!(
                SignedExecutionPayloadEnvelopeSummary::from_ssz_bytes(
                    &summary.as_ssz_bytes(),
                    &spec
                ),
                Ok(summary)
            );
        }
    }
}
