use crate::{
    Address, BeaconState, BeaconStateError, BlockAccessList, ChainSpec, Domain, Epoch, EthSpec,
    ExecutionBlockHash, ExecutionPayloadEnvelope, ExecutionPayloadEnvelopeGloas,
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
use superstruct::superstruct;
use tree_hash_derive::TreeHash;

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
    pub signature: Signature,
}

impl<E: EthSpec> SignedExecutionPayloadEnvelope<E> {
    /// Create a new `SignedExecutionPayloadEnvelope` from an `ExecutionPayloadEnvelope` and
    /// `Signature`.
    pub fn from_envelope(envelope: ExecutionPayloadEnvelope<E>, signature: Signature) -> Self {
        match envelope {
            ExecutionPayloadEnvelope::Gloas(message) => {
                Self::Gloas(SignedExecutionPayloadEnvelopeGloas { message, signature })
            }
            ExecutionPayloadEnvelope::Heze(message) => {
                Self::Heze(SignedExecutionPayloadEnvelopeHeze { message, signature })
            }
            ExecutionPayloadEnvelope::Izar(message) => {
                Self::Izar(SignedExecutionPayloadEnvelopeIzar { message, signature })
            }
        }
    }

    /// Destructure into the `ExecutionPayloadEnvelope` and `Signature`.
    pub fn deconstruct(self) -> (ExecutionPayloadEnvelope<E>, Signature) {
        match self {
            Self::Gloas(inner) => (
                ExecutionPayloadEnvelope::Gloas(inner.message),
                inner.signature,
            ),
            Self::Heze(inner) => (
                ExecutionPayloadEnvelope::Heze(inner.message),
                inner.signature,
            ),
            Self::Izar(inner) => (
                ExecutionPayloadEnvelope::Izar(inner.message),
                inner.signature,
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
        SignedExecutionPayloadEnvelopeGloas::<E>::min_size()
    }

    /// Returns the maximum SSZ-encoded size of any variant.
    #[allow(clippy::arithmetic_side_effects)]
    pub fn max_size() -> usize {
        // Signature is fixed-size, so the variable-length delta is entirely from the envelope.
        Self::min_size() + ExecutionPayloadEnvelopeHeze::<E>::max_size()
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

        let message = match self {
            Self::Gloas(inner) => inner.message.signing_root(domain),
            Self::Heze(inner) => inner.message.signing_root(domain),
            Self::Izar(inner) => inner.message.signing_root(domain),
        };

        self.signature().verify(pubkey, message)
    }

    /// Verify `self.signature` using keys drawn from the beacon state.
    pub fn verify_signature_with_state(
        &self,
        state: &BeaconState<E>,
        spec: &ChainSpec,
    ) -> Result<bool, BeaconStateError> {
        let builder_index = self.builder_index();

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

impl<E: EthSpec> SignedExecutionPayloadEnvelopeGloas<E> {
    /// Returns the minimum SSZ-encoded size (all variable-length fields empty).
    pub fn min_size() -> usize {
        Self {
            message: ExecutionPayloadEnvelopeGloas::empty(),
            signature: Signature::empty(),
        }
        .as_ssz_bytes()
        .len()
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
        let convert_err = |e| {
            serde::de::Error::custom(format!(
                "SignedExecutionPayloadEnvelope failed to deserialize: {:?}",
                e
            ))
        };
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
            ForkName::Gloas => {
                Self::Gloas(Deserialize::deserialize(deserializer).map_err(convert_err)?)
            }
            ForkName::Heze => {
                Self::Heze(Deserialize::deserialize(deserializer).map_err(convert_err)?)
            }
            ForkName::Izar => {
                Self::Izar(Deserialize::deserialize(deserializer).map_err(convert_err)?)
            }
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
    pub transactions: ProgressiveTransactions,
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
        transactions: ProgressiveTransactions,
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
    variant_attributes(
        derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode),
        serde(bound = "E: EthSpec"),
    )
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
    pub signature: Signature,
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
        match self {
            Self::Gloas(summary) => {
                SignedExecutionPayloadEnvelope::Gloas(SignedExecutionPayloadEnvelopeGloas {
                    message: ExecutionPayloadEnvelopeGloas {
                        payload: summary.payload_header.into_payload(
                            payload_body.transactions,
                            payload_body.withdrawals,
                            payload_body.block_access_list,
                        ),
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
                        payload: summary.payload_header.into_payload(
                            payload_body.transactions,
                            payload_body.withdrawals,
                            payload_body.block_access_list,
                        ),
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
                        payload: summary.payload_header.into_payload(
                            payload_body.transactions,
                            payload_body.withdrawals,
                            payload_body.block_access_list,
                        ),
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
        transactions: ProgressiveTransactions,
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
mod gloas_tests {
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
    use crate::{ExecutionRequests, MainnetEthSpec, MinimalEthSpec};

    fn summary<E: EthSpec>(fork: ForkName, slot: Slot) -> SignedExecutionPayloadEnvelopeSummary<E> {
        let payload = ExecutionPayloadGloas {
            extra_data: VariableList::new(vec![0xee; 7]).unwrap(),
            slot_number: slot,
            ..Default::default()
        };
        let envelope = ExecutionPayloadEnvelope::new(
            fork,
            payload,
            ExecutionRequests::empty(fork).unwrap(),
            1,
            Hash256::repeat_byte(2),
            Hash256::repeat_byte(3),
        )
        .unwrap();
        (&SignedExecutionPayloadEnvelope::from_envelope(envelope, Signature::empty())).into()
    }

    /// Fails if a field of the header changes the position of its slot.
    fn round_trip<E: EthSpec>() {
        let mut spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
        spec.heze_fork_epoch = Some(Epoch::new(1));
        spec.izar_fork_epoch = Some(Epoch::new(2));
        for (fork, epoch) in [
            (ForkName::Gloas, 0),
            (ForkName::Heze, 1),
            (ForkName::Izar, 2),
        ] {
            let epoch = Epoch::new(epoch);
            for slot in [
                epoch.start_slot(E::slots_per_epoch()),
                epoch.end_slot(E::slots_per_epoch()),
            ] {
                let summary = summary::<E>(fork, slot);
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

    #[test]
    fn round_trip_uses_the_fork_of_the_slot() {
        round_trip::<MainnetEthSpec>();
        round_trip::<MinimalEthSpec>();
    }

    #[test]
    fn malformed_bytes_fail() {
        type S = SignedExecutionPayloadEnvelopeSummary<MainnetEthSpec>;
        let spec = ForkName::Gloas.make_genesis_spec(MainnetEthSpec::default_spec());
        let bytes = summary::<MainnetEthSpec>(ForkName::Gloas, Slot::new(1)).as_ssz_bytes();
        for len in 0..bytes.len() {
            assert!(S::from_ssz_bytes(&bytes[..len], &spec).is_err(), "{len}");
        }
        for offset in [0, bytes.len() as u32, u32::MAX] {
            let mut bytes = bytes.clone();
            bytes[..4].copy_from_slice(&offset.to_le_bytes());
            assert!(S::from_ssz_bytes(&bytes, &spec).is_err(), "{offset}");
        }
    }
}
