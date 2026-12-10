use crate::{
    Address, BeaconState, BeaconStateError, BlockAccessList, ChainSpec, Domain, Epoch, EthSpec,
    ExecutionBlockHash, ExecutionPayloadEnvelope, ExecutionPayloadEnvelopeGloas,
    ExecutionPayloadEnvelopePq, ExecutionPayloadEnvelopeRef, ExecutionPayloadEnvelopeRefMut,
    ExecutionPayloadGloas, ExecutionRequestsGloas, ExecutionRequestsPq, ExecutionRequestsRef, Fork,
    ForkName, ForkVersionDecode, Hash256, ProgressiveTransactions, ProgressiveWithdrawals,
    SignedRoot, Slot, Uint256,
    consts::gloas::BUILDER_INDEX_SELF_BUILD,
    pq::{XmssPublicKey, XmssSignature, xmss_verify},
};
use bls::{PublicKey, Signature};
use context_deserialize::{ContextDeserialize, context_deserialize};
use educe::Educe;
use serde::{Deserialize, Deserializer, Serialize};
use ssz::{Decode, Encode};
use ssz_derive::{Decode, Encode};
use ssz_types::{FixedVector, VariableList};
use superstruct::superstruct;
use tree_hash_derive::TreeHash;

/// An `ExecutionPayloadEnvelope` and a signature from its builder, or from the proposer of the
/// beacon block if it built the payload itself.
///
/// The `Gloas` variant, used from Gloas through Heze, carries a BLS signature. The `Pq` variant
/// carries an XMSS signature.
#[superstruct(
    variants(Gloas, Pq),
    variant_attributes(
        derive(
            Debug,
            Clone,
            Serialize,
            Deserialize,
            Encode,
            Decode,
            TreeHash,
            Educe,
        ),
        cfg_attr(
            feature = "arbitrary",
            derive(arbitrary::Arbitrary),
            arbitrary(bound = "E: EthSpec"),
        ),
        educe(PartialEq, Hash(bound(E: EthSpec))),
        serde(bound = "E: EthSpec"),
        context_deserialize(ForkName),
    ),
    map_into(ExecutionPayloadEnvelope),
    map_ref_into(ExecutionPayloadEnvelopeRef),
    map_ref_mut_into(ExecutionPayloadEnvelopeRefMut),
    cast_error(
        ty = "BeaconStateError",
        expr = "BeaconStateError::IncorrectStateVariant"
    ),
    partial_getter_error(
        ty = "BeaconStateError",
        expr = "BeaconStateError::IncorrectStateVariant"
    )
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[derive(Debug, Clone, Serialize, Deserialize, Encode, TreeHash, Educe)]
#[educe(PartialEq, Hash(bound(E: EthSpec)))]
#[serde(bound = "E: EthSpec", untagged)]
#[ssz(enum_behaviour = "transparent")]
#[tree_hash(enum_behaviour = "transparent")]
pub struct SignedExecutionPayloadEnvelope<E: EthSpec> {
    #[superstruct(only(Gloas), partial_getter(rename = "message_gloas"))]
    pub message: ExecutionPayloadEnvelopeGloas<E>,
    #[superstruct(only(Pq), partial_getter(rename = "message_pq"))]
    pub message: ExecutionPayloadEnvelopePq<E>,
    #[superstruct(only(Gloas))]
    pub signature: Signature,
    // [Modified in Pq]
    #[superstruct(only(Pq), partial_getter(rename = "signature_pq"))]
    pub signature: XmssSignature,
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for SignedExecutionPayloadEnvelope<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if context.pq_enabled() {
            SignedExecutionPayloadEnvelopePq::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(Self::Pq)
        } else {
            SignedExecutionPayloadEnvelopeGloas::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(Self::Gloas)
        }
    }
}

impl<E: EthSpec> ForkVersionDecode for SignedExecutionPayloadEnvelope<E> {
    /// SSZ decode with explicit fork variant.
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, ssz::DecodeError> {
        match fork_name {
            ForkName::Base
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu => Err(ssz::DecodeError::BytesInvalid(format!(
                "unsupported fork for SignedExecutionPayloadEnvelope: {fork_name}",
            ))),
            ForkName::Gloas | ForkName::Heze => {
                SignedExecutionPayloadEnvelopeGloas::from_ssz_bytes(bytes).map(Self::Gloas)
            }
            ForkName::Pq => SignedExecutionPayloadEnvelopePq::from_ssz_bytes(bytes).map(Self::Pq),
        }
    }
}

impl<E: EthSpec> SignedExecutionPayloadEnvelope<E> {
    /// Accessor for the envelope's `message` field as a ref.
    pub fn message<'a>(&'a self) -> ExecutionPayloadEnvelopeRef<'a, E> {
        self.to_ref().message()
    }

    /// Accessor for the envelope's `message` as a mutable reference (for testing only).
    pub fn message_mut<'a>(&'a mut self) -> ExecutionPayloadEnvelopeRefMut<'a, E> {
        map_signed_execution_payload_envelope_ref_mut_into_execution_payload_envelope_ref_mut!(
            &'a _,
            self.to_mut(),
            |inner, cons| cons(&mut inner.message)
        )
    }

    /// Consumes `self`, returning its `message`.
    pub fn into_message(self) -> ExecutionPayloadEnvelope<E> {
        map_signed_execution_payload_envelope_into_execution_payload_envelope!(
            self,
            |inner, cons| cons(inner.message)
        )
    }

    pub fn slot(&self) -> Slot {
        self.message().slot()
    }

    pub fn epoch(&self) -> Epoch {
        self.slot().epoch(E::slots_per_epoch())
    }

    pub fn builder_index(&self) -> u64 {
        self.message().builder_index()
    }

    pub fn beacon_block_root(&self) -> Hash256 {
        self.message().beacon_block_root()
    }

    pub fn parent_beacon_block_root(&self) -> Hash256 {
        self.message().parent_beacon_block_root()
    }

    pub fn payload(&self) -> &ExecutionPayloadGloas<E> {
        self.message().payload()
    }

    pub fn block_hash(&self) -> ExecutionBlockHash {
        self.payload().block_hash
    }
}

impl<'a, E: EthSpec> SignedExecutionPayloadEnvelopeRef<'a, E> {
    /// Accessor for the envelope's `message` field as a ref.
    pub fn message(&self) -> ExecutionPayloadEnvelopeRef<'a, E> {
        map_signed_execution_payload_envelope_ref_into_execution_payload_envelope_ref!(
            &'a _,
            *self,
            |inner, cons| cons(&inner.message)
        )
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

    /// Returns the maximum SSZ-encoded size.
    #[allow(clippy::arithmetic_side_effects)]
    pub fn max_size() -> usize {
        // Signature is fixed-size, so the variable-length delta is entirely from the envelope.
        Self::min_size() + ExecutionPayloadEnvelopeGloas::<E>::max_size()
            - ExecutionPayloadEnvelopeGloas::<E>::min_size()
    }

    pub fn slot(&self) -> Slot {
        self.message.slot()
    }

    pub fn epoch(&self) -> Epoch {
        self.slot().epoch(E::slots_per_epoch())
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
        let builder_index = self.message.builder_index;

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

impl<E: EthSpec> SignedExecutionPayloadEnvelopePq<E> {
    /// Returns the minimum SSZ-encoded size (all variable-length fields empty).
    pub fn min_size() -> usize {
        Self {
            message: ExecutionPayloadEnvelopePq::empty(),
            signature: XmssSignature::empty(),
        }
        .as_ssz_bytes()
        .len()
    }

    /// Returns the maximum SSZ-encoded size.
    #[allow(clippy::arithmetic_side_effects)]
    pub fn max_size() -> usize {
        // Signature is fixed-size, so the variable-length delta is entirely from the envelope.
        Self::min_size() + ExecutionPayloadEnvelopePq::<E>::max_size()
            - ExecutionPayloadEnvelopePq::<E>::min_size()
    }

    pub fn slot(&self) -> Slot {
        self.message.slot()
    }

    pub fn epoch(&self) -> Epoch {
        self.slot().epoch(E::slots_per_epoch())
    }

    /// The root that the builder of the envelope, or the proposer of a self-built one, signs.
    pub fn signing_root(
        &self,
        fork: &Fork,
        genesis_validators_root: Hash256,
        spec: &ChainSpec,
    ) -> Hash256 {
        let domain = spec.get_domain(
            self.epoch(),
            Domain::BeaconBuilder,
            fork,
            genesis_validators_root,
        );
        self.message.signing_root(domain)
    }

    /// Verify `self.signature` against the XMSS public key that the builder, or the proposer
    /// of a self-built envelope, registered, at a leaf that is not reserved.
    pub fn verify_signature(
        &self,
        pubkey: &XmssPublicKey,
        fork: &Fork,
        genesis_validators_root: Hash256,
        spec: &ChainSpec,
    ) -> bool {
        xmss_verify(
            pubkey,
            self.signing_root(fork, genesis_validators_root, spec),
            &self.signature,
        )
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
///
/// Each variant is the summary of the variant of `SignedExecutionPayloadEnvelope` with its
/// name.
#[superstruct(
    variants(Gloas, Pq),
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode)]
#[serde(untagged)]
#[ssz(enum_behaviour = "transparent")]
pub struct SignedExecutionPayloadEnvelopeSummary<E: EthSpec> {
    pub payload_header: ExecutionPayloadHeaderGloas<E>,
    #[superstruct(only(Gloas), partial_getter(rename = "execution_requests_gloas"))]
    pub execution_requests: ExecutionRequestsGloas<E>,
    #[superstruct(only(Pq), partial_getter(rename = "execution_requests_pq"))]
    pub execution_requests: ExecutionRequestsPq<E>,
    #[superstruct(getter(copy))]
    pub builder_index: u64,
    #[superstruct(getter(copy))]
    pub beacon_block_root: Hash256,
    #[superstruct(getter(copy))]
    pub parent_beacon_block_root: Hash256,
    #[superstruct(only(Gloas))]
    pub signature: Signature,
    #[superstruct(only(Pq), partial_getter(rename = "signature_pq"))]
    pub signature: XmssSignature,
}

impl<E: EthSpec> Decode for SignedExecutionPayloadEnvelopeSummary<E> {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    /// Decodes the variant that `bytes` encodes, which a database reader cannot tell otherwise.
    ///
    /// The encoding of either variant starts with the offset of `payload_header`, which is the
    /// length of the variant's fixed-length part. The signatures of the variants differ in
    /// length, so their offsets differ, and no bytes decode as both variants.
    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, ssz::DecodeError> {
        SignedExecutionPayloadEnvelopeSummaryGloas::from_ssz_bytes(bytes)
            .map(Self::Gloas)
            .or_else(|gloas_error| {
                SignedExecutionPayloadEnvelopeSummaryPq::from_ssz_bytes(bytes)
                    .map(Self::Pq)
                    .map_err(|pq_error| {
                        ssz::DecodeError::BytesInvalid(format!(
                            "neither variant of SignedExecutionPayloadEnvelopeSummary: \
                             Gloas: {gloas_error:?}, Pq: {pq_error:?}"
                        ))
                    })
            })
    }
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
            SignedExecutionPayloadEnvelope::Pq(envelope) => {
                Self::Pq(SignedExecutionPayloadEnvelopeSummaryPq {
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
    /// The execution requests of the payload, of the type of the fork of the envelope.
    pub fn execution_requests(&self) -> ExecutionRequestsRef<'_, E> {
        match self {
            Self::Gloas(summary) => ExecutionRequestsRef::Gloas(&summary.execution_requests),
            Self::Pq(summary) => ExecutionRequestsRef::Pq(&summary.execution_requests),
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
        let ExecutionPayloadBody {
            transactions,
            withdrawals,
            block_access_list,
        } = payload_body;
        match self {
            Self::Gloas(summary) => {
                let payload = summary.payload_header.into_payload(
                    transactions,
                    withdrawals,
                    block_access_list,
                );
                SignedExecutionPayloadEnvelope::Gloas(SignedExecutionPayloadEnvelopeGloas {
                    message: ExecutionPayloadEnvelopeGloas {
                        payload,
                        execution_requests: summary.execution_requests,
                        builder_index: summary.builder_index,
                        beacon_block_root: summary.beacon_block_root,
                        parent_beacon_block_root: summary.parent_beacon_block_root,
                    },
                    signature: summary.signature,
                })
            }
            Self::Pq(summary) => {
                let payload = summary.payload_header.into_payload(
                    transactions,
                    withdrawals,
                    block_access_list,
                );
                SignedExecutionPayloadEnvelope::Pq(SignedExecutionPayloadEnvelopePq {
                    message: ExecutionPayloadEnvelopePq {
                        payload,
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
mod tests {
    use super::*;
    use crate::{Spec, test_utils::test_arbitrary_instance};
    use tree_hash::TreeHash;

    mod gloas {
        use super::*;
        ssz_and_tree_hash_tests!(SignedExecutionPayloadEnvelopeGloas<Spec>);
    }

    mod pq {
        use super::*;
        ssz_and_tree_hash_tests!(SignedExecutionPayloadEnvelopePq<Spec>);
    }

    fn gloas_envelope() -> SignedExecutionPayloadEnvelope<Spec> {
        SignedExecutionPayloadEnvelope::Gloas(test_arbitrary_instance())
    }

    fn pq_envelope() -> SignedExecutionPayloadEnvelope<Spec> {
        SignedExecutionPayloadEnvelope::Pq(test_arbitrary_instance())
    }

    #[test]
    fn decodes_by_fork() {
        let gloas = gloas_envelope();
        let pq = pq_envelope();

        for fork_name in [ForkName::Gloas, ForkName::Heze] {
            assert_eq!(
                SignedExecutionPayloadEnvelope::from_ssz_bytes_by_fork(
                    &gloas.as_ssz_bytes(),
                    fork_name
                ),
                Ok(gloas.clone())
            );
            assert!(
                SignedExecutionPayloadEnvelope::<Spec>::from_ssz_bytes_by_fork(
                    &pq.as_ssz_bytes(),
                    fork_name
                )
                .is_err()
            );
        }
        assert_eq!(
            SignedExecutionPayloadEnvelope::from_ssz_bytes_by_fork(
                &pq.as_ssz_bytes(),
                ForkName::Pq
            ),
            Ok(pq.clone())
        );
        assert!(
            SignedExecutionPayloadEnvelope::<Spec>::from_ssz_bytes_by_fork(
                &gloas.as_ssz_bytes(),
                ForkName::Pq
            )
            .is_err()
        );
        assert!(
            SignedExecutionPayloadEnvelope::<Spec>::from_ssz_bytes_by_fork(
                &gloas.as_ssz_bytes(),
                ForkName::Fulu
            )
            .is_err()
        );
    }

    #[test]
    fn context_deserializes_by_fork() {
        let gloas = gloas_envelope();
        let pq = pq_envelope();

        for fork_name in [ForkName::Gloas, ForkName::Heze] {
            assert_eq!(
                SignedExecutionPayloadEnvelope::<Spec>::context_deserialize(
                    serde_json::to_value(&gloas).unwrap(),
                    fork_name
                )
                .unwrap(),
                gloas
            );
            assert!(
                SignedExecutionPayloadEnvelope::<Spec>::context_deserialize(
                    serde_json::to_value(&pq).unwrap(),
                    fork_name
                )
                .is_err()
            );
        }
        assert_eq!(
            SignedExecutionPayloadEnvelope::<Spec>::context_deserialize(
                serde_json::to_value(&pq).unwrap(),
                ForkName::Pq
            )
            .unwrap(),
            pq
        );
        assert!(
            SignedExecutionPayloadEnvelope::<Spec>::context_deserialize(
                serde_json::to_value(&gloas).unwrap(),
                ForkName::Pq
            )
            .is_err()
        );
    }

    #[test]
    fn untagged_json_round_trips() {
        for envelope in [gloas_envelope(), pq_envelope()] {
            let json = serde_json::to_string(&envelope).unwrap();
            assert_eq!(
                serde_json::from_str::<SignedExecutionPayloadEnvelope<Spec>>(&json).unwrap(),
                envelope
            );
        }
    }

    #[test]
    fn accessors_read_either_variant() {
        for envelope in [gloas_envelope(), pq_envelope()] {
            let message = envelope.message();
            assert_eq!(envelope.slot(), message.payload().slot_number);
            assert_eq!(
                envelope.epoch(),
                envelope.slot().epoch(Spec::slots_per_epoch())
            );
            assert_eq!(envelope.builder_index(), message.builder_index());
            assert_eq!(envelope.beacon_block_root(), message.beacon_block_root());
            assert_eq!(
                envelope.parent_beacon_block_root(),
                message.parent_beacon_block_root()
            );
            assert_eq!(envelope.block_hash(), message.payload().block_hash);
            assert_eq!(envelope.payload(), message.payload());
            assert_eq!(
                envelope.clone().into_message().tree_hash_root(),
                message.tree_hash_root()
            );
        }

        let gloas = gloas_envelope();
        assert!(gloas.signature().is_ok());
        assert!(gloas.signature_pq().is_err());
        assert!(gloas.message_gloas().is_ok());
        assert!(gloas.message_pq().is_err());

        let pq = pq_envelope();
        assert!(pq.signature().is_err());
        assert!(pq.signature_pq().is_ok());
        assert!(pq.message_gloas().is_err());
        assert!(pq.message_pq().is_ok());
    }

    #[test]
    fn pq_sizes_count_the_xmss_signature() {
        assert_eq!(
            SignedExecutionPayloadEnvelopePq::<Spec>::min_size()
                - ExecutionPayloadEnvelopePq::<Spec>::min_size(),
            ssz::BYTES_PER_LENGTH_OFFSET + crate::consts::pq::XMSS_SIGNATURE_SIZE
        );
        assert_eq!(
            SignedExecutionPayloadEnvelopeGloas::<Spec>::min_size()
                - ExecutionPayloadEnvelopeGloas::<Spec>::min_size(),
            ssz::BYTES_PER_LENGTH_OFFSET + bls::SIGNATURE_BYTES_LEN
        );
        assert!(
            SignedExecutionPayloadEnvelopePq::<Spec>::max_size()
                > SignedExecutionPayloadEnvelopeGloas::<Spec>::max_size()
        );
    }

    #[test]
    fn summary_round_trips_either_variant() {
        for envelope in [gloas_envelope(), pq_envelope()] {
            let summary = SignedExecutionPayloadEnvelopeSummary::from(&envelope);
            assert_eq!(summary.slot(), envelope.slot());
            assert_eq!(summary.block_hash(), envelope.block_hash());

            // The stored bytes do not name their variant, and decode as the one they encode.
            let decoded = SignedExecutionPayloadEnvelopeSummary::<Spec>::from_ssz_bytes(
                &summary.as_ssz_bytes(),
            )
            .unwrap();
            assert_eq!(decoded, summary);

            let payload_body = ExecutionPayloadBody::from(envelope.payload());
            assert_eq!(decoded.into_envelope(payload_body), envelope);
        }
    }

    #[test]
    fn gloas_summary_encodes_as_before_the_pq_variant() {
        let envelope: SignedExecutionPayloadEnvelopeGloas<Spec> = test_arbitrary_instance();
        let summary = SignedExecutionPayloadEnvelopeSummaryGloas {
            payload_header: (&envelope.message.payload).into(),
            execution_requests: envelope.message.execution_requests.clone(),
            builder_index: envelope.message.builder_index,
            beacon_block_root: envelope.message.beacon_block_root,
            parent_beacon_block_root: envelope.message.parent_beacon_block_root,
            signature: envelope.signature.clone(),
        };
        assert_eq!(
            SignedExecutionPayloadEnvelopeSummary::from(&SignedExecutionPayloadEnvelope::Gloas(
                envelope
            ))
            .as_ssz_bytes(),
            summary.as_ssz_bytes()
        );
    }

    #[test]
    fn summary_rejects_bytes_of_neither_variant() {
        assert!(SignedExecutionPayloadEnvelopeSummary::<Spec>::from_ssz_bytes(&[]).is_err());
        assert!(SignedExecutionPayloadEnvelopeSummary::<Spec>::from_ssz_bytes(&[0; 512]).is_err());
    }
}
