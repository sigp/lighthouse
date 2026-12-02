use crate::execution::{
    ExecutionPayloadGloas, ExecutionRequestsGloas, OmissionClaim, OmissionClaims,
};
use crate::{EthSpec, ForkName, Hash256, SignedRoot, Slot};
use context_deserialize::context_deserialize;
use educe::Educe;
use fixed_bytes::FixedBytesExtended;
use serde::{Deserialize, Serialize};
use ssz::{BYTES_PER_LENGTH_OFFSET, Decode, DecodeError, Encode as SszEncode, SszDecoderBuilder};
use tree_hash::{ProgressiveMerkleHasher, TreeHash, mix_in_active_fields};

/// Length of the fixed part of a Gloas envelope: two offsets, `builder_index` and two roots.
const GLOAS_FIXED_LEN: usize = 2 * BYTES_PER_LENGTH_OFFSET + 8 + 32 + 32;
/// Length of the fixed part of a Heze envelope, which adds the `omission_claims` offset.
const HEZE_FIXED_LEN: usize = GLOAS_FIXED_LEN + BYTES_PER_LENGTH_OFFSET;

/// The packed `active_fields` of the Gloas envelope progressive container (5 active fields).
const GLOAS_ACTIVE_FIELDS: [u8; 32] = packed_active_fields(5);
/// The packed `active_fields` of the Heze envelope progressive container (6 active fields).
const HEZE_ACTIVE_FIELDS: [u8; 32] = packed_active_fields(6);

const fn packed_active_fields(count: usize) -> [u8; 32] {
    let mut packed = [0; 32];
    let mut i = 0;
    while i < count {
        packed[i / 8] |= 1 << (i % 8);
        i += 1;
    }
    packed
}

/// The execution payload envelope.
///
/// The Gloas and Heze containers share every field except `omission_claims`, which Heze appends
/// (EIP-7805). A Gloas envelope has `omission_claims: None` and a Heze envelope has `Some`. The
/// SSZ encoding and the `hash_tree_root` follow the variant, and decoding picks the variant from
/// the length of the fixed part.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[derive(Debug, Clone, Serialize, Deserialize, Educe)]
#[educe(PartialEq, Hash(bound(E: EthSpec)))]
#[context_deserialize(ForkName)]
#[serde(bound = "E: EthSpec")]
pub struct ExecutionPayloadEnvelope<E: EthSpec> {
    pub payload: ExecutionPayloadGloas<E>,
    // [Modified in Gloas:EIP7688]
    pub execution_requests: ExecutionRequestsGloas<E>,
    #[serde(with = "serde_utils::quoted_u64")]
    pub builder_index: u64,
    pub beacon_block_root: Hash256,
    pub parent_beacon_block_root: Hash256,
    // [New in Heze:EIP7805]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omission_claims: Option<OmissionClaims<E>>,
}

impl<E: EthSpec> SszEncode for ExecutionPayloadEnvelope<E> {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn ssz_bytes_len(&self) -> usize {
        self.fixed_len()
            .saturating_add(self.payload.ssz_bytes_len())
            .saturating_add(self.execution_requests.ssz_bytes_len())
            .saturating_add(
                self.omission_claims
                    .as_ref()
                    .map_or(0, |claims| claims.ssz_bytes_len()),
            )
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        let mut encoder = ssz::SszEncoder::container(buf, self.fixed_len());
        encoder.append(&self.payload);
        encoder.append(&self.execution_requests);
        encoder.append(&self.builder_index);
        encoder.append(&self.beacon_block_root);
        encoder.append(&self.parent_beacon_block_root);
        if let Some(omission_claims) = &self.omission_claims {
            encoder.append(omission_claims);
        }
        encoder.finalize();
    }
}

impl<E: EthSpec> Decode for ExecutionPayloadEnvelope<E> {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        // The first field is variable-length, so its offset is the length of the fixed part.
        let is_heze = match ssz::read_offset(bytes)? {
            GLOAS_FIXED_LEN => false,
            HEZE_FIXED_LEN => true,
            offset => {
                return Err(DecodeError::BytesInvalid(format!(
                    "invalid ExecutionPayloadEnvelope fixed length: {offset}"
                )));
            }
        };

        let mut builder = SszDecoderBuilder::new(bytes);
        builder.register_type::<ExecutionPayloadGloas<E>>()?;
        builder.register_type::<ExecutionRequestsGloas<E>>()?;
        builder.register_type::<u64>()?;
        builder.register_type::<Hash256>()?;
        builder.register_type::<Hash256>()?;
        if is_heze {
            builder.register_type::<OmissionClaims<E>>()?;
        }
        let mut decoder = builder.build()?;

        Ok(Self {
            payload: decoder.decode_next()?,
            execution_requests: decoder.decode_next()?,
            builder_index: decoder.decode_next()?,
            beacon_block_root: decoder.decode_next()?,
            parent_beacon_block_root: decoder.decode_next()?,
            omission_claims: if is_heze {
                Some(decoder.decode_next()?)
            } else {
                None
            },
        })
    }
}

impl<E: EthSpec> TreeHash for ExecutionPayloadEnvelope<E> {
    fn tree_hash_type() -> tree_hash::TreeHashType {
        tree_hash::TreeHashType::Container
    }

    fn tree_hash_packed_encoding(&self) -> tree_hash::PackedEncoding {
        unreachable!("Struct should never be packed.")
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!("Struct should never be packed.")
    }

    #[allow(clippy::expect_used)]
    fn tree_hash_root(&self) -> Hash256 {
        let mut hasher = ProgressiveMerkleHasher::new();
        let mut leaves = vec![
            self.payload.tree_hash_root(),
            self.execution_requests.tree_hash_root(),
            self.builder_index.tree_hash_root(),
            self.beacon_block_root.tree_hash_root(),
            self.parent_beacon_block_root.tree_hash_root(),
        ];
        if let Some(omission_claims) = &self.omission_claims {
            leaves.push(omission_claims.tree_hash_root());
        }
        for leaf in &leaves {
            hasher
                .write(leaf.as_slice())
                .expect("envelope has a fixed number of leaves");
        }
        let container_root = hasher.finish().expect("envelope leaves are whole chunks");

        let active_fields = if self.omission_claims.is_some() {
            HEZE_ACTIVE_FIELDS
        } else {
            GLOAS_ACTIVE_FIELDS
        };
        mix_in_active_fields(&container_root, active_fields)
    }
}

impl<E: EthSpec> ExecutionPayloadEnvelope<E> {
    /// Returns an empty envelope with all fields zeroed. Used for SSZ size calculations.
    pub fn empty() -> Self {
        Self {
            payload: ExecutionPayloadGloas::default(),
            execution_requests: ExecutionRequestsGloas::default(),
            builder_index: 0,
            beacon_block_root: Hash256::zero(),
            parent_beacon_block_root: Hash256::zero(),
            omission_claims: None,
        }
    }

    fn fixed_len(&self) -> usize {
        if self.omission_claims.is_some() {
            HEZE_FIXED_LEN
        } else {
            GLOAS_FIXED_LEN
        }
    }

    /// The `hash_tree_root` of the omission claims, or `None` for a Gloas envelope.
    pub fn omission_claims_root(&self) -> Option<Hash256> {
        self.omission_claims
            .as_ref()
            .map(|claims| claims.tree_hash_root())
    }

    /// Returns the minimum SSZ-encoded size (all variable-length fields empty).
    pub fn min_size() -> usize {
        Self::empty().as_ssz_bytes().len()
    }

    /// Returns the maximum SSZ-encoded size.
    #[allow(clippy::arithmetic_side_effects)]
    pub fn max_size() -> usize {
        Self::min_size()
            // ExecutionPayloadGloas variable-length fields:
            + (E::max_extra_data_bytes() * <u8 as SszEncode>::ssz_fixed_len())
            + (E::max_transactions_per_payload()
                * (BYTES_PER_LENGTH_OFFSET + E::max_bytes_per_transaction()))
            + (E::max_withdrawals_per_payload()
                * <crate::Withdrawal as SszEncode>::ssz_fixed_len())
            // ExecutionRequests variable-length fields:
            + (E::max_deposit_requests_per_payload()
                * <crate::DepositRequest as SszEncode>::ssz_fixed_len())
            + (E::max_withdrawal_requests_per_payload()
                * <crate::WithdrawalRequest as SszEncode>::ssz_fixed_len())
            + (E::max_consolidation_requests_per_payload()
                * <crate::ConsolidationRequest as SszEncode>::ssz_fixed_len())
            // Heze omission claims: their offset and the claims themselves.
            + BYTES_PER_LENGTH_OFFSET
            + (E::max_omission_claims() * <OmissionClaim as SszEncode>::ssz_fixed_len())
    }

    pub fn slot(&self) -> Slot {
        self.payload.slot_number
    }
}

impl<E: EthSpec> SignedRoot for ExecutionPayloadEnvelope<E> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Spec;
    use ssz_derive::{Decode, Encode};
    use tree_hash_derive::TreeHash;

    ssz_and_tree_hash_tests!(ExecutionPayloadEnvelope<Spec>);

    #[derive(Encode, Decode, TreeHash)]
    #[tree_hash(
        struct_behaviour = "progressive_container",
        active_fields(1, 1, 1, 1, 1)
    )]
    struct GloasEnvelope {
        payload: ExecutionPayloadGloas<Spec>,
        execution_requests: ExecutionRequestsGloas<Spec>,
        builder_index: u64,
        beacon_block_root: Hash256,
        parent_beacon_block_root: Hash256,
    }

    #[derive(Encode, Decode, TreeHash)]
    #[tree_hash(
        struct_behaviour = "progressive_container",
        active_fields(1, 1, 1, 1, 1, 1)
    )]
    struct HezeEnvelope {
        payload: ExecutionPayloadGloas<Spec>,
        execution_requests: ExecutionRequestsGloas<Spec>,
        builder_index: u64,
        beacon_block_root: Hash256,
        parent_beacon_block_root: Hash256,
        omission_claims: OmissionClaims<Spec>,
    }

    fn envelope(omission_claims: Option<OmissionClaims<Spec>>) -> ExecutionPayloadEnvelope<Spec> {
        ExecutionPayloadEnvelope {
            builder_index: 7,
            beacon_block_root: Hash256::repeat_byte(1),
            parent_beacon_block_root: Hash256::repeat_byte(2),
            omission_claims,
            ..ExecutionPayloadEnvelope::empty()
        }
    }

    #[test]
    fn gloas_envelope_matches_derived_container() {
        let envelope = envelope(None);
        let derived = GloasEnvelope {
            payload: envelope.payload.clone(),
            execution_requests: envelope.execution_requests.clone(),
            builder_index: envelope.builder_index,
            beacon_block_root: envelope.beacon_block_root,
            parent_beacon_block_root: envelope.parent_beacon_block_root,
        };
        assert_eq!(envelope.as_ssz_bytes(), derived.as_ssz_bytes());
        assert_eq!(envelope.tree_hash_root(), derived.tree_hash_root());
        let decoded =
            ExecutionPayloadEnvelope::<Spec>::from_ssz_bytes(&derived.as_ssz_bytes()).unwrap();
        assert_eq!(decoded, envelope);
    }

    #[test]
    fn heze_envelope_matches_derived_container() {
        let claims = OmissionClaims::<Spec>::new(vec![OmissionClaim {
            transaction_hash: Hash256::repeat_byte(3),
            evaluation_index: 4,
        }])
        .unwrap();
        let envelope = envelope(Some(claims.clone()));
        let derived = HezeEnvelope {
            payload: envelope.payload.clone(),
            execution_requests: envelope.execution_requests.clone(),
            builder_index: envelope.builder_index,
            beacon_block_root: envelope.beacon_block_root,
            parent_beacon_block_root: envelope.parent_beacon_block_root,
            omission_claims: claims,
        };
        assert_eq!(envelope.as_ssz_bytes(), derived.as_ssz_bytes());
        assert_eq!(envelope.tree_hash_root(), derived.tree_hash_root());
        let decoded =
            ExecutionPayloadEnvelope::<Spec>::from_ssz_bytes(&derived.as_ssz_bytes()).unwrap();
        assert_eq!(decoded, envelope);
    }

    #[test]
    fn empty_heze_envelope_differs_from_gloas() {
        let gloas = envelope(None);
        let heze = envelope(Some(OmissionClaims::<Spec>::default()));
        assert_ne!(gloas.tree_hash_root(), heze.tree_hash_root());
        assert_ne!(gloas.as_ssz_bytes(), heze.as_ssz_bytes());
    }
}
