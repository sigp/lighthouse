use crate::kzg_ext::ProgressiveKzgCommitments;
use crate::{
    Address, EthSpec, ExecutionBlockHash, ForkName, ForkVersionDecode, Hash256, SignedRoot, Slot,
};
use context_deserialize::context_deserialize;
use educe::Educe;
use metastruct::metastruct;
use serde::{Deserialize, Serialize};
use ssz::Decode;
use ssz_derive::{Decode, Encode};
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;

/// The `active_fields` of the `ExecutionPayloadBid` progressive container (EIP-7688).
///
/// Must match the `active_fields` attribute on `ExecutionPayloadBid`.
pub const EXECUTION_PAYLOAD_BID_ACTIVE_FIELDS: [bool; 12] = [true; 12];

#[derive(Default, Debug, Clone, Serialize, Encode, Decode, Deserialize, TreeHash, Educe)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[educe(PartialEq, Hash)]
#[serde(bound = "E: EthSpec")]
#[context_deserialize(ForkName)]
// https://github.com/ethereum/consensus-specs/blob/master/specs/gloas/beacon-chain.md#executionpayloadbid
#[tree_hash(
    struct_behaviour = "progressive_container",
    active_fields(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1)
)]
#[metastruct(mappings(map_execution_payload_bid_fields()))]
pub struct ExecutionPayloadBid<E: EthSpec> {
    pub parent_block_hash: ExecutionBlockHash,
    pub parent_block_root: Hash256,
    pub block_hash: ExecutionBlockHash,
    pub prev_randao: Hash256,
    #[serde(with = "serde_utils::address_hex")]
    pub fee_recipient: Address,
    #[serde(with = "serde_utils::quoted_u64")]
    pub gas_limit: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub builder_index: u64,
    pub slot: Slot,
    #[serde(with = "serde_utils::quoted_u64")]
    pub value: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub execution_payment: u64,
    // [Modified in Gloas:EIP7688]
    pub blob_kzg_commitments: ProgressiveKzgCommitments<E>,
    pub execution_requests_root: Hash256,
}

impl<E: EthSpec> SignedRoot for ExecutionPayloadBid<E> {}

impl<E: EthSpec> ForkVersionDecode for ExecutionPayloadBid<E> {
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, ssz::DecodeError> {
        if !fork_name.gloas_enabled() {
            return Err(ssz::DecodeError::BytesInvalid(format!(
                "unsupported fork for ExecutionPayloadBid: {fork_name}"
            )));
        }
        Self::from_ssz_bytes(bytes)
    }
}

impl<E: EthSpec> ExecutionPayloadBid<E> {
    /// Returns the `tree_hash_root` of every field in declaration order, for use in progressive
    /// container Merkle proofs.
    pub fn field_roots(&self) -> Vec<Hash256> {
        let mut roots = vec![];
        map_execution_payload_bid_fields!(self, |_, field| roots.push(field.tree_hash_root()));
        roots
    }

    /// Returns the `active_fields` of the progressive container.
    pub fn active_fields(&self) -> &'static [bool] {
        &EXECUTION_PAYLOAD_BID_ACTIVE_FIELDS
    }

    pub fn epoch(&self) -> crate::Epoch {
        self.slot.epoch(E::slots_per_epoch())
    }

    /// The number of blobs that the payload of the bid commits to.
    pub fn num_blobs_expected(&self) -> usize {
        self.blob_kzg_commitments.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Spec;

    ssz_and_tree_hash_tests!(ExecutionPayloadBid<Spec>);

    #[test]
    fn field_roots_match_root() {
        // Use a distinct value for every field so a swapped or missing entry in `field_roots`
        // changes the root.
        let bid = ExecutionPayloadBid::<Spec> {
            parent_block_hash: ExecutionBlockHash::from_root(Hash256::repeat_byte(1)),
            parent_block_root: Hash256::repeat_byte(2),
            block_hash: ExecutionBlockHash::from_root(Hash256::repeat_byte(3)),
            prev_randao: Hash256::repeat_byte(4),
            fee_recipient: Address::repeat_byte(5),
            gas_limit: 30_000_000,
            builder_index: 7,
            slot: Slot::new(11),
            value: 42,
            execution_payment: 3,
            blob_kzg_commitments: ProgressiveKzgCommitments::<Spec>::new(vec![
                kzg::KzgCommitment::empty_for_testing(),
            ])
            .unwrap(),
            execution_requests_root: Hash256::repeat_byte(6),
        };
        assert_eq!(
            merkle_proof::progressive_container_root(&bid.field_roots(), bid.active_fields())
                .unwrap(),
            bid.tree_hash_root()
        );
    }
}
