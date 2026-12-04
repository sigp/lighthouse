//! The header of an aggregate, which its aggregator signs in place of the `AggregateAndProof`
//! (EIP-8529).
//!
//! The header holds the root of the chunks of the proof in place of the proof, so that one
//! signature commits to the aggregate and to every chunk of its proof. A node thereby verifies a
//! chunk as soon as it holds the header, before it has the rest of the proof.

use context_deserialize::context_deserialize;
use educe::Educe;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;
use xmss::XmssSignature;

use crate::{
    attestation::{AggregateAndProofPq, AttestationPq, SignedAggregateAndProofPq},
    core::{EthSpec, Hash256, SignedRoot},
    fork::ForkName,
    pq::{AttestationProof, compute_proof_chunks_root},
};

/// The `AggregateAndProof` of the PQ fork with `proof_chunks_root`, the commitment to the chunks
/// of its proof, in place of the proof.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[derive(Debug, Clone, Serialize, Deserialize, Encode, Decode, TreeHash, Educe)]
#[educe(PartialEq, Hash(bound(E: EthSpec)))]
#[serde(bound = "E: EthSpec", deny_unknown_fields)]
#[context_deserialize(ForkName)]
pub struct AggregateHeader<E: EthSpec> {
    /// The index of the validator that created the aggregate.
    #[serde(with = "serde_utils::quoted_u64")]
    pub aggregator_index: u64,
    /// The aggregate attestation.
    pub aggregate: AttestationPq<E>,
    /// The spec's `compute_proof_chunks_root` of the proof of the aggregate.
    pub proof_chunks_root: Hash256,
}

impl<E: EthSpec> SignedRoot for AggregateHeader<E> {}

impl<E: EthSpec> AggregateHeader<E> {
    /// Spec function `get_aggregate_header`, given what `get_aggregate_and_proof` returned.
    pub fn from_aggregate_and_proof(aggregate_and_proof: &AggregateAndProofPq<E>) -> Self {
        Self {
            aggregator_index: aggregate_and_proof.aggregator_index,
            aggregate: aggregate_and_proof.aggregate.clone(),
            proof_chunks_root: compute_proof_chunks_root::<E>(&aggregate_and_proof.proof),
        }
    }
}

/// An `AggregateHeader` with the leanXMSS signature of its aggregator, which replaces the
/// `SignedAggregateAndProof` on the network.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[derive(Debug, Clone, Serialize, Deserialize, Encode, Decode, TreeHash, Educe)]
#[educe(PartialEq, Hash(bound(E: EthSpec)))]
#[serde(bound = "E: EthSpec", deny_unknown_fields)]
#[context_deserialize(ForkName)]
pub struct SignedAggregateHeader<E: EthSpec> {
    /// The `AggregateHeader` that was signed.
    pub message: AggregateHeader<E>,
    /// The aggregator's signature over `message`.
    pub signature: XmssSignature,
}

impl<E: EthSpec> SignedAggregateHeader<E> {
    /// Returns the header of `signed_aggregate`, with its signature.
    ///
    /// From EIP-8529, the aggregator signs the header: the signature of a
    /// `SignedAggregateAndProofPq` is over its `AggregateHeader`, not over its message.
    pub fn from_signed_aggregate_and_proof(
        signed_aggregate: &SignedAggregateAndProofPq<E>,
    ) -> Self {
        Self {
            message: AggregateHeader::from_aggregate_and_proof(&signed_aggregate.message),
            signature: signed_aggregate.signature.clone(),
        }
    }

    /// Returns the aggregate of this header whose proof is `proof`.
    ///
    /// The caller must ensure that `proof` is the one `proof_chunks_root` commits to.
    pub fn into_signed_aggregate_and_proof(
        self,
        proof: AttestationProof<E>,
    ) -> SignedAggregateAndProofPq<E> {
        SignedAggregateAndProofPq {
            message: AggregateAndProofPq {
                aggregator_index: self.message.aggregator_index,
                aggregate: self.message.aggregate,
                proof,
            },
            signature: self.signature,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Spec;
    use ssz::Encode;
    use ssz_types::VariableList;
    use tree_hash::TreeHash;
    use typenum::Unsigned;

    mod aggregate_header {
        use super::*;
        ssz_and_tree_hash_tests!(AggregateHeader<Spec>);
    }
    mod signed_aggregate_header {
        use super::*;
        ssz_and_tree_hash_tests!(SignedAggregateHeader<Spec>);
    }

    type E = crate::core::MainnetEthSpec;

    /// An aggregate of a committee of `committee_len` validators, with a proof of `proof_len`
    /// bytes.
    fn signed_aggregate(committee_len: usize, proof_len: usize) -> SignedAggregateAndProofPq<E> {
        let mut aggregate = AttestationPq::<E> {
            aggregation_bits: ssz::ProgressiveBitList::with_capacity(committee_len),
            data: Default::default(),
            committee_bits: Default::default(),
        };
        aggregate.aggregation_bits.set(0, true).unwrap();
        aggregate.committee_bits.set(3, true).unwrap();
        SignedAggregateAndProofPq {
            message: AggregateAndProofPq {
                aggregator_index: 7,
                aggregate,
                proof: VariableList::new((0..proof_len).map(|i| (i % 251) as u8).collect())
                    .unwrap(),
            },
            signature: XmssSignature::empty(),
        }
    }

    #[test]
    fn header_commits_to_the_proof() {
        let signed_aggregate = signed_aggregate(128, 10_000);
        let header = SignedAggregateHeader::from_signed_aggregate_and_proof(&signed_aggregate);
        assert_eq!(
            header.message.proof_chunks_root,
            compute_proof_chunks_root::<E>(&signed_aggregate.message.proof)
        );
        // The header has a root of its own, as it holds a root in place of the proof.
        assert_ne!(
            header.message.tree_hash_root(),
            signed_aggregate.message.tree_hash_root()
        );

        let mut other_proof = signed_aggregate.clone();
        other_proof.message.proof = VariableList::new(vec![1; 10_000]).unwrap();
        assert_ne!(
            SignedAggregateHeader::from_signed_aggregate_and_proof(&other_proof)
                .message
                .tree_hash_root(),
            header.message.tree_hash_root()
        );

        // With its proof, the header is the aggregate again.
        let proof = signed_aggregate.message.proof.clone();
        assert_eq!(
            header.into_signed_aggregate_and_proof(proof),
            signed_aggregate
        );
    }

    /// The sizes the EIP states for the header of a committee of 2,048 validators, and for the
    /// largest header.
    #[test]
    fn header_sizes_match_the_spec() {
        let header =
            SignedAggregateHeader::from_signed_aggregate_and_proof(&signed_aggregate(2_048, 1_000));
        assert_eq!(header.as_ssz_bytes().len(), 2_843);

        assert_eq!(E::max_signed_aggregate_header_size(), 6_683);
        // The largest header is that of an aggregate of every committee of a slot.
        let max_attesters =
            <E as EthSpec>::MaxValidatorsPerCommittee::to_usize() * E::max_committees_per_slot_pq();
        let largest = SignedAggregateHeader::from_signed_aggregate_and_proof(&signed_aggregate(
            max_attesters,
            1_000,
        ));
        assert_eq!(
            largest.as_ssz_bytes().len(),
            E::max_signed_aggregate_header_size()
        );
    }
}
