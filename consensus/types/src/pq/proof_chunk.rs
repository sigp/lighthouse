//! Chunked propagation of the proofs of aggregates (EIP-8529).
//!
//! The serialized `AttestationProof` of an aggregate is split into `TOTAL_PROOF_CHUNKS` chunks.
//! The `AggregateHeader` commits to them with `proof_chunks_root`, so each chunk can be verified
//! on its own with an inclusion proof.

use context_deserialize::context_deserialize;
use educe::Educe;
use ethereum_hashing::hash_fixed;
use merkle_proof::{MerkleTree, MerkleTreeError, verify_merkle_proof};
use serde::{Deserialize, Serialize};
use ssz::{BYTES_PER_LENGTH_OFFSET, Decode};
use ssz_derive::{Decode, Encode};
use ssz_types::{BitVector, FixedVector, VariableList};
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;
use typenum::U1;

use crate::{
    core::{EthSpec, Hash256, Slot},
    fork::ForkName,
    pq::{AggregateHeader, AttestationProof, SignedAggregateHeader},
};

/// Index of a chunk, `0` through `TOTAL_PROOF_CHUNKS - 1`.
pub type ProofChunkIndex = u8;

/// Contiguous slice of a serialized `AttestationProof` (the spec's `Chunk`).
pub type ProofChunkData<E> = VariableList<u8, <E as EthSpec>::MaxProofChunkSize>;

/// All chunks of a serialized `AttestationProof`, in order.
pub type ProofChunks<E> = FixedVector<ProofChunkData<E>, <E as EthSpec>::TotalProofChunks>;

/// A bit per chunk of a proof.
pub type ProofChunkBitmap<E> = BitVector<<E as EthSpec>::TotalProofChunks>;

#[derive(Debug, Clone, PartialEq)]
pub enum ProofChunkError {
    SszTypes(ssz_types::Error),
    MerkleTree(MerkleTreeError),
    /// The chunks are not the ones a serialized proof is split into: there are too few or too
    /// many of them, or their lengths differ from the ones `compute_proof_chunks` produces.
    NonCanonicalChunks,
}

/// The object ID of an aggregate on the `beacon_aggregate_and_proof` waggle topic.
///
/// `slot` and `aggregator_index` let a node drop messages about aggregates that no eligible
/// aggregator can have signed before it holds their header. `header_root` keeps the aggregates
/// of an aggregator that signed several headers for a slot apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Encode, Decode)]
pub struct AggregateId {
    /// The `aggregate.data.slot` of the aggregate.
    pub slot: Slot,
    pub aggregator_index: u64,
    /// The `hash_tree_root` of the `AggregateHeader`.
    pub header_root: Hash256,
}

impl AggregateId {
    /// Returns the ID of the aggregate with the header `header`.
    pub fn from_header<E: EthSpec>(header: &AggregateHeader<E>) -> Self {
        Self {
            slot: header.aggregate.data.slot,
            aggregator_index: header.aggregator_index,
            header_root: header.tree_hash_root(),
        }
    }

    /// Returns the length of the SSZ encoding of an `AggregateId`.
    pub fn ssz_len() -> usize {
        <Self as Decode>::ssz_fixed_len()
    }
}

/// What a node tells a peer about the chunks of a proof: `have` marks the chunks it holds, all of
/// which it validated, and `request` the chunks it asks the peer to send.
#[derive(Debug, Clone, PartialEq, Encode, Decode)]
pub struct ProofChunkMetadata<E: EthSpec> {
    pub have: ProofChunkBitmap<E>,
    pub request: ProofChunkBitmap<E>,
}

/// A chunk of an `AttestationProof`, with its index and its inclusion proof.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[derive(Debug, Clone, Serialize, Deserialize, Encode, Decode, TreeHash, Educe)]
#[educe(PartialEq, Eq, Hash(bound(E: EthSpec)))]
#[serde(bound = "E: EthSpec")]
#[context_deserialize(ForkName)]
pub struct ProofChunk<E: EthSpec> {
    #[serde(with = "serde_utils::quoted_u8")]
    pub index: ProofChunkIndex,
    #[serde(with = "ssz_types::serde_utils::hex_var_list")]
    pub chunk: ProofChunkData<E>,
    pub chunk_inclusion_proof: FixedVector<Hash256, E::ProofChunkInclusionProofDepth>,
}

impl<E: EthSpec> ProofChunk<E> {
    /// Builds the `ProofChunk`s that disseminate `proof`, one per chunk index, along with the
    /// `proof_chunks_root` their inclusion proofs verify against.
    pub fn build_proof_chunks(
        proof: &AttestationProof<E>,
    ) -> Result<(Vec<Self>, Hash256), ProofChunkError> {
        let chunks = compute_proof_chunks::<E>(proof)?;
        let depth = E::proof_chunk_inclusion_proof_depth();
        let tree = chunks_tree::<E>(chunks.iter().map(|chunk| &chunk[..]));

        let chunks = Vec::from(chunks)
            .into_iter()
            .enumerate()
            .map(|(index, chunk)| {
                let (_, proof) = tree
                    .generate_proof(index, depth)
                    .map_err(ProofChunkError::MerkleTree)?;
                Ok(Self {
                    index: index as ProofChunkIndex,
                    chunk,
                    chunk_inclusion_proof: FixedVector::new(proof)
                        .map_err(ProofChunkError::SszTypes)?,
                })
            })
            .collect::<Result<Vec<Self>, ProofChunkError>>()?;
        Ok((chunks, tree.hash()))
    }

    /// Spec function `verify_proof_chunk_inclusion_proof`.
    ///
    /// Only the low `PROOF_CHUNK_INCLUSION_PROOF_DEPTH` bits of `index` are checked, so the
    /// caller must ensure `index < TOTAL_PROOF_CHUNKS`.
    pub fn verify_inclusion_proof(&self, proof_chunks_root: Hash256) -> bool {
        verify_merkle_proof(
            Hash256::from(hash_fixed(&self.chunk)),
            &self.chunk_inclusion_proof,
            E::proof_chunk_inclusion_proof_depth(),
            self.index as usize,
            proof_chunks_root,
        )
    }

    /// Returns the length of the SSZ encoding of a `ProofChunk` with a chunk of
    /// `MAX_PROOF_CHUNK_SIZE` bytes, the longest possible.
    pub fn max_ssz_len() -> usize {
        // The fixed length of the chunk is the length of its offset.
        <ProofChunkIndex as Decode>::ssz_fixed_len()
            .saturating_add(<ProofChunkData<E> as Decode>::ssz_fixed_len())
            .saturating_add(
                <FixedVector<Hash256, E::ProofChunkInclusionProofDepth> as Decode>::ssz_fixed_len(),
            )
            .saturating_add(E::max_proof_chunk_size())
    }
}

/// What a node sends a peer of an aggregate at a time: one chunk of its proof, and its header if
/// the peer is not known to hold it.
///
/// A chunk can only be verified against the header, and no other message brings it.
#[derive(Debug, Clone, PartialEq, Encode, Decode)]
pub struct AggregatePiece<E: EthSpec> {
    /// Empty, or the header of the aggregate.
    pub signed_header: VariableList<SignedAggregateHeader<E>, U1>,
    pub chunk: ProofChunk<E>,
}

impl<E: EthSpec> AggregatePiece<E> {
    /// Returns the length of the SSZ encoding of the largest valid `AggregatePiece` (the spec's
    /// `max_piece_length`), which holds a header of `MAX_SIGNED_AGGREGATE_HEADER_SIZE` bytes and
    /// a chunk of `MAX_PROOF_CHUNK_SIZE` bytes.
    pub fn max_ssz_len() -> usize {
        // The offsets of both fields, and of the header in its list.
        BYTES_PER_LENGTH_OFFSET
            .saturating_mul(3)
            .saturating_add(E::max_signed_aggregate_header_size())
            .saturating_add(ProofChunk::<E>::max_ssz_len())
    }
}

/// Spec function `compute_proof_chunks`.
///
/// As `AttestationProof` is a `ByteList`, its serialization is the bytes of the proof. No padding
/// is added: the last non-empty chunk can be shorter, and trailing chunks can be empty.
pub fn compute_proof_chunks<E: EthSpec>(
    proof: &AttestationProof<E>,
) -> Result<ProofChunks<E>, ProofChunkError> {
    let chunks = chunk_slices::<E>(proof)
        .map(|chunk| ProofChunkData::<E>::new(chunk.to_vec()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(ProofChunkError::SszTypes)?;
    FixedVector::new(chunks).map_err(ProofChunkError::SszTypes)
}

/// Spec function `compute_proof_chunks_root`: the `hash_tree_root` of the
/// `Vector[Bytes32, TOTAL_PROOF_CHUNKS]` of the SHA-256 hashes of the chunks of `proof`.
pub fn compute_proof_chunks_root<E: EthSpec>(proof: &AttestationProof<E>) -> Hash256 {
    chunks_tree::<E>(chunk_slices::<E>(proof)).hash()
}

/// Reassembles a proof from all of its chunks, in order.
///
/// Succeeds only if `chunks` are split like `compute_proof_chunks` splits the proof. So if every
/// chunk has a valid inclusion proof against a root, that root is the `compute_proof_chunks_root`
/// of the proof, and need not be computed to know so.
///
/// Valid inclusion proofs alone don't tell: an aggregator can commit to another split of its
/// proof. The proof of an aggregate thereby has one valid set of chunks.
pub fn proof_from_chunks<'a, E: EthSpec>(
    chunks: impl IntoIterator<Item = &'a ProofChunkData<E>>,
) -> Result<AttestationProof<E>, ProofChunkError> {
    let chunks = chunks.into_iter().collect::<Vec<_>>();
    if chunks.len() != E::total_proof_chunks() {
        return Err(ProofChunkError::NonCanonicalChunks);
    }
    let data_len = chunks
        .iter()
        .fold(0usize, |len, chunk| len.saturating_add(chunk.len()));

    // The lengths `chunk_slices` gives the chunks of `data_len` bytes.
    let chunk_size = data_len.div_ceil(E::total_proof_chunks());
    let mut data = Vec::with_capacity(data_len);
    for chunk in chunks {
        let expected_len = chunk_size.min(data_len.saturating_sub(data.len()));
        if chunk.len() != expected_len {
            return Err(ProofChunkError::NonCanonicalChunks);
        }
        data.extend_from_slice(chunk);
    }

    AttestationProof::<E>::new(data).map_err(ProofChunkError::SszTypes)
}

/// Returns the `TOTAL_PROOF_CHUNKS` slices of `ceil(len(data) / TOTAL_PROOF_CHUNKS)` bytes that
/// `data` is split into.
fn chunk_slices<E: EthSpec>(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let chunk_size = data.len().div_ceil(E::total_proof_chunks());
    (0..E::total_proof_chunks()).map(move |index| {
        let start = index.saturating_mul(chunk_size).min(data.len());
        let end = start.saturating_add(chunk_size).min(data.len());
        data.get(start..end).unwrap_or_default()
    })
}

/// Returns the Merkle tree whose leaves are the SHA-256 hashes of `chunks`.
///
/// There are exactly `2 ** PROOF_CHUNK_INCLUSION_PROOF_DEPTH` leaves, so its root is the
/// `hash_tree_root` of the leaves as a `Vector[Bytes32, TOTAL_PROOF_CHUNKS]`.
fn chunks_tree<'a, E: EthSpec>(chunks: impl Iterator<Item = &'a [u8]>) -> MerkleTree {
    let leaves = chunks
        .map(|chunk| Hash256::from(hash_fixed(chunk)))
        .collect::<Vec<_>>();
    MerkleTree::create(&leaves, E::proof_chunk_inclusion_proof_depth())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        attestation::AttestationPq,
        core::{MainnetEthSpec, Spec},
    };
    use ssz::Encode;
    use typenum::Unsigned;
    use xmss::XmssSignature;

    type E = MainnetEthSpec;

    ssz_and_tree_hash_tests!(ProofChunk<Spec>);

    /// A proof of `len` bytes, which vary, so that no two chunks are equal.
    fn proof(len: usize) -> AttestationProof<E> {
        VariableList::new((0..len).map(|i| (i % 251) as u8).collect()).unwrap()
    }

    #[test]
    fn chunks_concatenate_to_the_proof() {
        for len in [0, 1, 63, 64, 65, 200_000, E::max_stark_proof_size()] {
            let proof = proof(len);
            let chunks = compute_proof_chunks::<E>(&proof).unwrap();
            let chunk_size = len.div_ceil(E::total_proof_chunks());

            assert_eq!(chunks.len(), E::total_proof_chunks());
            assert!(chunks.iter().all(|chunk| chunk.len() <= chunk_size));
            assert_eq!(
                chunks
                    .iter()
                    .flat_map(|chunk| chunk.iter().copied())
                    .collect::<Vec<_>>(),
                proof.to_vec()
            );
            assert_eq!(proof_from_chunks::<E>(chunks.iter()), Ok(proof));
        }
    }

    /// The chunk size the EIP states for a proof of 200,000 bytes.
    #[test]
    fn chunk_size_matches_the_spec() {
        let chunks = compute_proof_chunks::<E>(&proof(200_000)).unwrap();
        assert!(chunks.iter().all(|chunk| chunk.len() == 3_125));
    }

    #[test]
    fn chunks_are_unpadded() {
        let total = E::total_proof_chunks();
        // (proof length, chunk size, number of non-empty chunks)
        for (len, chunk_size, non_empty) in [
            (0, 0, 0),
            (1, 1, 1),
            (total - 1, 1, total - 1),
            (total, 1, total),
            // Two-byte chunks leave the trailing chunks empty.
            (total + 1, 2, total / 2 + 1),
            (10 * total + 3, 11, (10 * total + 3).div_ceil(11)),
        ] {
            let proof = proof(len);
            let chunks = compute_proof_chunks::<E>(&proof).unwrap();

            assert_eq!(chunks.len(), total);
            for (index, chunk) in chunks.iter().enumerate() {
                let start = (index * chunk_size).min(len);
                let end = (start + chunk_size).min(len);
                assert_eq!(chunk.to_vec(), proof[start..end], "proof length {len}");
                assert_eq!(!chunk.is_empty(), index < non_empty, "proof length {len}");
            }
        }
    }

    #[test]
    fn only_canonical_chunks_reassemble() {
        let proof = proof(10_000);
        let chunks = compute_proof_chunks::<E>(&proof).unwrap().to_vec();
        assert_eq!(proof_from_chunks::<E>(&chunks), Ok(proof));

        // The same bytes, split differently: the first chunk gives its last byte to the second.
        let mut moved_byte = chunks.clone();
        let mut first = moved_byte[0].to_vec();
        let mut second = vec![first.pop().unwrap()];
        second.extend_from_slice(&moved_byte[1]);
        moved_byte[0] = ProofChunkData::<E>::new(first).unwrap();
        moved_byte[1] = ProofChunkData::<E>::new(second).unwrap();
        assert_eq!(
            proof_from_chunks::<E>(&moved_byte),
            Err(ProofChunkError::NonCanonicalChunks)
        );

        // Not all of the chunks.
        assert_eq!(
            proof_from_chunks::<E>(&chunks[..chunks.len() - 1]),
            Err(ProofChunkError::NonCanonicalChunks)
        );
    }

    #[test]
    fn root_is_hash_tree_root_of_chunk_hashes() {
        let proof = proof(10_000);
        let chunks = compute_proof_chunks::<E>(&proof).unwrap();
        let leaves = FixedVector::<Hash256, <E as EthSpec>::TotalProofChunks>::new(
            chunks
                .iter()
                .map(|chunk| Hash256::from(hash_fixed(chunk)))
                .collect(),
        )
        .unwrap();
        assert_eq!(
            compute_proof_chunks_root::<E>(&proof),
            leaves.tree_hash_root()
        );
    }

    #[test]
    fn root_commits_to_every_byte() {
        let proof = proof(10_000);
        let root = compute_proof_chunks_root::<E>(&proof);

        let mut changed = proof.to_vec();
        *changed.last_mut().unwrap() ^= 1;
        assert_ne!(
            compute_proof_chunks_root::<E>(&VariableList::new(changed).unwrap()),
            root
        );
        // A proof and the proof with a zero byte appended differ in their chunks.
        let mut longer = proof.to_vec();
        longer.push(0);
        assert_ne!(
            compute_proof_chunks_root::<E>(&VariableList::new(longer).unwrap()),
            root
        );
    }

    #[test]
    fn built_chunks_have_valid_inclusion_proofs() {
        let proof = proof(10_000);
        let (proof_chunks, root) = ProofChunk::<E>::build_proof_chunks(&proof).unwrap();
        let chunks = compute_proof_chunks::<E>(&proof).unwrap();

        assert_eq!(root, compute_proof_chunks_root::<E>(&proof));
        assert_eq!(proof_chunks.len(), E::total_proof_chunks());
        for (index, proof_chunk) in proof_chunks.iter().enumerate() {
            assert_eq!(proof_chunk.index, index as ProofChunkIndex);
            assert_eq!(proof_chunk.chunk, chunks[index]);
            assert!(proof_chunk.verify_inclusion_proof(root));
        }
    }

    #[test]
    fn tampered_chunks_fail_inclusion_proof() {
        let (proof_chunks, root) = ProofChunk::<E>::build_proof_chunks(&proof(10_000)).unwrap();

        let mut wrong_chunk = proof_chunks[5].clone();
        wrong_chunk.chunk = proof_chunks[6].chunk.clone();
        assert!(!wrong_chunk.verify_inclusion_proof(root));

        let mut wrong_index = proof_chunks[5].clone();
        wrong_index.index = 6;
        assert!(!wrong_index.verify_inclusion_proof(root));

        assert!(!proof_chunks[5].verify_inclusion_proof(Hash256::repeat_byte(9)));
    }

    #[test]
    fn max_ssz_len_is_length_of_largest_proof_chunk() {
        let proof_chunk = ProofChunk::<E> {
            index: 0,
            chunk: ProofChunkData::<E>::new(vec![0; E::max_proof_chunk_size()]).unwrap(),
            chunk_inclusion_proof: FixedVector::default(),
        };
        assert_eq!(
            proof_chunk.as_ssz_bytes().len(),
            ProofChunk::<E>::max_ssz_len()
        );
    }

    /// The `max_piece_length` the EIP states.
    #[test]
    fn max_piece_length_matches_the_spec() {
        assert_eq!(E::max_proof_chunk_size(), 16_384);
        assert_eq!(AggregatePiece::<E>::max_ssz_len(), 23_276);

        // An aggregate of every committee of a slot has the largest header.
        let max_attesters =
            <E as EthSpec>::MaxValidatorsPerCommittee::to_usize() * E::max_committees_per_slot_pq();
        let piece = AggregatePiece::<E> {
            signed_header: VariableList::new(vec![SignedAggregateHeader {
                message: AggregateHeader {
                    aggregator_index: 0,
                    aggregate: AttestationPq {
                        aggregation_bits: ssz::ProgressiveBitList::with_capacity(max_attesters),
                        data: Default::default(),
                        committee_bits: Default::default(),
                    },
                    proof_chunks_root: Hash256::ZERO,
                },
                signature: XmssSignature::empty(),
            }])
            .unwrap(),
            chunk: ProofChunk {
                index: 0,
                chunk: ProofChunkData::<E>::new(vec![0; E::max_proof_chunk_size()]).unwrap(),
                chunk_inclusion_proof: FixedVector::default(),
            },
        };
        assert_eq!(
            piece.as_ssz_bytes().len(),
            AggregatePiece::<E>::max_ssz_len()
        );
    }

    #[test]
    fn aggregate_id_is_48_bytes_long() {
        let id = AggregateId {
            slot: Slot::new(5),
            aggregator_index: 7,
            header_root: Hash256::repeat_byte(1),
        };
        assert_eq!(AggregateId::ssz_len(), 48);
        assert_eq!(id.as_ssz_bytes().len(), 48);
        assert_eq!(AggregateId::from_ssz_bytes(&id.as_ssz_bytes()), Ok(id));
    }

    #[test]
    fn pieces_round_trip_with_and_without_header() {
        let (proof_chunks, root) = ProofChunk::<E>::build_proof_chunks(&proof(10_000)).unwrap();
        let mut aggregate = AttestationPq::<E> {
            aggregation_bits: ssz::ProgressiveBitList::with_capacity(100),
            data: Default::default(),
            committee_bits: Default::default(),
        };
        aggregate.aggregation_bits.set(3, true).unwrap();
        let signed_header = SignedAggregateHeader {
            message: AggregateHeader {
                aggregator_index: 9,
                aggregate,
                proof_chunks_root: root,
            },
            signature: XmssSignature::empty(),
        };

        for signed_header in [vec![], vec![signed_header]] {
            let piece = AggregatePiece::<E> {
                signed_header: VariableList::new(signed_header).unwrap(),
                chunk: proof_chunks[3].clone(),
            };
            assert_eq!(
                AggregatePiece::<E>::from_ssz_bytes(&piece.as_ssz_bytes()),
                Ok(piece)
            );
        }
    }
}
