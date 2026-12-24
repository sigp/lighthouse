use std::marker::PhantomData;

use bls::Signature;
use context_deserialize::{ContextDeserialize, context_deserialize};
use educe::Educe;
use merkle_proof::MerkleTree;
use metastruct::metastruct;
use serde::{Deserialize, Deserializer, Serialize};
use ssz_derive::{Decode, Encode};
use ssz_types::{FixedVector, ProgressiveVariableList, VariableList};
use superstruct::superstruct;
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;
use typenum::U0;

use crate::{
    ListRef, SignedExecutionPayloadBid, SignedExecutionPayloadBidIzar,
    attestation::{
        AttestationBase, AttestationElectra, AttestationGloas, AttestationIzar, AttestationRef,
        AttestationRefMut, PayloadAttestation,
    },
    complete_kzg_commitment_merkle_proof,
    core::{EthSpec, Graffiti, Hash256},
    deposit::Deposit,
    execution::{
        AbstractExecPayload, BlindedPayload, BlindedPayloadBellatrix, BlindedPayloadCapella,
        BlindedPayloadDeneb, BlindedPayloadElectra, BlindedPayloadFulu, Eth1Data, ExecutionPayload,
        ExecutionPayloadBellatrix, ExecutionPayloadBid, ExecutionPayloadCapella,
        ExecutionPayloadDeneb, ExecutionPayloadElectra, ExecutionPayloadFulu,
        ExecutionPayloadGloas, ExecutionRequestsElectra, ExecutionRequestsGloas,
        ExecutionRequestsIzar, FullPayload, FullPayloadBellatrix, FullPayloadCapella,
        FullPayloadDeneb, FullPayloadElectra, FullPayloadFulu, SignedBlsToExecutionChange,
    },
    exit::SignedVoluntaryExit,
    fork::{ForkName, map_fork_name},
    kzg_ext::KzgCommitments,
    light_client::consts::{
        EXECUTION_BLOCK_HASH_INDEX_GLOAS, EXECUTION_PAYLOAD_BID_PARENT_BLOCK_HASH_FIELD_INDEX,
        EXECUTION_PAYLOAD_INDEX, EXECUTION_PAYLOAD_PROOF_LEN,
        SIGNED_EXECUTION_PAYLOAD_BID_FIELD_INDEX,
    },
    pq::VrfProof,
    slashing::{
        AttesterSlashingBase, AttesterSlashingElectra, AttesterSlashingGloas, AttesterSlashingIzar,
        AttesterSlashingRef, ProposerSlashing, ProposerSlashingIzar,
    },
    state::BeaconStateError,
    sync_committee::SyncAggregate,
};

/// The number of leaves (including padding) on the `BeaconBlockBody` Merkle tree.
///
/// ## Note
///
/// This constant is set with the assumption that there are `> 8` and `<= 16` fields on the
/// `BeaconBlockBody`. **Tree hashing will fail if this value is set incorrectly.**
pub const NUM_BEACON_BLOCK_BODY_HASH_TREE_ROOT_LEAVES: usize = 16;
/// Index of the `blob_kzg_commitments` leaf in the `BeaconBlockBody` tree post-deneb.
pub const BLOB_KZG_COMMITMENTS_INDEX: usize = 11;

/// The `active_fields` of the progressive-container `BeaconBlockBody` variants (EIP-7688).
///
/// Must match the `active_fields` attribute on the Gloas and Heze variants.
pub const BEACON_BLOCK_BODY_ACTIVE_FIELDS: [bool; 13] = [true; 13];

/// The `active_fields` of the Izar `BeaconBlockBody`: `active_fields(width=13, gaps=(1, 6, 7, 8, 9,
/// 11))`.
///
/// Must match the `active_fields` attribute on the Izar variant.
pub const BEACON_BLOCK_BODY_ACTIVE_FIELDS_IZAR: [bool; 13] = [
    true, false, true, true, true, true, false, false, false, false, true, false, true,
];

/// The body of a `BeaconChain` block, containing operations.
///
/// This *superstruct* abstracts over the hard-fork.
#[superstruct(
    variants(Base, Altair, Bellatrix, Capella, Deneb, Electra, Fulu, Gloas, Heze, Izar),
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
        educe(PartialEq, Hash(bound(E: EthSpec, Payload: AbstractExecPayload<E>))),
        serde(
            bound = "E: EthSpec, Payload: AbstractExecPayload<E>",
            deny_unknown_fields
        ),
        cfg_attr(
            feature = "arbitrary",
            derive(arbitrary::Arbitrary),
            arbitrary(bound = "E: EthSpec, Payload: AbstractExecPayload<E>"),
        ),
        context_deserialize(ForkName),
    ),
    specific_variant_attributes(
        Base(metastruct(mappings(beacon_block_body_base_fields(groups(fields))))),
        Altair(metastruct(mappings(beacon_block_body_altair_fields(groups(fields))))),
        Bellatrix(metastruct(mappings(beacon_block_body_bellatrix_fields(groups(fields))))),
        Capella(metastruct(mappings(beacon_block_body_capella_fields(groups(fields))))),
        Deneb(metastruct(mappings(beacon_block_body_deneb_fields(groups(fields))))),
        Electra(metastruct(mappings(beacon_block_body_electra_fields(groups(fields))))),
        Fulu(metastruct(mappings(beacon_block_body_fulu_fields(groups(fields))))),
        Gloas(
            metastruct(mappings(beacon_block_body_gloas_fields(groups(fields)))),
            tree_hash(
                struct_behaviour = "progressive_container",
                active_fields(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1)
            )
        ),
        Heze(
            metastruct(mappings(beacon_block_body_heze_fields(groups(fields)))),
            tree_hash(
                struct_behaviour = "progressive_container",
                active_fields(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1)
            )
        ),
        Izar(
            metastruct(mappings(beacon_block_body_izar_fields(groups(fields)))),
            tree_hash(
                struct_behaviour = "progressive_container",
                active_fields(1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 1)
            )
        ),
    ),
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
    arbitrary(bound = "E: EthSpec, Payload: AbstractExecPayload<E>")
)]
#[derive(Debug, Clone, Serialize, Deserialize, Educe, TreeHash)]
#[educe(PartialEq, Hash(bound(E: EthSpec)))]
#[serde(untagged)]
#[serde(bound = "E: EthSpec, Payload: AbstractExecPayload<E>")]
#[tree_hash(enum_behaviour = "transparent")]
pub struct BeaconBlockBody<E: EthSpec, Payload: AbstractExecPayload<E> = FullPayload<E>> {
    #[superstruct(only(Base, Altair, Bellatrix, Capella, Deneb, Electra, Fulu, Gloas, Heze))]
    pub randao_reveal: Signature,
    /// [Modified in Izar] The RANDAO reveal is the proposer's VRF proof for the slot.
    #[superstruct(only(Izar), partial_getter(rename = "randao_reveal_izar"))]
    pub randao_reveal: VrfProof,
    /// [Removed in Izar:EIP8015]
    #[superstruct(only(Base, Altair, Bellatrix, Capella, Deneb, Electra, Fulu, Gloas, Heze))]
    pub eth1_data: Eth1Data,
    pub graffiti: Graffiti,
    #[superstruct(
        only(Base, Altair, Bellatrix, Capella, Deneb, Electra, Fulu),
        partial_getter(rename = "proposer_slashings_basic")
    )]
    pub proposer_slashings: VariableList<ProposerSlashing, E::MaxProposerSlashings>,
    #[superstruct(
        only(Gloas, Heze),
        partial_getter(rename = "proposer_slashings_progressive")
    )]
    pub proposer_slashings: ProgressiveVariableList<ProposerSlashing, E::MaxProposerSlashings>,
    /// [Modified in Izar] The slashed headers carry XMSS signatures.
    #[superstruct(only(Izar), partial_getter(rename = "proposer_slashings_izar"))]
    pub proposer_slashings: ProgressiveVariableList<ProposerSlashingIzar, E::MaxProposerSlashings>,
    #[superstruct(
        only(Base, Altair, Bellatrix, Capella, Deneb),
        partial_getter(rename = "attester_slashings_base")
    )]
    pub attester_slashings: VariableList<AttesterSlashingBase<E>, E::MaxAttesterSlashings>,
    #[superstruct(
        only(Electra, Fulu),
        partial_getter(rename = "attester_slashings_electra")
    )]
    pub attester_slashings:
        VariableList<AttesterSlashingElectra<E>, E::MaxAttesterSlashingsElectra>,
    #[superstruct(only(Gloas, Heze), partial_getter(rename = "attester_slashings_gloas"))]
    pub attester_slashings:
        ProgressiveVariableList<AttesterSlashingGloas<E>, E::MaxAttesterSlashingsElectra>,
    /// [Modified in Izar] The indexed attestations carry XMSS signatures, and the limit is
    /// `MAX_ATTESTER_SLASHINGS_IZAR`.
    #[superstruct(only(Izar), partial_getter(rename = "attester_slashings_izar"))]
    pub attester_slashings:
        ProgressiveVariableList<AttesterSlashingIzar<E>, E::MaxAttesterSlashingsIzar>,
    #[superstruct(
        only(Base, Altair, Bellatrix, Capella, Deneb),
        partial_getter(rename = "attestations_base")
    )]
    pub attestations: VariableList<AttestationBase<E>, E::MaxAttestations>,
    #[superstruct(only(Electra, Fulu), partial_getter(rename = "attestations_electra"))]
    pub attestations: VariableList<AttestationElectra<E>, E::MaxAttestationsElectra>,
    #[superstruct(only(Gloas, Heze), partial_getter(rename = "attestations_gloas"))]
    pub attestations: ProgressiveVariableList<AttestationGloas<E>, E::MaxAttestationsElectra>,
    /// [Modified in Izar] The attestations carry XMSS signatures.
    #[superstruct(only(Izar), partial_getter(rename = "attestations_izar"))]
    pub attestations: ProgressiveVariableList<AttestationIzar<E>, E::MaxAttestationsIzar>,
    #[superstruct(
        only(Base, Altair, Bellatrix, Capella, Deneb, Electra, Fulu),
        partial_getter(rename = "deposits_basic")
    )]
    pub deposits: VariableList<Deposit, E::MaxDeposits>,
    /// [Modified in Gloas] Legacy deposits are no longer processed, and `process_operations`
    /// asserts `len(body.deposits) == 0`. The `U0` limit enforces this in the type, so the list
    /// is always empty.
    ///
    /// [Removed in Izar:EIP8015]
    #[superstruct(only(Gloas, Heze), partial_getter(rename = "deposits_progressive"))]
    pub deposits: ProgressiveVariableList<Deposit, U0>,
    #[superstruct(
        only(Base, Altair, Bellatrix, Capella, Deneb, Electra, Fulu),
        partial_getter(rename = "voluntary_exits_basic")
    )]
    pub voluntary_exits: VariableList<SignedVoluntaryExit, E::MaxVoluntaryExits>,
    /// [Removed in Izar] Voluntary exits are execution requests.
    #[superstruct(
        only(Gloas, Heze),
        partial_getter(rename = "voluntary_exits_progressive")
    )]
    pub voluntary_exits: ProgressiveVariableList<SignedVoluntaryExit, E::MaxVoluntaryExits>,
    /// [Removed in Izar]
    #[superstruct(only(Altair, Bellatrix, Capella, Deneb, Electra, Fulu, Gloas, Heze))]
    pub sync_aggregate: SyncAggregate<E>,
    // We flatten the execution payload so that serde can use the name of the inner type,
    // either `execution_payload` for full payloads, or `execution_payload_header` for blinded
    // payloads.
    #[superstruct(
        only(Bellatrix),
        partial_getter(rename = "execution_payload_bellatrix")
    )]
    #[serde(flatten)]
    pub execution_payload: Payload::Bellatrix,
    #[superstruct(only(Capella), partial_getter(rename = "execution_payload_capella"))]
    #[serde(flatten)]
    pub execution_payload: Payload::Capella,
    #[superstruct(only(Deneb), partial_getter(rename = "execution_payload_deneb"))]
    #[serde(flatten)]
    pub execution_payload: Payload::Deneb,
    #[superstruct(only(Electra), partial_getter(rename = "execution_payload_electra"))]
    #[serde(flatten)]
    pub execution_payload: Payload::Electra,
    #[superstruct(only(Fulu), partial_getter(rename = "execution_payload_fulu"))]
    #[serde(flatten)]
    pub execution_payload: Payload::Fulu,
    #[superstruct(
        only(Capella, Deneb, Electra, Fulu),
        partial_getter(rename = "bls_to_execution_changes_basic")
    )]
    pub bls_to_execution_changes:
        VariableList<SignedBlsToExecutionChange, E::MaxBlsToExecutionChanges>,
    /// [Removed in Izar]
    #[superstruct(
        only(Gloas, Heze),
        partial_getter(rename = "bls_to_execution_changes_progressive")
    )]
    pub bls_to_execution_changes:
        ProgressiveVariableList<SignedBlsToExecutionChange, E::MaxBlsToExecutionChanges>,
    #[superstruct(only(Deneb, Electra, Fulu))]
    pub blob_kzg_commitments: KzgCommitments<E>,
    #[superstruct(only(Electra, Fulu))]
    pub execution_requests: ExecutionRequestsElectra<E>,
    #[superstruct(only(Gloas, Heze))]
    pub signed_execution_payload_bid: SignedExecutionPayloadBid<E>,
    /// [Modified in Izar] The bid carries the builder's XMSS signature.
    #[superstruct(
        only(Izar),
        partial_getter(rename = "signed_execution_payload_bid_izar")
    )]
    pub signed_execution_payload_bid: SignedExecutionPayloadBidIzar<E>,
    /// [Removed in Izar]
    #[superstruct(only(Gloas, Heze))]
    pub payload_attestations:
        ProgressiveVariableList<PayloadAttestation<E>, E::MaxPayloadAttestations>,
    #[superstruct(only(Gloas, Heze))]
    pub parent_execution_requests: ExecutionRequestsGloas<E>,
    /// [Modified in Izar]
    #[superstruct(only(Izar), partial_getter(rename = "parent_execution_requests_izar"))]
    pub parent_execution_requests: ExecutionRequestsIzar<E>,
    #[superstruct(only(Base, Altair, Gloas, Heze, Izar))]
    #[metastruct(exclude_from(fields))]
    #[ssz(skip_serializing, skip_deserializing)]
    #[tree_hash(skip_hashing)]
    #[serde(skip)]
    #[cfg_attr(feature = "arbitrary", arbitrary(default))]
    pub _phantom: PhantomData<Payload>,
}

impl<E: EthSpec, Payload: AbstractExecPayload<E>> BeaconBlockBody<E, Payload> {
    pub fn execution_payload(&self) -> Result<Payload::Ref<'_>, BeaconStateError> {
        self.to_ref().execution_payload()
    }

    pub fn proposer_slashings(
        &self,
    ) -> Result<ListRef<'_, ProposerSlashing, E::MaxProposerSlashings>, BeaconStateError> {
        self.to_ref().proposer_slashings()
    }

    pub fn proposer_slashings_len(&self) -> usize {
        self.to_ref().proposer_slashings_len()
    }

    pub fn deposits(&self) -> &[Deposit] {
        self.to_ref().deposits()
    }

    pub fn voluntary_exits(
        &self,
    ) -> Result<ListRef<'_, SignedVoluntaryExit, E::MaxVoluntaryExits>, BeaconStateError> {
        self.to_ref().voluntary_exits()
    }

    pub fn execution_payload_bid(&self) -> Result<&ExecutionPayloadBid<E>, BeaconStateError> {
        self.to_ref().execution_payload_bid()
    }

    pub fn bls_to_execution_changes(
        &self,
    ) -> Result<
        ListRef<'_, SignedBlsToExecutionChange, E::MaxBlsToExecutionChanges>,
        BeaconStateError,
    > {
        self.to_ref().bls_to_execution_changes()
    }

    /// Returns the name of the fork pertaining to `self`.
    pub fn fork_name(&self) -> ForkName {
        self.to_ref().fork_name()
    }
}

impl<'a, E: EthSpec, Payload: AbstractExecPayload<E>> BeaconBlockBodyRef<'a, E, Payload> {
    pub fn execution_payload(&self) -> Result<Payload::Ref<'a>, BeaconStateError> {
        match self {
            Self::Base(_) | Self::Altair(_) => Err(BeaconStateError::IncorrectStateVariant),
            Self::Bellatrix(body) => Ok(Payload::Ref::from(&body.execution_payload)),
            Self::Capella(body) => Ok(Payload::Ref::from(&body.execution_payload)),
            Self::Deneb(body) => Ok(Payload::Ref::from(&body.execution_payload)),
            Self::Electra(body) => Ok(Payload::Ref::from(&body.execution_payload)),
            Self::Fulu(body) => Ok(Payload::Ref::from(&body.execution_payload)),
            Self::Gloas(_) => Err(BeaconStateError::IncorrectStateVariant),
            Self::Heze(_) => Err(BeaconStateError::IncorrectStateVariant),
            Self::Izar(_) => Err(BeaconStateError::IncorrectStateVariant),
        }
    }

    pub fn body_merkle_leaves(&self) -> Vec<Hash256> {
        let mut leaves = vec![];
        match self {
            Self::Base(body) => {
                beacon_block_body_base_fields!(body, |_, field| leaves
                    .push(field.tree_hash_root()));
            }
            Self::Altair(body) => {
                beacon_block_body_altair_fields!(body, |_, field| leaves
                    .push(field.tree_hash_root()));
            }
            Self::Bellatrix(body) => {
                beacon_block_body_bellatrix_fields!(body, |_, field| leaves
                    .push(field.tree_hash_root()));
            }
            Self::Capella(body) => {
                beacon_block_body_capella_fields!(body, |_, field| leaves
                    .push(field.tree_hash_root()));
            }
            Self::Deneb(body) => {
                beacon_block_body_deneb_fields!(body, |_, field| leaves
                    .push(field.tree_hash_root()));
            }
            Self::Electra(body) => {
                beacon_block_body_electra_fields!(body, |_, field| leaves
                    .push(field.tree_hash_root()));
            }
            Self::Fulu(body) => {
                beacon_block_body_fulu_fields!(body, |_, field| leaves
                    .push(field.tree_hash_root()));
            }
            Self::Gloas(body) => {
                beacon_block_body_gloas_fields!(body, |_, field| leaves
                    .push(field.tree_hash_root()));
            }
            Self::Heze(body) => {
                beacon_block_body_heze_fields!(body, |_, field| leaves
                    .push(field.tree_hash_root()));
            }
            Self::Izar(body) => {
                beacon_block_body_izar_fields!(body, |_, field| leaves
                    .push(field.tree_hash_root()));
            }
        }
        leaves
    }

    /// Calculate a KZG commitment merkle proof.
    ///
    /// Prefer to use `complete_kzg_commitment_merkle_proof` with a reused proof for the
    /// `blob_kzg_commitments` field.
    pub fn kzg_commitment_merkle_proof(
        &self,
        index: usize,
    ) -> Result<FixedVector<Hash256, E::KzgCommitmentInclusionProofDepth>, BeaconStateError> {
        let kzg_commitments_proof = self.kzg_commitments_merkle_proof()?;
        let proof = self.complete_kzg_commitment_merkle_proof(index, &kzg_commitments_proof)?;
        Ok(proof)
    }

    /// Produces the proof of inclusion for a `KzgCommitment` in `self.blob_kzg_commitments`
    /// at `index` using an existing proof for the `blob_kzg_commitments` field.
    /// TODO(EIP7732) Investigate calling functions since this will no longer work for glas since no block_kzg_commitments in the body anymore
    pub fn complete_kzg_commitment_merkle_proof(
        &self,
        index: usize,
        kzg_commitments_proof: &[Hash256],
    ) -> Result<FixedVector<Hash256, E::KzgCommitmentInclusionProofDepth>, BeaconStateError> {
        match self {
            Self::Base(_)
            | Self::Altair(_)
            | Self::Bellatrix(_)
            | Self::Capella(_)
            | Self::Gloas(_)
            | Self::Heze(_)
            | Self::Izar(_) => Err(BeaconStateError::IncorrectStateVariant),
            Self::Deneb(_) | Self::Electra(_) | Self::Fulu(_) => {
                complete_kzg_commitment_merkle_proof::<E>(
                    self.blob_kzg_commitments()?,
                    index,
                    kzg_commitments_proof,
                )
            }
        }
    }

    /// Produces the proof of inclusion for `self.blob_kzg_commitments`.
    pub fn kzg_commitments_merkle_proof(
        &self,
    ) -> Result<FixedVector<Hash256, E::KzgCommitmentsInclusionProofDepth>, BeaconStateError> {
        // [Modified in Gloas:EIP7688] the body is a progressive container with different
        // generalized indices, which are not implemented yet. The body also no longer contains
        // `blob_kzg_commitments`, which moved to the execution payload bid (EIP-7732).
        if self.fork_name().gloas_enabled() {
            return Err(BeaconStateError::ProgressiveMerkleProofNotSupported);
        }
        let body_leaves = self.body_merkle_leaves();
        let beacon_block_body_depth = body_leaves.len().next_power_of_two().ilog2() as usize;
        let tree = MerkleTree::create(&body_leaves, beacon_block_body_depth);
        let (_, proof) = tree
            .generate_proof(BLOB_KZG_COMMITMENTS_INDEX, beacon_block_body_depth)
            .map_err(BeaconStateError::MerkleTreeError)?;
        Ok(FixedVector::new(proof)?)
    }

    /// Produces the proof of inclusion for the execution block hash, for Gloas and later.
    ///
    /// [Modified in Gloas:EIP7732] the block commits to a payload bid rather than to a payload, so
    /// the hash the light client can prove is the bid's `parent_block_hash`.
    fn gloas_execution_block_hash_proof(&self) -> Result<Vec<Hash256>, BeaconStateError> {
        // [Modified in Izar] The bid carries an XMSS signature, and the body has inactive fields.
        // The bid keeps its field index in the body.
        let (bid, signature_root, active_fields): (_, _, &[bool]) = match self {
            Self::Izar(body) => (
                &body.signed_execution_payload_bid.message,
                body.signed_execution_payload_bid.signature.tree_hash_root(),
                &BEACON_BLOCK_BODY_ACTIVE_FIELDS_IZAR,
            ),
            _ => {
                let signed_bid = self.signed_execution_payload_bid()?;
                (
                    &signed_bid.message,
                    signed_bid.signature.tree_hash_root(),
                    &BEACON_BLOCK_BODY_ACTIVE_FIELDS,
                )
            }
        };

        let mut proof = merkle_proof::progressive_container_proof(
            &bid.field_roots(),
            bid.active_fields(),
            EXECUTION_PAYLOAD_BID_PARENT_BLOCK_HASH_FIELD_INDEX,
        )?;

        proof.push(signature_root);

        proof.extend(merkle_proof::progressive_container_proof(
            &self.body_merkle_leaves(),
            active_fields,
            SIGNED_EXECUTION_PAYLOAD_BID_FIELD_INDEX,
        )?);

        Ok(proof)
    }

    pub fn block_body_merkle_proof(
        &self,
        generalized_index: usize,
    ) -> Result<Vec<Hash256>, BeaconStateError> {
        // [Modified in Gloas:EIP7688] the body is a progressive container with different
        // generalized indices.
        if self.fork_name().gloas_enabled() {
            return match generalized_index {
                EXECUTION_BLOCK_HASH_INDEX_GLOAS => self.gloas_execution_block_hash_proof(),
                _ => Err(BeaconStateError::GeneralizedIndexNotSupported(
                    generalized_index,
                )),
            };
        }
        let field_index = match generalized_index {
            EXECUTION_PAYLOAD_INDEX => {
                // Execution payload is a top-level field, subtract off the generalized indices
                // for the internal nodes. Result should be 9, the field offset of the execution
                // payload in the `BeaconBlockBody`:
                // https://github.com/ethereum/consensus-specs/blob/dev/specs/deneb/beacon-chain.md#beaconblockbody
                generalized_index
                    .checked_sub(NUM_BEACON_BLOCK_BODY_HASH_TREE_ROOT_LEAVES)
                    .ok_or(BeaconStateError::GeneralizedIndexNotSupported(
                        generalized_index,
                    ))?
            }
            _ => {
                return Err(BeaconStateError::GeneralizedIndexNotSupported(
                    generalized_index,
                ));
            }
        };

        let leaves = self.body_merkle_leaves();
        let depth = EXECUTION_PAYLOAD_PROOF_LEN;
        let tree = merkle_proof::MerkleTree::create(&leaves, depth);
        let (_, proof) = tree.generate_proof(field_index, depth)?;

        Ok(proof)
    }

    /// Return `true` if this block body has a non-zero number of blobs.
    pub fn has_blobs(self) -> bool {
        self.blob_kzg_commitments()
            .is_ok_and(|blobs| !blobs.is_empty())
    }

    pub fn attestations_len(&self) -> usize {
        map_beacon_block_body_ref!(&'a _, self, |inner, cons| {
            cons(inner);
            inner.attestations.len()
        })
    }

    pub fn attester_slashings_len(&self) -> usize {
        map_beacon_block_body_ref!(&'a _, self, |inner, cons| {
            cons(inner);
            inner.attester_slashings.len()
        })
    }

    /// The number of proposer slashings in the block, whatever their signature scheme.
    pub fn proposer_slashings_len(&self) -> usize {
        map_beacon_block_body_ref!(&'a _, self, |inner, cons| {
            cons(inner);
            inner.proposer_slashings.len()
        })
    }

    /// The block's proposer slashings of BLS-signed headers.
    ///
    /// Returns an error for an Izar body, whose slashings are of XMSS-signed headers: see
    /// `proposer_slashings_izar`. Use `proposer_slashings_len` to count either kind.
    pub fn proposer_slashings(
        &self,
    ) -> Result<ListRef<'a, ProposerSlashing, E::MaxProposerSlashings>, BeaconStateError> {
        match self {
            Self::Base(body) => Ok(ListRef::Basic(&body.proposer_slashings)),
            Self::Altair(body) => Ok(ListRef::Basic(&body.proposer_slashings)),
            Self::Bellatrix(body) => Ok(ListRef::Basic(&body.proposer_slashings)),
            Self::Capella(body) => Ok(ListRef::Basic(&body.proposer_slashings)),
            Self::Deneb(body) => Ok(ListRef::Basic(&body.proposer_slashings)),
            Self::Electra(body) => Ok(ListRef::Basic(&body.proposer_slashings)),
            Self::Fulu(body) => Ok(ListRef::Basic(&body.proposer_slashings)),
            Self::Gloas(body) => Ok(ListRef::Progressive(&body.proposer_slashings)),
            Self::Heze(body) => Ok(ListRef::Progressive(&body.proposer_slashings)),
            Self::Izar(_) => Err(BeaconStateError::IncorrectStateVariant),
        }
    }

    /// The block's legacy deposits.
    ///
    /// This is a slice because the list's limit differs by fork: it is `MaxDeposits` pre-Gloas
    /// and zero from Gloas onwards. An Izar body has no deposits (EIP-8015).
    pub fn deposits(&self) -> &'a [Deposit] {
        match self {
            Self::Base(body) => &body.deposits[..],
            Self::Altair(body) => &body.deposits[..],
            Self::Bellatrix(body) => &body.deposits[..],
            Self::Capella(body) => &body.deposits[..],
            Self::Deneb(body) => &body.deposits[..],
            Self::Electra(body) => &body.deposits[..],
            Self::Fulu(body) => &body.deposits[..],
            Self::Gloas(body) => &body.deposits[..],
            Self::Heze(body) => &body.deposits[..],
            Self::Izar(_) => &[],
        }
    }

    /// The block's voluntary exits.
    ///
    /// Returns an error for an Izar body, which has none: from Izar on, voluntary exits are execution
    /// requests.
    pub fn voluntary_exits(
        &self,
    ) -> Result<ListRef<'a, SignedVoluntaryExit, E::MaxVoluntaryExits>, BeaconStateError> {
        match self {
            Self::Base(body) => Ok(ListRef::Basic(&body.voluntary_exits)),
            Self::Altair(body) => Ok(ListRef::Basic(&body.voluntary_exits)),
            Self::Bellatrix(body) => Ok(ListRef::Basic(&body.voluntary_exits)),
            Self::Capella(body) => Ok(ListRef::Basic(&body.voluntary_exits)),
            Self::Deneb(body) => Ok(ListRef::Basic(&body.voluntary_exits)),
            Self::Electra(body) => Ok(ListRef::Basic(&body.voluntary_exits)),
            Self::Fulu(body) => Ok(ListRef::Basic(&body.voluntary_exits)),
            Self::Gloas(body) => Ok(ListRef::Progressive(&body.voluntary_exits)),
            Self::Heze(body) => Ok(ListRef::Progressive(&body.voluntary_exits)),
            Self::Izar(_) => Err(BeaconStateError::IncorrectStateVariant),
        }
    }

    pub fn bls_to_execution_changes(
        &self,
    ) -> Result<
        ListRef<'a, SignedBlsToExecutionChange, E::MaxBlsToExecutionChanges>,
        BeaconStateError,
    > {
        match self {
            Self::Base(_) | Self::Altair(_) | Self::Bellatrix(_) | Self::Izar(_) => {
                Err(BeaconStateError::IncorrectStateVariant)
            }
            Self::Capella(body) => Ok(ListRef::Basic(&body.bls_to_execution_changes)),
            Self::Deneb(body) => Ok(ListRef::Basic(&body.bls_to_execution_changes)),
            Self::Electra(body) => Ok(ListRef::Basic(&body.bls_to_execution_changes)),
            Self::Fulu(body) => Ok(ListRef::Basic(&body.bls_to_execution_changes)),
            Self::Gloas(body) => Ok(ListRef::Progressive(&body.bls_to_execution_changes)),
            Self::Heze(body) => Ok(ListRef::Progressive(&body.bls_to_execution_changes)),
        }
    }

    /// The execution payload bid that the block commits to, whatever its signature scheme.
    ///
    /// Returns an error prior to Gloas.
    pub fn execution_payload_bid(&self) -> Result<&'a ExecutionPayloadBid<E>, BeaconStateError> {
        match self {
            Self::Base(_)
            | Self::Altair(_)
            | Self::Bellatrix(_)
            | Self::Capella(_)
            | Self::Deneb(_)
            | Self::Electra(_)
            | Self::Fulu(_) => Err(BeaconStateError::IncorrectStateVariant),
            Self::Gloas(body) => Ok(&body.signed_execution_payload_bid.message),
            Self::Heze(body) => Ok(&body.signed_execution_payload_bid.message),
            Self::Izar(body) => Ok(&body.signed_execution_payload_bid.message),
        }
    }

    pub fn attestations(&self) -> Box<dyn Iterator<Item = AttestationRef<'a, E>> + 'a> {
        map_beacon_block_body_ref!(&'a _, self, |inner, cons| {
            cons(inner);
            Box::new(inner.attestations.iter().map(Into::into)) as Box<dyn Iterator<Item = _>>
        })
    }

    pub fn attester_slashings(&self) -> Box<dyn Iterator<Item = AttesterSlashingRef<'a, E>> + 'a> {
        map_beacon_block_body_ref!(&'a _, self, |inner, cons| {
            cons(inner);
            Box::new(inner.attester_slashings.iter().map(Into::into)) as Box<dyn Iterator<Item = _>>
        })
    }
}

impl<'a, E: EthSpec, Payload: AbstractExecPayload<E>> BeaconBlockBodyRefMut<'a, E, Payload> {
    pub fn attestations_mut(
        &'a mut self,
    ) -> Box<dyn Iterator<Item = AttestationRefMut<'a, E>> + 'a> {
        match self {
            Self::Base(body) => Box::new(body.attestations.iter_mut().map(AttestationRefMut::Base)),
            Self::Altair(body) => {
                Box::new(body.attestations.iter_mut().map(AttestationRefMut::Base))
            }
            Self::Bellatrix(body) => {
                Box::new(body.attestations.iter_mut().map(AttestationRefMut::Base))
            }
            Self::Capella(body) => {
                Box::new(body.attestations.iter_mut().map(AttestationRefMut::Base))
            }
            Self::Deneb(body) => {
                Box::new(body.attestations.iter_mut().map(AttestationRefMut::Base))
            }
            Self::Electra(body) => {
                Box::new(body.attestations.iter_mut().map(AttestationRefMut::Electra))
            }
            Self::Fulu(body) => {
                Box::new(body.attestations.iter_mut().map(AttestationRefMut::Electra))
            }
            Self::Gloas(body) => {
                Box::new(body.attestations.iter_mut().map(AttestationRefMut::Gloas))
            }
            Self::Heze(body) => {
                Box::new(body.attestations.iter_mut().map(AttestationRefMut::Gloas))
            }
            Self::Izar(body) => Box::new(body.attestations.iter_mut().map(AttestationRefMut::Izar)),
        }
    }

    /// Append a voluntary exit to the block body.
    ///
    /// Returns an error for an Izar body, which has no voluntary exits.
    pub fn voluntary_exits_push(
        &mut self,
        exit: SignedVoluntaryExit,
    ) -> Result<(), BeaconStateError> {
        match self {
            Self::Base(body) => body
                .voluntary_exits
                .push(exit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Altair(body) => body
                .voluntary_exits
                .push(exit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Bellatrix(body) => body
                .voluntary_exits
                .push(exit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Capella(body) => body
                .voluntary_exits
                .push(exit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Deneb(body) => body
                .voluntary_exits
                .push(exit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Electra(body) => body
                .voluntary_exits
                .push(exit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Fulu(body) => body
                .voluntary_exits
                .push(exit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Gloas(body) => body
                .voluntary_exits
                .push(exit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Heze(body) => body
                .voluntary_exits
                .push(exit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Izar(_) => Err(BeaconStateError::IncorrectStateVariant),
        }
    }

    /// Append a proposer slashing of BLS-signed headers to the block body.
    ///
    /// Returns an error for an Izar body, whose slashings are of XMSS-signed headers.
    pub fn proposer_slashings_push(
        &mut self,
        slashing: ProposerSlashing,
    ) -> Result<(), BeaconStateError> {
        match self {
            Self::Base(body) => body
                .proposer_slashings
                .push(slashing)
                .map_err(BeaconStateError::SszTypesError),
            Self::Altair(body) => body
                .proposer_slashings
                .push(slashing)
                .map_err(BeaconStateError::SszTypesError),
            Self::Bellatrix(body) => body
                .proposer_slashings
                .push(slashing)
                .map_err(BeaconStateError::SszTypesError),
            Self::Capella(body) => body
                .proposer_slashings
                .push(slashing)
                .map_err(BeaconStateError::SszTypesError),
            Self::Deneb(body) => body
                .proposer_slashings
                .push(slashing)
                .map_err(BeaconStateError::SszTypesError),
            Self::Electra(body) => body
                .proposer_slashings
                .push(slashing)
                .map_err(BeaconStateError::SszTypesError),
            Self::Fulu(body) => body
                .proposer_slashings
                .push(slashing)
                .map_err(BeaconStateError::SszTypesError),
            Self::Gloas(body) => body
                .proposer_slashings
                .push(slashing)
                .map_err(BeaconStateError::SszTypesError),
            Self::Heze(body) => body
                .proposer_slashings
                .push(slashing)
                .map_err(BeaconStateError::SszTypesError),
            Self::Izar(_) => Err(BeaconStateError::IncorrectStateVariant),
        }
    }

    /// Append a deposit to the block body.
    ///
    /// Returns an error for an Izar body, which has no deposits.
    pub fn deposits_push(&mut self, deposit: Deposit) -> Result<(), BeaconStateError> {
        match self {
            Self::Base(body) => body
                .deposits
                .push(deposit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Altair(body) => body
                .deposits
                .push(deposit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Bellatrix(body) => body
                .deposits
                .push(deposit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Capella(body) => body
                .deposits
                .push(deposit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Deneb(body) => body
                .deposits
                .push(deposit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Electra(body) => body
                .deposits
                .push(deposit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Fulu(body) => body
                .deposits
                .push(deposit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Gloas(body) => body
                .deposits
                .push(deposit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Heze(body) => body
                .deposits
                .push(deposit)
                .map_err(BeaconStateError::SszTypesError),
            Self::Izar(_) => Err(BeaconStateError::IncorrectStateVariant),
        }
    }

    /// Replace the deposits list with the given deposits.
    ///
    /// Returns an error for an Izar body, which has no deposits.
    pub fn set_deposits_from_iter(
        &mut self,
        deposits: impl IntoIterator<Item = Deposit>,
    ) -> Result<(), BeaconStateError> {
        match self {
            Self::Base(body) => {
                body.deposits = VariableList::new(deposits.into_iter().collect())
                    .map_err(BeaconStateError::SszTypesError)?;
            }
            Self::Altair(body) => {
                body.deposits = VariableList::new(deposits.into_iter().collect())
                    .map_err(BeaconStateError::SszTypesError)?;
            }
            Self::Bellatrix(body) => {
                body.deposits = VariableList::new(deposits.into_iter().collect())
                    .map_err(BeaconStateError::SszTypesError)?;
            }
            Self::Capella(body) => {
                body.deposits = VariableList::new(deposits.into_iter().collect())
                    .map_err(BeaconStateError::SszTypesError)?;
            }
            Self::Deneb(body) => {
                body.deposits = VariableList::new(deposits.into_iter().collect())
                    .map_err(BeaconStateError::SszTypesError)?;
            }
            Self::Electra(body) => {
                body.deposits = VariableList::new(deposits.into_iter().collect())
                    .map_err(BeaconStateError::SszTypesError)?;
            }
            Self::Fulu(body) => {
                body.deposits = VariableList::new(deposits.into_iter().collect())
                    .map_err(BeaconStateError::SszTypesError)?;
            }
            Self::Gloas(body) => {
                body.deposits = ssz::TryFromIter::try_from_iter(deposits)
                    .map_err(BeaconStateError::SszTypesError)?;
            }
            Self::Heze(body) => {
                body.deposits = ssz::TryFromIter::try_from_iter(deposits)
                    .map_err(BeaconStateError::SszTypesError)?;
            }
            Self::Izar(_) => return Err(BeaconStateError::IncorrectStateVariant),
        }
        Ok(())
    }

    /// The execution payload bid that the block commits to, whatever its signature scheme.
    ///
    /// Returns an error prior to Gloas.
    pub fn execution_payload_bid_mut(
        &mut self,
    ) -> Result<&mut ExecutionPayloadBid<E>, BeaconStateError> {
        match self {
            Self::Base(_)
            | Self::Altair(_)
            | Self::Bellatrix(_)
            | Self::Capella(_)
            | Self::Deneb(_)
            | Self::Electra(_)
            | Self::Fulu(_) => Err(BeaconStateError::IncorrectStateVariant),
            Self::Gloas(body) => Ok(&mut body.signed_execution_payload_bid.message),
            Self::Heze(body) => Ok(&mut body.signed_execution_payload_bid.message),
            Self::Izar(body) => Ok(&mut body.signed_execution_payload_bid.message),
        }
    }

    /// Mutable slice over the block body's voluntary exits, which is empty for an Izar body.
    pub fn voluntary_exits_mut(&mut self) -> &mut [SignedVoluntaryExit] {
        match self {
            Self::Base(body) => &mut body.voluntary_exits[..],
            Self::Altair(body) => &mut body.voluntary_exits[..],
            Self::Bellatrix(body) => &mut body.voluntary_exits[..],
            Self::Capella(body) => &mut body.voluntary_exits[..],
            Self::Deneb(body) => &mut body.voluntary_exits[..],
            Self::Electra(body) => &mut body.voluntary_exits[..],
            Self::Fulu(body) => &mut body.voluntary_exits[..],
            Self::Gloas(body) => &mut body.voluntary_exits[..],
            Self::Heze(body) => &mut body.voluntary_exits[..],
            Self::Izar(_) => &mut [],
        }
    }
}

impl<E: EthSpec, Payload: AbstractExecPayload<E>> BeaconBlockBodyRef<'_, E, Payload> {
    /// Get the fork_name of this object
    pub fn fork_name(self) -> ForkName {
        match self {
            BeaconBlockBodyRef::Base { .. } => ForkName::Base,
            BeaconBlockBodyRef::Altair { .. } => ForkName::Altair,
            BeaconBlockBodyRef::Bellatrix { .. } => ForkName::Bellatrix,
            BeaconBlockBodyRef::Capella { .. } => ForkName::Capella,
            BeaconBlockBodyRef::Deneb { .. } => ForkName::Deneb,
            BeaconBlockBodyRef::Electra { .. } => ForkName::Electra,
            BeaconBlockBodyRef::Fulu { .. } => ForkName::Fulu,
            BeaconBlockBodyRef::Gloas { .. } => ForkName::Gloas,
            BeaconBlockBodyRef::Heze { .. } => ForkName::Heze,
            BeaconBlockBodyRef::Izar { .. } => ForkName::Izar,
        }
    }
}

// We can convert pre-Bellatrix block bodies without payloads into block bodies "with" payloads.
impl<E: EthSpec> From<BeaconBlockBodyBase<E, BlindedPayload<E>>>
    for BeaconBlockBodyBase<E, FullPayload<E>>
{
    fn from(body: BeaconBlockBodyBase<E, BlindedPayload<E>>) -> Self {
        let BeaconBlockBodyBase {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            _phantom,
        } = body;

        BeaconBlockBodyBase {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            _phantom: PhantomData,
        }
    }
}

impl<E: EthSpec> From<BeaconBlockBodyAltair<E, BlindedPayload<E>>>
    for BeaconBlockBodyAltair<E, FullPayload<E>>
{
    fn from(body: BeaconBlockBodyAltair<E, BlindedPayload<E>>) -> Self {
        let BeaconBlockBodyAltair {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            _phantom,
        } = body;

        BeaconBlockBodyAltair {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            _phantom: PhantomData,
        }
    }
}

// Post-Fulu block bodies without payloads can be converted into block bodies with payloads
// TODO(EIP-7732) Look into whether we can remove this in the future since no blinded blocks post-gloas
impl<E: EthSpec> From<BeaconBlockBodyGloas<E, BlindedPayload<E>>>
    for BeaconBlockBodyGloas<E, FullPayload<E>>
{
    fn from(body: BeaconBlockBodyGloas<E, BlindedPayload<E>>) -> Self {
        let BeaconBlockBodyGloas {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            bls_to_execution_changes,
            parent_execution_requests,
            signed_execution_payload_bid,
            payload_attestations,
            _phantom,
        } = body;

        BeaconBlockBodyGloas {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            bls_to_execution_changes,
            parent_execution_requests,
            signed_execution_payload_bid,
            payload_attestations,
            _phantom: PhantomData,
        }
    }
}

// Post-Fulu block bodies without payloads can be converted into block bodies with payloads
// TODO(heze) Look into whether we can remove this in the future since no blinded blocks post-gloas
impl<E: EthSpec> From<BeaconBlockBodyHeze<E, BlindedPayload<E>>>
    for BeaconBlockBodyHeze<E, FullPayload<E>>
{
    fn from(body: BeaconBlockBodyHeze<E, BlindedPayload<E>>) -> Self {
        let BeaconBlockBodyHeze {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            bls_to_execution_changes,
            parent_execution_requests,
            signed_execution_payload_bid,
            payload_attestations,
            _phantom,
        } = body;

        BeaconBlockBodyHeze {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            bls_to_execution_changes,
            parent_execution_requests,
            signed_execution_payload_bid,
            payload_attestations,
            _phantom: PhantomData,
        }
    }
}

// Post-Fulu block bodies without payloads can be converted into block bodies with payloads
impl<E: EthSpec> From<BeaconBlockBodyIzar<E, BlindedPayload<E>>>
    for BeaconBlockBodyIzar<E, FullPayload<E>>
{
    fn from(body: BeaconBlockBodyIzar<E, BlindedPayload<E>>) -> Self {
        let BeaconBlockBodyIzar {
            randao_reveal,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            signed_execution_payload_bid,
            parent_execution_requests,
            _phantom,
        } = body;

        BeaconBlockBodyIzar {
            randao_reveal,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            signed_execution_payload_bid,
            parent_execution_requests,
            _phantom: PhantomData,
        }
    }
}

// Likewise bodies with payloads can be transformed into bodies without.
impl<E: EthSpec> From<BeaconBlockBodyBase<E, FullPayload<E>>>
    for (
        BeaconBlockBodyBase<E, BlindedPayload<E>>,
        Option<ExecutionPayload<E>>,
    )
{
    fn from(body: BeaconBlockBodyBase<E, FullPayload<E>>) -> Self {
        let BeaconBlockBodyBase {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            _phantom,
        } = body;

        (
            BeaconBlockBodyBase {
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                _phantom: PhantomData,
            },
            None,
        )
    }
}

impl<E: EthSpec> From<BeaconBlockBodyAltair<E, FullPayload<E>>>
    for (
        BeaconBlockBodyAltair<E, BlindedPayload<E>>,
        Option<ExecutionPayload<E>>,
    )
{
    fn from(body: BeaconBlockBodyAltair<E, FullPayload<E>>) -> Self {
        let BeaconBlockBodyAltair {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            _phantom,
        } = body;

        (
            BeaconBlockBodyAltair {
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                _phantom: PhantomData,
            },
            None,
        )
    }
}

impl<E: EthSpec> From<BeaconBlockBodyBellatrix<E, FullPayload<E>>>
    for (
        BeaconBlockBodyBellatrix<E, BlindedPayload<E>>,
        Option<ExecutionPayloadBellatrix<E>>,
    )
{
    fn from(body: BeaconBlockBodyBellatrix<E, FullPayload<E>>) -> Self {
        let BeaconBlockBodyBellatrix {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            execution_payload: FullPayloadBellatrix { execution_payload },
        } = body;

        (
            BeaconBlockBodyBellatrix {
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                execution_payload: BlindedPayloadBellatrix {
                    execution_payload_header: From::from(&execution_payload),
                },
            },
            Some(execution_payload),
        )
    }
}

impl<E: EthSpec> From<BeaconBlockBodyCapella<E, FullPayload<E>>>
    for (
        BeaconBlockBodyCapella<E, BlindedPayload<E>>,
        Option<ExecutionPayloadCapella<E>>,
    )
{
    fn from(body: BeaconBlockBodyCapella<E, FullPayload<E>>) -> Self {
        let BeaconBlockBodyCapella {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            execution_payload: FullPayloadCapella { execution_payload },
            bls_to_execution_changes,
        } = body;

        (
            BeaconBlockBodyCapella {
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                execution_payload: BlindedPayloadCapella {
                    execution_payload_header: From::from(&execution_payload),
                },
                bls_to_execution_changes,
            },
            Some(execution_payload),
        )
    }
}

impl<E: EthSpec> From<BeaconBlockBodyDeneb<E, FullPayload<E>>>
    for (
        BeaconBlockBodyDeneb<E, BlindedPayload<E>>,
        Option<ExecutionPayloadDeneb<E>>,
    )
{
    fn from(body: BeaconBlockBodyDeneb<E, FullPayload<E>>) -> Self {
        let BeaconBlockBodyDeneb {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            execution_payload: FullPayloadDeneb { execution_payload },
            bls_to_execution_changes,
            blob_kzg_commitments,
        } = body;

        (
            BeaconBlockBodyDeneb {
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                execution_payload: BlindedPayloadDeneb {
                    execution_payload_header: From::from(&execution_payload),
                },
                bls_to_execution_changes,
                blob_kzg_commitments,
            },
            Some(execution_payload),
        )
    }
}

impl<E: EthSpec> From<BeaconBlockBodyElectra<E, FullPayload<E>>>
    for (
        BeaconBlockBodyElectra<E, BlindedPayload<E>>,
        Option<ExecutionPayloadElectra<E>>,
    )
{
    fn from(body: BeaconBlockBodyElectra<E, FullPayload<E>>) -> Self {
        let BeaconBlockBodyElectra {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            execution_payload: FullPayloadElectra { execution_payload },
            bls_to_execution_changes,
            blob_kzg_commitments,
            execution_requests,
        } = body;

        (
            BeaconBlockBodyElectra {
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                execution_payload: BlindedPayloadElectra {
                    execution_payload_header: From::from(&execution_payload),
                },
                bls_to_execution_changes,
                blob_kzg_commitments: blob_kzg_commitments.clone(),
                execution_requests,
            },
            Some(execution_payload),
        )
    }
}

impl<E: EthSpec> From<BeaconBlockBodyFulu<E, FullPayload<E>>>
    for (
        BeaconBlockBodyFulu<E, BlindedPayload<E>>,
        Option<ExecutionPayloadFulu<E>>,
    )
{
    fn from(body: BeaconBlockBodyFulu<E, FullPayload<E>>) -> Self {
        let BeaconBlockBodyFulu {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            execution_payload: FullPayloadFulu { execution_payload },
            bls_to_execution_changes,
            blob_kzg_commitments,
            execution_requests,
        } = body;

        (
            BeaconBlockBodyFulu {
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                execution_payload: BlindedPayloadFulu {
                    execution_payload_header: From::from(&execution_payload),
                },
                bls_to_execution_changes,
                blob_kzg_commitments: blob_kzg_commitments.clone(),
                execution_requests,
            },
            Some(execution_payload),
        )
    }
}

impl<E: EthSpec> From<BeaconBlockBodyGloas<E, FullPayload<E>>>
    for (
        BeaconBlockBodyGloas<E, BlindedPayload<E>>,
        Option<ExecutionPayloadGloas<E>>,
    )
{
    fn from(body: BeaconBlockBodyGloas<E, FullPayload<E>>) -> Self {
        let BeaconBlockBodyGloas {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            bls_to_execution_changes,
            parent_execution_requests,
            signed_execution_payload_bid,
            payload_attestations,
            _phantom,
        } = body;

        (
            BeaconBlockBodyGloas {
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                bls_to_execution_changes,
                parent_execution_requests,
                signed_execution_payload_bid,
                payload_attestations,
                _phantom: PhantomData,
            },
            None,
        )
    }
}

impl<E: EthSpec> From<BeaconBlockBodyHeze<E, FullPayload<E>>>
    for (
        BeaconBlockBodyHeze<E, BlindedPayload<E>>,
        Option<ExecutionPayloadGloas<E>>,
    )
{
    fn from(body: BeaconBlockBodyHeze<E, FullPayload<E>>) -> Self {
        let BeaconBlockBodyHeze {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            bls_to_execution_changes,
            parent_execution_requests,
            signed_execution_payload_bid,
            payload_attestations,
            _phantom,
        } = body;

        (
            BeaconBlockBodyHeze {
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                bls_to_execution_changes,
                parent_execution_requests,
                signed_execution_payload_bid,
                payload_attestations,
                _phantom: PhantomData,
            },
            None,
        )
    }
}

impl<E: EthSpec> From<BeaconBlockBodyIzar<E, FullPayload<E>>>
    for (
        BeaconBlockBodyIzar<E, BlindedPayload<E>>,
        Option<ExecutionPayloadGloas<E>>,
    )
{
    fn from(body: BeaconBlockBodyIzar<E, FullPayload<E>>) -> Self {
        let BeaconBlockBodyIzar {
            randao_reveal,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            signed_execution_payload_bid,
            parent_execution_requests,
            _phantom,
        } = body;

        (
            BeaconBlockBodyIzar {
                randao_reveal,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                signed_execution_payload_bid,
                parent_execution_requests,
                _phantom: PhantomData,
            },
            None,
        )
    }
}

// We can clone a full block into a blinded block, without cloning the payload.
impl<E: EthSpec> BeaconBlockBodyBase<E, FullPayload<E>> {
    pub fn clone_as_blinded(&self) -> BeaconBlockBodyBase<E, BlindedPayload<E>> {
        let (block_body, _payload) = self.clone().into();
        block_body
    }
}

impl<E: EthSpec> BeaconBlockBodyAltair<E, FullPayload<E>> {
    pub fn clone_as_blinded(&self) -> BeaconBlockBodyAltair<E, BlindedPayload<E>> {
        let (block_body, _payload) = self.clone().into();
        block_body
    }
}

impl<E: EthSpec> BeaconBlockBodyBellatrix<E, FullPayload<E>> {
    pub fn clone_as_blinded(&self) -> BeaconBlockBodyBellatrix<E, BlindedPayload<E>> {
        let BeaconBlockBodyBellatrix {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            execution_payload: FullPayloadBellatrix { execution_payload },
        } = self;

        BeaconBlockBodyBellatrix {
            randao_reveal: randao_reveal.clone(),
            eth1_data: eth1_data.clone(),
            graffiti: *graffiti,
            proposer_slashings: proposer_slashings.clone(),
            attester_slashings: attester_slashings.clone(),
            attestations: attestations.clone(),
            deposits: deposits.clone(),
            voluntary_exits: voluntary_exits.clone(),
            sync_aggregate: sync_aggregate.clone(),
            execution_payload: BlindedPayloadBellatrix {
                execution_payload_header: execution_payload.into(),
            },
        }
    }
}

impl<E: EthSpec> BeaconBlockBodyCapella<E, FullPayload<E>> {
    pub fn clone_as_blinded(&self) -> BeaconBlockBodyCapella<E, BlindedPayload<E>> {
        let BeaconBlockBodyCapella {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            execution_payload: FullPayloadCapella { execution_payload },
            bls_to_execution_changes,
        } = self;

        BeaconBlockBodyCapella {
            randao_reveal: randao_reveal.clone(),
            eth1_data: eth1_data.clone(),
            graffiti: *graffiti,
            proposer_slashings: proposer_slashings.clone(),
            attester_slashings: attester_slashings.clone(),
            attestations: attestations.clone(),
            deposits: deposits.clone(),
            voluntary_exits: voluntary_exits.clone(),
            sync_aggregate: sync_aggregate.clone(),
            execution_payload: BlindedPayloadCapella {
                execution_payload_header: execution_payload.into(),
            },
            bls_to_execution_changes: bls_to_execution_changes.clone(),
        }
    }
}

impl<E: EthSpec> BeaconBlockBodyDeneb<E, FullPayload<E>> {
    pub fn clone_as_blinded(&self) -> BeaconBlockBodyDeneb<E, BlindedPayload<E>> {
        let BeaconBlockBodyDeneb {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            execution_payload: FullPayloadDeneb { execution_payload },
            bls_to_execution_changes,
            blob_kzg_commitments,
        } = self;

        BeaconBlockBodyDeneb {
            randao_reveal: randao_reveal.clone(),
            eth1_data: eth1_data.clone(),
            graffiti: *graffiti,
            proposer_slashings: proposer_slashings.clone(),
            attester_slashings: attester_slashings.clone(),
            attestations: attestations.clone(),
            deposits: deposits.clone(),
            voluntary_exits: voluntary_exits.clone(),
            sync_aggregate: sync_aggregate.clone(),
            execution_payload: BlindedPayloadDeneb {
                execution_payload_header: execution_payload.into(),
            },
            bls_to_execution_changes: bls_to_execution_changes.clone(),
            blob_kzg_commitments: blob_kzg_commitments.clone(),
        }
    }
}

impl<E: EthSpec> BeaconBlockBodyElectra<E, FullPayload<E>> {
    pub fn clone_as_blinded(&self) -> BeaconBlockBodyElectra<E, BlindedPayload<E>> {
        let BeaconBlockBodyElectra {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            execution_payload: FullPayloadElectra { execution_payload },
            bls_to_execution_changes,
            blob_kzg_commitments,
            execution_requests,
        } = self;

        BeaconBlockBodyElectra {
            randao_reveal: randao_reveal.clone(),
            eth1_data: eth1_data.clone(),
            graffiti: *graffiti,
            proposer_slashings: proposer_slashings.clone(),
            attester_slashings: attester_slashings.clone(),
            attestations: attestations.clone(),
            deposits: deposits.clone(),
            voluntary_exits: voluntary_exits.clone(),
            sync_aggregate: sync_aggregate.clone(),
            execution_payload: BlindedPayloadElectra {
                execution_payload_header: execution_payload.into(),
            },
            bls_to_execution_changes: bls_to_execution_changes.clone(),
            blob_kzg_commitments: blob_kzg_commitments.clone(),
            execution_requests: execution_requests.clone(),
        }
    }
}

impl<E: EthSpec> BeaconBlockBodyFulu<E, FullPayload<E>> {
    pub fn clone_as_blinded(&self) -> BeaconBlockBodyFulu<E, BlindedPayload<E>> {
        let BeaconBlockBodyFulu {
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            execution_payload: FullPayloadFulu { execution_payload },
            bls_to_execution_changes,
            blob_kzg_commitments,
            execution_requests,
        } = self;

        BeaconBlockBodyFulu {
            randao_reveal: randao_reveal.clone(),
            eth1_data: eth1_data.clone(),
            graffiti: *graffiti,
            proposer_slashings: proposer_slashings.clone(),
            attester_slashings: attester_slashings.clone(),
            attestations: attestations.clone(),
            deposits: deposits.clone(),
            voluntary_exits: voluntary_exits.clone(),
            sync_aggregate: sync_aggregate.clone(),
            execution_payload: BlindedPayloadFulu {
                execution_payload_header: execution_payload.into(),
            },
            bls_to_execution_changes: bls_to_execution_changes.clone(),
            blob_kzg_commitments: blob_kzg_commitments.clone(),
            execution_requests: execution_requests.clone(),
        }
    }
}

impl<E: EthSpec> BeaconBlockBodyGloas<E, FullPayload<E>> {
    pub fn clone_as_blinded(&self) -> BeaconBlockBodyGloas<E, BlindedPayload<E>> {
        let (block_body, _payload) = self.clone().into();
        block_body
    }
}

impl<E: EthSpec> BeaconBlockBodyHeze<E, FullPayload<E>> {
    pub fn clone_as_blinded(&self) -> BeaconBlockBodyHeze<E, BlindedPayload<E>> {
        let (block_body, _payload) = self.clone().into();
        block_body
    }
}

impl<E: EthSpec> BeaconBlockBodyIzar<E, FullPayload<E>> {
    pub fn clone_as_blinded(&self) -> BeaconBlockBodyIzar<E, BlindedPayload<E>> {
        let (block_body, _payload) = self.clone().into();
        block_body
    }
}

impl<E: EthSpec> From<BeaconBlockBody<E, FullPayload<E>>>
    for (
        BeaconBlockBody<E, BlindedPayload<E>>,
        Option<ExecutionPayload<E>>,
    )
{
    #[allow(clippy::useless_conversion)] // Not a useless conversion
    fn from(body: BeaconBlockBody<E, FullPayload<E>>) -> Self {
        map_beacon_block_body!(body, |inner, cons| {
            let (block, payload) = inner.into();
            (cons(block), payload.map(Into::into))
        })
    }
}

impl<'de, E: EthSpec, Payload: AbstractExecPayload<E>> ContextDeserialize<'de, ForkName>
    for BeaconBlockBody<E, Payload>
{
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(map_fork_name!(
            context,
            Self,
            serde::Deserialize::deserialize(deserializer)?
        ))
    }
}

#[cfg(test)]
mod tests {
    mod base {
        use super::super::*;
        use crate::core::Spec;
        ssz_and_tree_hash_tests!(BeaconBlockBodyBase<Spec>);
    }
    mod altair {
        use super::super::*;
        use crate::core::Spec;
        ssz_and_tree_hash_tests!(BeaconBlockBodyAltair<Spec>);
    }
    mod gloas {
        use super::super::*;
        use crate::block::BeaconBlock;
        use crate::core::{ChainSpec, Spec};

        /// Check the derived Gloas body root against a manual computation from its 13 field
        /// roots, so an incorrect `active_fields` list would change the result (EIP-7688).
        #[test]
        fn gloas_body_progressive_container_root() {
            type E = Spec;
            let spec: ChainSpec = ForkName::Gloas.make_genesis_spec(E::default_spec());
            let block: BeaconBlock<E> = BeaconBlock::empty(&spec);
            let BeaconBlock::Gloas(block) = block else {
                panic!("expected a Gloas block");
            };
            let body = &block.body;

            // All 13 spec fields, in container order.
            let field_roots = [
                body.randao_reveal.tree_hash_root(),
                body.eth1_data.tree_hash_root(),
                body.graffiti.tree_hash_root(),
                body.proposer_slashings.tree_hash_root(),
                body.attester_slashings.tree_hash_root(),
                body.attestations.tree_hash_root(),
                body.deposits.tree_hash_root(),
                body.voluntary_exits.tree_hash_root(),
                body.sync_aggregate.tree_hash_root(),
                body.bls_to_execution_changes.tree_hash_root(),
                body.signed_execution_payload_bid.tree_hash_root(),
                body.payload_attestations.tree_hash_root(),
                body.parent_execution_requests.tree_hash_root(),
            ];

            let mut hasher = tree_hash::ProgressiveMerkleHasher::new();
            for root in &field_roots {
                hasher.write(root.as_slice()).unwrap();
            }
            let container_root = hasher.finish().unwrap();

            // `active_fields = [1] * 13`.
            let mut active_fields = [0u8; 32];
            active_fields[0] = 0xff;
            active_fields[1] = 0x1f;
            let expected = tree_hash::mix_in_active_fields(&container_root, active_fields);

            assert_eq!(body.tree_hash_root(), expected);

            assert_eq!(field_roots.len(), BEACON_BLOCK_BODY_ACTIVE_FIELDS.len());
            assert_eq!(
                merkle_proof::pack_active_fields(&BEACON_BLOCK_BODY_ACTIVE_FIELDS).unwrap(),
                Hash256::from(active_fields)
            );
        }
    }
    mod izar {
        use super::super::*;
        use crate::block::BeaconBlock;
        use crate::core::{ChainSpec, Spec};
        use crate::light_client::consts::EXECUTION_BLOCK_HASH_PROOF_LEN_GLOAS;
        use crate::test_utils::test_arbitrary_instance;

        ssz_and_tree_hash_tests!(BeaconBlockBodyIzar<Spec>);

        /// The roots of the fields of `body`, in container order.
        fn field_roots(body: &BeaconBlockBodyIzar<Spec>) -> [Hash256; 7] {
            [
                body.randao_reveal.tree_hash_root(),
                body.graffiti.tree_hash_root(),
                body.proposer_slashings.tree_hash_root(),
                body.attester_slashings.tree_hash_root(),
                body.attestations.tree_hash_root(),
                body.signed_execution_payload_bid.tree_hash_root(),
                body.parent_execution_requests.tree_hash_root(),
            ]
        }

        /// The proof `active_fields` must match the `tree_hash` attribute on the Izar variant.
        #[test]
        fn active_fields_match_the_attribute() {
            let gaps: Vec<usize> = BEACON_BLOCK_BODY_ACTIVE_FIELDS_IZAR
                .iter()
                .enumerate()
                .filter(|(_, active)| !**active)
                .map(|(index, _)| index)
                .collect();
            assert_eq!(gaps, [1, 6, 7, 8, 9, 11]);

            // The derived root is that of the progressive container with these active fields, so
            // an attribute with other gaps would give another root.
            let body: BeaconBlockBodyIzar<Spec> = test_arbitrary_instance();
            let field_roots = field_roots(&body);
            assert_eq!(
                field_roots.len(),
                BEACON_BLOCK_BODY_ACTIVE_FIELDS_IZAR
                    .iter()
                    .filter(|active| **active)
                    .count()
            );
            assert_eq!(
                body.tree_hash_root(),
                merkle_proof::progressive_container_root(
                    &field_roots,
                    &BEACON_BLOCK_BODY_ACTIVE_FIELDS_IZAR
                )
                .unwrap()
            );
            assert_eq!(
                BeaconBlockBodyRef::Izar(&body).body_merkle_leaves(),
                field_roots
            );
        }

        /// Check the derived Izar body root against a manual computation that leaves a zero chunk
        /// at each of the fields that Izar removed.
        #[test]
        fn izar_body_progressive_container_root() {
            let body: BeaconBlockBodyIzar<Spec> = test_arbitrary_instance();
            let [
                randao_reveal,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                signed_execution_payload_bid,
                parent_execution_requests,
            ] = field_roots(&body);
            let removed = Hash256::ZERO;

            // All 13 positions of the container: `eth1_data` (1), `deposits` (6),
            // `voluntary_exits` (7), `sync_aggregate` (8), `bls_to_execution_changes` (9) and
            // `payload_attestations` (11) are removed.
            let chunks = [
                randao_reveal,
                removed,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                removed,
                removed,
                removed,
                removed,
                signed_execution_payload_bid,
                removed,
                parent_execution_requests,
            ];

            let mut hasher = tree_hash::ProgressiveMerkleHasher::new();
            for chunk in &chunks {
                hasher.write(chunk.as_slice()).unwrap();
            }
            let container_root = hasher.finish().unwrap();

            // Bits 0, 2, 3, 4, 5, 10 and 12.
            let mut active_fields = [0u8; 32];
            active_fields[0] = 0b0011_1101;
            active_fields[1] = 0b0001_0100;
            let expected = tree_hash::mix_in_active_fields(&container_root, active_fields);

            assert_eq!(body.tree_hash_root(), expected);
            assert_eq!(
                merkle_proof::pack_active_fields(&BEACON_BLOCK_BODY_ACTIVE_FIELDS_IZAR).unwrap(),
                Hash256::from(active_fields)
            );
        }

        /// The proof of the bid's `parent_block_hash` verifies against the root of an Izar body, at
        /// the generalized index it has in a Gloas body: the bid keeps its field index.
        #[test]
        fn execution_block_hash_proof() {
            let body: BeaconBlockBodyIzar<Spec> = test_arbitrary_instance();
            let proof = BeaconBlockBodyRef::Izar(&body)
                .block_body_merkle_proof(EXECUTION_BLOCK_HASH_INDEX_GLOAS)
                .unwrap();

            assert!(merkle_proof::verify_merkle_proof(
                body.signed_execution_payload_bid
                    .message
                    .parent_block_hash
                    .tree_hash_root(),
                &proof,
                EXECUTION_BLOCK_HASH_PROOF_LEN_GLOAS,
                EXECUTION_BLOCK_HASH_INDEX_GLOAS,
                body.tree_hash_root(),
            ));
        }

        /// The empty Izar block has an Izar body, and the fields that Izar removed read as absent.
        #[test]
        fn accessors_of_removed_fields() {
            type E = Spec;
            let spec: ChainSpec = ForkName::Izar.make_genesis_spec(E::default_spec());
            let block: BeaconBlock<E> = BeaconBlock::empty(&spec);
            let body = block.body();
            assert_eq!(body.fork_name(), ForkName::Izar);

            assert!(body.randao_reveal().is_err());
            assert!(body.randao_reveal_izar().is_ok());
            assert!(body.eth1_data().is_err());
            assert!(body.deposits().is_empty());
            assert!(body.voluntary_exits().is_err());
            assert!(body.sync_aggregate().is_err());
            assert!(body.bls_to_execution_changes().is_err());
            assert!(body.payload_attestations().is_err());

            // The lists that Izar keeps hold Izar types.
            assert!(body.proposer_slashings().is_err());
            assert!(body.proposer_slashings_izar().is_ok());
            assert_eq!(body.proposer_slashings_len(), 0);
            assert_eq!(body.attestations().count(), 0);
            assert_eq!(body.attester_slashings().count(), 0);
            assert!(body.signed_execution_payload_bid().is_err());
            assert!(body.signed_execution_payload_bid_izar().is_ok());
            assert!(body.execution_payload_bid().is_ok());
            assert!(body.parent_execution_requests().is_err());
            assert!(body.parent_execution_requests_izar().is_ok());
        }

        /// The unified accessors give the Izar variants of the attestations and slashings.
        #[test]
        fn unified_accessors_give_izar_variants() {
            let mut body: BeaconBlockBodyIzar<Spec> = test_arbitrary_instance();
            body.attestations =
                ProgressiveVariableList::new(vec![test_arbitrary_instance()]).unwrap();
            body.attester_slashings =
                ProgressiveVariableList::new(vec![test_arbitrary_instance()]).unwrap();
            body.proposer_slashings =
                ProgressiveVariableList::new(vec![test_arbitrary_instance(); 2]).unwrap();
            let body_ref = BeaconBlockBodyRef::Izar(&body);

            assert_eq!(body_ref.attestations_len(), 1);
            assert!(
                body_ref
                    .attestations()
                    .all(|attestation| matches!(attestation, AttestationRef::Izar(_)))
            );
            assert_eq!(body_ref.attester_slashings_len(), 1);
            assert!(
                body_ref
                    .attester_slashings()
                    .all(|slashing| matches!(slashing, AttesterSlashingRef::Izar(_)))
            );
            assert_eq!(body_ref.proposer_slashings_len(), 2);
        }
    }
}
