use std::fmt;

use bls::{PublicKey, Signature};
use context_deserialize::ContextDeserialize;
use educe::Educe;
use merkle_proof::MerkleTree;
use serde::{Deserialize, Deserializer, Serialize};
use ssz::Decode;
use ssz_derive::{Decode, Encode};
use ssz_types::FixedVector;
use superstruct::superstruct;
use tracing::instrument;
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;

use crate::{
    ExecutionBlockHash,
    block::{
        BLOB_KZG_COMMITMENTS_INDEX, BeaconBlock, BeaconBlockAltair, BeaconBlockBase,
        BeaconBlockBellatrix, BeaconBlockBodyBellatrix, BeaconBlockBodyCapella,
        BeaconBlockBodyDeneb, BeaconBlockBodyElectra, BeaconBlockBodyFulu, BeaconBlockCapella,
        BeaconBlockDeneb, BeaconBlockElectra, BeaconBlockFulu, BeaconBlockGloas, BeaconBlockHeader,
        BeaconBlockHeze, BeaconBlockIzar, BeaconBlockRef, BeaconBlockRefMut,
        SignedBeaconBlockHeader, SignedBeaconBlockHeaderIzar,
    },
    core::{ChainSpec, Domain, Epoch, EthSpec, Hash256, SignedRoot, SigningData, Slot},
    execution::{
        AbstractExecPayload, BlindedPayload, BlindedPayloadBellatrix, BlindedPayloadCapella,
        BlindedPayloadDeneb, BlindedPayloadElectra, BlindedPayloadFulu, ExecutionPayload,
        ExecutionPayloadBellatrix, ExecutionPayloadCapella, ExecutionPayloadDeneb,
        ExecutionPayloadElectra, ExecutionPayloadFulu, FullPayload, FullPayloadBellatrix,
        FullPayloadCapella, FullPayloadDeneb, FullPayloadElectra, FullPayloadFulu,
    },
    fork::{Fork, ForkName, ForkVersionDecode, InconsistentFork, map_fork_name},
    kzg_ext::format_kzg_commitments,
    pq::{XmssPublicKey, XmssSignature, xmss_verify},
    state::BeaconStateError,
};

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(PartialEq, Eq, Hash, Clone, Copy)]
pub struct SignedBeaconBlockHash(Hash256);

impl fmt::Debug for SignedBeaconBlockHash {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "SignedBeaconBlockHash({:?})", self.0)
    }
}

impl fmt::Display for SignedBeaconBlockHash {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<Hash256> for SignedBeaconBlockHash {
    fn from(hash: Hash256) -> SignedBeaconBlockHash {
        SignedBeaconBlockHash(hash)
    }
}

impl From<SignedBeaconBlockHash> for Hash256 {
    fn from(signed_beacon_block_hash: SignedBeaconBlockHash) -> Hash256 {
        signed_beacon_block_hash.0
    }
}

/// A `BeaconBlock` and a signature from its proposer.
///
/// The signature is a BLS signature up to Heze, and an XMSS signature from Izar on.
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
        educe(PartialEq, Hash(bound(E: EthSpec))),
        serde(bound = "E: EthSpec, Payload: AbstractExecPayload<E>"),
        cfg_attr(
            feature = "arbitrary",
            derive(arbitrary::Arbitrary),
            arbitrary(bound = "E: EthSpec, Payload: AbstractExecPayload<E>"),
        ),
    ),
    map_into(BeaconBlock),
    map_ref_into(BeaconBlockRef, SignedBeaconBlock),
    map_ref_mut_into(BeaconBlockRefMut),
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
#[derive(Debug, Clone, Serialize, Deserialize, Encode, TreeHash, Educe)]
#[educe(PartialEq, Hash(bound(E: EthSpec)))]
#[serde(untagged)]
#[serde(bound = "E: EthSpec, Payload: AbstractExecPayload<E>")]
#[tree_hash(enum_behaviour = "transparent")]
#[ssz(enum_behaviour = "transparent")]
pub struct SignedBeaconBlock<E: EthSpec, Payload: AbstractExecPayload<E> = FullPayload<E>> {
    #[superstruct(only(Base), partial_getter(rename = "message_base"))]
    pub message: BeaconBlockBase<E, Payload>,
    #[superstruct(only(Altair), partial_getter(rename = "message_altair"))]
    pub message: BeaconBlockAltair<E, Payload>,
    #[superstruct(only(Bellatrix), partial_getter(rename = "message_bellatrix"))]
    pub message: BeaconBlockBellatrix<E, Payload>,
    #[superstruct(only(Capella), partial_getter(rename = "message_capella"))]
    pub message: BeaconBlockCapella<E, Payload>,
    #[superstruct(only(Deneb), partial_getter(rename = "message_deneb"))]
    pub message: BeaconBlockDeneb<E, Payload>,
    #[superstruct(only(Electra), partial_getter(rename = "message_electra"))]
    pub message: BeaconBlockElectra<E, Payload>,
    #[superstruct(only(Fulu), partial_getter(rename = "message_fulu"))]
    pub message: BeaconBlockFulu<E, Payload>,
    #[superstruct(only(Gloas), partial_getter(rename = "message_gloas"))]
    pub message: BeaconBlockGloas<E, Payload>,
    #[superstruct(only(Heze), partial_getter(rename = "message_heze"))]
    pub message: BeaconBlockHeze<E, Payload>,
    #[superstruct(only(Izar), partial_getter(rename = "message_izar"))]
    pub message: BeaconBlockIzar<E, Payload>,
    #[superstruct(only(Base, Altair, Bellatrix, Capella, Deneb, Electra, Fulu, Gloas, Heze))]
    pub signature: Signature,
    // [Modified in Izar]
    #[superstruct(only(Izar), partial_getter(rename = "signature_izar"))]
    pub signature: XmssSignature,
}

impl<E: EthSpec, Payload: AbstractExecPayload<E>> ForkVersionDecode
    for SignedBeaconBlock<E, Payload>
{
    /// SSZ decode with explicit fork variant.
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, ssz::DecodeError> {
        Self::from_ssz_bytes_with(bytes, |bytes| {
            BeaconBlock::from_ssz_bytes_for_fork(bytes, fork_name)
        })
    }
}

pub type SignedBlindedBeaconBlock<E> = SignedBeaconBlock<E, BlindedPayload<E>>;

impl<E: EthSpec, Payload: AbstractExecPayload<E>> SignedBeaconBlock<E, Payload> {
    /// Returns the name of the fork pertaining to `self`.
    ///
    /// Will return an `Err` if `self` has been instantiated to a variant conflicting with the fork
    /// dictated by `self.slot()`.
    pub fn fork_name(&self, spec: &ChainSpec) -> Result<ForkName, InconsistentFork> {
        self.message().fork_name(spec)
    }

    /// Returns the name of the fork pertaining to `self`
    /// Does not check that the fork is consistent with the slot.
    pub fn fork_name_unchecked(&self) -> ForkName {
        self.message().fork_name_unchecked()
    }

    /// SSZ decode with fork variant determined by slot.
    pub fn from_ssz_bytes(bytes: &[u8], spec: &ChainSpec) -> Result<Self, ssz::DecodeError> {
        Self::from_ssz_bytes_with(bytes, |bytes| BeaconBlock::from_ssz_bytes(bytes, spec))
    }

    /// SSZ decode which attempts to decode all variants (slow).
    pub fn any_from_ssz_bytes(bytes: &[u8]) -> Result<Self, ssz::DecodeError> {
        Self::from_ssz_bytes_with(bytes, BeaconBlock::any_from_ssz_bytes)
    }

    /// SSZ decode with custom decode function.
    pub fn from_ssz_bytes_with(
        bytes: &[u8],
        block_decoder: impl FnOnce(&[u8]) -> Result<BeaconBlock<E, Payload>, ssz::DecodeError>,
    ) -> Result<Self, ssz::DecodeError> {
        // We need the custom decoder for `BeaconBlock`, which doesn't compose with the other
        // SSZ utils, so we duplicate some parts of `ssz_derive` here.
        //
        // The message is the container's only variable-length field, so its offset is the
        // length of the fixed portion: the offset itself and the signature. The length of the
        // signature depends on the fork of the message, which is only known once the message is
        // decoded: a BLS signature up to Heze, an XMSS signature from Izar on.
        let message_offset = ssz::read_offset(bytes)?;
        let message_bytes = bytes
            .get(message_offset..)
            .ok_or(ssz::DecodeError::OffsetOutOfBounds(message_offset))?;
        let signature_bytes = bytes
            .get(ssz::BYTES_PER_LENGTH_OFFSET..message_offset)
            .ok_or(ssz::DecodeError::OffsetIntoFixedPortion(message_offset))?;

        // Decoding the signature checks that the fixed portion has the length that the fork of
        // the message requires.
        match block_decoder(message_bytes)? {
            BeaconBlock::Izar(message) => Ok(SignedBeaconBlock::Izar(SignedBeaconBlockIzar {
                message,
                signature: XmssSignature::from_ssz_bytes(signature_bytes)?,
            })),
            message => Self::from_block(message, Signature::from_ssz_bytes(signature_bytes)?)
                .map_err(|e| ssz::DecodeError::BytesInvalid(format!("{e:?}"))),
        }
    }

    /// Wrap a genesis block or a test anchor with the empty signature of its fork.
    pub fn with_empty_signature(block: BeaconBlock<E, Payload>) -> Result<Self, BeaconStateError> {
        match block {
            block @ BeaconBlock::Izar(_) => Self::from_block_izar(block, XmssSignature::empty()),
            block => Self::from_block(block, Signature::empty()),
        }
    }

    /// Create a new `SignedBeaconBlock` from a `BeaconBlock` and a BLS `Signature`.
    ///
    /// Returns an error for an Izar block, which carries an XMSS signature: see `from_block_izar`.
    pub fn from_block(
        block: BeaconBlock<E, Payload>,
        signature: Signature,
    ) -> Result<Self, BeaconStateError> {
        match block {
            BeaconBlock::Base(message) => Ok(SignedBeaconBlock::Base(SignedBeaconBlockBase {
                message,
                signature,
            })),
            BeaconBlock::Altair(message) => {
                Ok(SignedBeaconBlock::Altair(SignedBeaconBlockAltair {
                    message,
                    signature,
                }))
            }
            BeaconBlock::Bellatrix(message) => {
                Ok(SignedBeaconBlock::Bellatrix(SignedBeaconBlockBellatrix {
                    message,
                    signature,
                }))
            }
            BeaconBlock::Capella(message) => {
                Ok(SignedBeaconBlock::Capella(SignedBeaconBlockCapella {
                    message,
                    signature,
                }))
            }
            BeaconBlock::Deneb(message) => Ok(SignedBeaconBlock::Deneb(SignedBeaconBlockDeneb {
                message,
                signature,
            })),
            BeaconBlock::Electra(message) => {
                Ok(SignedBeaconBlock::Electra(SignedBeaconBlockElectra {
                    message,
                    signature,
                }))
            }
            BeaconBlock::Fulu(message) => Ok(SignedBeaconBlock::Fulu(SignedBeaconBlockFulu {
                message,
                signature,
            })),
            BeaconBlock::Gloas(message) => Ok(SignedBeaconBlock::Gloas(SignedBeaconBlockGloas {
                message,
                signature,
            })),
            BeaconBlock::Heze(message) => Ok(SignedBeaconBlock::Heze(SignedBeaconBlockHeze {
                message,
                signature,
            })),
            BeaconBlock::Izar(_) => Err(BeaconStateError::IncorrectStateVariant),
        }
    }

    /// Create a new `SignedBeaconBlock` from an Izar `BeaconBlock` and an `XmssSignature`.
    ///
    /// Returns an error for a block of an earlier fork, which carries a BLS signature: see
    /// `from_block`.
    pub fn from_block_izar(
        block: BeaconBlock<E, Payload>,
        signature: XmssSignature,
    ) -> Result<Self, BeaconStateError> {
        match block {
            BeaconBlock::Izar(message) => Ok(SignedBeaconBlock::Izar(SignedBeaconBlockIzar {
                message,
                signature,
            })),
            BeaconBlock::Base(_)
            | BeaconBlock::Altair(_)
            | BeaconBlock::Bellatrix(_)
            | BeaconBlock::Capella(_)
            | BeaconBlock::Deneb(_)
            | BeaconBlock::Electra(_)
            | BeaconBlock::Fulu(_)
            | BeaconBlock::Gloas(_)
            | BeaconBlock::Heze(_) => Err(BeaconStateError::IncorrectStateVariant),
        }
    }

    /// Deconstruct the `SignedBeaconBlock` into a `BeaconBlock` and its BLS `Signature`.
    ///
    /// This is necessary to get a `&BeaconBlock` from a `SignedBeaconBlock` because
    /// `SignedBeaconBlock` only contains a `BeaconBlock` _variant_.
    ///
    /// Returns an error for an Izar block, which carries an XMSS signature. Use `into_message` when
    /// the signature is not needed.
    pub fn deconstruct(self) -> Result<(BeaconBlock<E, Payload>, Signature), BeaconStateError> {
        match self {
            SignedBeaconBlock::Base(block) => {
                Ok((BeaconBlock::Base(block.message), block.signature))
            }
            SignedBeaconBlock::Altair(block) => {
                Ok((BeaconBlock::Altair(block.message), block.signature))
            }
            SignedBeaconBlock::Bellatrix(block) => {
                Ok((BeaconBlock::Bellatrix(block.message), block.signature))
            }
            SignedBeaconBlock::Capella(block) => {
                Ok((BeaconBlock::Capella(block.message), block.signature))
            }
            SignedBeaconBlock::Deneb(block) => {
                Ok((BeaconBlock::Deneb(block.message), block.signature))
            }
            SignedBeaconBlock::Electra(block) => {
                Ok((BeaconBlock::Electra(block.message), block.signature))
            }
            SignedBeaconBlock::Fulu(block) => {
                Ok((BeaconBlock::Fulu(block.message), block.signature))
            }
            SignedBeaconBlock::Gloas(block) => {
                Ok((BeaconBlock::Gloas(block.message), block.signature))
            }
            SignedBeaconBlock::Heze(block) => {
                Ok((BeaconBlock::Heze(block.message), block.signature))
            }
            SignedBeaconBlock::Izar(_) => Err(BeaconStateError::IncorrectStateVariant),
        }
    }

    /// Consumes `self`, returning its `message`.
    pub fn into_message(self) -> BeaconBlock<E, Payload> {
        map_signed_beacon_block_into_beacon_block!(self, |block, beacon_block_cons| {
            beacon_block_cons(block.message)
        })
    }

    /// Accessor for the block's `message` field as a ref.
    pub fn message<'a>(&'a self) -> BeaconBlockRef<'a, E, Payload> {
        map_signed_beacon_block_ref_into_beacon_block_ref!(
            &'a _,
            self.to_ref(),
            |inner, cons| cons(&inner.message)
        )
    }

    /// Accessor for the block's `message` as a mutable reference (for testing only).
    pub fn message_mut<'a>(&'a mut self) -> BeaconBlockRefMut<'a, E, Payload> {
        map_signed_beacon_block_ref_mut_into_beacon_block_ref_mut!(
            &'a _,
            self.to_mut(),
            |inner, cons| cons(&mut inner.message)
        )
    }

    /// Verify `self.signature` against a BLS public key.
    ///
    /// If the root of `block.message` is already known it can be passed in via `object_root_opt`.
    /// Otherwise, it will be computed locally.
    ///
    /// Returns `false` for an Izar block, whose XMSS signature no BLS public key verifies.
    pub fn verify_signature(
        &self,
        object_root_opt: Option<Hash256>,
        pubkey: &PublicKey,
        fork: &Fork,
        genesis_validators_root: Hash256,
        spec: &ChainSpec,
    ) -> bool {
        // Refuse to verify the signature of a block if its structure does not match the fork at
        // `self.slot()`.
        if self.fork_name(spec).is_err() {
            return false;
        }

        let Ok(signature) = self.signature() else {
            return false;
        };

        let domain = spec.get_domain(
            self.epoch(),
            Domain::BeaconProposer,
            fork,
            genesis_validators_root,
        );

        let message = if let Some(object_root) = object_root_opt {
            SigningData {
                object_root,
                domain,
            }
            .tree_hash_root()
        } else {
            self.message().signing_root(domain)
        };

        signature.verify(pubkey, message)
    }

    /// Verify the XMSS signature of an Izar block against the XMSS public key of its proposer.
    ///
    /// If the root of `block.message` is already known it can be passed in via `object_root_opt`.
    /// Otherwise, it will be computed locally.
    ///
    /// Returns `false` for a block from before Izar, which carries a BLS signature.
    pub fn verify_signature_izar(
        &self,
        object_root_opt: Option<Hash256>,
        pubkey: &XmssPublicKey,
        fork: &Fork,
        genesis_validators_root: Hash256,
        spec: &ChainSpec,
    ) -> bool {
        // Refuse to verify the signature of a block if its structure does not match the fork at
        // `self.slot()`.
        if self.fork_name(spec).is_err() {
            return false;
        }

        let Ok(signature) = self.signature_izar() else {
            return false;
        };

        let domain = spec.get_domain(
            self.epoch(),
            Domain::BeaconProposer,
            fork,
            genesis_validators_root,
        );

        let message = if let Some(object_root) = object_root_opt {
            SigningData {
                object_root,
                domain,
            }
            .tree_hash_root()
        } else {
            self.message().signing_root(domain)
        };

        xmss_verify(pubkey, message, signature)
    }

    /// Produce a BLS-signed beacon block header corresponding to this block.
    ///
    /// Returns an error for an Izar block, which carries an XMSS signature: see
    /// `signed_block_header_izar`.
    #[instrument(level = "debug", skip_all)]
    pub fn signed_block_header(&self) -> Result<SignedBeaconBlockHeader, BeaconStateError> {
        let signature = self.signature()?.clone();
        Ok(SignedBeaconBlockHeader {
            message: self.message().block_header(),
            signature,
        })
    }

    /// Produce an XMSS-signed beacon block header corresponding to this Izar block.
    ///
    /// Returns an error for a block of an earlier fork, which carries a BLS signature: see
    /// `signed_block_header`.
    #[instrument(level = "debug", skip_all)]
    pub fn signed_block_header_izar(
        &self,
    ) -> Result<SignedBeaconBlockHeaderIzar, BeaconStateError> {
        let signature = self.signature_izar()?.clone();
        Ok(SignedBeaconBlockHeaderIzar {
            message: self.message().block_header(),
            signature,
        })
    }

    /// Produce a signed beacon block header AND a merkle proof for the KZG commitments.
    ///
    /// This method is more efficient than generating each part separately as it reuses hashing.
    pub fn signed_block_header_and_kzg_commitments_proof(
        &self,
    ) -> Result<
        (
            SignedBeaconBlockHeader,
            FixedVector<Hash256, E::KzgCommitmentsInclusionProofDepth>,
        ),
        BeaconStateError,
    > {
        // [Modified in Gloas:EIP7688] the body is a progressive container, so the binary
        // merkleization below would produce an incorrect body root and proof. The body also no
        // longer contains `blob_kzg_commitments`, which moved to the execution payload bid
        // (EIP-7732).
        if self.message().body().fork_name().gloas_enabled() {
            return Err(BeaconStateError::ProgressiveMerkleProofNotSupported);
        }

        // Create the block body merkle tree
        let body_leaves = self.message().body().body_merkle_leaves();
        let beacon_block_body_depth = body_leaves.len().next_power_of_two().ilog2() as usize;
        let body_merkle_tree = MerkleTree::create(&body_leaves, beacon_block_body_depth);

        // Compute the KZG commitments inclusion proof
        let (_, proof) = body_merkle_tree
            .generate_proof(BLOB_KZG_COMMITMENTS_INDEX, beacon_block_body_depth)
            .map_err(BeaconStateError::MerkleTreeError)?;
        let kzg_commitments_inclusion_proof = FixedVector::new(proof)?;

        let block_header = BeaconBlockHeader {
            slot: self.slot(),
            proposer_index: self.message().proposer_index(),
            parent_root: self.parent_root(),
            state_root: self.state_root(),
            body_root: body_merkle_tree.hash(),
        };

        let signed_header = SignedBeaconBlockHeader {
            message: block_header,
            signature: self.signature()?.clone(),
        };

        Ok((signed_header, kzg_commitments_inclusion_proof))
    }

    /// Convenience accessor for the block's slot.
    pub fn slot(&self) -> Slot {
        self.message().slot()
    }

    /// Convenience accessor for the block's epoch.
    pub fn epoch(&self) -> Epoch {
        self.message().slot().epoch(E::slots_per_epoch())
    }

    /// Convenience accessor for the block's parent root.
    pub fn parent_root(&self) -> Hash256 {
        self.message().parent_root()
    }

    /// Convenience accessor for the block's state root.
    pub fn state_root(&self) -> Hash256 {
        self.message().state_root()
    }

    /// Returns the `tree_hash_root` of the block.
    pub fn canonical_root(&self) -> Hash256 {
        self.message().tree_hash_root()
    }

    pub fn num_expected_blobs(&self) -> usize {
        self.message()
            .body()
            .blob_kzg_commitments()
            .map(|c| c.len())
            .or_else(|_| {
                self.message()
                    .body()
                    .execution_payload_bid()
                    .map(|bid| bid.blob_kzg_commitments.len())
            })
            .unwrap_or(0)
    }

    /// Used for displaying commitments in logs.
    pub fn commitments_formatted(&self) -> String {
        let Ok(commitments) = self.message().body().blob_kzg_commitments() else {
            return "[]".to_string();
        };

        format_kzg_commitments(commitments.as_ref())
    }

    /// Convenience accessor for the block's bid's `block_hash`.
    ///
    /// This method returns an error prior to Gloas.
    pub fn payload_bid_block_hash(&self) -> Result<ExecutionBlockHash, BeaconStateError> {
        self.message()
            .body()
            .execution_payload_bid()
            .map(|bid| bid.block_hash)
    }

    /// Convenience accessor for the block's bid's `parent_block_hash`.
    ///
    /// This method returns an error prior to Gloas.
    pub fn payload_bid_parent_block_hash(&self) -> Result<ExecutionBlockHash, BeaconStateError> {
        self.message()
            .body()
            .execution_payload_bid()
            .map(|bid| bid.parent_block_hash)
    }

    /// Check if the `parent_hash` in this block's `signed_payload_bid` matches `parent_block_hash`.
    ///
    /// This function is useful post-Gloas for determining if the parent block is full, *without*
    /// necessarily needing access to a beacon state. The passed in `parent_block_hash` MUST be the
    /// `block_hash` from the parent beacon block's bid. If the parent beacon state is available
    /// this can alternatively be fetched from `state.latest_payload_bid`.
    ///
    /// This function returns `false` for all blocks prior to Gloas.
    pub fn is_parent_block_full(&self, parent_block_hash: ExecutionBlockHash) -> bool {
        let Ok(payload_bid) = self.message().body().execution_payload_bid() else {
            // Prior to Gloas.
            return false;
        };
        payload_bid.parent_block_hash == parent_block_hash
    }
}

// We can convert pre-Bellatrix blocks without payloads into blocks with payloads.
impl<E: EthSpec> From<SignedBeaconBlockBase<E, BlindedPayload<E>>>
    for SignedBeaconBlockBase<E, FullPayload<E>>
{
    fn from(signed_block: SignedBeaconBlockBase<E, BlindedPayload<E>>) -> Self {
        let SignedBeaconBlockBase { message, signature } = signed_block;
        SignedBeaconBlockBase {
            message: message.into(),
            signature,
        }
    }
}

impl<E: EthSpec> From<SignedBeaconBlockAltair<E, BlindedPayload<E>>>
    for SignedBeaconBlockAltair<E, FullPayload<E>>
{
    fn from(signed_block: SignedBeaconBlockAltair<E, BlindedPayload<E>>) -> Self {
        let SignedBeaconBlockAltair { message, signature } = signed_block;
        SignedBeaconBlockAltair {
            message: message.into(),
            signature,
        }
    }
}

// Post-Bellatrix blocks can be "unblinded" by adding the full payload.
macro_rules! impl_into_full_block {
    ($fork:ident, [ $($extra_field:ident),* $(,)? ]) => {
        paste::paste! {
            impl<E: EthSpec> [<SignedBeaconBlock $fork>]<E, BlindedPayload<E>> {
                pub fn into_full_block(
                    self,
                    execution_payload: [<ExecutionPayload $fork>]<E>,
                ) -> [<SignedBeaconBlock $fork>]<E, FullPayload<E>> {
                    let [<SignedBeaconBlock $fork>] {
                        message:
                            [<BeaconBlock $fork>] {
                                slot,
                                proposer_index,
                                parent_root,
                                state_root,
                                body:
                                    [<BeaconBlockBody $fork>] {
                                        randao_reveal,
                                        eth1_data,
                                        graffiti,
                                        proposer_slashings,
                                        attester_slashings,
                                        attestations,
                                        deposits,
                                        voluntary_exits,
                                        sync_aggregate,
                                        execution_payload: [<BlindedPayload $fork>] { .. },
                                        $($extra_field,)*
                                    },
                            },
                        signature,
                    } = self;
                    [<SignedBeaconBlock $fork>] {
                        message: [<BeaconBlock $fork>] {
                            slot,
                            proposer_index,
                            parent_root,
                            state_root,
                            body: [<BeaconBlockBody $fork>] {
                                randao_reveal,
                                eth1_data,
                                graffiti,
                                proposer_slashings,
                                attester_slashings,
                                attestations,
                                deposits,
                                voluntary_exits,
                                sync_aggregate,
                                execution_payload: [<FullPayload $fork>] { execution_payload },
                                $($extra_field,)*
                            },
                        },
                        signature,
                    }
                }
            }
        }
    };
}

impl_into_full_block!(Bellatrix, []);
impl_into_full_block!(Capella, [bls_to_execution_changes]);
impl_into_full_block!(Deneb, [bls_to_execution_changes, blob_kzg_commitments]);
impl_into_full_block!(
    Electra,
    [
        bls_to_execution_changes,
        blob_kzg_commitments,
        execution_requests
    ]
);
impl_into_full_block!(
    Fulu,
    [
        bls_to_execution_changes,
        blob_kzg_commitments,
        execution_requests
    ]
);

// We can convert gloas blocks without payloads into blocks "with" payloads.
// TODO(EIP-7732) Look into whether we can remove this in the future since no blinded blocks post-gloas
impl<E: EthSpec> From<SignedBeaconBlockGloas<E, BlindedPayload<E>>>
    for SignedBeaconBlockGloas<E, FullPayload<E>>
{
    fn from(signed_block: SignedBeaconBlockGloas<E, BlindedPayload<E>>) -> Self {
        let SignedBeaconBlockGloas { message, signature } = signed_block;
        SignedBeaconBlockGloas {
            message: message.into(),
            signature,
        }
    }
}

// TODO(heze) Look into whether we can remove this in the future since no blinded blocks post-gloas
impl<E: EthSpec> From<SignedBeaconBlockHeze<E, BlindedPayload<E>>>
    for SignedBeaconBlockHeze<E, FullPayload<E>>
{
    fn from(signed_block: SignedBeaconBlockHeze<E, BlindedPayload<E>>) -> Self {
        let SignedBeaconBlockHeze { message, signature } = signed_block;
        SignedBeaconBlockHeze {
            message: message.into(),
            signature,
        }
    }
}

impl<E: EthSpec> From<SignedBeaconBlockIzar<E, BlindedPayload<E>>>
    for SignedBeaconBlockIzar<E, FullPayload<E>>
{
    fn from(signed_block: SignedBeaconBlockIzar<E, BlindedPayload<E>>) -> Self {
        let SignedBeaconBlockIzar { message, signature } = signed_block;
        SignedBeaconBlockIzar {
            message: message.into(),
            signature,
        }
    }
}

impl<E: EthSpec> SignedBeaconBlock<E, BlindedPayload<E>> {
    pub fn try_into_full_block(
        self,
        execution_payload: Option<ExecutionPayload<E>>,
    ) -> Option<SignedBeaconBlock<E, FullPayload<E>>> {
        let full_block = match (self, execution_payload) {
            (SignedBeaconBlock::Base(block), _) => SignedBeaconBlock::Base(block.into()),
            (SignedBeaconBlock::Altair(block), _) => SignedBeaconBlock::Altair(block.into()),
            (SignedBeaconBlock::Bellatrix(block), Some(ExecutionPayload::Bellatrix(payload))) => {
                SignedBeaconBlock::Bellatrix(block.into_full_block(payload))
            }
            (SignedBeaconBlock::Capella(block), Some(ExecutionPayload::Capella(payload))) => {
                SignedBeaconBlock::Capella(block.into_full_block(payload))
            }
            (SignedBeaconBlock::Deneb(block), Some(ExecutionPayload::Deneb(payload))) => {
                SignedBeaconBlock::Deneb(block.into_full_block(payload))
            }
            (SignedBeaconBlock::Electra(block), Some(ExecutionPayload::Electra(payload))) => {
                SignedBeaconBlock::Electra(block.into_full_block(payload))
            }
            (SignedBeaconBlock::Fulu(block), Some(ExecutionPayload::Fulu(payload))) => {
                SignedBeaconBlock::Fulu(block.into_full_block(payload))
            }
            (SignedBeaconBlock::Gloas(block), _) => SignedBeaconBlock::Gloas(block.into()),
            (SignedBeaconBlock::Heze(block), _) => SignedBeaconBlock::Heze(block.into()),
            (SignedBeaconBlock::Izar(block), _) => SignedBeaconBlock::Izar(block.into()),
            // avoid wildcard matching forks so that compiler will
            // direct us here when a new fork has been added
            (SignedBeaconBlock::Bellatrix(_), _) => return None,
            (SignedBeaconBlock::Capella(_), _) => return None,
            (SignedBeaconBlock::Deneb(_), _) => return None,
            (SignedBeaconBlock::Electra(_), _) => return None,
            (SignedBeaconBlock::Fulu(_), _) => return None,
            // TODO(EIP-7732) Determine if need a match arm for gloas/heze here
        };
        Some(full_block)
    }
}

// We can blind the blocks of each fork with payloads by converting the payload into a header,
// whatever the signature scheme of the fork. A borrowed block can be blinded without cloning the
// payload contents.
macro_rules! impl_blinding {
    ($ty_name:ident) => {
        impl<E: EthSpec> From<$ty_name<E, FullPayload<E>>>
            for ($ty_name<E, BlindedPayload<E>>, Option<ExecutionPayload<E>>)
        {
            fn from(signed_block: $ty_name<E, FullPayload<E>>) -> Self {
                let $ty_name { message, signature } = signed_block;
                let (message, payload) = message.into();
                ($ty_name { message, signature }, payload)
            }
        }

        impl<E: EthSpec> $ty_name<E, FullPayload<E>> {
            pub fn clone_as_blinded(&self) -> $ty_name<E, BlindedPayload<E>> {
                let $ty_name { message, signature } = self;
                $ty_name {
                    message: message.clone_as_blinded(),
                    signature: signature.clone(),
                }
            }
        }
    };
}

impl_blinding!(SignedBeaconBlockBase);
impl_blinding!(SignedBeaconBlockAltair);
impl_blinding!(SignedBeaconBlockBellatrix);
impl_blinding!(SignedBeaconBlockCapella);
impl_blinding!(SignedBeaconBlockDeneb);
impl_blinding!(SignedBeaconBlockElectra);
impl_blinding!(SignedBeaconBlockFulu);
impl_blinding!(SignedBeaconBlockGloas);
impl_blinding!(SignedBeaconBlockHeze);
impl_blinding!(SignedBeaconBlockIzar);

// We can blind blocks with payloads by converting the payload into a header.
//
// We can optionally keep the header, or discard it.
impl<E: EthSpec> From<SignedBeaconBlock<E>>
    for (SignedBlindedBeaconBlock<E>, Option<ExecutionPayload<E>>)
{
    fn from(signed_block: SignedBeaconBlock<E>) -> Self {
        map_signed_beacon_block!(signed_block, |inner, cons| {
            let (blinded_block, payload) = inner.into();
            (cons(blinded_block), payload)
        })
    }
}

impl<E: EthSpec> From<SignedBeaconBlock<E>> for SignedBlindedBeaconBlock<E> {
    fn from(signed_block: SignedBeaconBlock<E>) -> Self {
        let (blinded_block, _) = signed_block.into();
        blinded_block
    }
}

// We can blind borrowed blocks with payloads by converting the payload into a header (without
// cloning the payload contents).
impl<E: EthSpec> SignedBeaconBlock<E> {
    pub fn clone_as_blinded<'a>(&'a self) -> SignedBlindedBeaconBlock<E> {
        map_signed_beacon_block_ref_into_signed_beacon_block!(
            &'a _,
            self.to_ref(),
            |inner, cons| cons(inner.clone_as_blinded())
        )
    }
}

impl<'de, E: EthSpec, Payload: AbstractExecPayload<E>> ContextDeserialize<'de, ForkName>
    for SignedBeaconBlock<E, Payload>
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

/// This module can be used to encode and decode a `SignedBeaconBlock` the same way it
/// would be done if we had tagged the superstruct enum with
/// `#[ssz(enum_behaviour = "union")]`
/// This should _only_ be used *some* cases when storing these objects in the database
/// and _NEVER_ for encoding / decoding blocks sent over the network!
pub mod ssz_tagged_signed_beacon_block {
    use super::*;
    pub mod encode {
        use super::*;
        #[allow(unused_imports)]
        use ssz::*;

        pub fn is_ssz_fixed_len() -> bool {
            false
        }

        pub fn ssz_fixed_len() -> usize {
            BYTES_PER_LENGTH_OFFSET
        }

        pub fn ssz_bytes_len<E: EthSpec, Payload: AbstractExecPayload<E>>(
            block: &SignedBeaconBlock<E, Payload>,
        ) -> usize {
            block
                .ssz_bytes_len()
                .checked_add(1)
                .expect("encoded length must be less than usize::max")
        }

        pub fn ssz_append<E: EthSpec, Payload: AbstractExecPayload<E>>(
            block: &SignedBeaconBlock<E, Payload>,
            buf: &mut Vec<u8>,
        ) {
            let fork_name = block.fork_name_unchecked();
            fork_name.ssz_append(buf);
            block.ssz_append(buf);
        }

        pub fn as_ssz_bytes<E: EthSpec, Payload: AbstractExecPayload<E>>(
            block: &SignedBeaconBlock<E, Payload>,
        ) -> Vec<u8> {
            let mut buf = vec![];
            ssz_append(block, &mut buf);

            buf
        }
    }

    pub mod decode {
        use super::*;
        #[allow(unused_imports)]
        use ssz::*;

        pub fn is_ssz_fixed_len() -> bool {
            false
        }

        pub fn ssz_fixed_len() -> usize {
            BYTES_PER_LENGTH_OFFSET
        }

        pub fn from_ssz_bytes<E: EthSpec, Payload: AbstractExecPayload<E>>(
            bytes: &[u8],
        ) -> Result<SignedBeaconBlock<E, Payload>, DecodeError> {
            let fork_byte = bytes
                .first()
                .copied()
                .ok_or(DecodeError::OutOfBoundsByte { i: 0 })?;
            let body = bytes
                .get(1..)
                .ok_or(DecodeError::OutOfBoundsByte { i: 1 })?;

            SignedBeaconBlock::from_ssz_bytes_by_fork(body, ForkName::from_ssz_bytes(&[fork_byte])?)
        }
    }
}

pub mod ssz_tagged_signed_beacon_block_arc {
    use super::*;
    pub mod encode {
        pub use super::ssz_tagged_signed_beacon_block::encode::*;
    }

    pub mod decode {
        pub use super::ssz_tagged_signed_beacon_block::decode::{is_ssz_fixed_len, ssz_fixed_len};
        use super::*;
        #[allow(unused_imports)]
        use ssz::*;
        use std::sync::Arc;

        pub fn from_ssz_bytes<E: EthSpec, Payload: AbstractExecPayload<E>>(
            bytes: &[u8],
        ) -> Result<Arc<SignedBeaconBlock<E, Payload>>, DecodeError> {
            ssz_tagged_signed_beacon_block::decode::from_ssz_bytes(bytes).map(Arc::new)
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{block::EmptyBlock, core::Spec};

    #[test]
    fn add_remove_payload_roundtrip() {
        type E = Spec;

        let spec = &ForkName::Bellatrix.make_genesis_spec(E::default_spec());
        let sig = Signature::empty();
        let blocks = vec![
            SignedBeaconBlock::<E>::from_block(
                BeaconBlock::Base(BeaconBlockBase::empty(spec)),
                sig.clone(),
            )
            .unwrap(),
            SignedBeaconBlock::from_block(
                BeaconBlock::Altair(BeaconBlockAltair::empty(spec)),
                sig.clone(),
            )
            .unwrap(),
            SignedBeaconBlock::from_block(
                BeaconBlock::Bellatrix(BeaconBlockBellatrix::empty(spec)),
                sig,
            )
            .unwrap(),
        ];

        for block in blocks {
            let (blinded_block, payload): (SignedBlindedBeaconBlock<E>, _) = block.clone().into();
            assert_eq!(blinded_block.tree_hash_root(), block.tree_hash_root());

            if let Some(payload) = &payload {
                assert_eq!(
                    payload.tree_hash_root(),
                    block
                        .message()
                        .execution_payload()
                        .unwrap()
                        .tree_hash_root()
                );
            }

            let reconstructed = blinded_block.try_into_full_block(payload).unwrap();
            assert_eq!(reconstructed, block);
        }
    }

    fn spec_with_all_forks_enabled<E: EthSpec>() -> ChainSpec {
        let mut chain_spec = E::default_spec();
        chain_spec.altair_fork_epoch = Some(Epoch::new(1));
        chain_spec.bellatrix_fork_epoch = Some(Epoch::new(2));
        chain_spec.capella_fork_epoch = Some(Epoch::new(3));
        chain_spec.deneb_fork_epoch = Some(Epoch::new(4));
        chain_spec.electra_fork_epoch = Some(Epoch::new(5));
        chain_spec.fulu_fork_epoch = Some(Epoch::new(6));
        chain_spec.gloas_fork_epoch = Some(Epoch::new(7));
        chain_spec.heze_fork_epoch = Some(Epoch::new(8));
        chain_spec.izar_fork_epoch = Some(Epoch::new(9));

        // check that we have all forks covered
        assert!(chain_spec.fork_epoch(ForkName::latest()).is_some());
        chain_spec
    }

    #[test]
    fn test_ssz_tagged_signed_beacon_block() {
        type E = Spec;

        let spec = &spec_with_all_forks_enabled::<E>();
        let sig = Signature::empty();
        let blocks = vec![
            SignedBeaconBlock::<E>::from_block(
                BeaconBlock::Base(BeaconBlockBase::empty(spec)),
                sig.clone(),
            )
            .unwrap(),
            SignedBeaconBlock::from_block(
                BeaconBlock::Altair(BeaconBlockAltair::empty(spec)),
                sig.clone(),
            )
            .unwrap(),
            SignedBeaconBlock::from_block(
                BeaconBlock::Bellatrix(BeaconBlockBellatrix::empty(spec)),
                sig.clone(),
            )
            .unwrap(),
            SignedBeaconBlock::from_block(
                BeaconBlock::Capella(BeaconBlockCapella::empty(spec)),
                sig.clone(),
            )
            .unwrap(),
            SignedBeaconBlock::from_block(
                BeaconBlock::Deneb(BeaconBlockDeneb::empty(spec)),
                sig.clone(),
            )
            .unwrap(),
            SignedBeaconBlock::from_block(
                BeaconBlock::Electra(BeaconBlockElectra::empty(spec)),
                sig.clone(),
            )
            .unwrap(),
            SignedBeaconBlock::from_block(
                BeaconBlock::Fulu(BeaconBlockFulu::empty(spec)),
                sig.clone(),
            )
            .unwrap(),
            SignedBeaconBlock::from_block(
                BeaconBlock::Gloas(BeaconBlockGloas::empty(spec)),
                sig.clone(),
            )
            .unwrap(),
            SignedBeaconBlock::from_block(BeaconBlock::Heze(BeaconBlockHeze::empty(spec)), sig)
                .unwrap(),
            SignedBeaconBlock::from_block_izar(
                BeaconBlock::Izar(BeaconBlockIzar::empty(spec)),
                XmssSignature::from([7; xmss::XMSS_SIGNATURE_BYTES_LEN]),
            )
            .unwrap(),
        ];

        for block in blocks {
            let encoded = ssz_tagged_signed_beacon_block::encode::as_ssz_bytes(&block);
            let decoded = ssz_tagged_signed_beacon_block::decode::from_ssz_bytes::<E, _>(&encoded)
                .expect("should decode");
            assert_eq!(decoded, block);
        }
    }

    mod izar {
        use super::*;
        use crate::{block::SignedBlindedBeaconBlock, test_utils::test_arbitrary_instance};
        use ssz::Encode;

        ssz_and_tree_hash_tests!(SignedBeaconBlockIzar<Spec>);

        type E = Spec;

        /// An Izar block with arbitrary contents at the first slot of the Izar fork of `spec`.
        fn arbitrary_block(spec: &ChainSpec) -> SignedBeaconBlock<E> {
            let mut block: SignedBeaconBlockIzar<E> = test_arbitrary_instance();
            block.message.slot = spec
                .izar_fork_epoch
                .expect("Izar enabled")
                .start_slot(E::slots_per_epoch());
            SignedBeaconBlock::Izar(block)
        }

        #[test]
        fn decodes_as_the_izar_variant() {
            let spec = &spec_with_all_forks_enabled::<E>();
            let block = arbitrary_block(spec);
            let bytes = block.as_ssz_bytes();

            // The fixed portion is the offset of the message and the XMSS signature.
            assert_eq!(
                ssz::read_offset(&bytes).unwrap(),
                ssz::BYTES_PER_LENGTH_OFFSET + xmss::XMSS_SIGNATURE_BYTES_LEN
            );

            assert_eq!(
                SignedBeaconBlock::from_ssz_bytes(&bytes, spec).unwrap(),
                block
            );
            assert_eq!(
                SignedBeaconBlock::from_ssz_bytes_by_fork(&bytes, ForkName::Izar).unwrap(),
                block
            );
            assert_eq!(
                SignedBeaconBlock::any_from_ssz_bytes(&bytes).unwrap(),
                block
            );

            // The block is not one of an earlier fork.
            SignedBeaconBlock::<E>::from_ssz_bytes_by_fork(&bytes, ForkName::Heze)
                .expect_err("an Izar block is not a Heze block");
        }

        #[test]
        fn rejects_a_signature_of_the_wrong_scheme() {
            let spec = &spec_with_all_forks_enabled::<E>();

            // An Izar message after a BLS signature.
            let block = arbitrary_block(spec);
            let message_bytes = block.clone().into_message().as_ssz_bytes();
            let bls_signature = Signature::empty().as_ssz_bytes();
            let mut bytes =
                ssz::encode_length(ssz::BYTES_PER_LENGTH_OFFSET + bls_signature.len()).to_vec();
            bytes.extend_from_slice(&bls_signature);
            bytes.extend_from_slice(&message_bytes);
            SignedBeaconBlock::<E>::from_ssz_bytes(&bytes, spec)
                .expect_err("an Izar block has no BLS signature");
            SignedBeaconBlock::<E>::from_ssz_bytes_by_fork(&bytes, ForkName::Izar)
                .expect_err("an Izar block has no BLS signature");

            // A Heze message after an XMSS signature.
            let heze_block = BeaconBlock::<E>::Heze(BeaconBlockHeze::empty(spec));
            let mut bytes =
                ssz::encode_length(ssz::BYTES_PER_LENGTH_OFFSET + xmss::XMSS_SIGNATURE_BYTES_LEN)
                    .to_vec();
            bytes.extend_from_slice(XmssSignature::empty().as_bytes());
            bytes.extend_from_slice(&heze_block.as_ssz_bytes());
            SignedBeaconBlock::<E>::from_ssz_bytes_by_fork(&bytes, ForkName::Heze)
                .expect_err("a Heze block has no xmss signature");
        }

        #[test]
        fn json_by_fork() {
            let spec = &spec_with_all_forks_enabled::<E>();
            let block = arbitrary_block(spec);
            let json = serde_json::to_value(&block).unwrap();
            assert_eq!(
                json["signature"].as_str().map(str::len),
                Some(2 + 2 * xmss::XMSS_SIGNATURE_BYTES_LEN)
            );

            assert_eq!(
                SignedBeaconBlock::context_deserialize(&json, ForkName::Izar).unwrap(),
                block
            );
            // No earlier variant accepts the Izar body or the XMSS signature.
            assert_eq!(
                serde_json::from_value::<SignedBeaconBlock<E>>(json).unwrap(),
                block
            );
        }

        #[test]
        fn blinded_and_full_conversions() {
            let spec = &spec_with_all_forks_enabled::<E>();
            let block = arbitrary_block(spec);

            let (blinded_block, payload): (SignedBlindedBeaconBlock<E>, _) = block.clone().into();
            assert!(payload.is_none());
            assert!(matches!(blinded_block, SignedBeaconBlock::Izar(_)));
            assert_eq!(blinded_block.tree_hash_root(), block.tree_hash_root());
            assert_eq!(blinded_block.as_ssz_bytes(), block.as_ssz_bytes());
            assert_eq!(blinded_block, block.clone_as_blinded());

            let reconstructed = blinded_block.try_into_full_block(None).unwrap();
            assert_eq!(reconstructed, block);
        }

        #[test]
        fn signature_scheme_is_that_of_the_fork() {
            let spec = &spec_with_all_forks_enabled::<E>();
            let izar_block = arbitrary_block(spec);
            let heze_block = SignedBeaconBlock::<E>::from_block(
                BeaconBlock::Heze(BeaconBlockHeze::empty(spec)),
                Signature::empty(),
            )
            .unwrap();

            // The getters.
            assert!(izar_block.signature().is_err());
            assert!(izar_block.signature_izar().is_ok());
            assert!(heze_block.signature().is_ok());
            assert!(heze_block.signature_izar().is_err());

            // The headers.
            assert_eq!(
                izar_block.signed_block_header(),
                Err(BeaconStateError::IncorrectStateVariant)
            );
            let header = izar_block.signed_block_header_izar().unwrap();
            assert_eq!(&header.signature, izar_block.signature_izar().unwrap());
            assert_eq!(header.message.tree_hash_root(), izar_block.canonical_root());
            assert!(heze_block.signed_block_header().is_ok());
            assert_eq!(
                heze_block.signed_block_header_izar(),
                Err(BeaconStateError::IncorrectStateVariant)
            );

            // Construction and deconstruction.
            let izar_message = izar_block.clone().into_message();
            assert!(matches!(izar_message, BeaconBlock::Izar(_)));
            assert_eq!(izar_message.canonical_root(), izar_block.canonical_root());
            assert_eq!(
                SignedBeaconBlock::from_block(izar_message.clone(), Signature::empty()),
                Err(BeaconStateError::IncorrectStateVariant)
            );
            assert_eq!(
                SignedBeaconBlock::from_block_izar(
                    heze_block.clone().into_message(),
                    XmssSignature::empty()
                ),
                Err(BeaconStateError::IncorrectStateVariant)
            );
            assert_eq!(
                SignedBeaconBlock::from_block_izar(
                    izar_message,
                    izar_block.signature_izar().unwrap().clone()
                )
                .unwrap(),
                izar_block
            );
            assert_eq!(
                izar_block.clone().deconstruct(),
                Err(BeaconStateError::IncorrectStateVariant)
            );
            assert!(heze_block.clone().deconstruct().is_ok());

            // A BLS public key verifies no Izar block.
            let secret_key = bls::SecretKey::random();
            assert!(!izar_block.verify_signature(
                None,
                &secret_key.public_key(),
                &Fork::default(),
                Hash256::ZERO,
                spec,
            ));
        }
    }
}
