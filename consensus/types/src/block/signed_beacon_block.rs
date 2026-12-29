use std::{fmt, sync::Arc};

use bls::{PublicKey, SecretKey, Signature};
use context_deserialize::ContextDeserialize;
use educe::Educe;
use merkle_proof::MerkleTree;
use serde::{Deserialize, Deserializer, Serialize};
use ssz::{BYTES_PER_LENGTH_OFFSET, DecodeError};
use ssz_derive::{Decode, Encode};
use ssz_types::FixedVector;
use superstruct::superstruct;
use tracing::instrument;
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;
use xmss::{
    LeafIndex, XMSS_MESSAGE_BYTES_LEN, XMSS_SIGNATURE_BYTES_LEN, XmssPublicKey, XmssSecretKey,
    XmssSignature,
};

use crate::{
    ExecutionBlockHash,
    block::{
        BLOB_KZG_COMMITMENTS_INDEX, BeaconBlock, BeaconBlockAltair, BeaconBlockBase,
        BeaconBlockBellatrix, BeaconBlockBodyBellatrix, BeaconBlockBodyCapella,
        BeaconBlockBodyDeneb, BeaconBlockBodyElectra, BeaconBlockBodyFulu, BeaconBlockCapella,
        BeaconBlockDeneb, BeaconBlockElectra, BeaconBlockFulu, BeaconBlockGloas, BeaconBlockHeader,
        BeaconBlockHeze, BeaconBlockIzar, BeaconBlockRef, BeaconBlockRefMut,
        SignedBeaconBlockHeader, SignedBeaconBlockHeaderBase, SignedBeaconBlockHeaderIzar,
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

/// The signature of a block, which has another type from Izar on.
#[derive(Debug, Clone, PartialEq)]
pub enum BlockSignature {
    Bls(Signature),
    Xmss(Arc<XmssSignature>),
}

impl From<Signature> for BlockSignature {
    fn from(signature: Signature) -> Self {
        BlockSignature::Bls(signature)
    }
}

impl From<Arc<XmssSignature>> for BlockSignature {
    fn from(signature: Arc<XmssSignature>) -> Self {
        BlockSignature::Xmss(signature)
    }
}

/// A reference to the signature of a block or a bid of any fork.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BlockSignatureRef<'a> {
    Bls(&'a Signature),
    Xmss(&'a Arc<XmssSignature>),
}

impl<'a> From<&'a Signature> for BlockSignatureRef<'a> {
    fn from(signature: &'a Signature) -> Self {
        BlockSignatureRef::Bls(signature)
    }
}

impl<'a> From<&'a Arc<XmssSignature>> for BlockSignatureRef<'a> {
    fn from(signature: &'a Arc<XmssSignature>) -> Self {
        BlockSignatureRef::Xmss(signature)
    }
}

/// A key that verifies block signatures: a BLS key, or an XMSS key from Izar on.
#[derive(Debug, Clone, Copy)]
pub enum BlockPublicKey<'a> {
    Bls(&'a PublicKey),
    Xmss(&'a XmssPublicKey),
}

impl<'a> From<&'a PublicKey> for BlockPublicKey<'a> {
    fn from(public_key: &'a PublicKey) -> Self {
        BlockPublicKey::Bls(public_key)
    }
}

impl<'a> From<&'a XmssPublicKey> for BlockPublicKey<'a> {
    fn from(public_key: &'a XmssPublicKey) -> Self {
        BlockPublicKey::Xmss(public_key)
    }
}

/// The spec pads the signing root with zeros to the length of an XMSS message.
pub(super) fn xmss_message(signing_root: Hash256) -> [u8; XMSS_MESSAGE_BYTES_LEN] {
    let mut message = [0; XMSS_MESSAGE_BYTES_LEN];
    for (byte, root_byte) in message.iter_mut().zip(signing_root) {
        *byte = root_byte;
    }
    message
}

/// A key that signs blocks: a BLS key, or an XMSS key and the leaf to use from Izar on.
#[derive(Clone, Copy)]
pub enum BlockSecretKey<'a> {
    Bls(&'a SecretKey),
    Xmss(&'a XmssSecretKey, LeafIndex),
}

impl<'a> From<&'a SecretKey> for BlockSecretKey<'a> {
    fn from(secret_key: &'a SecretKey) -> Self {
        BlockSecretKey::Bls(secret_key)
    }
}

impl BlockSecretKey<'_> {
    /// Signs `message`.
    ///
    /// For testing only: panics if the XMSS key cannot sign with the leaf.
    pub fn sign(self, message: Hash256) -> BlockSignature {
        match self {
            BlockSecretKey::Bls(secret_key) => secret_key.sign(message).into(),
            BlockSecretKey::Xmss(secret_key, leaf_index) => {
                let signature = secret_key.sign(&xmss_message(message), leaf_index);
                Arc::new(signature.expect("the key has this leaf")).into()
            }
        }
    }
}

/// A `BeaconBlock` and a signature from its proposer.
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
    #[superstruct(
        only(Base, Altair, Bellatrix, Capella, Deneb, Electra, Fulu, Gloas, Heze),
        partial_getter(rename = "signature_bls")
    )]
    pub signature: Signature,
    /// [Modified in Izar:EIP8530]
    ///
    /// In an `Arc` because it would more than double the size of the enum for every fork.
    #[superstruct(only(Izar), partial_getter(rename = "signature_izar"))]
    pub signature: Arc<XmssSignature>,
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
        // We need the customer decoder for `BeaconBlock`, which doesn't compose with the other
        // SSZ utils, so we duplicate some parts of `ssz_derive` here.
        let mut builder = ssz::SszDecoderBuilder::new(bytes);

        // The first offset is the length of the fixed part, so it shows the type of the signature.
        let is_xmss = ssz::read_offset(bytes)?.checked_sub(BYTES_PER_LENGTH_OFFSET)
            == Some(XMSS_SIGNATURE_BYTES_LEN);

        builder.register_anonymous_variable_length_item()?;
        if is_xmss {
            builder.register_type::<XmssSignature>()?;
        } else {
            builder.register_type::<Signature>()?;
        }

        let mut decoder = builder.build()?;

        // Read the first item as a `BeaconBlock`.
        let message = decoder.decode_next_with(block_decoder)?;
        let signature = if is_xmss {
            BlockSignature::Xmss(decoder.decode_next()?)
        } else {
            BlockSignature::Bls(decoder.decode_next()?)
        };

        Self::from_block(message, signature).map_err(|_| {
            ssz::DecodeError::BytesInvalid(
                "the signature does not have the type of the fork".into(),
            )
        })
    }

    /// Create a new `SignedBeaconBlock` from a `BeaconBlock` and its signature.
    ///
    /// Returns an error if the signature does not have the type of the block's fork.
    pub fn from_block(
        block: BeaconBlock<E, Payload>,
        signature: impl Into<BlockSignature>,
    ) -> Result<Self, BeaconStateError> {
        let mut signed_block = Self::with_empty_signature(block);
        match signature.into() {
            BlockSignature::Bls(signature) => *signed_block.signature_bls_mut()? = signature,
            BlockSignature::Xmss(signature) => *signed_block.signature_izar_mut()? = signature,
        }
        Ok(signed_block)
    }

    /// Create a new `SignedBeaconBlock` with an empty signature, for a block that is not signed.
    pub fn with_empty_signature(block: BeaconBlock<E, Payload>) -> Self {
        let signature = Signature::empty();
        match block {
            BeaconBlock::Base(message) => {
                SignedBeaconBlock::Base(SignedBeaconBlockBase { message, signature })
            }
            BeaconBlock::Altair(message) => {
                SignedBeaconBlock::Altair(SignedBeaconBlockAltair { message, signature })
            }
            BeaconBlock::Bellatrix(message) => {
                SignedBeaconBlock::Bellatrix(SignedBeaconBlockBellatrix { message, signature })
            }
            BeaconBlock::Capella(message) => {
                SignedBeaconBlock::Capella(SignedBeaconBlockCapella { message, signature })
            }
            BeaconBlock::Deneb(message) => {
                SignedBeaconBlock::Deneb(SignedBeaconBlockDeneb { message, signature })
            }
            BeaconBlock::Electra(message) => {
                SignedBeaconBlock::Electra(SignedBeaconBlockElectra { message, signature })
            }
            BeaconBlock::Fulu(message) => {
                SignedBeaconBlock::Fulu(SignedBeaconBlockFulu { message, signature })
            }
            BeaconBlock::Gloas(message) => {
                SignedBeaconBlock::Gloas(SignedBeaconBlockGloas { message, signature })
            }
            BeaconBlock::Heze(message) => {
                SignedBeaconBlock::Heze(SignedBeaconBlockHeze { message, signature })
            }
            BeaconBlock::Izar(message) => SignedBeaconBlock::Izar(SignedBeaconBlockIzar {
                message,
                signature: Arc::new(XmssSignature::empty()),
            }),
        }
    }

    /// Deconstruct the `SignedBeaconBlock` into a `BeaconBlock` and its signature.
    ///
    /// This is necessary to get a `&BeaconBlock` from a `SignedBeaconBlock` because
    /// `SignedBeaconBlock` only contains a `BeaconBlock` _variant_.
    pub fn deconstruct(self) -> (BeaconBlock<E, Payload>, BlockSignature) {
        map_signed_beacon_block_into_beacon_block!(self, |block, beacon_block_cons| {
            (beacon_block_cons(block.message), block.signature.into())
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

    /// Accessor for the block's `signature` as a ref, for every fork.
    pub fn signature<'a>(&'a self) -> BlockSignatureRef<'a> {
        map_signed_beacon_block_ref!(&'a _, self.to_ref(), |block, cons| {
            cons(block);
            BlockSignatureRef::from(&block.signature)
        })
    }

    /// Verify `self.signature`.
    ///
    /// Returns an error if the key does not have the type of the signature.
    ///
    /// If the root of `block.message` is already known it can be passed in via `object_root_opt`.
    /// Otherwise, it will be computed locally.
    pub fn verify_signature<'k>(
        &self,
        object_root_opt: Option<Hash256>,
        pubkey: impl Into<BlockPublicKey<'k>>,
        fork: &Fork,
        genesis_validators_root: Hash256,
        spec: &ChainSpec,
    ) -> Result<bool, BeaconStateError> {
        // Refuse to verify the signature of a block if its structure does not match the fork at
        // `self.slot()`.
        if self.fork_name(spec).is_err() {
            return Ok(false);
        }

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

        match (self.signature(), pubkey.into()) {
            (BlockSignatureRef::Bls(signature), BlockPublicKey::Bls(pubkey)) => {
                Ok(signature.verify(pubkey, message))
            }
            (BlockSignatureRef::Xmss(signature), BlockPublicKey::Xmss(pubkey)) => {
                Ok(xmss::verify(pubkey, &xmss_message(message), signature))
            }
            (BlockSignatureRef::Bls(_), BlockPublicKey::Xmss(_))
            | (BlockSignatureRef::Xmss(_), BlockPublicKey::Bls(_)) => {
                Err(BeaconStateError::IncorrectStateVariant)
            }
        }
    }

    /// Produce a signed beacon block header corresponding to this block.
    #[instrument(level = "debug", skip_all)]
    pub fn signed_block_header(&self) -> SignedBeaconBlockHeader {
        let message = self.message().block_header();
        match self.signature() {
            BlockSignatureRef::Bls(signature) => SignedBeaconBlockHeaderBase {
                message,
                signature: signature.clone(),
            }
            .into(),
            BlockSignatureRef::Xmss(signature) => SignedBeaconBlockHeaderIzar {
                message,
                signature: signature.clone(),
            }
            .into(),
        }
    }

    /// Produce a signed beacon block header AND a merkle proof for the KZG commitments.
    ///
    /// This method is more efficient than generating each part separately as it reuses hashing.
    pub fn signed_block_header_and_kzg_commitments_proof(
        &self,
    ) -> Result<
        (
            SignedBeaconBlockHeaderBase,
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

        let signed_header = SignedBeaconBlockHeaderBase {
            message: block_header,
            signature: self.signature_bls()?.clone(),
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
        let Ok(signed_payload_bid) = self.message().body().execution_payload_bid() else {
            // Prior to Gloas.
            return false;
        };
        signed_payload_bid.parent_block_hash == parent_block_hash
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

macro_rules! impl_blinding {
    ($($ty_name:ident),* $(,)?) => {
        $(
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
                    $ty_name {
                        message: self.message.clone_as_blinded(),
                        signature: self.signature.clone(),
                    }
                }
            }
        )*
    };
}

impl_blinding!(
    SignedBeaconBlockBase,
    SignedBeaconBlockAltair,
    SignedBeaconBlockBellatrix,
    SignedBeaconBlockCapella,
    SignedBeaconBlockDeneb,
    SignedBeaconBlockElectra,
    SignedBeaconBlockFulu,
    SignedBeaconBlockGloas,
    SignedBeaconBlockHeze,
    SignedBeaconBlockIzar,
);

// We can blind blocks with payloads by converting the payload into a header.
//
// We can optionally keep the header, or discard it.
impl<E: EthSpec> From<SignedBeaconBlock<E>>
    for (SignedBlindedBeaconBlock<E>, Option<ExecutionPayload<E>>)
{
    fn from(signed_block: SignedBeaconBlock<E>) -> Self {
        map_signed_beacon_block!(signed_block, |inner, cons| {
            let (block, payload) = inner.into();
            (cons(block), payload)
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
    pub fn clone_as_blinded(&self) -> SignedBlindedBeaconBlock<E> {
        map_signed_beacon_block_ref_into_signed_beacon_block!(
            &'_ _,
            self.to_ref(),
            |inner, cons| { cons(inner.clone_as_blinded()) }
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
    use crate::{block::EmptyBlock, core::Spec, test_utils::test_arbitrary_instance};
    use ssz::Encode as _;

    #[test]
    fn add_remove_payload_roundtrip() {
        type E = Spec;

        let spec = &ForkName::Bellatrix.make_genesis_spec(E::default_spec());
        let blocks = vec![
            SignedBeaconBlock::<E>::with_empty_signature(BeaconBlock::Base(
                BeaconBlockBase::empty(spec),
            )),
            SignedBeaconBlock::with_empty_signature(BeaconBlock::Altair(BeaconBlockAltair::empty(
                spec,
            ))),
            SignedBeaconBlock::with_empty_signature(BeaconBlock::Bellatrix(
                BeaconBlockBellatrix::empty(spec),
            )),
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
        let blocks = vec![
            SignedBeaconBlock::<E>::with_empty_signature(BeaconBlock::Base(
                BeaconBlockBase::empty(spec),
            )),
            SignedBeaconBlock::with_empty_signature(BeaconBlock::Altair(BeaconBlockAltair::empty(
                spec,
            ))),
            SignedBeaconBlock::with_empty_signature(BeaconBlock::Bellatrix(
                BeaconBlockBellatrix::empty(spec),
            )),
            SignedBeaconBlock::with_empty_signature(BeaconBlock::Capella(
                BeaconBlockCapella::empty(spec),
            )),
            SignedBeaconBlock::with_empty_signature(BeaconBlock::Deneb(BeaconBlockDeneb::empty(
                spec,
            ))),
            SignedBeaconBlock::with_empty_signature(BeaconBlock::Electra(
                BeaconBlockElectra::empty(spec),
            )),
            SignedBeaconBlock::with_empty_signature(BeaconBlock::Fulu(BeaconBlockFulu::empty(
                spec,
            ))),
            SignedBeaconBlock::with_empty_signature(BeaconBlock::Gloas(BeaconBlockGloas::empty(
                spec,
            ))),
            SignedBeaconBlock::with_empty_signature(BeaconBlock::Heze(BeaconBlockHeze::empty(
                spec,
            ))),
            SignedBeaconBlock::with_empty_signature(BeaconBlock::Izar(BeaconBlockIzar::empty(
                spec,
            ))),
        ];

        for block in blocks {
            let encoded = ssz_tagged_signed_beacon_block::encode::as_ssz_bytes(&block);
            let decoded = ssz_tagged_signed_beacon_block::decode::from_ssz_bytes::<E, _>(&encoded)
                .expect("should decode");
            assert_eq!(decoded, block);
        }
    }

    #[test]
    fn izar_block_takes_only_an_xmss_signature() {
        type E = Spec;

        let spec = &spec_with_all_forks_enabled::<E>();
        let xmss_signature = Arc::new(test_arbitrary_instance::<XmssSignature>());
        let izar = || {
            let mut block = BeaconBlockIzar::empty(spec);
            block.slot = Epoch::new(9).start_slot(E::slots_per_epoch());
            BeaconBlock::<E>::Izar(block)
        };
        let heze = || BeaconBlock::<E>::Heze(BeaconBlockHeze::empty(spec));

        let bls_signature = test_arbitrary_instance::<Signature>();
        assert!(SignedBeaconBlock::from_block(izar(), bls_signature).is_err());
        assert!(SignedBeaconBlock::from_block(heze(), xmss_signature.clone()).is_err());

        let block = SignedBeaconBlock::from_block(izar(), xmss_signature.clone()).unwrap();
        assert_eq!(block.signature_izar(), Ok(&xmss_signature));

        let bytes = block.as_ssz_bytes();
        for decoded in [
            SignedBeaconBlock::from_ssz_bytes(&bytes, spec),
            SignedBeaconBlock::from_ssz_bytes_by_fork(&bytes, ForkName::Izar),
            SignedBeaconBlock::any_from_ssz_bytes(&bytes),
        ] {
            assert!(decoded.unwrap() == block);
        }
        assert!(
            SignedBeaconBlock::<E>::from_ssz_bytes_by_fork(&bytes, ForkName::Heze).is_err(),
            "a Heze block must not take a signature of the XMSS length"
        );

        // A valid message with a signature of the other scheme.
        fn encode<E: EthSpec>(block: &BeaconBlock<E>, signature: &[u8]) -> Vec<u8> {
            let offset = (BYTES_PER_LENGTH_OFFSET + signature.len()) as u32;
            [&offset.to_le_bytes(), signature, &block.as_ssz_bytes()].concat()
        }
        let bls_bytes = Signature::empty().as_ssz_bytes();
        let xmss_bytes = xmss_signature.as_ssz_bytes();
        for (block, own, other) in [
            (heze(), &bls_bytes, &xmss_bytes),
            (izar(), &xmss_bytes, &bls_bytes),
        ] {
            let fork = block.to_ref().fork_name_unchecked();
            let decode = |signature: &[u8]| {
                SignedBeaconBlock::<E>::from_ssz_bytes_by_fork(&encode(&block, signature), fork)
            };
            assert!(decode(own).is_ok());
            assert!(decode(other).is_err());
        }
    }

    #[test]
    fn sign_all_forks() {
        let bls_key = SecretKey::random();
        let xmss_key = XmssSecretKey::from_seed_pruned(&[1; _], 1).unwrap();
        let root = Hash256::repeat_byte(1);

        for fork_name in ForkName::list_all() {
            let spec = &fork_name.make_genesis_spec(Spec::default_spec());
            let block = BeaconBlock::<Spec>::empty(spec);
            let is_izar = fork_name.izar_enabled();

            // A key of the other scheme is an error, not an invalid signature.
            let key = if is_izar {
                BlockSecretKey::Xmss(&xmss_key, 0)
            } else {
                (&bls_key).into()
            };
            let block = block.sign(key, &Fork::default(), root, spec);
            let header = block.signed_block_header();
            let verify = |key: BlockPublicKey| {
                let fork = &Fork::default();
                let valid = block.verify_signature(None, key, fork, root, spec);
                let header = header.to_ref();
                assert_eq!(
                    header.verify_signature::<Spec>(key, fork, root, spec),
                    valid
                );
                valid
            };
            let bls = verify((&bls_key.public_key()).into());
            let xmss = verify((&xmss_key.public_key()).into());
            let (own, other) = if is_izar { (xmss, bls) } else { (bls, xmss) };
            assert_eq!(own, Ok(true));
            assert_eq!(other, Err(BeaconStateError::IncorrectStateVariant));
        }
    }

    #[test]
    fn signed_block_header_all_forks() {
        fn check<T>(header: &SignedBeaconBlockHeader, inner: &T)
        where
            T: TreeHash + Serialize,
        {
            assert_eq!(header.tree_hash_root(), inner.tree_hash_root());
            assert_eq!(
                serde_json::to_string(header).unwrap(),
                serde_json::to_string(inner).unwrap()
            );
        }

        for fork_name in ForkName::list_all() {
            let spec = fork_name.make_genesis_spec(Spec::default_spec());
            let signature = if fork_name.izar_enabled() {
                Arc::new(test_arbitrary_instance::<XmssSignature>()).into()
            } else {
                BlockSignature::Bls(test_arbitrary_instance())
            };
            let block =
                SignedBeaconBlock::<Spec>::from_block(BeaconBlock::empty(&spec), signature.clone())
                    .unwrap();

            let header = block.signed_block_header();
            assert_eq!(header.message().canonical_root(), block.canonical_root());
            match &header {
                SignedBeaconBlockHeader::Base(inner) => {
                    assert_eq!(BlockSignature::Bls(inner.signature.clone()), signature);
                    check(&header, inner);
                }
                SignedBeaconBlockHeader::Izar(inner) => {
                    assert_eq!(BlockSignature::Xmss(inner.signature.clone()), signature);
                    check(&header, inner);
                }
            }
        }
    }

    #[test]
    fn signed_block_ssz_bad_offset() {
        type E = Spec;

        let spec = &spec_with_all_forks_enabled::<E>();
        let block = SignedBeaconBlock::<E>::from_block(
            BeaconBlock::Heze(BeaconBlockHeze::empty(spec)),
            Signature::empty(),
        )
        .unwrap();
        let bytes = block.as_ssz_bytes();
        let offset = ssz::read_offset(&bytes).unwrap();

        for bad_offset in [
            0,
            3,
            4,
            offset - 1,
            offset + 1,
            bytes.len(),
            bytes.len() + 1,
        ] {
            let mut bad_bytes = bytes.clone();
            bad_bytes[..BYTES_PER_LENGTH_OFFSET]
                .copy_from_slice(&u32::try_from(bad_offset).unwrap().to_le_bytes());
            assert!(
                SignedBeaconBlock::<E>::from_ssz_bytes_by_fork(&bad_bytes, ForkName::Heze).is_err(),
                "offset {bad_offset}"
            );
        }
    }
}
