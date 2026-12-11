use bls::Signature;
use ssz_types::VariableList;
use xmss::{
    LeafIndex, XMSS_MESSAGE_BYTES_LEN, XMSS_SIGNATURE_BYTES_LEN, XmssPublicKey, XmssSecretKey,
    XmssSignature,
};

use crate::{
    core::{EthSpec, Hash256},
    pq::VrfProof,
};

/// The RANDAO reveal that a proposer supplies for its block: a BLS signature of the epoch
/// before Pq, its VRF proof for the slot from Pq on.
#[derive(Debug, Clone, PartialEq)]
pub enum RandaoReveal {
    Signature(Signature),
    VrfProof(VrfProof),
}

impl From<Signature> for RandaoReveal {
    fn from(signature: Signature) -> Self {
        Self::Signature(signature)
    }
}

impl From<VrfProof> for RandaoReveal {
    fn from(proof: VrfProof) -> Self {
        Self::VrfProof(proof)
    }
}

impl RandaoReveal {
    /// The BLS signature, if this is the reveal of a block from before Pq.
    pub fn into_signature(self) -> Option<Signature> {
        match self {
            Self::Signature(signature) => Some(signature),
            Self::VrfProof(_) => None,
        }
    }

    /// The VRF proof, if this is the reveal of a Pq block.
    pub fn into_vrf_proof(self) -> Option<VrfProof> {
        match self {
            Self::Signature(_) => None,
            Self::VrfProof(proof) => Some(proof),
        }
    }
}

/// The XMSS signatures of the participants of an attestation, concatenated in the order of
/// their validator indices (the spec's `XMSSSignatures`).
///
/// Fields of this type must use `#[serde(with = "ssz_types::serde_utils::hex_var_list")]` so
/// that the JSON encoding is a hex string.
pub type XmssSignatures<E> = VariableList<u8, <E as EthSpec>::MaxXmssSignaturesBytes>;

/// The message that leanXMSS signs for `signing_root`: the root followed by zero bytes, to the
/// length of an XMSS message (the padding of the spec's `compute_signing_root`).
///
/// `xmss_sign` and `xmss_verify` are the only callers: everything else handles the 32-byte
/// signing root.
fn xmss_message(signing_root: Hash256) -> [u8; XMSS_MESSAGE_BYTES_LEN] {
    let mut message = [0; XMSS_MESSAGE_BYTES_LEN];
    for (byte, root_byte) in message.iter_mut().zip(signing_root.as_slice()) {
        *byte = *root_byte;
    }
    message
}

/// The signature of `signing_root` by `secret_key` at `leaf_index` (the spec's `xmss_sign`,
/// given the signing root before its padding).
///
/// Fails if `leaf_index` is not one of the leaves of `secret_key`. The caller must never sign
/// two messages at the same leaf.
pub fn xmss_sign(
    secret_key: &XmssSecretKey,
    signing_root: Hash256,
    leaf_index: LeafIndex,
) -> Result<XmssSignature, xmss::Error> {
    secret_key.sign(&xmss_message(signing_root), leaf_index)
}

/// Whether `signature` is a signature of `signing_root` by `pubkey` at the leaf that
/// `signature` carries (the spec's `xmss_verify`, given the signing root before its padding).
///
/// With `xmss/no_verify` every signature is accepted, as in the pyspec with XMSS inactive.
pub fn xmss_verify(
    pubkey: &XmssPublicKey,
    signing_root: Hash256,
    signature: &XmssSignature,
) -> bool {
    xmss::verify(pubkey, &xmss_message(signing_root), signature)
}

/// The signatures that `bytes` concatenates, in order.
///
/// Returns `None` unless `bytes` is a whole number of signatures.
pub fn split_xmss_signatures(
    bytes: &[u8],
) -> Option<impl ExactSizeIterator<Item = XmssSignature> + '_> {
    let (signatures, []) = bytes.as_chunks::<XMSS_SIGNATURE_BYTES_LEN>() else {
        return None;
    };
    Some(signatures.iter().copied().map(XmssSignature::from))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_whole_signatures_only() {
        let mut bytes = vec![1; XMSS_SIGNATURE_BYTES_LEN];
        bytes.extend_from_slice(&[2; XMSS_SIGNATURE_BYTES_LEN]);

        let signatures: Vec<_> = split_xmss_signatures(&bytes).unwrap().collect();
        assert_eq!(
            signatures,
            [
                XmssSignature::from([1; XMSS_SIGNATURE_BYTES_LEN]),
                XmssSignature::from([2; XMSS_SIGNATURE_BYTES_LEN])
            ]
        );
        assert_eq!(split_xmss_signatures(&[]).unwrap().len(), 0);
        assert!(split_xmss_signatures(&bytes[1..]).is_none());
        bytes.push(0);
        assert!(split_xmss_signatures(&bytes).is_none());
    }

    #[test]
    fn signs_and_verifies_the_padded_signing_root() {
        let secret_key = XmssSecretKey::from_seed_pruned(&[1; 32], 0..=3).unwrap();
        let pubkey = secret_key.public_key();
        let signing_root = Hash256::repeat_byte(2);

        let mut message = [0; XMSS_MESSAGE_BYTES_LEN];
        message[..32].copy_from_slice(signing_root.as_slice());
        assert_eq!(xmss_message(signing_root), message);
        assert_eq!(message[32..], [0; 4]);

        // Any leaf of the key is accepted, the first one included.
        for leaf_index in 0..=3 {
            let signature = xmss_sign(&secret_key, signing_root, leaf_index).unwrap();
            assert_eq!(signature.leaf_index(), leaf_index);
            assert_eq!(signature, secret_key.sign(&message, leaf_index).unwrap());
            assert!(xmss_verify(&pubkey, signing_root, &signature));
            if !xmss::NO_VERIFY {
                assert!(!xmss_verify(&pubkey, Hash256::repeat_byte(3), &signature));
            }
        }
        assert!(xmss_sign(&secret_key, signing_root, 4).is_err());
    }
}
