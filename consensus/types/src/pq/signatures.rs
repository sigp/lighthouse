use bls::Signature;
use ssz_types::VariableList;
use xmss::{XMSS_SIGNATURE_BYTES_LEN, XmssPublicKey, XmssSignature};

use crate::{
    core::{EthSpec, Hash256, consts::pq::XMSS_RESERVED_LEAVES},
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

/// Whether `signature` is a signature of `message` by `pubkey` at the leaf that `signature`
/// carries, which is not reserved (the spec's `xmss_verify`).
///
/// The reserved leaves sign the messages that system contracts verify, so no signature at one
/// of them is accepted by the beacon chain.
///
/// With `xmss/no_verify` every signature is accepted at every leaf, as in the pyspec with XMSS
/// inactive.
pub fn xmss_verify(pubkey: &XmssPublicKey, message: Hash256, signature: &XmssSignature) -> bool {
    if xmss::NO_VERIFY {
        return true;
    }
    if u64::from(signature.leaf_index()) < XMSS_RESERVED_LEAVES {
        return false;
    }
    xmss::verify(pubkey, &message.0, signature)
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
    use xmss::XmssSecretKey;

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
    fn rejects_signatures_at_reserved_leaves() {
        if xmss::NO_VERIFY {
            return;
        }
        let secret_key = XmssSecretKey::from_seed(&[1; 32]);
        let pubkey = secret_key.public_key();
        let message = Hash256::repeat_byte(2);

        // Leaves 0, 1 and 2 are those of the proof of possession, the voluntary exit and the
        // preregistration; the last reserved leaf is in the same bottom tree.
        for leaf in [0, 1, 2, XMSS_RESERVED_LEAVES - 1] {
            let signature = secret_key.sign(&message.0, leaf as u32).unwrap();
            assert!(xmss::verify(&pubkey, &message.0, &signature));
            assert!(!xmss_verify(&pubkey, message, &signature));
        }

        let signature = secret_key
            .sign(&message.0, XMSS_RESERVED_LEAVES as u32)
            .unwrap();
        assert!(xmss_verify(&pubkey, message, &signature));
        assert!(!xmss_verify(&pubkey, Hash256::repeat_byte(3), &signature));
    }
}
