use ssz_types::{FixedVector, ProgressiveVariableList};
use typenum::U33;
use xmss::{XMSS_MESSAGE_BYTES_LEN, XmssSignature};

use crate::core::{Bytes40, EthSpec, Hash256};

/// [New in Izar:EIP8530] The secret of a leaf of the proposer's VRF tree, then its Merkle branch.
pub type VrfProof = FixedVector<Bytes40, U33>;

/// [New in Izar:EIP8558] One signature per attester, in the order of their validator indices.
pub type XmssSignatures<E> =
    ProgressiveVariableList<XmssSignature, <E as EthSpec>::MaxValidatorsPerSlot>;

/// The spec pads the signing root with zeros to the length of an XMSS message.
pub fn xmss_message(signing_root: Hash256) -> [u8; XMSS_MESSAGE_BYTES_LEN] {
    let mut message = [0; XMSS_MESSAGE_BYTES_LEN];
    for (byte, root_byte) in message.iter_mut().zip(signing_root) {
        *byte = root_byte;
    }
    message
}
