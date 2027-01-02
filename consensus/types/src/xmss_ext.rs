use ssz_types::{FixedVector, ProgressiveVariableList};
use typenum::U33;
use xmss::XmssSignature;

use crate::core::{Bytes40, EthSpec};

/// [New in Izar:EIP8530] The secret of a leaf of the proposer's VRF tree, then its Merkle branch.
pub type VrfProof = FixedVector<Bytes40, U33>;

/// [New in Izar:EIP8558] One signature per attester, in the order of their validator indices.
pub type XmssSignatures<E> =
    ProgressiveVariableList<XmssSignature, <E as EthSpec>::AttestingSetLimitPerSlot>;
