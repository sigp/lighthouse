use ssz_types::FixedVector;
use typenum::U33;

use crate::core::Bytes40;

/// [New in Izar:EIP8530] The secret of a leaf of the proposer's VRF tree, then its Merkle branch.
pub type VrfProof = FixedVector<Bytes40, U33>;
