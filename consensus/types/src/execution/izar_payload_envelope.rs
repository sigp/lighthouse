use crate::{
    EthSpec, ExecutionPayloadBid, ExecutionPayloadIzar, ExecutionRequestsIzar, ForkName,
    ForkVersionDecode, Hash256, SignedRoot, Slot, XmssSignature,
};
use context_deserialize::context_deserialize;
use educe::Educe;
use serde::{Deserialize, Serialize};
use ssz::Decode;
use ssz_derive::{Decode, Encode};
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;

#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[derive(Debug, Clone, Serialize, Deserialize, Encode, Decode, TreeHash, Educe)]
#[educe(PartialEq, Hash(bound(E: EthSpec)))]
#[context_deserialize(ForkName)]
#[serde(bound = "E: EthSpec", deny_unknown_fields)]
#[tree_hash(
    struct_behaviour = "progressive_container",
    active_fields(1, 1, 1, 1, 1)
)]
pub struct ExecutionPayloadEnvelopeIzar<E: EthSpec> {
    pub payload: ExecutionPayloadIzar<E>,
    pub execution_requests: ExecutionRequestsIzar<E>,
    #[serde(with = "serde_utils::quoted_u64")]
    pub builder_index: u64,
    pub beacon_block_root: Hash256,
    pub parent_beacon_block_root: Hash256,
}

impl<E: EthSpec> SignedRoot for ExecutionPayloadEnvelopeIzar<E> {}

impl<E: EthSpec> ExecutionPayloadEnvelopeIzar<E> {
    pub fn slot(&self) -> Slot {
        self.payload.slot_number
    }

    /// The EL requests hash omits empty request lists. The bid commits to
    /// the SSZ root of all seven lists, including empty ones.
    pub fn matches_request_commitment(&self, bid: &ExecutionPayloadBid<E>) -> bool {
        self.execution_requests.tree_hash_root() == bid.execution_requests_root
    }
}

#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[derive(Debug, Clone, Serialize, Deserialize, Encode, Decode, TreeHash, Educe)]
#[educe(PartialEq, Hash(bound(E: EthSpec)))]
#[context_deserialize(ForkName)]
#[serde(bound = "E: EthSpec", deny_unknown_fields)]
pub struct SignedExecutionPayloadEnvelopeIzar<E: EthSpec> {
    pub message: ExecutionPayloadEnvelopeIzar<E>,
    pub signature: XmssSignature,
}

impl<E: EthSpec> ForkVersionDecode for SignedExecutionPayloadEnvelopeIzar<E> {
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, ssz::DecodeError> {
        if !fork_name.izar_enabled() {
            return Err(ssz::DecodeError::BytesInvalid(format!(
                "unexpected fork for Izar envelope: {fork_name}"
            )));
        }
        Self::from_ssz_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Spec, test_utils::test_arbitrary_instance};
    use ssz::Encode;

    #[test]
    fn izar_envelope_requires_all_seven_lists() {
        let mut signed: SignedExecutionPayloadEnvelopeIzar<Spec> = test_arbitrary_instance();
        signed.message.execution_requests = ExecutionRequestsIzar::default();
        let mut bid = ExecutionPayloadBid::<Spec> {
            execution_requests_root:
                "0xab2025c5114a8062982fcb771df57ebd27ff240d14acaf543e6e5f356d1053c1"
                    .parse()
                    .unwrap(),
            ..Default::default()
        };
        assert!(!signed.message.matches_request_commitment(&bid));
        bid.execution_requests_root =
            "0x0b80410cfa53bcf5287d3c0fe0a5aed81982300c242b365a7bb2ee5af2a5c661"
                .parse()
                .unwrap();
        assert!(signed.message.matches_request_commitment(&bid));
        let wire = signed.as_ssz_bytes();
        assert_eq!(
            SignedExecutionPayloadEnvelopeIzar::from_ssz_bytes_by_fork(&wire, ForkName::Izar),
            Ok(signed)
        );
        assert!(
            SignedExecutionPayloadEnvelopeIzar::<Spec>::from_ssz_bytes_by_fork(
                &wire,
                ForkName::Heze
            )
            .is_err()
        );
    }
}
