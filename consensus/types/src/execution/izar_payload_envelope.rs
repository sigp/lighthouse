//! Izar-specific request commitment checks for the shared envelope type.
use crate::{EthSpec, ExecutionPayloadBid, ExecutionPayloadEnvelopeIzar};
use tree_hash::TreeHash;

impl<E: EthSpec> ExecutionPayloadEnvelopeIzar<E> {
    /// The EL requests hash omits empty request lists. The bid commits to
    /// the SSZ root of all seven lists, including empty ones.
    pub fn matches_request_commitment(&self, bid: &ExecutionPayloadBid<E>) -> bool {
        self.execution_requests.tree_hash_root() == bid.execution_requests_root
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ExecutionRequestsIzar, ForkName, ForkVersionDecode, SignedExecutionPayloadEnvelope,
        SignedExecutionPayloadEnvelopeIzar,
    };
    use crate::{Spec, test_utils::test_arbitrary_instance};
    use ssz::Encode;

    #[test]
    fn envelope_signature_binds_the_builder_and_all_izar_requests() {
        use crate::{EthSpec, Hash256, consts::gloas::BUILDER_INDEX_SELF_BUILD, xmss_sign};
        let spec = ForkName::Izar.make_genesis_spec(Spec::default_spec());
        let key = xmss::XmssSecretKey::from_seed_pruned(&[3; 32], 0..=1).unwrap();
        for (leaf, builder_index) in [(0, BUILDER_INDEX_SELF_BUILD), (1, 4)] {
            let mut signed: SignedExecutionPayloadEnvelopeIzar<Spec> = test_arbitrary_instance();
            signed.message.execution_requests = ExecutionRequestsIzar::default();
            signed.message.builder_index = builder_index;
            let fork = spec.fork_at_epoch(signed.epoch());
            let root = Hash256::repeat_byte(0xab);
            signed.signature =
                xmss_sign(&key, signed.signing_root(&fork, root, &spec), leaf).unwrap();
            assert!(signed.verify_signature(&key.public_key(), &fork, root, &spec));
            signed.message.builder_index ^= 1;
            assert!(!signed.verify_signature(&key.public_key(), &fork, root, &spec));
            signed.message.builder_index = builder_index;
            signed
                .message
                .execution_requests
                .builder_pq_registrations
                .push(test_arbitrary_instance())
                .unwrap();
            assert!(!signed.verify_signature(&key.public_key(), &fork, root, &spec));
        }
    }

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
            SignedExecutionPayloadEnvelope::from_ssz_bytes_by_fork(&wire, ForkName::Izar),
            Ok(SignedExecutionPayloadEnvelope::Izar(signed))
        );
        assert!(
            SignedExecutionPayloadEnvelope::<Spec>::from_ssz_bytes_by_fork(&wire, ForkName::Heze)
                .is_err()
        );
    }
}
