//! Attestation proofs are verified by the backend set for them.
//!
//! The setting is process-wide, so this test runs in its own binary.

use pq_prover::{Error, Proof, ProverBackend, Statement};
use state_processing::pq::{set_attestation_proof_backend, verify_attestation_proof};
use std::sync::Arc;
use types::{AttestationProof, MainnetEthSpec, XmssPublicKey, XmssSignature};

type E = MainnetEthSpec;

/// A backend that accepts exactly the one-byte proof 0x01.
struct AcceptsOne;

impl ProverBackend for AcceptsOne {
    fn name(&self) -> &'static str {
        "accepts-one"
    }

    fn prove(&self, _: &[Statement], _: &[Vec<XmssSignature>]) -> Result<Proof, Error> {
        // Every proof is the one byte this backend accepts.
        Ok(Proof::from_bytes(vec![1]))
    }

    fn merge(&self, _: &[(Vec<Statement>, Proof)]) -> Result<Proof, Error> {
        // A merged proof is the same accepted byte.
        Ok(Proof::from_bytes(vec![1]))
    }

    fn verify(&self, _: &[Statement], proof: &Proof) -> Result<bool, Error> {
        // Accept the single byte 0x01 and nothing else.
        Ok(proof.as_bytes() == [1])
    }
}

#[test]
fn attestation_proofs_use_the_backend_set() {
    // Fixture state: one statement for one validator at the first attestation leaf 2^15.
    let statements = [Statement {
        pubkeys: vec![XmssPublicKey::empty()],
        leaf_index: 1 << 15,
        message: [0; 32],
    }];
    // A one-byte proof that only the test backend accepts.
    let proof = AttestationProof::<E>::new(vec![1]).unwrap();

    // Invariant: with no backend set, the reference backend verifies.
    //
    //     reference expects: 1 key x 2404 bytes of raw signature
    //     proof carries:     1 byte
    //     -> rejected
    assert!(!verify_attestation_proof::<E>(&statements, &proof));

    // Once a backend is set, the same proof is verified by it and accepted.
    assert!(set_attestation_proof_backend(Arc::new(AcceptsOne)).is_ok());
    assert!(verify_attestation_proof::<E>(&statements, &proof));

    // The backend is process-wide, so a second one is refused.
    assert!(set_attestation_proof_backend(Arc::new(AcceptsOne)).is_err());
}
