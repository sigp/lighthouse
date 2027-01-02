#![cfg(any(feature = "lmdb", feature = "redb"))]

use slasher::{
    Config, Slasher,
    test_utils::{E, block, chain_spec, indexed_att_electra},
};
use ssz::Decode;
use tempfile::tempdir;
use types::{
    AttesterSlashing, AttesterSlashingIzar, Epoch, IndexedAttestation, IndexedAttestationIzar,
    ProposerSlashing, SignedBeaconBlockHeaderIzar,
};
use xmss::{XMSS_SIGNATURE_BYTES_LEN, XmssSignature};

fn slasher() -> (Slasher<E>, tempfile::TempDir) {
    let tempdir = tempdir().unwrap();
    let config = Config::new(tempdir.path().into());
    (Slasher::open(config, chain_spec()).unwrap(), tempdir)
}

fn attestation(source: u64, target: u64, target_root: u64) -> IndexedAttestationIzar<E> {
    let attestation = indexed_att_electra([7], source, target, target_root);
    IndexedAttestationIzar {
        attesting_indices: vec![7].try_into().unwrap(),
        data: attestation.data().clone(),
        signature: std::sync::Arc::new(vec![XmssSignature::empty()].try_into().unwrap()),
    }
}

#[test]
fn attester_slashings() {
    // The first attestation is read back from the database.
    for (stored, new, new_is_first) in [
        (attestation(0, 1, 0), attestation(0, 1, 1), false),
        (attestation(1, 2, 0), attestation(0, 3, 0), true),
        (attestation(0, 3, 0), attestation(1, 2, 0), false),
    ] {
        let (slasher, _dir) = slasher();
        for attestation in [&stored, &new] {
            slasher.accept_attestation(IndexedAttestation::Izar(attestation.clone()));
            slasher.process_queued(Epoch::new(3)).unwrap();
        }
        let (attestation_1, attestation_2) = if new_is_first {
            (new, stored)
        } else {
            (stored, new)
        };
        let expected = AttesterSlashing::Izar(AttesterSlashingIzar {
            attestation_1,
            attestation_2,
        });
        assert_eq!(slasher.get_attester_slashings(), [expected].into());
    }
}

/// No slashing can hold a BLS and an XMSS attestation, and the batch must not fail.
#[test]
fn surround_vote_across_the_fork() {
    let (slasher, _dir) = slasher();
    slasher.accept_attestation(indexed_att_electra([7], 1, 2, 0));
    slasher.process_queued(Epoch::new(3)).unwrap();
    slasher.accept_attestation(IndexedAttestation::Izar(attestation(0, 3, 0)));
    slasher.process_queued(Epoch::new(3)).unwrap();
    assert!(slasher.get_attester_slashings().is_empty());
}

#[test]
fn proposer_slashing() {
    let (slasher, _dir) = slasher();
    let header = |block_root, signature| SignedBeaconBlockHeaderIzar {
        message: block(1, 7, block_root).message().clone(),
        signature: std::sync::Arc::new(
            XmssSignature::from_ssz_bytes(&[signature; XMSS_SIGNATURE_BYTES_LEN]).unwrap(),
        ),
    };
    // Two XMSS leaves can sign the same header, which is not slashable.
    for (block_root, signature) in [(0, 0), (0, 1), (1, 2)] {
        slasher.accept_block_header(header(block_root, signature));
        slasher.process_queued(Epoch::new(1)).unwrap();
    }
    let slashings = slasher.get_proposer_slashings();
    assert_eq!(slashings.len(), 1);
    match slashings.into_iter().next().unwrap() {
        ProposerSlashing::Izar(slashing) => {
            assert_eq!(slashing.signed_header_1, header(0, 0));
            assert_eq!(slashing.signed_header_2, header(1, 2));
        }
        ProposerSlashing::Base(_) => panic!("expected an Izar slashing"),
    }
}
