//! Checks the deposit contract files in `contract/` against pinned SHA-256 checksums.
//!
//! The files are the `abi` and `bytecode` fields of:
//! - ethereum/consensus-specs v0.12.1 `deposit_contract/contracts/validator_registration.json`
//! - sigp/unsafe-eth2-deposit-contract v0.9.2.1 `unsafe_validator_registration.json`

use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::PathBuf;

const CONTRACT_FILES: &[(&str, &str)] = &[
    (
        "v0.12.1_validator_registration.json",
        "e53a64aecdd14f7c46c4134d19500c3184bf083b046347fb14c7828a26f2bff6",
    ),
    (
        "v0.12.1_validator_registration.bytecode",
        "ace004b44a9f531bcd47f9d8827b2527c713a2df3af943ac28ecc3df2aa355d6",
    ),
    (
        "v0.12.1_testnet_validator_registration.json",
        "c9a0a6b3fd48b94193d48c48abad3edcd61eb645d8cdfc9d969d188beb34f5c1",
    ),
    (
        "v0.12.1_testnet_validator_registration.bytecode",
        "2b054e7d134e2d66566ba074c8a18a3a67841d67c8ef6175fc95f1639ee73a89",
    ),
];

fn main() {
    let contract_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("cargo sets this")).join("contract");

    for (file, expected_checksum) in CONTRACT_FILES {
        let path = contract_dir.join(file);
        println!("cargo:rerun-if-changed={}", path.display());

        let bytes = fs::read(&path)
            .unwrap_or_else(|e| panic!("Unable to read {}: {:?}", path.display(), e));
        let checksum = hex::encode(Sha256::digest(&bytes));

        assert_eq!(
            &checksum,
            expected_checksum,
            "Checksum of {} did not match",
            path.display()
        );
    }
}
