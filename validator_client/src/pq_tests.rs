//! Loading the post-quantum keys of validators when the validator client starts.

use super::*;
use account_utils::pq_validator_definitions::XmssLeaves;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use tempfile::TempDir;
use types::{Address, Epoch, xmss_deposit_pubkey};

/// An ERC-8519 keystore vector, for the ERC-8517 path `m/5326/3600/1/0/0`.
const KEYSTORE: &str =
    include_str!("../initialized_validators/src/pq_fixtures/erc8519-pbkdf2.json");
const PASSWORD: &str = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑";
const PUBKEY: &str = "0xeda7887e252e0ac24496efa34f3c18c114bbfc26aaa7f6f59ae068728855cde9f690a569";
const VRF_TREE_DEPTH: usize = 4;

struct Dirs {
    _root: TempDir,
    config: Config,
}

/// A validator directory and a secrets directory, with one ERC-8519 keystore and its password
/// if `with_pq_keystore`.
fn dirs(with_pq_keystore: bool) -> Dirs {
    let root = tempfile::tempdir().unwrap();
    let config = Config {
        validator_dir: root.path().join("validators"),
        secrets_dir: root.path().join("secrets"),
        ..Default::default()
    };
    fs::create_dir_all(&config.validator_dir).unwrap();
    fs::create_dir_all(&config.secrets_dir).unwrap();
    if with_pq_keystore {
        fs::create_dir_all(config.validator_dir.join(PUBKEY)).unwrap();
        fs::write(
            config
                .validator_dir
                .join(PUBKEY)
                .join("voting-keystore.json"),
            KEYSTORE,
        )
        .unwrap();
        fs::write(config.secrets_dir.join(PUBKEY), PASSWORD).unwrap();
    }
    Dirs {
        _root: root,
        config,
    }
}

/// The validators of the BLS definitions of the directory, of which there are none.
async fn bls_validators(config: &Config) -> InitializedValidators {
    InitializedValidators::from_definitions(
        ValidatorDefinitions::open_or_create(&config.validator_dir).unwrap(),
        config.validator_dir.clone(),
        config.initialized_validators.clone(),
    )
    .await
    .unwrap()
}

fn entries(dir: &Path) -> BTreeSet<OsString> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect()
}

/// The spec of the network that the keystore vector is for, with the Pq fork scheduled.
fn pq_spec() -> ChainSpec {
    let mut spec = ChainSpec::mainnet();
    assert_eq!(spec.deposit_chain_id, 1);
    spec.pq_fork_epoch = Some(Epoch::new(0));
    spec
}

#[tokio::test]
async fn a_validator_dir_without_pq_keystores_is_left_as_it_is() {
    for disable_auto_discover in [false, true] {
        let mut dirs = dirs(false);
        dirs.config.disable_auto_discover = disable_auto_discover;
        let mut validators = bls_validators(&dirs.config).await;
        let entries_before = entries(&dirs.config.validator_dir);

        load_pq_validator_keys(&mut validators, &dirs.config, &pq_spec())
            .await
            .unwrap();

        assert_eq!(entries(&dirs.config.validator_dir), entries_before);
        assert!(!dirs.config.validator_dir.join(PQ_CONFIG_FILENAME).exists());
        assert_eq!(validators.num_enabled(), 0);
        assert_eq!(validators.num_total(), 0);
    }
}

#[tokio::test]
async fn a_pq_keystore_is_discovered_and_loaded_once_its_definition_is_complete() {
    let mut dirs = dirs(true);
    let spec = pq_spec();

    // Discovery defines the keystore, but cannot know the depth of the validator's VRF tree,
    // nor the leaves of its XMSS key.
    let mut validators = bls_validators(&dirs.config).await;
    let error = load_pq_validator_keys(&mut validators, &dirs.config, &spec)
        .await
        .unwrap_err();
    assert!(error.contains("`vrf_tree_depth`"), "{error}");
    assert!(error.contains(PUBKEY), "{error}");
    assert_eq!(validators.num_enabled(), 0);
    let mut definitions =
        PqValidatorDefinitions::open_or_default(&dirs.config.validator_dir).unwrap();
    assert_eq!(definitions.len(), 1);
    assert_eq!(definitions.as_slice()[0].vrf_tree_depth, None);
    assert_eq!(definitions.as_slice()[0].xmss_leaves, None);

    // The operator completes the definition, first with the depth.
    definitions.as_mut_slice()[0].vrf_tree_depth = Some(VRF_TREE_DEPTH);
    definitions.save(&dirs.config.validator_dir).unwrap();
    let mut validators = bls_validators(&dirs.config).await;
    let error = load_pq_validator_keys(&mut validators, &dirs.config, &spec)
        .await
        .unwrap_err();
    assert!(error.contains("`xmss_leaves`"), "{error}");
    assert!(error.contains(PUBKEY), "{error}");
    drop(validators);
    definitions.as_mut_slice()[0].xmss_leaves = Some(XmssLeaves { first: 0, last: 15 });
    definitions.save(&dirs.config.validator_dir).unwrap();

    // A validator without a fee recipient of its own needs the fallback one.
    let mut validators = bls_validators(&dirs.config).await;
    let error = load_pq_validator_keys(&mut validators, &dirs.config, &spec)
        .await
        .unwrap_err();
    assert!(error.contains("`suggested_fee_recipient`"), "{error}");
    drop(validators);

    dirs.config.validator_store.fee_recipient = Some(Address::repeat_byte(1));

    // A keystore for another network is refused.
    let mut other_network = spec.clone();
    other_network.deposit_chain_id = 5;
    let mut validators = bls_validators(&dirs.config).await;
    let error = load_pq_validator_keys(&mut validators, &dirs.config, &other_network)
        .await
        .unwrap_err();
    assert!(error.contains("chain ID 1"), "{error}");
    drop(validators);

    // The keys are loaded for the validator that deposited with the XMSS key, whether or not
    // the network schedules the Pq fork yet.
    for spec in [spec, ChainSpec::mainnet()] {
        let mut validators = bls_validators(&dirs.config).await;
        load_pq_validator_keys(&mut validators, &dirs.config, &spec)
            .await
            .unwrap();
        let xmss_public_key = PUBKEY.parse().unwrap();
        assert_eq!(
            validators.iter_voting_pubkeys().collect::<Vec<_>>(),
            [&xmss_deposit_pubkey(&xmss_public_key)]
        );
        assert_eq!(validators.pq_signers().len(), 1);
        // Nothing is defined twice.
        assert_eq!(
            PqValidatorDefinitions::open_or_default(&dirs.config.validator_dir)
                .unwrap()
                .len(),
            1
        );
    }
}
