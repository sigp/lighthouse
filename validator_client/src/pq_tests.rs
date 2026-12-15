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
const PUBKEY: &str =
    "0xa7bf79c61f70c4fa58f1ada34499a949a72a7b582800e8e0ff40c6fe75454b44d343a50f126e1d06";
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

        load_pq_validator_keys::<types::MainnetEthSpec>(
            &mut validators,
            &dirs.config,
            &pq_spec(),
            async { Ok(None) },
        )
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
    let error = load_pq_validator_keys::<types::MainnetEthSpec>(
        &mut validators,
        &dirs.config,
        &spec,
        async { Ok(None) },
    )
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
    let error = load_pq_validator_keys::<types::MainnetEthSpec>(
        &mut validators,
        &dirs.config,
        &spec,
        async { Ok(None) },
    )
    .await
    .unwrap_err();
    assert!(error.contains("`xmss_leaves`"), "{error}");
    assert!(error.contains(PUBKEY), "{error}");
    drop(validators);
    definitions.as_mut_slice()[0].xmss_leaves = Some(XmssLeaves { first: 0, last: 15 });
    definitions.save(&dirs.config.validator_dir).unwrap();

    // A validator without a fee recipient of its own needs the fallback one.
    let mut validators = bls_validators(&dirs.config).await;
    let error = load_pq_validator_keys::<types::MainnetEthSpec>(
        &mut validators,
        &dirs.config,
        &spec,
        async { Ok(None) },
    )
    .await
    .unwrap_err();
    assert!(error.contains("`suggested_fee_recipient`"), "{error}");
    drop(validators);

    dirs.config.validator_store.fee_recipient = Some(Address::repeat_byte(1));

    // A keystore for another network is refused.
    let mut other_network = spec.clone();
    other_network.deposit_chain_id = 5;
    let mut validators = bls_validators(&dirs.config).await;
    let error = load_pq_validator_keys::<types::MainnetEthSpec>(
        &mut validators,
        &dirs.config,
        &other_network,
        async { Ok(None) },
    )
    .await
    .unwrap_err();
    assert!(error.contains("chain ID 1"), "{error}");
    drop(validators);

    // The keys are loaded for the validator that deposited with the XMSS key, whether or not
    // the network schedules the Pq fork yet.
    for spec in [spec, ChainSpec::mainnet()] {
        let mut validators = bls_validators(&dirs.config).await;
        load_pq_validator_keys::<types::MainnetEthSpec>(
            &mut validators,
            &dirs.config,
            &spec,
            async { Ok(None) },
        )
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

/// Exercise the VC startup path against an independent eth2-val-tools and eth-beacon-genesis
/// fixture. Verify the signed attestation and a proposer RANDAO proof using the registry.
#[tokio::test]
async fn package_key_signs_for_registered_orbit_validator() {
    use crate::config::PqKeystoreConfig;
    use std::io::{Seek, SeekFrom, Write};
    use types::{
        AttestationData, BeaconState, Checkpoint, Domain, ForkName, MinimalEthSpec, SignedRoot,
        Slot,
    };

    const KEYSTORE: &[u8] = include_bytes!("pq_fixtures/package/keystore.json");
    const PASSWORD: &[u8] = include_bytes!("pq_fixtures/package/password.txt");
    const GENESIS: &[u8] = include_bytes!("pq_fixtures/package/genesis.ssz");
    const XMSS_RECORD: &[u8] = include_bytes!("pq_fixtures/package/account-7.xmss");
    const VRF_RECORD: &[u8] = include_bytes!("pq_fixtures/package/account-7.vrf");
    const ACCOUNT: usize = 7;

    let mut spec = ForkName::Pq.make_genesis_spec(MinimalEthSpec::default_spec());
    spec.deposit_chain_id = 3151908;
    let genesis = BeaconState::<MinimalEthSpec>::from_ssz_bytes(GENESIS, &spec).unwrap();
    let registered = genesis.get_validator(ACCOUNT).unwrap();
    let public_key = registered.xmss_pubkey();
    let registered_root = registered.vrf_root;
    let validator_pubkey = xmss_deposit_pubkey(&public_key);

    for (use_cache, missing_xmss_cache) in [(false, false), (true, false), (true, true)] {
        let mut dirs = dirs(false);
        let keys = dirs._root.path().join("package-keys");
        let secrets = dirs._root.path().join("package-secrets");
        fs::create_dir(&keys).unwrap();
        fs::create_dir(&secrets).unwrap();
        fs::write(keys.join(format!("{public_key}.json")), KEYSTORE).unwrap();
        let password_path = secrets.join(format!("{public_key}.txt"));
        let cache_file = |extension, record: &[u8]| {
            let path = dirs._root.path().join(format!("validator.{extension}"));
            let mut file = File::create(&path).unwrap();
            file.seek(SeekFrom::Start((ACCOUNT * record.len()) as u64))
                .unwrap();
            file.write_all(record).unwrap();
            path
        };
        dirs.config.validator_store.fee_recipient = Some(Address::repeat_byte(1));
        dirs.config.pq_keystores = Some(PqKeystoreConfig {
            keystores_dir: Some(keys),
            secrets_dir: Some(secrets),
            xmss_leaves: "0:65535".parse().unwrap(),
            vrf_slots: "0:1048575".parse().unwrap(),
            xmss_cache_file: use_cache.then(|| {
                if missing_xmss_cache {
                    dirs._root.path().join("missing.xmss")
                } else {
                    cache_file("xmss", XMSS_RECORD)
                }
            }),
            vrf_cache_file: use_cache.then(|| cache_file("vrf", VRF_RECORD)),
            xmss_cache_url: None,
            vrf_state_url: None,
        });
        if missing_xmss_cache {
            // An earlier run saved the definition without its password. With the file mounted,
            // loading should succeed using the same definitions regardless of the missing cache.
            let mut validators = bls_validators(&dirs.config).await;
            let error = load_pq_validator_keys(&mut validators, &dirs.config, &spec, async {
                Ok(Some(genesis.clone()))
            })
            .await
            .unwrap_err();
            assert!(error.contains("MissingPqKeystorePassword"), "{error}");
            assert!(dirs.config.validator_dir.join(PQ_CONFIG_FILENAME).is_file());
        }
        fs::write(password_path, PASSWORD).unwrap();
        let mut validators = bls_validators(&dirs.config).await;
        load_pq_validator_keys(&mut validators, &dirs.config, &spec, async {
            Ok(Some(genesis.clone()))
        })
        .await
        .unwrap();
        assert_eq!(
            validators.iter_voting_pubkeys().collect::<Vec<_>>(),
            [&validator_pubkey]
        );
        let signer = validators.pq_signer(&validator_pubkey).unwrap();
        assert_eq!(signer.identity().account_index(), Some(ACCOUNT as u32));
        assert_eq!(
            signer.expanded_xmss_key().is_some(),
            use_cache && !missing_xmss_cache
        );
        assert_eq!(signer.is_vrf_tree_expanded(), use_cache);
        let (signature, proof, signing_root) = tokio::task::spawn_blocking({
            let genesis = genesis.clone();
            let spec = spec.clone();
            move || {
                let slot = Slot::new(1);
                let checkpoint = Checkpoint {
                    epoch: Epoch::new(0),
                    root: genesis.genesis_validators_root(),
                };
                let duty = AttestationData {
                    slot,
                    index: 0,
                    beacon_block_root: checkpoint.root,
                    source: checkpoint,
                    target: checkpoint,
                };
                let domain = spec.get_domain(
                    Epoch::new(0),
                    Domain::BeaconAttester,
                    &genesis.fork(),
                    genesis.genesis_validators_root(),
                );
                let signing_root = duty.signing_root(domain);
                (
                    signer.sign(signing_root, 0).unwrap(),
                    signer.vrf_proof(slot).unwrap(),
                    signing_root,
                )
            }
        })
        .await
        .unwrap();
        assert!(types::xmss_verify(&public_key, signing_root, &signature));
        assert!(types::is_valid_vrf_proof(
            &proof,
            Slot::new(1),
            registered_root
        ));
    }
}

#[test]
fn pq_package_cli_parses_the_package_flags() {
    use clap::{Arg, CommandFactory, FromArgMatches};

    let parse = |args: &[&str]| {
        let matches = ValidatorClient::command()
            .arg(Arg::new("datadir").long("datadir").global(true))
            .try_get_matches_from(args)?;
        ValidatorClient::from_arg_matches(&matches)
    };

    let args = parse(&[
        "vc",
        "--pq-keystores-dir=/keys",
        "--pq-secrets-dir=/secrets",
        "--xmss-leaves=0:65535",
        "--vrf-slots=0:1048575",
        "--xmss-cache-url=https://example.test/keys.xmss",
        "--vrf-state-url=https://example.test/keys.vrf",
    ])
    .unwrap();
    assert_eq!(args.xmss_leaves.unwrap().range(), 0..=65535);
    assert_eq!(args.vrf_slots.unwrap().range(), 0..=1048575);
    assert!(parse(&["vc", "--xmss-leaves=8:7", "--vrf-slots=full"]).is_err());
    assert!(parse(&["vc", "--pq-keystores-dir=/keys"]).is_err());
}
