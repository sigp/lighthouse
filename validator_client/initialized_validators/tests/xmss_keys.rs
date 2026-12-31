use account_utils::validator_definitions::{CONFIG_FILENAME, ValidatorDefinitions};
use bls::Keypair;
use eth2_keystore::json_keystore::{HexBytes, Kdf, Pbkdf2, Prf};
use eth2_keystore::{DKLEN, KeystoreBuilder};
use initialized_validators::InitializedValidators;
use signing_method::XmssSigningMethod;
use std::collections::HashMap;
use std::fs;
use tempfile::{TempDir, tempdir};

const XMSS_KEY: &str =
    "0x339e9836c5d85a099cd0f35afe9e64f0831975cda8ff4b2120d2d6c40ca8429815f839e46350b0c4";

const REMOTE_XMSS_KEY: &str =
    "0x11111111111111111111111111111111111111111111111111111111111111111111111111111111";

/// The keystore of `XMSS_KEY`. Its KDF is weak to keep the tests fast.
const XMSS_KEYSTORE: &str = include_str!("xmss_keystore.json");

// Public nodes for the synthetic validator fixture. Only the first XMSS subtree and the
// first and last VRF subtrees are genuine. This lets the test sign and prove slot zero
// without hashing the entire trees or checking megabytes of fixture data into git.
const XMSS_FIRST: [u8; 20] = [
    114, 12, 202, 180, 141, 32, 150, 11, 250, 33, 105, 56, 63, 37, 219, 234, 190, 106, 207, 180,
];
const VRF_FIRST: [u8; 40] = [
    242, 214, 30, 206, 118, 98, 115, 10, 234, 144, 149, 109, 83, 236, 186, 98, 41, 138, 198, 209,
    149, 139, 77, 133, 199, 189, 73, 63, 136, 149, 239, 82, 4, 101, 210, 182, 45, 8, 246, 181,
];
const VRF_LAST: [u8; 40] = [
    118, 32, 32, 48, 241, 185, 189, 230, 14, 192, 5, 45, 214, 24, 155, 196, 132, 36, 152, 35, 86,
    74, 13, 109, 189, 64, 48, 164, 251, 82, 35, 214, 85, 14, 139, 30, 129, 116, 51, 77,
];

fn tree_cache() -> Vec<u8> {
    let mut cache = vec![0; 10 + (20 << 19)];
    cache[..2].copy_from_slice(&[1, 13]);
    cache[6..10].copy_from_slice(&u32::MAX.to_le_bytes());
    cache[10..30].copy_from_slice(&XMSS_FIRST);
    cache
}

fn vrf_cache() -> Vec<u8> {
    let mut cache = vec![0; 10 + (40 << 16)];
    cache[..2].copy_from_slice(&[1, 16]);
    cache[6..10].copy_from_slice(&u32::MAX.to_le_bytes());
    cache[10..50].copy_from_slice(&VRF_FIRST);
    *cache.last_chunk_mut().unwrap() = VRF_LAST;
    cache
}

/// A directory with a BLS and an XMSS entry with a local keystore, and an XMSS entry with a remote
/// signer.
fn dir_with_validators(bls: &Keypair, tree_cache: &[u8]) -> TempDir {
    let dir = tempdir().unwrap();
    let path = dir.path().display();
    let definitions = format!(
        "
- enabled: true
  voting_public_key: \"{XMSS_KEY}\"
  type: local_keystore
  voting_keystore_path: {path}/xmss.json
  voting_keystore_password: password
- enabled: true
  voting_public_key: \"{}\"
  type: local_keystore
  voting_keystore_path: {path}/bls.json
  voting_keystore_password: password
- enabled: true
  voting_public_key: \"{REMOTE_XMSS_KEY}\"
  type: web3signer
  url: http://localhost
",
        bls.pk
    );
    let kdf = Kdf::Pbkdf2(Pbkdf2 {
        c: 1,
        dklen: DKLEN,
        prf: Prf::HmacSha256,
        salt: HexBytes::from(vec![0; 32]),
    });
    let keystore = KeystoreBuilder::new(bls, b"password", String::new()).unwrap();
    let keystore = keystore.kdf(kdf).build().unwrap();
    let write = |name, bytes: &[u8]| fs::write(dir.path().join(name), bytes).unwrap();
    write(CONFIG_FILENAME, definitions.as_bytes());
    write("bls.json", keystore.to_json_string().unwrap().as_bytes());
    write("xmss.json", XMSS_KEYSTORE.as_bytes());
    write("xmss.xmsscache", tree_cache);
    write("xmss.vrfcache", &vrf_cache());
    dir
}

async fn load(dir: &TempDir) -> Result<InitializedValidators, String> {
    let definitions = ValidatorDefinitions::open(dir.path()).unwrap();
    InitializedValidators::from_definitions(definitions, dir.path().into(), <_>::default(), 1)
        .await
        .map_err(|e| format!("{e:?}"))
}

#[tokio::test]
async fn loads_bls_and_xmss_entries() {
    let bls = Keypair::random();
    let dir = dir_with_validators(&bls, &tree_cache());
    let validators = load(&dir).await.unwrap();

    let bls_keys: Vec<_> = validators.iter_voting_pubkeys().collect();
    assert_eq!(bls_keys, [&bls.pk.compress()]);
    let xmss_keys = validators.iter_xmss_signing_methods();
    let xmss_keys: HashMap<_, _> = xmss_keys
        .map(|(key, method)| match method.as_ref() {
            XmssSigningMethod::LocalKeystore {
                key: signer,
                vrf_key,
                ..
            } => {
                let msg = [42; 40];
                let signature = signer.sign(&msg, 0).unwrap();
                assert!(xmss::verify(key, &msg, &signature));
                assert!(lean_vrf::verify_vrf_proof(
                    &vrf_key.root(),
                    0,
                    &vrf_key.proof(0).unwrap()
                ));
                (key.to_string(), None)
            }
            XmssSigningMethod::Web3Signer { signing_url, .. } => {
                (key.to_string(), Some(signing_url.to_string()))
            }
        })
        .collect();
    let url = format!("http://localhost/api/v1/eth2/sign/{REMOTE_XMSS_KEY}");
    let expected = [(XMSS_KEY, None), (REMOTE_XMSS_KEY, Some(url))];
    assert_eq!(
        xmss_keys,
        expected.map(|(k, url)| (k.to_string(), url)).into()
    );

    let error = load(&dir).await.err().unwrap();
    assert!(error.contains("xmss.json.lock"), "{error}");
}

#[tokio::test]
async fn failed_parallel_load_releases_later_keys_before_retry() {
    let dir = dir_with_validators(&Keypair::random(), &tree_cache());
    let config = dir.path().join(CONFIG_FILENAME);
    let original = fs::read_to_string(&config).unwrap();
    let bad_path = dir.path().join("missing.json");
    let invalid = format!(
        "- enabled: true\n  voting_public_key: \"{REMOTE_XMSS_KEY}\"\n  type: local_keystore\n  voting_keystore_path: {}\n  voting_keystore_password: password\n",
        bad_path.display()
    );
    fs::write(&config, format!("{invalid}{original}")).unwrap();

    let error = load(&dir).await.err().unwrap();
    assert!(error.contains("UnableToParseVotingKeystore"), "{error}");
    assert!(!dir.path().join("xmss.json.lock").exists());
    assert!(!dir.path().join("missing.json.lock").exists());

    fs::write(&config, original).unwrap();
    assert_eq!(load(&dir).await.unwrap().num_enabled(), 3);
}

#[tokio::test]
async fn duplicate_local_xmss_key_uses_first_definition() {
    let dir = dir_with_validators(&Keypair::random(), &tree_cache());
    let config = dir.path().join(CONFIG_FILENAME);
    let original = fs::read_to_string(&config).unwrap();
    let (local_xmss, rest) = original.trim_start().split_once("\n- enabled:").unwrap();
    let duplicate = local_xmss.replace("xmss.json", "missing.json");
    fs::write(
        &config,
        format!("{local_xmss}\n{duplicate}\n- enabled:{rest}"),
    )
    .unwrap();
    assert_eq!(load(&dir).await.unwrap().num_enabled(), 3);
}

#[tokio::test]
async fn disables_entries_of_both_kinds() {
    let dir = dir_with_validators(&Keypair::random(), &tree_cache());
    let mut validators = load(&dir).await.unwrap();
    // The entries are a local XMSS key, a BLS key and a remote XMSS key.
    for (i, (bls, xmss)) in [(1, 1), (0, 1), (0, 0)].into_iter().enumerate() {
        validators.as_mut_slice_testing_only()[i].enabled = false;
        validators.update_validators().await.unwrap();
        assert_eq!(validators.iter_voting_pubkeys().count(), bls);
        assert_eq!(validators.iter_xmss_signing_methods().count(), xmss);
        assert_eq!(validators.num_enabled(), bls + xmss);
    }
    for lockfile in ["bls.json.lock", "xmss.json.lock"] {
        assert!(!dir.path().join(lockfile).exists());
    }
}

#[tokio::test]
async fn refuses_a_wrong_tree_cache() {
    let mut other_node = tree_cache();
    other_node[10] ^= 1;
    for (tree_cache, expected) in [
        (&[2, 10][..], "version: 2, supported: 1"),
        (&[1, 11][..], "level: 11, supported: [10, 13, 16]"),
        (&[1, 13, 0][..], "InvalidTreeCache"),
        (&other_node[..], "InvalidTreeCache"),
    ] {
        let dir = dir_with_validators(&Keypair::random(), tree_cache);
        let error = load(&dir).await.err().unwrap();
        assert!(error.contains(expected), "{error}");
    }
}

#[tokio::test]
async fn refuses_an_xmss_keystore_without_a_password() {
    let dir = dir_with_validators(&Keypair::random(), &tree_cache());
    let path = dir.path().join(CONFIG_FILENAME);
    let definitions = fs::read_to_string(&path).unwrap();
    let definitions = definitions.replacen("  voting_keystore_password: password\n", "", 1);
    fs::write(&path, definitions).unwrap();
    let error = load(&dir).await.err().unwrap();
    assert!(error.contains("UnableToReadValidatorPassword"), "{error}");
}

/// So neither key can sign as the other.
#[tokio::test]
async fn refuses_the_keystore_of_the_other_kind() {
    for (from, to) in [("bls.json", "xmss.json"), ("xmss.json", "bls.json")] {
        let dir = dir_with_validators(&Keypair::random(), &tree_cache());
        fs::copy(dir.path().join(from), dir.path().join(to)).unwrap();
        let error = load(&dir).await.err().unwrap();
        assert!(error.contains("UnableToParseVotingKeystore"), "{error}");
    }
}

#[tokio::test]
async fn refuses_wrong_vrf_caches() {
    let dir = dir_with_validators(&Keypair::random(), &tree_cache());
    let path = dir.path().join("xmss.vrfcache");
    let mut corrupt = vrf_cache();
    corrupt[10] ^= 1;
    for (bytes, expected) in [
        (&[1, 13][..], "UnsupportedTreeCacheLevel"),
        (&[1, 16, 0][..], "InvalidTreeCache"),
        (&corrupt[..], "InvalidTreeCache"),
    ] {
        fs::write(&path, bytes).unwrap();
        let error = load(&dir).await.err().unwrap();
        assert!(
            error.contains(expected) && error.contains("xmss.vrfcache"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn rejects_wrong_network_and_public_parameter_before_reading_caches() {
    let dir = dir_with_validators(&Keypair::random(), &[]);
    let definitions = ValidatorDefinitions::open(dir.path()).unwrap();
    let error = InitializedValidators::from_definitions(
        definitions,
        dir.path().into(),
        Default::default(),
        2,
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(
        error,
        initialized_validators::Error::UnableToDecryptKeystore(
            eth2_keystore::Error::PqNetworkOrRoleMismatch
        )
    ));

    // Same password and encrypted seed, with a modified public parameter and a new checksum.
    let wrong_key = XMSS_KEY.replacen("0x33", "0x32", 1);
    let definitions = dir.path().join(CONFIG_FILENAME);
    let yaml = fs::read_to_string(&definitions)
        .unwrap()
        .replace(XMSS_KEY, &wrong_key);
    fs::write(definitions, yaml).unwrap();
    let mut json: serde_json::Value = serde_json::from_str(XMSS_KEYSTORE).unwrap();
    json["pubkey"] = wrong_key[2..].into();
    json["crypto"]["checksum"]["message"] =
        "7f1cd7ba25576e9d785649d7e4298299f15e8a6d1d73e51c9c7e2d90198a847f".into();
    fs::write(dir.path().join("xmss.json"), json.to_string()).unwrap();
    assert!(
        load(&dir)
            .await
            .err()
            .unwrap()
            .contains("XmssPublicParameterMismatch")
    );
}

#[tokio::test]
async fn published_pruned_validator_with_and_without_caches() {
    const KEYSTORE: &str =
        include_str!("../../../crypto/eth2_keystore/tests/erc8519/validator-pruned.json");
    const XMSS_CACHE: &[u8] = include_bytes!("erc8519/pruned.xmsscache");
    const VRF_CACHE: &[u8] = include_bytes!("erc8519/pruned.vrfcache");
    let dir = tempdir().unwrap();
    let path = dir.path().join("validator.json");
    fs::write(&path, KEYSTORE).unwrap();
    let key = eth2_keystore::PqKeystore::from_json_str(KEYSTORE).unwrap();
    let public_key = xmss::XmssPublicKey::from(*key.pubkey());
    fs::write(dir.path().join(CONFIG_FILENAME), format!(
        "- enabled: true\n  voting_public_key: \"{public_key}\"\n  type: local_keystore\n  voting_keystore_path: {}\n  voting_keystore_password: \"𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑\"\n",path.display()
    )).unwrap();
    let load = |allow_devnet_pruning| {
        InitializedValidators::from_definitions(
            ValidatorDefinitions::open(dir.path()).unwrap(),
            dir.path().into(),
            initialized_validators::Config {
                allow_devnet_pruning,
                ..Default::default()
            },
            12345,
        )
    };
    assert!(matches!(
        load(false).await.err(),
        Some(initialized_validators::Error::UnableToDecryptKeystore(
            eth2_keystore::Error::PrunedKeyDisabled
        ))
    ));
    for cached in [false, true] {
        if cached {
            fs::write(path.with_extension("xmsscache"), XMSS_CACHE).unwrap();
            fs::write(path.with_extension("vrfcache"), VRF_CACHE).unwrap();
        }
        let validators = load(true).await.unwrap();
        let (_, method) = validators.iter_xmss_signing_methods().next().unwrap();
        let XmssSigningMethod::LocalKeystore {
            key: signer,
            vrf_key,
            ..
        } = method.as_ref()
        else {
            panic!("expected a local signer")
        };
        assert_eq!(signer.leaf_indices(), 0..=3);
        let message = [42; 40];
        assert!(xmss::verify(
            &public_key,
            &message,
            &signer.sign(&message, 3).unwrap()
        ));
        assert!(signer.sign(&message, 4).is_err());
        for slot in [0, 7] {
            assert!(lean_vrf::verify_vrf_proof(
                key.vrf_root().unwrap(),
                slot.into(),
                &vrf_key.proof(slot).unwrap()
            ));
        }
        assert!(vrf_key.proof(8).is_none());
    }
    for (ext, cache, offset, value) in [
        ("xmsscache", XMSS_CACHE, 2, 1),
        ("xmsscache", XMSS_CACHE, 6, 7),
        ("vrfcache", VRF_CACHE, 6, 3),
    ] {
        let mut wrong = cache.to_vec();
        wrong[offset] = value;
        fs::write(path.with_extension(ext), wrong).unwrap();
        assert!(
            matches!(load(true).await.err(), Some(initialized_validators::Error::InvalidTreeCache(p)) if p == path.with_extension(ext))
        );
        fs::write(path.with_extension(ext), cache).unwrap();
    }
}
