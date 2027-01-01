use account_utils::validator_definitions::{CONFIG_FILENAME, ValidatorDefinitions};
use bls::Keypair;
use eth2_keystore::json_keystore::{HexBytes, Kdf, Pbkdf2, Prf};
use eth2_keystore::{DKLEN, KeystoreBuilder};
use initialized_validators::InitializedValidators;
use signing_method::XmssSigningMethod;
use std::collections::HashMap;
use std::fs;
use tempfile::{TempDir, tempdir};
use types::ChainSpec;

const XMSS_KEY: &str =
    "0x339e9836c5d85a099cd0f35afe9e64f0831975cda8ff4b2120d2d6c40ca8429815f839e46350b0c4";

const REMOTE_XMSS_KEY: &str =
    "0x11111111111111111111111111111111111111111111111111111111111111111111111111111111";

/// The keystore of `XMSS_KEY`. Its KDF is weak to keep the tests fast.
const XMSS_KEYSTORE: &str = include_str!("xmss_keystore.json");

/// The start of the tree cache of `XMSS_KEY`: version, level, first and last leaf,
/// and the node of the first leaves.
const TREE_CACHE_START: [u8; 30] = [
    1, 13, 0, 0, 0, 0, 255, 255, 255, 255, 114, 12, 202, 180, 141, 32, 150, 11, 250, 33, 105, 56,
    63, 37, 219, 234, 190, 106, 207, 180,
];

/// The other nodes are zeros in place of the real ones, which take hours to compute.
fn tree_cache() -> Vec<u8> {
    let mut tree_cache = vec![0; 10 + (20 << 19)];
    tree_cache[..30].copy_from_slice(&TREE_CACHE_START);
    tree_cache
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
    dir
}

async fn load(dir: &TempDir) -> Result<InitializedValidators, String> {
    load_on(dir, &ChainSpec::mainnet()).await
}

async fn load_on(dir: &TempDir, spec: &ChainSpec) -> Result<InitializedValidators, String> {
    let definitions = ValidatorDefinitions::open(dir.path()).unwrap();
    InitializedValidators::from_definitions(definitions, dir.path().into(), <_>::default(), spec)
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
            XmssSigningMethod::LocalKeystore { .. } => (key.to_string(), None),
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
    let mut other_range = tree_cache();
    other_range[2] = 1;
    let mut other_node = tree_cache();
    other_node[10] ^= 1;
    for (tree_cache, expected) in [
        (&[2, 13][..], "version: 2, supported: 1"),
        (&[1, 10][..], "level: 10, supported: 13"),
        (&TREE_CACHE_START[..], "InvalidTreeCache"),
        (&other_range[..], "InvalidTreeCache"),
        (&other_node[..], "InvalidTreeCache"),
    ] {
        let dir = dir_with_validators(&Keypair::random(), tree_cache);
        let error = load(&dir).await.err().unwrap();
        assert!(error.contains(expected), "{error}");
    }
}

#[tokio::test]
async fn refuses_a_keystore_of_another_network_or_role_or_range() {
    // The keystore is refused before this wrong tree cache is read.
    let dir = dir_with_validators(&Keypair::random(), &[]);
    let mut spec = ChainSpec::mainnet();
    spec.deposit_chain_id = 2;
    let error = load_on(&dir, &spec).await.err().unwrap();
    assert!(error.contains("WrongChainId"), "{error}");

    let keystore: serde_json::Value = serde_json::from_str(XMSS_KEYSTORE).unwrap();
    let mut builder = keystore.clone();
    builder["role"] = 1.into();
    builder.as_object_mut().unwrap().remove("vrf_root");
    let mut few_leaves = keystore.clone();
    few_leaves["xmss_log_lifetime"] = 31.into();
    let mut few_slots = keystore.clone();
    few_slots["vrf_log_lifetime"] = 31.into();
    for (mut keystore, checksum, expected) in [
        (
            builder,
            "9a3c778f01d4908900dacf02c7a6dbf0f600ba321ce6d71d9cacb38e95e1d745",
            "BuilderKeystore",
        ),
        (
            few_leaves,
            "4ea024cd244c4660400d888f29a0d2eb3f71a8bd973d70b56ba4a0629524d754",
            "PrunedKeystore",
        ),
        (
            few_slots,
            "660318f4d8c76ac3b74125806814e50b2b9c510210d9b30d3bc9c6f5dbd77c9e",
            "PrunedKeystore",
        ),
    ] {
        keystore["crypto"]["checksum"]["message"] = checksum.into();
        fs::write(dir.path().join("xmss.json"), keystore.to_string()).unwrap();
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
