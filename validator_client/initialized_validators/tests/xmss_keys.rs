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
    "0x339e9836c5d85a099cd0f35afe9e64f0831975cd310a2085e2f7215762566dbb1bd38cd14a458361";

const REMOTE_XMSS_KEY: &str =
    "0x11111111111111111111111111111111111111111111111111111111111111111111111111111111";

/// The keystore of `XMSS_KEY`. Its KDF is weak to keep the tests fast.
const XMSS_KEYSTORE: &str = include_str!("xmss_keystore.json");

/// The start of the tree cache of `XMSS_KEY`: version, level, and the node of the first leaves.
const TREE_CACHE_START: [u8; 22] = [
    1, 10, 92, 152, 186, 226, 221, 221, 108, 139, 212, 214, 248, 90, 166, 28, 188, 104, 222, 240,
    3, 188,
];

/// The other nodes are zeros in place of the real ones, which take hours to compute.
fn tree_cache() -> Vec<u8> {
    let mut tree_cache = vec![0; 2 + (20 << 22)];
    tree_cache[..22].copy_from_slice(&TREE_CACHE_START);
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
    write("xmss.treecache", tree_cache);
    dir
}

async fn load(dir: &TempDir) -> Result<InitializedValidators, String> {
    let definitions = ValidatorDefinitions::open(dir.path()).unwrap();
    InitializedValidators::from_definitions(definitions, dir.path().into(), <_>::default())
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
    let mut other_node = tree_cache();
    other_node[2] ^= 1;
    for (tree_cache, expected) in [
        (&[2, 10][..], "version: 2, supported: 1"),
        (&[1, 11][..], "level: 11, supported: 10"),
        (&TREE_CACHE_START[..], "InvalidTreeCache"),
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
