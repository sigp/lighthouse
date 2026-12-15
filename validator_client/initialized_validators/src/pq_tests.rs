//! Loading of the post-quantum signers of validators from ERC-8519 keystores, with the keystore
//! vectors of the ERC. The fixtures name the leanXMSS key of the seed over `XMSS_LEAVES` in
//! place of the 32-byte public key of the vectors.

use super::*;
use account_utils::pq_validator_definitions::XmssLeaves;
use eth2_keystore::{PqAccountSeed, PqError};
use tempfile::TempDir;
use types::xmss_deposit_pubkey;

const SCRYPT: &str = include_str!("pq_fixtures/erc8519-scrypt.json");
const PBKDF2: &str = include_str!("pq_fixtures/erc8519-pbkdf2.json");
const PASSWORD: &str = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑";
const PUBKEY: &str =
    "a7bf79c61f70c4fa58f1ada34499a949a72a7b582800e8e0ff40c6fe75454b44d343a50f126e1d06";
/// The account seed both vectors encrypt, ERC-8517 path `m/5326/3600/1/0/0`.
const ACCOUNT_SEED: [u8; 32] = [
    0x78, 0x89, 0x72, 0x86, 0xa4, 0x17, 0x21, 0x6b, 0x2c, 0x8f, 0xed, 0x70, 0x23, 0x49, 0x67, 0x67,
    0xbf, 0xf0, 0x3e, 0x25, 0xce, 0x19, 0x4c, 0x3c, 0x81, 0x23, 0xab, 0x1a, 0x93, 0xfe, 0xae, 0xd1,
];
const VRF_TREE_DEPTH: usize = 4;
const XMSS_LEAVES: XmssLeaves = XmssLeaves { first: 0, last: 15 };

struct Dirs {
    _root: TempDir,
    validators: PathBuf,
    secrets: PathBuf,
}

/// Lay out one keystore in a directory named by its public key, with its password in the
/// secrets directory.
fn dirs(keystore: &str, password: Option<&str>) -> Dirs {
    let root = tempfile::tempdir().unwrap();
    let validators = root.path().join("keys");
    let secrets = root.path().join("secrets");
    let name = format!("0x{PUBKEY}");
    fs::create_dir_all(validators.join(&name)).unwrap();
    fs::create_dir_all(&secrets).unwrap();
    fs::write(
        validators.join(&name).join("voting-keystore.json"),
        keystore,
    )
    .unwrap();
    if let Some(password) = password {
        fs::write(secrets.join(&name), password).unwrap();
    }
    Dirs {
        _root: root,
        validators,
        secrets,
    }
}

/// The definitions that discovery adds, which have neither `xmss_leaves` nor a
/// `vrf_tree_depth`.
fn discover_incomplete(dirs: &Dirs) -> PqValidatorDefinitions {
    let mut definitions = PqValidatorDefinitions::open_or_default(&dirs.validators).unwrap();
    definitions
        .discover_local_keystores(&dirs.validators, &dirs.secrets)
        .unwrap();
    definitions
}

/// The definitions that discovery adds, completed with the leaves of the XMSS key.
fn discover_without_vrf_tree_depth(dirs: &Dirs) -> PqValidatorDefinitions {
    let mut definitions = discover_incomplete(dirs);
    for definition in definitions.as_mut_slice() {
        definition.xmss_leaves = Some(XMSS_LEAVES);
    }
    definitions
}

/// The definitions that discovery adds, completed with the leaves of the XMSS key and the depth
/// of the VRF tree.
fn discover(dirs: &Dirs) -> PqValidatorDefinitions {
    let mut definitions = discover_without_vrf_tree_depth(dirs);
    for definition in definitions.as_mut_slice() {
        definition.vrf_tree_depth = Some(VRF_TREE_DEPTH);
    }
    definitions
}

async fn bls_validators(
    dirs: &Dirs,
    definitions: Vec<ValidatorDefinition>,
) -> InitializedValidators {
    fs::create_dir_all(&dirs.validators).unwrap();
    InitializedValidators::from_definitions(
        definitions.into(),
        dirs.validators.clone(),
        Config::default(),
    )
    .await
    .unwrap()
}

async fn load_definitions(
    dirs: &Dirs,
    definitions: &PqValidatorDefinitions,
) -> Result<InitializedValidators, Error> {
    let mut validators = bls_validators(dirs, vec![]).await;
    validators.add_pq_validators(definitions).await?;
    Ok(validators)
}

async fn load(dirs: &Dirs) -> Result<InitializedValidators, Error> {
    load_definitions(dirs, &discover(dirs)).await
}

fn xmss_public_key() -> XmssPublicKey {
    format!("0x{PUBKEY}").parse().unwrap()
}

fn mutate(json: &str, from: &str, to: &str) -> String {
    assert_eq!(json.matches(from).count(), 1, "{from}");
    json.replace(from, to)
}

fn refused_as_modified(result: Result<InitializedValidators, Error>) -> bool {
    matches!(
        result,
        Err(Error::UnableToDecryptPqKeystore(
            _,
            PqError::InvalidPassword
        ))
    )
}

/// A signer that is not loaded from a keystore. Its keys are never expanded here.
fn signer(byte: u8) -> Arc<PqSigner> {
    Arc::new(PqSigner::new(
        PqValidatorIdentity::new(XmssPublicKey::from([byte; 40]), None),
        PqSeeds::new(Zeroizing::new([byte; 32]), Zeroizing::new([byte; 32])),
        0..=15,
        VRF_TREE_DEPTH,
    ))
}

/// The definition of a validator with a BLS key, held by a remote signer so that there is no
/// BLS keystore to decrypt.
fn bls_definition(enabled: bool, suggested_fee_recipient: Option<Address>) -> ValidatorDefinition {
    ValidatorDefinition {
        enabled,
        voting_public_key: Keypair::random().pk,
        description: String::new(),
        graffiti: None,
        suggested_fee_recipient,
        gas_limit: None,
        builder_proposals: None,
        builder_boost_factor: None,
        prefer_builder_proposals: None,
        signing_definition: SigningDefinition::Web3Signer(Web3SignerDefinition {
            url: "http://localhost:9000".to_string(),
            root_certificate_path: None,
            request_timeout_ms: None,
            client_identity_path: None,
            client_identity_password: None,
        }),
    }
}

fn validator_pubkey(byte: u8) -> PublicKeyBytes {
    let mut bytes = [byte; 48];
    // A compressed BLS public key has the top bit of its first byte set.
    bytes[0] |= 0x80;
    PublicKeyBytes::deserialize(&bytes).unwrap()
}

#[tokio::test]
async fn pq_keystores_of_both_kdfs_load_through_discovery() {
    for keystore in [SCRYPT, PBKDF2] {
        let dirs = dirs(keystore, Some(PASSWORD));

        // The BLS discovery leaves a version 5 keystore alone.
        let mut bls = ValidatorDefinitions::open_or_create(&dirs.validators).unwrap();
        assert_eq!(
            bls.discover_local_keystores(&dirs.validators, &dirs.secrets)
                .unwrap(),
            0
        );

        let definitions = discover(&dirs);
        assert_eq!(definitions.len(), 1);
        definitions.save(&dirs.validators).unwrap();
        let mut reopened = PqValidatorDefinitions::open_or_default(&dirs.validators).unwrap();
        assert!(reopened.as_slice() == definitions.as_slice());
        // A known keystore is not defined twice.
        assert_eq!(
            reopened
                .discover_local_keystores(&dirs.validators, &dirs.secrets)
                .unwrap(),
            0
        );

        let validators = load(&dirs).await.unwrap();
        assert_eq!(validators.num_enabled(), 1);
        assert_eq!(validators.num_total(), 1);
        // A discovered keystore is for the validator that deposited with its key.
        let registry_pubkey = *validators.iter_voting_pubkeys().next().unwrap();
        assert_eq!(registry_pubkey, xmss_deposit_pubkey(&xmss_public_key()));
        assert!(validators.signing_method(&registry_pubkey).is_none());
        assert_eq!(
            validators
                .validator(&registry_pubkey)
                .unwrap()
                .voting_public_key(),
            None
        );

        let signer = validators.pq_signer(&registry_pubkey).unwrap();
        let expected =
            PqSeeds::from_validator_account_seed(&PqAccountSeed::from_bytes(ACCOUNT_SEED)).unwrap();
        assert_eq!(signer.xmss_public_key(), xmss_public_key());
        assert_eq!(signer.identity().account_index(), Some(0));
        assert_eq!(signer.xmss_seed(), expected.xmss_seed());
        assert_eq!(validators.pq_signers().len(), 1);
        // The keystore names the leanXMSS key that its seed generates.
        assert_eq!(
            signer.xmss_key().map(|xmss_key| xmss_key.public_key()),
            Ok(xmss_public_key())
        );

        // The vectors are for chain ID 1.
        validators.check_pq_network(1).unwrap();
        assert!(validators.check_pq_network(3_151_908).is_err());

        // The keystore stays locked while it is loaded.
        assert!(matches!(load(&dirs).await, Err(Error::Lockfile(_))));
        // Loading the same definitions again adds nothing.
        let mut validators = validators;
        assert_eq!(validators.add_pq_validators(&definitions).await.unwrap(), 0);
        drop(validators);

        // A disabled definition is not loaded, and unloads its signer.
        let mut definitions = definitions;
        definitions.as_mut_slice()[0].enabled = false;
        let validators = load_definitions(&dirs, &definitions).await.unwrap();
        assert_eq!(validators.num_enabled(), 0);
        assert_eq!(validators.num_total(), 1);
    }
}

#[tokio::test]
async fn pq_keystores_with_a_wrong_password_or_modified_secret_are_refused() {
    assert!(refused_as_modified(
        load(&dirs(PBKDF2, Some("not the password"))).await
    ));
    let cipher = "8e4864769eed6c16d233a8f0a3ae8b273d0369f9acc79a562d171ab1b132e1b8";
    let modified = mutate(PBKDF2, cipher, &cipher.replacen("8e", "8f", 1));
    assert!(refused_as_modified(
        load(&dirs(&modified, Some(PASSWORD))).await
    ));
    assert!(matches!(
        load(&dirs(PBKDF2, None)).await,
        Err(Error::MissingPqKeystorePassword(_))
    ));
}

#[tokio::test]
async fn a_definition_without_the_leaves_of_its_xmss_key_is_not_loaded() {
    let dirs = dirs(PBKDF2, Some(PASSWORD));
    // Discovery cannot know the leaves: the keystore does not record them.
    let mut definitions = discover_incomplete(&dirs);
    assert_eq!(definitions.as_slice()[0].xmss_leaves, None);
    definitions.as_mut_slice()[0].vrf_tree_depth = Some(VRF_TREE_DEPTH);
    assert!(matches!(
        load_definitions(&dirs, &definitions).await,
        Err(Error::MissingPqXmssLeaves(key)) if key == xmss_public_key()
    ));
}

#[tokio::test]
async fn a_definition_without_the_depth_of_its_vrf_tree_is_not_loaded() {
    let dirs = dirs(PBKDF2, Some(PASSWORD));
    // Discovery cannot know the depth: the keystore does not record it.
    let mut definitions = discover_without_vrf_tree_depth(&dirs);
    assert_eq!(definitions.as_slice()[0].vrf_tree_depth, None);
    assert!(matches!(
        load_definitions(&dirs, &definitions).await,
        Err(Error::MissingPqVrfTreeDepth(key)) if key == xmss_public_key()
    ));

    // A tree is at most as deep as the tree of the spec.
    let too_deep = types::consts::pq::VRF_TREE_DEPTH + 1;
    definitions.as_mut_slice()[0].vrf_tree_depth = Some(too_deep);
    assert!(matches!(
        load_definitions(&dirs, &definitions).await,
        Err(Error::InvalidPqVrfTreeDepth { xmss_public_key: key, vrf_tree_depth })
            if key == xmss_public_key() && vrf_tree_depth == too_deep
    ));

    // A definition that is disabled is not loaded, so it needs no depth.
    let mut disabled = discover_without_vrf_tree_depth(&dirs);
    disabled.as_mut_slice()[0].enabled = false;
    let validators = load_definitions(&dirs, &disabled).await.unwrap();
    assert_eq!(validators.num_enabled(), 0);

    // The keystore loads once its definition gives the depth.
    definitions.as_mut_slice()[0].vrf_tree_depth = Some(VRF_TREE_DEPTH);
    assert_eq!(
        load_definitions(&dirs, &definitions)
            .await
            .unwrap()
            .num_enabled(),
        1
    );
}

#[tokio::test]
async fn pq_keystores_with_another_identity_role_or_path_are_refused() {
    // The keystore file is swapped for one naming another public key after its definition
    // was written.
    let dirs_swapped = dirs(PBKDF2, Some(PASSWORD));
    let definitions = discover(&dirs_swapped);
    let mut other_pubkey = PUBKEY.to_owned();
    other_pubkey.replace_range(..2, if PUBKEY.starts_with("00") { "01" } else { "00" });
    let other = mutate(PBKDF2, PUBKEY, &other_pubkey);
    fs::write(&definitions.as_slice()[0].voting_keystore_path, other).unwrap();
    let mut validators = bls_validators(&dirs_swapped, vec![]).await;
    assert!(matches!(
        validators.add_pq_validators(&definitions).await,
        Err(Error::PqPublicKeyMismatch { .. })
    ));
    assert_eq!(validators.num_enabled(), 0);

    // A builder account decrypts, since the path is not covered by the checksum, and is
    // refused by the role check.
    let builder = mutate(PBKDF2, "m/5326/3600/1/0/0", "m/5326/3600/1/1/0");
    let validators = load(&dirs(&builder, Some(PASSWORD))).await.unwrap();
    assert!(validators.check_pq_network(1).is_err());

    // Paths that are not ERC-8517 account paths are not valid keystores: discovery skips
    // them, and a definition that names one fails to load.
    for path in ["m/12381/3600/0/0/0", "m/5326/3600/1/0", "m/5326/3600/0/0/0"] {
        let invalid = mutate(PBKDF2, "m/5326/3600/1/0/0", path);
        let dirs_invalid = dirs(&invalid, Some(PASSWORD));
        assert!(discover(&dirs_invalid).is_empty(), "{path}");
        let mut definitions = discover(&dirs_swapped).as_slice().to_vec();
        definitions[0].voting_keystore_path = dirs_invalid
            .validators
            .join(format!("0x{PUBKEY}"))
            .join("voting-keystore.json");
        assert!(
            matches!(
                load_definitions(&dirs_invalid, &definitions.into()).await,
                Err(Error::UnableToParsePqKeystore(..))
            ),
            "{path}"
        );
    }
}

#[tokio::test]
async fn a_definition_can_name_the_validator_that_registered_its_key() {
    let dirs = dirs(PBKDF2, Some(PASSWORD));
    let registered = validator_pubkey(1);
    let fee_recipient = Address::repeat_byte(7);
    let mut definitions = discover(&dirs);
    {
        let definition = &mut definitions.as_mut_slice()[0];
        definition.validator_pubkey = Some(registered);
        definition.vrf_tree_depth = Some(VRF_TREE_DEPTH);
        definition.suggested_fee_recipient = Some(fee_recipient);
    }

    // The validator has no BLS keystore here, so it is initialized with the settings of the
    // definition, under the name of the validator and not under that of the key.
    let validators = load_definitions(&dirs, &definitions).await.unwrap();
    assert_eq!(
        validators.iter_voting_pubkeys().collect::<Vec<_>>(),
        [&registered]
    );
    assert_eq!(
        validators
            .pq_signer(&registered)
            .map(|signer| signer.xmss_public_key()),
        Some(xmss_public_key())
    );
    assert_eq!(
        validators.suggested_fee_recipient(&registered),
        Some(fee_recipient)
    );
    assert!(validators.signing_method(&registered).is_none());
    drop(validators);

    // A validator that also has a BLS signing method here keeps it, with its settings, and
    // gets the signer next to it.
    let bls_fee_recipient = Address::repeat_byte(8);
    let enabled = bls_definition(true, Some(bls_fee_recipient));
    let bls_pubkey = enabled.voting_public_key.compress();
    definitions.as_mut_slice()[0].validator_pubkey = Some(bls_pubkey);
    let mut validators = bls_validators(&dirs, vec![enabled]).await;
    assert!(validators.pq_signer(&bls_pubkey).is_none());
    assert_eq!(validators.add_pq_validators(&definitions).await.unwrap(), 1);
    assert_eq!(validators.num_enabled(), 1);
    assert_eq!(validators.num_total(), 1);
    assert!(validators.signing_method(&bls_pubkey).is_some());
    assert_eq!(
        validators
            .pq_signer(&bls_pubkey)
            .map(|signer| signer.xmss_public_key()),
        Some(xmss_public_key())
    );
    assert_eq!(
        validators.suggested_fee_recipient(&bls_pubkey),
        Some(bls_fee_recipient)
    );
    drop(validators);

    // A validator that is disabled in the BLS definitions stays disabled.
    let disabled = bls_definition(false, None);
    definitions.as_mut_slice()[0].validator_pubkey = Some(disabled.voting_public_key.compress());
    let mut validators = bls_validators(&dirs, vec![disabled]).await;
    assert_eq!(validators.add_pq_validators(&definitions).await.unwrap(), 0);
    assert_eq!(validators.num_enabled(), 0);
    assert_eq!(validators.num_total(), 1);
}

#[tokio::test]
async fn an_xmss_key_signs_for_one_validator_and_a_validator_has_one_signer() {
    let dirs = dirs(PBKDF2, Some(PASSWORD));

    // Two definitions for one key, or for one validator, are refused before any keystore is
    // opened.
    let definition = discover(&dirs).as_slice()[0].clone();
    let mut same_key = definition.clone();
    same_key.validator_pubkey = Some(validator_pubkey(1));
    assert!(matches!(
        load_definitions(&dirs, &vec![definition.clone(), same_key].into()).await,
        Err(Error::DuplicatePqPublicKey(key)) if key == xmss_public_key()
    ));
    let mut same_validator = definition.clone();
    same_validator.xmss_public_key = XmssPublicKey::from([3; 40]);
    same_validator.validator_pubkey = Some(definition.registry_pubkey());
    assert!(matches!(
        load_definitions(&dirs, &vec![definition.clone(), same_validator].into()).await,
        Err(Error::DuplicatePqSigner(pubkey)) if pubkey == definition.registry_pubkey()
    ));

    // A signer that is not loaded from a keystore initializes the validator it is for.
    let mut validators = bls_validators(&dirs, vec![]).await;
    let (first, second) = (validator_pubkey(1), validator_pubkey(2));
    validators.set_pq_signer(first, signer(1)).unwrap();
    assert_eq!(validators.num_enabled(), 1);
    assert_eq!(
        validators
            .pq_signer(&first)
            .map(|signer| signer.xmss_public_key()),
        Some(XmssPublicKey::from([1; 40]))
    );
    assert!(validators.pq_signer(&second).is_none());
    validators.check_pq_network(1).unwrap();

    assert!(matches!(
        validators.set_pq_signer(first, signer(2)),
        Err(Error::DuplicatePqSigner(pubkey)) if pubkey == first
    ));
    assert!(matches!(
        validators.set_pq_signer(second, signer(1)),
        Err(Error::DuplicatePqPublicKey(key)) if key == XmssPublicKey::from([1; 40])
    ));
    assert_eq!(validators.num_enabled(), 1);
    validators.set_pq_signer(second, signer(2)).unwrap();
    assert_eq!(validators.pq_signers().len(), 2);
}
