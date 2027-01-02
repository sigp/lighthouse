//! Test cases taken from ERC-8519 at commit 6604c3ba.

#![cfg(test)]
#![cfg(not(debug_assertions))]

use eth2_keystore::{Error, PqAccountSeed, PqKeystore, ROLE_BUILDER, ROLE_VALIDATOR};
use serde_json::Value;

const PASSWORD: &[u8] = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑".as_bytes();
const ACCOUNT_SEED: &str = "ee1d40066f53bd0d20a88ab57c1280de92664310e9d761cbbdaeca74a4f423ee";
const PUBKEY: &str =
    "a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f";
const VRF_ROOT: &str =
    "52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f";
const BUILDER_ACCOUNT_SEED: &str =
    "470b58a1f4c83393bb23a1624580572e97498ee71db90638020242ba5e32dfb8";
const BUILDER_PUBKEY: &str =
    "ab64f6242ab6f940b5aef800a76804a47858437b985486d0f4e0a1d95a0e2042faa5c5693cd3702c";

const SCRYPT_VECTOR: &str = r#"{
    "crypto": {
        "kdf": {
            "function": "scrypt",
            "params": {
                "dklen": 64,
                "n": 262144,
                "p": 1,
                "r": 8,
                "salt": "cf891b609508bcbb105fd9147f881d9c9e195e1bbd5817b7185be614015de811"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "65b3997a19b966955ccbcbc6ceacb60c8cd0aaddb85d3bc9b19de0d5f4c74bbb"
        },
        "cipher": {
            "function": "aes-256-ctr",
            "params": {
                "iv": "757fb40f98a9654c92ac2497f32d3e46"
            },
            "message": "1eff6e1449779c95f5d2c99d3eb9d6a9a741fdbb8b0cb5a8cec360a4ebf343e1"
        }
    },
    "description": "This is a test keystore that uses scrypt to secure the secret.",
    "scheme": "leanxmss",
    "chain_id": 1,
    "role": 0,
    "pubkey": "a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f",
    "vrf_root": "52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f",
    "path": "m/5326/3600/1/0/0/0",
    "uuid": "8c5b9f4a-2f0e-4b6d-9a3c-1e7d5f2b8a60",
    "version": 5
}"#;

const PBKDF2_VECTOR: &str = r#"{
    "crypto": {
        "kdf": {
            "function": "pbkdf2",
            "params": {
                "dklen": 64,
                "c": 262144,
                "prf": "hmac-sha256",
                "salt": "794c69e6325692f74cfa6c9c5ec9c9675e5d6027a02acf6152fffc5924cec4eb"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "ad26a4489b8010e3bfe4f102e2686fe16f6a4a9e3efdcbc4a26836723e8cb30f"
        },
        "cipher": {
            "function": "aes-256-ctr",
            "params": {
                "iv": "9e52c11a7896584fcb7adced787c1b07"
            },
            "message": "1351dd9ec0b3b38451fb2873e62caea09e200ec01c9f2fb8243dd27c6ada90bb"
        }
    },
    "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
    "scheme": "leanxmss",
    "chain_id": 1,
    "role": 0,
    "pubkey": "a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f",
    "vrf_root": "52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f",
    "path": "m/5326/3600/1/0/0/0",
    "uuid": "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
    "version": 5
}"#;

const BUILDER_VECTOR: &str = r#"{
    "crypto": {
        "kdf": {
            "function": "pbkdf2",
            "params": {
                "dklen": 64,
                "c": 262144,
                "prf": "hmac-sha256",
                "salt": "e1c1abd3a7d8834ed4cbc2a3fc06c25c069b436d8ec3245ced8ebba9c2ba7288"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "ac27fcb66a942c3a144363b55a168e6cb68b0e98c70a24d930eb87f18df44190"
        },
        "cipher": {
            "function": "aes-256-ctr",
            "params": {
                "iv": "8464b4ab65957a6ff69e6f86664e876f"
            },
            "message": "67d50f570d7397a9248f459ec6fedc95befca08af74fa59bc73bdddf09dcaa7a"
        }
    },
    "description": "This is a test keystore for a builder that uses PBKDF2 to secure the secret.",
    "scheme": "leanxmss",
    "chain_id": 1,
    "role": 1,
    "pubkey": "ab64f6242ab6f940b5aef800a76804a47858437b985486d0f4e0a1d95a0e2042faa5c5693cd3702c",
    "path": "m/5326/3600/1/1/0/0",
    "uuid": "4cd4b4de-6875-4032-95e6-0c0920d4ea32",
    "version": 5
}"#;

#[test]
fn erc8519_vectors() {
    for (json, expected_seed, pubkey, vrf_root) in [
        (SCRYPT_VECTOR, ACCOUNT_SEED, PUBKEY, Some(VRF_ROOT)),
        (PBKDF2_VECTOR, ACCOUNT_SEED, PUBKEY, Some(VRF_ROOT)),
        (BUILDER_VECTOR, BUILDER_ACCOUNT_SEED, BUILDER_PUBKEY, None),
    ] {
        let keystore = PqKeystore::from_json_str(json).unwrap();
        assert_eq!(hex::encode(keystore.pubkey()), pubkey);
        assert_eq!(keystore.chain_id(), 1);
        assert_eq!(keystore.xmss_log_lifetime(), 32);
        let role = vrf_root.map_or(ROLE_BUILDER, |_| ROLE_VALIDATOR);
        assert_eq!(keystore.role(), role);
        let vrf = keystore.vrf().map(|(root, b)| (hex::encode(root), b));
        assert_eq!(vrf, vrf_root.map(|root| (root.to_string(), 32)));
        let account_seed = keystore.decrypt(PASSWORD).unwrap();
        assert_eq!(hex::encode(account_seed.as_bytes()), expected_seed);
        assert_eq!(
            keystore.decrypt(b"wrong password").err(),
            Some(Error::InvalidPasswordOrModifiedKeystore)
        );
        assert_eq!(
            serde_json::from_str::<Value>(&keystore.to_json_string().unwrap()).unwrap(),
            serde_json::from_str::<Value>(json).unwrap()
        );
    }
}

/// `json` with each pair of `changes` replaced.
fn modified(json: &str, changes: &[(&str, &str)]) -> Result<PqKeystore, Error> {
    let mut json = json.to_string();
    for (from, to) in changes {
        assert!(json.contains(from), "{from}");
        json = json.replacen(from, to, 1);
    }
    PqKeystore::from_json_str(&json)
}

/// The cases of "Checksum and context checks" in ERC-8519, and more.
#[test]
fn checksum_and_context_checks() {
    let vrf_root = format!("    \"vrf_root\": \"{VRF_ROOT}\",\n");
    let no_path = ("m/5326/3600/1/0/0/0", "");
    for (changes, expected) in [
        (&[no_path][..], Ok(())),
        (&[("7c1b07", "7c1b06")], Err("checksum")),
        (&[("\"52ab", "\"53ab")], Err("checksum")),
        (&[("\"a026", "\"a126")], Err("checksum")),
        (
            &[no_path, ("\"chain_id\": 1", "\"chain_id\": 2")],
            Err("checksum"),
        ),
        (
            &[no_path, ("\"role\": 0", "\"role\": 1"), (&vrf_root, "")],
            Err("checksum"),
        ),
        // The checksum matches, but the path is refused before: it is the one of another network or role.
        (&[("3600/1/0/0/0", "3600/2/0/0/0")], Err("path")),
        (&[("3600/1/0/0/0", "3600/1/1/0/0")], Err("path")),
        // Not the path of a generation of an account.
        (&[("3600/1/0/0/0", "3600/1/0/0")], Err("path")),
        (&[("3600/1/0/0/0", "3600/1/0/0/")], Err("path")),
        (&[("3600/1/0/0/0", "3600/1/0//0")], Err("path")),
        (&[("3600/1/0/0/0", "3600/1/0/0/+1")], Err("path")),
        (&[("3600/1/0/0/0", "3600/1/0/0/0/0")], Err("path")),
        (&[("3600/1/0/0/0", "3600/1/0/0/2147483648")], Err("path")),
        (&[("3600/1/0/0/0", "3600/1/0/2147483648/0")], Err("path")),
        (&[("m/5326", "m/12381")], Err("path")),
        (
            &[("3600/1/0/0/0", "3600/1/0/2147483647/2147483647")],
            Ok(()),
        ),
    ] {
        let keystore = modified(PBKDF2_VECTOR, changes);
        let result = match keystore.and_then(|keystore| keystore.decrypt(PASSWORD)) {
            Ok(_) => Ok(()),
            Err(Error::InvalidPasswordOrModifiedKeystore) => Err("checksum"),
            Err(Error::InvalidJson(_)) => Err("path"),
            Err(other) => panic!("{changes:?}: {other:?}"),
        };
        assert_eq!(result, expected, "{changes:?}");
    }

    let (validator, builder) = ("\"role\": 0,", "\"role\": 1,");
    for (json, changes) in [
        (PBKDF2_VECTOR, &[(&vrf_root[..], "")][..]),
        (PBKDF2_VECTOR, &[(validator, builder)]),
        (PBKDF2_VECTOR, &[(validator, "\"role\": 2,")]),
        (PBKDF2_VECTOR, &[("\"chain_id\": 1", "\"chain_id\": 0")]),
        (
            PBKDF2_VECTOR,
            &[("\"chain_id\": 1", "\"chain_id\": 2147483648")],
        ),
        (
            PBKDF2_VECTOR,
            &[(validator, "\"role\": 0, \"xmss_log_lifetime\": 33,")],
        ),
        (
            PBKDF2_VECTOR,
            &[(validator, "\"role\": 0, \"vrf_log_lifetime\": 33,")],
        ),
        (
            PBKDF2_VECTOR,
            &[(validator, "\"role\": 0, \"vrf_log_lifetime\": 32.0,")],
        ),
        (BUILDER_VECTOR, &[(builder, validator)]),
        (
            BUILDER_VECTOR,
            &[(builder, "\"role\": 1, \"vrf_root\": \"\",")],
        ),
        (
            BUILDER_VECTOR,
            &[(builder, &format!("{builder} {vrf_root}"))],
        ),
        (
            BUILDER_VECTOR,
            &[(builder, "\"role\": 1, \"vrf_log_lifetime\": 32,")],
        ),
    ] {
        match modified(json, changes) {
            Err(Error::InvalidJson(_)) => {}
            other => panic!("{changes:?}: {other:?}"),
        }
    }
}

#[test]
fn explicit_full_log_lifetimes() {
    for lifetimes in [
        "\"xmss_log_lifetime\": 32,",
        "\"vrf_log_lifetime\": 32,",
        "\"xmss_log_lifetime\": 32, \"vrf_log_lifetime\": 32,",
    ] {
        let role = "\"role\": 0,";
        let keystore = modified(PBKDF2_VECTOR, &[(role, &format!("{role} {lifetimes}"))]).unwrap();
        assert!(keystore.decrypt(PASSWORD).is_ok(), "{lifetimes}");
        let json = keystore.to_json_string().unwrap();
        assert_eq!(PqKeystore::from_json_str(&json).unwrap(), keystore);
    }
}

/// The cases of "Pruned keys" in ERC-8519.
#[test]
fn pruned_keys() {
    let pruned = |json: &str, fields: &[(&str, Value)]| {
        let mut json: Value = serde_json::from_str(json).unwrap();
        json["chain_id"] = 12345.into();
        json["path"] = "".into();
        for (pointer, value) in fields {
            match json.pointer_mut(pointer) {
                Some(field) => *field = value.clone(),
                None => json[&pointer[1..]] = value.clone(),
            }
        }
        json
    };
    let validator = pruned(
        PBKDF2_VECTOR,
        &[
            ("/crypto/kdf/params/salt", "12".repeat(32).into()),
            ("/crypto/cipher/params/iv", "13".repeat(16).into()),
            (
                "/crypto/cipher/message",
                "07bd9f1d5e28ee0b3bc1ec6865b5ef2e6320361067cfdeab6e332c20cdf03ff2".into(),
            ),
            (
                "/crypto/checksum/message",
                "68769b65992a311387fa0bc46feba4349910523be351662223691c6e280974b1".into(),
            ),
            (
                "/pubkey",
                "e286c0b665d14c236e86e5bb44eecb2d059c40fb31264802dba2ecbe51cb73385e36bc95a8d91b54"
                    .into(),
            ),
            (
                "/vrf_root",
                "365fafdde7525be731d78ac0bfdafb8cb593515d31a6052319eda46c5613efdb41fd9cb5c8cf4654"
                    .into(),
            ),
            ("/xmss_log_lifetime", 2.into()),
            ("/vrf_log_lifetime", 3.into()),
        ],
    );
    let builder = pruned(
        BUILDER_VECTOR,
        &[
            ("/crypto/kdf/params/salt", "23".repeat(32).into()),
            ("/crypto/cipher/params/iv", "24".repeat(16).into()),
            (
                "/crypto/cipher/message",
                "72010aeaf8bdf023d464fb08fe87db25225381b7ac198ce564b00f21bb3375dd".into(),
            ),
            (
                "/crypto/checksum/message",
                "61e58cf2fa46719562c9c353a4ce280d6ef065231f5683a29050d31bea1a7012".into(),
            ),
            (
                "/pubkey",
                "d96d94d22b79eb7a912ac4a314495a0e1e27800e7d421b3b5c20c4cff0c6dbcdac4ecc0907c54180"
                    .into(),
            ),
            ("/xmss_log_lifetime", 0.into()),
        ],
    );
    let only_vrf = pruned(
        PBKDF2_VECTOR,
        &[
            (
                "/crypto/checksum/message",
                "b861fe008358583660b41aea10c51285759e6b6149ff4a5a7cb7be8f8f61ab1e".into(),
            ),
            (
                "/vrf_root",
                "382188edb4f959de81718ddfd64528126d5283799071f4ea6ed4f7bab0c5593969cc997906c03978"
                    .into(),
            ),
            ("/vrf_log_lifetime", 0.into()),
        ],
    );
    for (json, seed, xmss, vrf) in [
        (&validator, "11".repeat(32), 2, Some(3)),
        (&builder, "22".repeat(32), 0, None),
        (&only_vrf, ACCOUNT_SEED.to_string(), 32, Some(0)),
    ] {
        let keystore = PqKeystore::from_json_str(&json.to_string()).unwrap();
        assert_eq!(
            hex::encode(keystore.decrypt(PASSWORD).unwrap().as_bytes()),
            seed
        );
        assert_eq!(keystore.xmss_log_lifetime(), xmss);
        assert_eq!(keystore.vrf().map(|(_, log_lifetime)| log_lifetime), vrf);
        assert_eq!(&serde_json::to_value(&keystore).unwrap(), json);
    }

    // The checksum covers the lifetimes, also when they are removed.
    for (json, field) in [
        (&validator, "xmss_log_lifetime"),
        (&validator, "vrf_log_lifetime"),
        (&builder, "xmss_log_lifetime"),
        (&only_vrf, "vrf_log_lifetime"),
    ] {
        for value in [Some(1), None] {
            let mut json = json.clone();
            match value {
                Some(value) => json[field] = value.into(),
                None => {
                    json.as_object_mut().unwrap().remove(field).unwrap();
                }
            }
            let keystore = PqKeystore::from_json_str(&json.to_string()).unwrap();
            assert_eq!(
                keystore.decrypt(PASSWORD).err(),
                Some(Error::InvalidPasswordOrModifiedKeystore),
                "{field} {value:?}"
            );
        }
    }
}

#[test]
fn malformed_keystores() {
    for (from, to) in [
        ("\"version\": 5", "\"version\": 4"),
        ("leanxmss", "leansphincs"),
        ("aes-256-ctr", "aes-128-ctr"),
        ("9e52c11a7896584fcb7adced787c1b07", "9e52c11a7896584f"),
        ("1351dd9ec0b3b384", "1351dd9ec0b3"),
        ("a0269a5e0a6e", "0xa0269a5e0a6e"),
        ("a0269a5e0a6e", "a0269a5e0a"),
    ] {
        assert!(PBKDF2_VECTOR.contains(from));
        match PqKeystore::from_json_str(&PBKDF2_VECTOR.replacen(from, to, 1)) {
            Err(Error::InvalidJson(_)) => {}
            other => panic!("{to}: {other:?}"),
        }
    }
    for (json, error) in [
        (SCRYPT_VECTOR, Error::InvalidScryptParam),
        (PBKDF2_VECTOR, Error::InvalidPbkdf2Param),
    ] {
        let json = json.replace("\"dklen\": 64", "\"dklen\": 32");
        let keystore = PqKeystore::from_json_str(&json).unwrap();
        assert_eq!(keystore.decrypt(PASSWORD).err(), Some(error));
    }
    let json = PBKDF2_VECTOR.replace(r#""function": "pbkdf2""#, r#""function": "scrypt""#);
    match PqKeystore::from_json_str(&json).unwrap().decrypt(PASSWORD) {
        Err(Error::InvalidJson(_)) => {}
        other => panic!("{:?}", other.err()),
    }
}

#[test]
fn encrypt_round_trip() {
    let account_seed = PqAccountSeed::from_bytes([1; 32]);
    let path = "m/5326/3600/1/0/63/2";
    let vrf = Some(([3; 40], 5));
    let encrypt_for = |password, chain_id, vrf| {
        PqKeystore::encrypt(
            &account_seed,
            password,
            [2; 40],
            chain_id,
            4,
            vrf,
            path.into(),
        )
    };
    let encrypt = |password| encrypt_for(password, 1, vrf);
    // Control characters are not part of a password.
    for empty in [&b""[..], b"\n"] {
        assert_eq!(encrypt(empty).err(), Some(Error::EmptyPassword));
    }
    // `path` is the one of a validator of network 1.
    for (chain_id, vrf) in [(2, vrf), (1, None)] {
        match encrypt_for(PASSWORD, chain_id, vrf) {
            Err(Error::InvalidJson(_)) => {}
            other => panic!("{chain_id} {vrf:?}: {other:?}"),
        }
    }

    let json = encrypt(PASSWORD).unwrap().to_json_string().unwrap();
    assert!(json.contains(r#""params":{"dklen":64,"n":262144,"r":8,"p":1,"salt":"#));
    assert!(json.contains(path));
    let keystore = PqKeystore::from_json_str(&json).unwrap();
    assert_eq!(keystore.pubkey(), &[2; 40]);
    assert_eq!(keystore.chain_id(), 1);
    assert_eq!(keystore.role(), ROLE_VALIDATOR);
    assert_eq!(keystore.xmss_log_lifetime(), 4);
    assert_eq!(keystore.vrf(), Some((&[3; 40], 5)));
    assert_eq!(
        keystore.decrypt(PASSWORD).unwrap().as_bytes(),
        account_seed.as_bytes()
    );

    let [first, second] =
        [(); 2].map(|()| serde_json::to_value(encrypt(PASSWORD).unwrap()).unwrap());
    for random in ["/crypto/kdf/params/salt", "/crypto/cipher/params/iv"] {
        assert_ne!(first.pointer(random), second.pointer(random));
    }
}
