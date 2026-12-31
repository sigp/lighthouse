//! Test cases taken from ERC-8519 at ethereum/ERCs commit 6604c3ba0df3.

#![cfg(test)]
#![cfg(not(debug_assertions))]

use eth2_keystore::{Error, PqAccountSeed, PqKeystore, PqRole};

const PASSWORD: &[u8] = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑".as_bytes();
const ACCOUNT_SEED: &str = "ee1d40066f53bd0d20a88ab57c1280de92664310e9d761cbbdaeca74a4f423ee";
const PUBKEY: &str =
    "a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f";

const SCRYPT_VECTOR: &str = include_str!("erc8519/validator-scrypt.json");
const PBKDF2_VECTOR: &str = include_str!("erc8519/validator-pbkdf2.json");
const BUILDER_VECTOR: &str = include_str!("erc8519/builder-pbkdf2.json");

#[test]
fn erc8519_vectors() {
    for json in [SCRYPT_VECTOR, PBKDF2_VECTOR] {
        let keystore = PqKeystore::from_json_str(json).unwrap();
        assert_eq!(hex::encode(keystore.pubkey()), PUBKEY);
        let account_seed = keystore.decrypt(PASSWORD, 1, PqRole::Validator).unwrap();
        assert_eq!(hex::encode(account_seed.as_bytes()), ACCOUNT_SEED);
        assert_eq!(
            hex::encode(*account_seed.vrf_seed()),
            "e1519a65ee50baa9d450c011348cc35676a172de941b5f38b627e104001ede12"
        );
        assert_eq!(
            hex::encode(*account_seed.xmss_seed()),
            "ba3b36677abd2e43ea745ce0e5edb213f30ed7d9e57d12af13108bfca66f4143"
        );
        assert_eq!(
            keystore
                .decrypt(b"wrong password", 1, PqRole::Validator)
                .err(),
            Some(Error::InvalidPasswordOrModifiedKeystore)
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&keystore.to_json_string().unwrap()).unwrap(),
            serde_json::from_str::<serde_json::Value>(json).unwrap()
        );
    }
}

#[test]
fn builder_vector() {
    let ks = PqKeystore::from_json_str(BUILDER_VECTOR).unwrap();
    let seed = ks.decrypt(PASSWORD, 1, PqRole::Builder).unwrap();
    assert_eq!(
        hex::encode(seed.as_bytes()),
        "470b58a1f4c83393bb23a1624580572e97498ee71db90638020242ba5e32dfb8"
    );
    assert!(ks.vrf_root().is_none());
    assert!(!ks.to_json_string().unwrap().contains("vrf_root"));
    assert_eq!(
        ks.decrypt(PASSWORD, 1, PqRole::Validator).err(),
        Some(Error::PqNetworkOrRoleMismatch)
    );
}

#[test]
fn authenticated_fields() {
    let parse = |v: serde_json::Value| PqKeystore::from_json_str(&v.to_string()).unwrap();
    let original: serde_json::Value = serde_json::from_str(PBKDF2_VECTOR).unwrap();
    for (pointer, value) in [
        (
            "/crypto/cipher/params/iv",
            serde_json::json!("264daa3f303d7259501c93d997d84fe7"),
        ),
        ("/pubkey", serde_json::json!("a".repeat(80))),
        ("/vrf_root", serde_json::json!("e3".repeat(40))),
        ("/chain_id", serde_json::json!(2)),
        ("/role", serde_json::json!(1)),
    ] {
        let mut json = original.clone();
        *json.pointer_mut(pointer).unwrap() = value;
        if pointer == "/role" {
            json.as_object_mut().unwrap().remove("vrf_root");
        }
        assert_eq!(
            parse(json).decrypt(PASSWORD, 1, PqRole::Validator).err(),
            Some(Error::InvalidPasswordOrModifiedKeystore),
            "{pointer}"
        );
    }
    let ks = parse(original);
    assert_eq!(
        ks.decrypt(PASSWORD, 2, PqRole::Validator).err(),
        Some(Error::PqNetworkOrRoleMismatch)
    );
}

#[test]
fn context_and_path() {
    let original: serde_json::Value = serde_json::from_str(PBKDF2_VECTOR).unwrap();
    for path in [
        "m/5326/3600/2/0/0/0",
        "m/5326/3600/1/1/0/0",
        "m/5326/3600/1/0/2147483648/0",
        "m/5326/3600/1/0/0/2147483648",
        "m/5326/3600/1/0/+1/0",
        "m/5326/3600/1/0/0",
    ] {
        let mut json = original.clone();
        json["path"] = path.into();
        let ks = PqKeystore::from_json_str(&json.to_string()).unwrap();
        assert_eq!(
            ks.decrypt(PASSWORD, 1, PqRole::Validator).err(),
            Some(Error::InvalidPqPath),
            "{path}"
        );
    }
    let mut json = original.clone();
    json["path"] = "".into();
    assert!(
        PqKeystore::from_json_str(&json.to_string())
            .unwrap()
            .decrypt(PASSWORD, 1, PqRole::Validator)
            .is_ok()
    );

    for (field, value) in [
        ("chain_id", serde_json::json!(0)),
        ("chain_id", serde_json::json!(1u64 << 31)),
        ("role", serde_json::json!(2)),
        ("vrf_root", serde_json::Value::Null),
        ("vrf_root", "AB".repeat(40).into()),
    ] {
        let mut json = original.clone();
        json[field] = value;
        assert!(PqKeystore::from_json_str(&json.to_string()).is_err());
    }
    for field in ["vrf_root", "chain_id", "role"] {
        let mut json = original.clone();
        json.as_object_mut().unwrap().remove(field);
        assert!(PqKeystore::from_json_str(&json.to_string()).is_err());
    }
    for root in [serde_json::Value::Null, "".into(), "00".repeat(40).into()] {
        let mut json: serde_json::Value = serde_json::from_str(BUILDER_VECTOR).unwrap();
        json["vrf_root"] = root;
        assert!(PqKeystore::from_json_str(&json.to_string()).is_err());
    }
}

#[test]
fn malformed_keystores() {
    for (from, to) in [
        ("\"version\": 5", "\"version\": 4"),
        ("leanxmss", "leansphincs"),
        ("aes-256-ctr", "aes-128-ctr"),
        ("9e52c11a7896584fcb7adced787c1b07", "264daa3f303d7259"),
        ("1351dd9ec0b3b384", "8e4864769eed"),
        ("a0269a5e0a6e", "0xa0269a5e0a6e"),
        ("a0269a5e0a6e", "a981d7cfc5"),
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
        assert_eq!(
            keystore.decrypt(PASSWORD, 1, PqRole::Validator).err(),
            Some(error)
        );
    }
    let json = PBKDF2_VECTOR.replace(r#""function": "pbkdf2""#, r#""function": "scrypt""#);
    match PqKeystore::from_json_str(&json)
        .unwrap()
        .decrypt(PASSWORD, 1, PqRole::Validator)
    {
        Err(Error::InvalidJson(_)) => {}
        other => panic!("{:?}", other.err()),
    }
}

#[test]
fn encrypt_round_trip() {
    let account_seed = PqAccountSeed::from_bytes([1; 32]);
    let path = "m/5326/3600/1/0/63/0";
    let encrypt = |password| {
        PqKeystore::encrypt(
            &account_seed,
            password,
            [2; 40],
            path.into(),
            1,
            PqRole::Validator,
            Some([3; 40]),
        )
    };
    // Control characters are not part of a password.
    for empty in [&b""[..], b"\n"] {
        assert_eq!(encrypt(empty).err(), Some(Error::EmptyPassword));
    }

    let json = encrypt(PASSWORD).unwrap().to_json_string().unwrap();
    assert!(json.contains(r#""params":{"dklen":64,"n":262144,"r":8,"p":1,"salt":"#));
    assert!(json.contains(path));
    let keystore = PqKeystore::from_json_str(&json).unwrap();
    assert_eq!(keystore.pubkey(), &[2; 40]);
    assert_eq!(
        keystore
            .decrypt(PASSWORD, 1, PqRole::Validator)
            .unwrap()
            .as_bytes(),
        account_seed.as_bytes()
    );

    let [first, second] =
        [(); 2].map(|()| serde_json::to_value(encrypt(PASSWORD).unwrap()).unwrap());
    for random in ["/crypto/kdf/params/salt", "/crypto/cipher/params/iv"] {
        assert_ne!(first.pointer(random), second.pointer(random));
    }
}

#[test]
fn effective_lifetimes_use_exact_json_integers() {
    for field in ["xmss_log_lifetime", "vrf_log_lifetime"] {
        for literal in ["32", "32.0", "3.2e1", "32000e-3"] {
            let json = PBKDF2_VECTOR.replacen('{', &format!("{{\"{field}\":{literal},"), 1);
            let key = PqKeystore::from_json_str(&json).unwrap();
            assert!(
                key.decrypt(PASSWORD, 1, PqRole::Validator).is_ok(),
                "{literal}"
            );
        }
        for literal in [
            "31.9999999999999999",
            "-1",
            "33",
            "1e9999",
            "null",
            "true",
            "\"32\"",
        ] {
            let json = PBKDF2_VECTOR.replacen('{', &format!("{{\"{field}\":{literal},"), 1);
            assert!(PqKeystore::from_json_str(&json).is_err(), "{literal}");
        }
    }
    let json = BUILDER_VECTOR.replacen('{', "{\"vrf_log_lifetime\":32,", 1);
    assert!(PqKeystore::from_json_str(&json).is_err());
}

#[test]
fn published_pruned_keystores_require_opt_in() {
    for (json, role, seed, lifetime) in [
        (
            include_str!("erc8519/validator-pruned.json"),
            PqRole::Validator,
            0x11,
            2,
        ),
        (
            include_str!("erc8519/builder-pruned.json"),
            PqRole::Builder,
            0x22,
            0,
        ),
    ] {
        let key = PqKeystore::from_json_str(json).unwrap();
        assert_eq!(
            key.decrypt(PASSWORD, 12345, role).err(),
            Some(Error::PrunedKeyDisabled)
        );
        assert_eq!(
            key.decrypt_with_pruning(PASSWORD, 12345, role, true)
                .unwrap()
                .as_bytes(),
            &[seed; 32]
        );
        assert_eq!(key.xmss_log_lifetime(), lifetime);
        let mut modified: serde_json::Value = serde_json::from_str(json).unwrap();
        modified
            .as_object_mut()
            .unwrap()
            .remove("xmss_log_lifetime");
        let modified = PqKeystore::from_json_str(&modified.to_string()).unwrap();
        assert_eq!(
            modified.decrypt(PASSWORD, 12345, role).err(),
            Some(Error::InvalidPasswordOrModifiedKeystore)
        );
    }
}

#[test]
fn independent_vrf_only_pruning() {
    let mut json: serde_json::Value = serde_json::from_str(PBKDF2_VECTOR).unwrap();
    json["chain_id"] = 12345.into();
    json["path"] = "".into();
    json["vrf_log_lifetime"] = 0.into();
    json["vrf_root"] =
        "382188edb4f959de81718ddfd64528126d5283799071f4ea6ed4f7bab0c5593969cc997906c03978".into();
    json["crypto"]["checksum"]["message"] =
        "b861fe008358583660b41aea10c51285759e6b6149ff4a5a7cb7be8f8f61ab1e".into();
    let key = PqKeystore::from_json_str(&json.to_string()).unwrap();
    assert_eq!(
        (key.xmss_log_lifetime(), key.vrf_log_lifetime()),
        (32, Some(0))
    );
    assert_eq!(
        key.decrypt(PASSWORD, 12345, PqRole::Validator).err(),
        Some(Error::PrunedKeyDisabled)
    );
    assert!(
        key.decrypt_with_pruning(PASSWORD, 12345, PqRole::Validator, true)
            .is_ok()
    );
}
