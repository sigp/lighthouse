//! Test cases taken from ERC-8519 at ethereum/ERCs commit 64effface217.

#![cfg(test)]
#![cfg(not(debug_assertions))]

use eth2_keystore::{Error, PqAccountSeed, PqKeystore, PqRole};

const PASSWORD: &[u8] = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑".as_bytes();
const ACCOUNT_SEED: &str = "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1";
const PUBKEY: &str =
    "a981d7cfc5f9ca875237a6beb0db78ecc00eb892783b39ff49d3bd750b317fb11a4c1b5d14cf2666";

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
            "e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42"
        );
        assert_eq!(
            hex::encode(*account_seed.xmss_seed()),
            "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e"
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
        "c7e588290de2bacb01c12a2fdab2e5cb7d92d3eaa0ca7dd4964cc5dadc0004c6"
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
        "m/5326/3600/2/0/0",
        "m/5326/3600/1/1/0",
        "m/5326/3600/1/0/2147483648",
        "m/5326/3600/1/0/+1",
        "m/5326/3600/1/0/0/0",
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
        ("264daa3f303d7259501c93d997d84fe6", "264daa3f303d7259"),
        ("8e4864769eed6c16", "8e4864769eed"),
        ("a981d7cfc5f9", "0xa981d7cfc5f9"),
        ("a981d7cfc5f9", "a981d7cfc5"),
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
    let path = "m/5326/3600/1/0/63";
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
