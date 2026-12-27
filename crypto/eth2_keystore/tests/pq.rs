//! Test cases taken from ERC-8519 at commit e4675586.

#![cfg(test)]
#![cfg(not(debug_assertions))]

use eth2_keystore::{Error, PqAccountSeed, PqKeystore};

const PASSWORD: &[u8] = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑".as_bytes();
const ACCOUNT_SEED: &str = "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1";
const PUBKEY: &str =
    "a981d7cfc5f9ca875237a6beb0db78ecc00eb892783b39ff49d3bd750b317fb11a4c1b5d14cf2666";

const SCRYPT_VECTOR: &str = r#"{
    "crypto": {
        "kdf": {
            "function": "scrypt",
            "params": {
                "dklen": 64,
                "n": 262144,
                "p": 1,
                "r": 8,
                "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "94729b1baa92f72f74cebcb4e1b1ee188a69bc1bcd889975a29a94242ef80b14"
        },
        "cipher": {
            "function": "aes-256-ctr",
            "params": {
                "iv": "264daa3f303d7259501c93d997d84fe6"
            },
            "message": "418939abcc4966a0a8e8a9963704429ba647c66579fe594b08964fa5dbce5fb2"
        }
    },
    "description": "This is a test keystore that uses scrypt to secure the secret.",
    "scheme": "leanxmss",
    "pubkey": "a981d7cfc5f9ca875237a6beb0db78ecc00eb892783b39ff49d3bd750b317fb11a4c1b5d14cf2666",
    "path": "m/5326/3600/1/0/0",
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
                "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "3f25c8415d8756af1a0ee87d01b0b3adfb1b5df854dbc3b0115bc31e9024db7b"
        },
        "cipher": {
            "function": "aes-256-ctr",
            "params": {
                "iv": "264daa3f303d7259501c93d997d84fe6"
            },
            "message": "8e4864769eed6c16d233a8f0a3ae8b273d0369f9acc79a562d171ab1b132e1b8"
        }
    },
    "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
    "scheme": "leanxmss",
    "pubkey": "a981d7cfc5f9ca875237a6beb0db78ecc00eb892783b39ff49d3bd750b317fb11a4c1b5d14cf2666",
    "path": "m/5326/3600/1/0/0",
    "uuid": "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
    "version": 5
}"#;

#[test]
fn erc8519_vectors() {
    for json in [SCRYPT_VECTOR, PBKDF2_VECTOR] {
        let keystore = PqKeystore::from_json_str(json).unwrap();
        assert_eq!(hex::encode(keystore.pubkey()), PUBKEY);
        let account_seed = keystore.decrypt(PASSWORD).unwrap();
        assert_eq!(hex::encode(account_seed.as_bytes()), ACCOUNT_SEED);
        assert_eq!(
            keystore.decrypt(b"wrong password").err(),
            Some(Error::InvalidPasswordOrModifiedKeystore)
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&keystore.to_json_string().unwrap()).unwrap(),
            serde_json::from_str::<serde_json::Value>(json).unwrap()
        );
    }
}

/// The checksum covers the public key, unlike that of EIP-2335.
#[test]
fn modified_pubkey() {
    let json = PBKDF2_VECTOR.replace(PUBKEY, &"a".repeat(80));
    assert_eq!(
        PqKeystore::from_json_str(&json)
            .unwrap()
            .decrypt(PASSWORD)
            .err(),
        Some(Error::InvalidPasswordOrModifiedKeystore)
    );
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
    let path = "m/5326/3600/1/0/63";
    let encrypt = |password| PqKeystore::encrypt(&account_seed, password, [2; 40], path.into());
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
        keystore.decrypt(PASSWORD).unwrap().as_bytes(),
        account_seed.as_bytes()
    );

    let [first, second] =
        [(); 2].map(|()| serde_json::to_value(encrypt(PASSWORD).unwrap()).unwrap());
    for random in ["/crypto/kdf/params/salt", "/crypto/cipher/params/iv"] {
        assert_ne!(first.pointer(random), second.pointer(random));
    }
}
