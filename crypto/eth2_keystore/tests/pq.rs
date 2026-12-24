//! ERC-8517 (commit c431c065) and ERC-8519 (commit c3874cb5) test vectors and negative cases.

#![cfg(test)]

use eth2_keystore::{
    PqAccountPath, PqAccountSeed, PqError, PqKdf, PqKeystore, PqRole, Uuid, keystore_version,
};

const PASSWORD: &str = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑";
const MNEMONIC_SEED: &str = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04";
const ACCOUNT_SEED_0: &str = "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1";
// The public key of the vectors of ERC-8519 is 32 octets long. The vectors here have it
// followed by 4 more octets, as long as a leanXMSS public key is. The checksum of a keystore
// does not cover its public key.
const PUBKEY_0: &str =
    "a7bf79c61f70c4fa58f1ada34499a949a72a7b582800e8e0ff40c6fe75454b44d343a50f126e1d06";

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
            "message": "beacf7fc11c7cc9d51031d749e111ba5fcbd0d7afc7e4bac9d071b4deb3a1003"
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
    "pubkey": "a7bf79c61f70c4fa58f1ada34499a949a72a7b582800e8e0ff40c6fe75454b44d343a50f126e1d06",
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
            "message": "a205b2c54f55e442302f1b9757abdb17e218c19ec0c507c15bcaea08022c0168"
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
    "pubkey": "a7bf79c61f70c4fa58f1ada34499a949a72a7b582800e8e0ff40c6fe75454b44d343a50f126e1d06",
    "path": "m/5326/3600/1/0/0",
    "uuid": "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
    "version": 5
}"#;

/// (seed, path, account seed, leanXMSS seed, VRF seed)
type DerivationCase<'a> = (&'a [u8], PqAccountPath, &'a str, &'a str, Option<&'a str>);
type MalformedCase = (String, fn(&PqError) -> bool);

fn unhex(hex: &str) -> Vec<u8> {
    hex::decode(hex).unwrap()
}

fn path(chain_id: u64, role: PqRole, account: u64) -> PqAccountPath {
    PqAccountPath::new(chain_id, role, account).unwrap()
}

#[test]
fn erc8517_test_cases() {
    let mnemonic_seed = unhex(MNEMONIC_SEED);
    let other_seed = unhex("3141592653589793238462643383279502884197169399375105820974944592");
    let cases: [DerivationCase; 5] = [
        (
            &mnemonic_seed,
            path(1, PqRole::Validator, 0),
            ACCOUNT_SEED_0,
            "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e",
            Some("e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42"),
        ),
        (
            &mnemonic_seed,
            path(1, PqRole::Validator, 1),
            "6f2f82f43e691d722ec3b2c3c6acd4e27e171089c32147e5b9287d18be9c34c1",
            "635f163bd9e56ed4bfd6728a222848d9b165dc239f14addaa92f0831549555bb",
            Some("8d3511f06d95a8e1a6ec04693bb5ad23c6315981472872529f70ef95795f528b"),
        ),
        (
            &mnemonic_seed,
            path(1, PqRole::Builder, 0),
            "c7e588290de2bacb01c12a2fdab2e5cb7d92d3eaa0ca7dd4964cc5dadc0004c6",
            "00d635c0a0c0ff0790158dde24c629ccfdf0e91ee5d3d871fc902a470b68c203",
            None,
        ),
        (
            &mnemonic_seed,
            path(560_048, PqRole::Validator, 0),
            "0c605f1757ec93579bd21b36fc405485831805b12c83f7192a6d8e2e2288f029",
            "0e3230b57757ab5f11b934431ddf1e487ef36d66bbd334b00aec0e70f95345ea",
            Some("170aed89e7a5927d5d51f4879f26c35f20fc09fdc4d921bae4e9decd336b8e53"),
        ),
        (
            &other_seed,
            path(2_147_483_647, PqRole::Validator, 2_147_483_647),
            "467efb6bfc0ee03abf8895395464b3b44600de04dd19d1454ca105ddccc3d0c6",
            "3379ba16de185155bdb07f291453a6bd7892c2ec2bd18ee4133d849a38b29ca6",
            Some("44c79c2244df1d8e6b4b30393e223681ed1e6f60c8d74640a63dcd7841b49ca6"),
        ),
    ];
    for (seed, path, account_seed, xmss_seed, vrf_seed) in cases {
        let derived = PqAccountSeed::derive(seed, &path).unwrap();
        assert_eq!(derived.as_bytes()[..], unhex(account_seed)[..], "{path}");
        assert_eq!(derived.xmss_seed().unwrap()[..], unhex(xmss_seed)[..]);
        if let Some(vrf_seed) = vrf_seed {
            assert_eq!(derived.vrf_seed().unwrap()[..], unhex(vrf_seed)[..]);
        }
    }
}

#[test]
fn erc8517_refuses_out_of_range_inputs() {
    let valid = path(1, PqRole::Validator, 0);
    for len in [0, 15, 65] {
        assert_eq!(
            PqAccountSeed::derive(&vec![7; len], &valid).err(),
            Some(PqError::InvalidSeedLength(len))
        );
    }
    assert!(PqAccountSeed::derive(&[7; 16], &valid).is_ok());
    assert!(PqAccountSeed::derive(&[7; 64], &valid).is_ok());
    for chain_id in [0, 1 << 31, u64::from(u32::MAX), 1 << 32, (1 << 32) + 1] {
        assert_eq!(
            PqAccountPath::new(chain_id, PqRole::Validator, 0),
            Err(PqError::InvalidChainId(chain_id))
        );
    }
    assert_eq!(
        PqAccountPath::new(1, PqRole::Validator, 1 << 31),
        Err(PqError::InvalidAccount(1 << 31))
    );
}

#[test]
fn erc8517_paths_parse_strictly() {
    let parsed: PqAccountPath = "m/5326/3600/3151908/0/17".parse().unwrap();
    assert_eq!(parsed.chain_id(), 3_151_908);
    assert_eq!(parsed.role(), PqRole::Validator);
    assert_eq!(parsed.account(), 17);
    assert_eq!(parsed.to_string(), "m/5326/3600/3151908/0/17");
    assert_eq!(
        "m/5326/3600/1/1/0".parse::<PqAccountPath>().unwrap().role(),
        PqRole::Builder
    );
    assert_eq!(
        "m/5326/3600/1/2/0".parse::<PqAccountPath>(),
        Err(PqError::UnsupportedRole(2))
    );
    assert_eq!(
        "m/5326/3600/0/0/0".parse::<PqAccountPath>(),
        Err(PqError::InvalidChainId(0))
    );
    assert_eq!(
        "m/5326/3600/2147483648/0/0".parse::<PqAccountPath>(),
        Err(PqError::InvalidChainId(2_147_483_648))
    );
    for invalid in [
        "m/12381/3600/0/0/0",
        "m/5326/60/1/0/0",
        "m/5326/3600/1/0",
        "m/5326/3600/1/0/0/0",
        "5326/3600/1/0/0",
        "m/5326/3600/1'/0/0",
        "m/5326/3600/01/0/0",
        "m/5326/3600/1/0/+1",
        "m/5326/3600/1/0/",
        "m/5326/3600/1/0/99999999999999999999999",
        " m/5326/3600/1/0/0",
    ] {
        assert!(
            matches!(
                invalid.parse::<PqAccountPath>(),
                Err(PqError::InvalidPath(_))
            ),
            "{invalid}"
        );
    }
}

fn check_vector(json: &str, kdf: PqKdf) {
    assert_eq!(keystore_version(json), Some(5));
    let keystore = PqKeystore::from_json_str(json).unwrap();
    assert_eq!(keystore.kdf(), kdf);
    assert_eq!(keystore.pubkey()[..], unhex(PUBKEY_0)[..]);
    assert_eq!(keystore.path(), Some(path(1, PqRole::Validator, 0)));
    let seed = keystore.decrypt(PASSWORD.as_bytes()).unwrap();
    assert_eq!(seed.as_bytes()[..], unhex(ACCOUNT_SEED_0)[..]);
    assert_eq!(
        seed.xmss_seed().unwrap()[..],
        unhex("aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e")[..]
    );
    // The encoded password of the ERC: NFKD maps the Fraktur letters to ASCII.
    assert_eq!(
        keystore
            .decrypt(b"testpassword\xf0\x9f\x94\x91")
            .unwrap()
            .as_bytes(),
        seed.as_bytes()
    );
    assert_eq!(
        keystore.decrypt(b"wrong password").err(),
        Some(PqError::InvalidPassword)
    );
    assert_eq!(
        keystore.decrypt(&[0xff, 0xfe]).err(),
        Some(PqError::InvalidPasswordBytes)
    );
    // A serialization round trip keeps every field.
    let again = PqKeystore::from_json_str(&keystore.to_json_string().unwrap()).unwrap();
    assert_eq!(again, keystore);
}

#[test]
fn erc8519_scrypt_test_vector() {
    check_vector(SCRYPT_VECTOR, PqKdf::Scrypt);
}

#[test]
fn erc8519_pbkdf2_test_vector() {
    check_vector(PBKDF2_VECTOR, PqKdf::Pbkdf2);
}

fn mutate(json: &str, from: &str, to: &str) -> String {
    assert!(json.contains(from), "{from}");
    json.replacen(from, to, 1)
}

/// Each change to the ciphertext, the checksum, the salt, the IV or the KDF cost is refused or
/// yields no seed. The public key and path are unauthenticated: a changed public key still
/// decrypts and must be caught by the caller's check against the generated key.
#[test]
fn erc8519_tampering() {
    let password = PASSWORD.as_bytes();
    for (from, to) in [
        // Ciphertext.
        ("8e4864769eed", "8e4864769eee"),
        // Checksum.
        ("a205b2c54f55", "a205b2c54f56"),
        // Salt.
        ("d4e56740f876", "d4e56740f877"),
        // KDF cost.
        ("\"c\": 262144", "\"c\": 262145"),
    ] {
        let keystore = PqKeystore::from_json_str(&mutate(PBKDF2_VECTOR, from, to)).unwrap();
        assert_eq!(
            keystore.decrypt(password).err(),
            Some(PqError::InvalidPassword),
            "{from}"
        );
    }

    // The IV is not covered by the checksum: the result is a different seed, which the caller's
    // public key check refuses.
    let keystore =
        PqKeystore::from_json_str(&mutate(PBKDF2_VECTOR, "264daa3f303d", "264daa3f303e")).unwrap();
    assert_ne!(
        keystore.decrypt(password).unwrap().as_bytes()[..],
        unhex(ACCOUNT_SEED_0)[..]
    );

    let other_pubkey = "aa".repeat(40);
    let keystore =
        PqKeystore::from_json_str(&mutate(PBKDF2_VECTOR, PUBKEY_0, &other_pubkey)).unwrap();
    assert_eq!(keystore.pubkey(), &[0xaa; 40]);
    assert_eq!(
        keystore.decrypt(password).unwrap().as_bytes()[..],
        unhex(ACCOUNT_SEED_0)[..]
    );
}

#[test]
fn erc8519_refuses_malformed_keystores() {
    let cases: Vec<MalformedCase> = vec![
        (
            mutate(PBKDF2_VECTOR, "\"version\": 5", "\"version\": 4"),
            |error| *error == PqError::UnsupportedVersion(4),
        ),
        (
            mutate(PBKDF2_VECTOR, "\"version\": 5", "\"version\": 6"),
            |error| *error == PqError::UnsupportedVersion(6),
        ),
        (
            mutate(PBKDF2_VECTOR, "\"version\": 5", "\"version\": \"5\""),
            |error| matches!(error, PqError::InvalidJson(_)),
        ),
        (mutate(PBKDF2_VECTOR, "leanxmss", "leansphincs"), |error| {
            *error == PqError::UnknownScheme("leansphincs".into())
        }),
        (
            mutate(PBKDF2_VECTOR, "\"scheme\": \"leanxmss\",", ""),
            |error| matches!(error, PqError::InvalidJson(_)),
        ),
        (
            mutate(PBKDF2_VECTOR, "aes-256-ctr", "aes-128-ctr"),
            |error| *error == PqError::UnsupportedCipher("aes-128-ctr".into()),
        ),
        (
            mutate(PBKDF2_VECTOR, "\"dklen\": 64", "\"dklen\": 32"),
            |error| matches!(error, PqError::InvalidKdfParams(_)),
        ),
        (
            mutate(SCRYPT_VECTOR, "\"dklen\": 64", "\"dklen\": 32"),
            |error| matches!(error, PqError::InvalidKdfParams(_)),
        ),
        (
            mutate(SCRYPT_VECTOR, "\"n\": 262144", "\"n\": 262143"),
            |error| matches!(error, PqError::InvalidKdfParams(_)),
        ),
        (
            mutate(PBKDF2_VECTOR, "\"c\": 262144", "\"c\": 0"),
            |error| matches!(error, PqError::InvalidKdfParams(_)),
        ),
        (
            mutate(PBKDF2_VECTOR, "hmac-sha256", "hmac-sha512"),
            |error| matches!(error, PqError::InvalidJson(_)),
        ),
        (
            mutate(
                PBKDF2_VECTOR,
                "264daa3f303d7259501c93d997d84fe6",
                "264daa3f303d7259",
            ),
            |error| *error == PqError::InvalidIvLength(8),
        ),
        (
            mutate(PBKDF2_VECTOR, "8e4864769eed6c16", "8e4864769eed"),
            |error| *error == PqError::InvalidCipherMessageLength(30),
        ),
        (
            mutate(PBKDF2_VECTOR, PUBKEY_0, &PUBKEY_0.to_uppercase()),
            |error| *error == PqError::InvalidPubkey,
        ),
        (
            mutate(PBKDF2_VECTOR, PUBKEY_0, &format!("0x{PUBKEY_0}")),
            |error| *error == PqError::InvalidPubkey,
        ),
        (mutate(PBKDF2_VECTOR, PUBKEY_0, &PUBKEY_0[2..]), |error| {
            *error == PqError::InvalidPubkey
        }),
        (
            mutate(PBKDF2_VECTOR, "m/5326/3600/1/0/0", "m/12381/3600/0/0/0"),
            |error| matches!(error, PqError::InvalidPath(_)),
        ),
        (
            mutate(PBKDF2_VECTOR, "m/5326/3600/1/0/0", "m/5326/3600/1/7/0"),
            |error| *error == PqError::UnsupportedRole(7),
        ),
        (
            mutate(PBKDF2_VECTOR, "m/5326/3600/1/0/0", "m/5326/3600/0/0/0"),
            |error| *error == PqError::InvalidChainId(0),
        ),
        (
            mutate(PBKDF2_VECTOR, "\"path\": \"m/5326/3600/1/0/0\",", ""),
            |error| matches!(error, PqError::InvalidJson(_)),
        ),
    ];
    for (json, expected) in cases {
        let error = PqKeystore::from_json_str(&json).expect_err(&json);
        assert!(expected(&error), "{error:?}");
    }

    // An EIP-2335 keystore is told apart by its version and never read as an account seed.
    let v4 = r#"{"crypto":{},"pubkey":"","path":"","uuid":"","version":4}"#;
    assert_eq!(keystore_version(v4), Some(4));
    assert_eq!(
        PqKeystore::from_json_str(v4).err(),
        Some(PqError::UnsupportedVersion(4))
    );
    assert_eq!(keystore_version("{}"), None);
}

/// A keystore without a path is valid: the origin of its account seed is unknown.
#[test]
fn erc8519_pathless_keystore_and_builder_role() {
    let pathless =
        PqKeystore::from_json_str(&mutate(PBKDF2_VECTOR, "m/5326/3600/1/0/0", "")).unwrap();
    assert_eq!(pathless.path(), None);
    assert_eq!(
        pathless.decrypt(PASSWORD.as_bytes()).unwrap().as_bytes()[..],
        unhex(ACCOUNT_SEED_0)[..]
    );
    let builder = PqKeystore::from_json_str(&mutate(
        PBKDF2_VECTOR,
        "m/5326/3600/1/0/0",
        "m/5326/3600/1/1/0",
    ))
    .unwrap();
    assert_eq!(builder.path().unwrap().role(), PqRole::Builder);
}

#[test]
fn erc8519_encrypt_round_trips_with_both_kdfs() {
    let seed = PqAccountSeed::from_bytes([0x5a; 32]);
    for (kdf, path) in [
        (PqKdf::Scrypt, Some(path(3_151_908, PqRole::Validator, 63))),
        (PqKdf::Pbkdf2, None),
    ] {
        let keystore = PqKeystore::encrypt(
            &seed,
            b"correct horse",
            [0x11; 40],
            path,
            kdf,
            [0x22; 32],
            [0x33; 16],
            Uuid::nil(),
        )
        .unwrap();
        let decoded = PqKeystore::from_json_str(&keystore.to_json_string().unwrap()).unwrap();
        assert_eq!(decoded.kdf(), kdf);
        assert_eq!(decoded.path(), path);
        assert_eq!(decoded.pubkey(), &[0x11; 40]);
        assert_eq!(
            decoded.decrypt(b"correct horse").unwrap().as_bytes(),
            seed.as_bytes()
        );
    }
}
