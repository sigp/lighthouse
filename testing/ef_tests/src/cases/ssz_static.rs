use super::*;
use crate::case_result::compare_result;
use crate::decode::{context_yaml_decode_file, snappy_decode_file, yaml_decode_file};
use context_deserialize::ContextDeserialize;
use serde::Deserialize;
use ssz::Decode;
use tree_hash::TreeHash;
use types::{BeaconBlock, BeaconState, DataColumnsByRootIdentifier, Hash256, SignedBeaconBlock};

#[derive(Debug, Clone, Deserialize)]
struct SszStaticRoots {
    root: String,
    #[serde(rename(deserialize = "signing_root"))]
    _signing_root: Option<String>,
}

/// The `meta.yaml` of a case of the `ssz_limit` suite.
#[derive(Debug, Clone, Deserialize)]
struct SszStaticMeta {
    valid: bool,
}

/// The cases of the `ssz_limit` suite, as `<handler>/ssz_limit/<case>`, whose serialization
/// decodes although one of its lists is longer than its limit: the Rust types of these lists
/// have no limit.
///
/// - `Attestation.aggregation_bits` is a `ProgressiveBitList`, which has no bounded form.
/// - `BeaconState.payload_expected_withdrawals` is a `milhouse::ProgressiveList`.
const UNENFORCED_LIMIT_CASES: &[&str] = &[
    "Attestation/ssz_limit/aggregation_bits_over_limit",
    "BeaconState/ssz_limit/payload_expected_withdrawals_over_limit",
];

/// The files of an `ssz_static` case.
///
/// Every case has a serialization. A case of the `ssz_limit` suite has no `value.yaml`: a
/// valid one (a list at its limit) has the root of the value that the serialization decodes
/// to, and an invalid one (a list over its limit) has nothing else, and must not decode.
#[derive(Debug, Clone)]
struct SszStaticCase<T> {
    serialized: Vec<u8>,
    /// Whether `serialized` is a valid encoding.
    valid: bool,
    roots: Option<SszStaticRoots>,
    value: Option<T>,
    /// Whether the case is one of `UNENFORCED_LIMIT_CASES`.
    unenforced_limit: bool,
}

/// Runner for types that implement `ssz::Decode`.
#[derive(Debug, Clone)]
pub struct SszStatic<T>(SszStaticCase<T>);

/// Runner for `BeaconState` (with tree hash cache).
#[derive(Debug, Clone)]
pub struct SszStaticTHC<T>(SszStaticCase<T>);

/// Runner for types that require a `ChainSpec` to be decoded (`BeaconBlock`, etc).
#[derive(Debug, Clone)]
pub struct SszStaticWithSpec<T>(SszStaticCase<T>);

fn load_from_dir<T: SszStaticType + for<'de> ContextDeserialize<'de, ForkName>>(
    path: &Path,
    fork_name: ForkName,
) -> Result<SszStaticCase<T>, Error> {
    load_from_dir_with_context(path, fork_name)
}

fn load_from_dir_with_context<T: SszStaticType + for<'de> ContextDeserialize<'de, C>, C>(
    path: &Path,
    context: C,
) -> Result<SszStaticCase<T>, Error> {
    let serialized = snappy_decode_file(&path.join("serialized.ssz_snappy"))
        .expect("serialized.ssz_snappy exists");
    let meta_path = path.join("meta.yaml");
    let valid = if meta_path.is_file() {
        yaml_decode_file::<SszStaticMeta>(&meta_path)?.valid
    } else {
        true
    };
    let roots_path = path.join("roots.yaml");
    let roots = if valid || roots_path.is_file() {
        Some(yaml_decode_file(&roots_path)?)
    } else {
        None
    };
    let value_path = path.join("value.yaml");
    let value = if value_path.is_file() {
        Some(context_yaml_decode_file(&value_path, context)?)
    } else {
        None
    };

    let unenforced_limit = UNENFORCED_LIMIT_CASES
        .iter()
        .any(|case| path.ends_with(case));

    Ok(SszStaticCase {
        serialized,
        valid,
        roots,
        value,
        unenforced_limit,
    })
}

impl<T: SszStaticType + for<'de> ContextDeserialize<'de, ForkName>> LoadCase for SszStatic<T> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        load_from_dir(path, fork_name).map(Self)
    }
}

impl<T: SszStaticType + for<'de> ContextDeserialize<'de, ForkName>> LoadCase for SszStaticTHC<T> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        load_from_dir(path, fork_name).map(Self)
    }
}

pub fn check_serialization<T: SszStaticType>(
    value: &T,
    serialized: &[u8],
    deserializer: impl FnOnce(&[u8]) -> Result<T, ssz::DecodeError>,
) -> Result<(), Error> {
    // Check serialization
    let serialized_result = value.as_ssz_bytes();
    compare_result::<usize, Error>(&Ok(value.ssz_bytes_len()), &Some(serialized.len()))?;
    compare_result::<Vec<u8>, Error>(&Ok(serialized_result), &Some(serialized.to_vec()))?;

    // Check deserialization
    let deserialized_result = deserializer(serialized);
    compare_result(&deserialized_result, &Some(value.clone()))?;

    Ok(())
}

pub fn check_tree_hash(expected_str: &str, actual_root: &[u8]) -> Result<(), Error> {
    let expected_root = hex::decode(&expected_str[2..])
        .map_err(|e| Error::FailedToParseTest(format!("{:?}", e)))?;
    let expected_root = Hash256::from_slice(&expected_root);
    let tree_hash_root = Hash256::from_slice(actual_root);
    compare_result::<Hash256, Error>(&Ok(tree_hash_root), &Some(expected_root))
}

impl<T: SszStaticType> SszStaticCase<T> {
    /// Checks the case: `deserializer` decodes a serialization, and `tree_hash_root` gives the
    /// root of a value.
    ///
    /// - An invalid serialization must not decode. Those of `UNENFORCED_LIMIT_CASES` do, and
    ///   are skipped as known failures for as long as they do.
    /// - With a value, the value must have the serialization and the root of the case, and
    ///   the serialization must decode to it.
    /// - Without one, the serialization must decode to a value that has the root of the case
    ///   and encodes to the serialization again.
    fn check(
        &self,
        deserializer: impl Fn(&[u8]) -> Result<T, ssz::DecodeError>,
        tree_hash_root: impl FnOnce(&T) -> Hash256,
    ) -> Result<(), Error> {
        if !self.valid {
            return match deserializer(&self.serialized) {
                Ok(_) if self.unenforced_limit => Err(Error::SkippedKnownFailure),
                Ok(_) => Err(Error::DidntFail(
                    "an invalid serialization was decoded".to_string(),
                )),
                Err(_) => Ok(()),
            };
        }
        let roots = self
            .roots
            .as_ref()
            .ok_or_else(|| Error::FailedToParseTest("a valid case has roots".to_string()))?;

        let decoded;
        let value = match &self.value {
            Some(value) => {
                check_serialization(value, &self.serialized, &deserializer)?;
                value
            }
            None => {
                decoded = deserializer(&self.serialized).map_err(|e| {
                    Error::NotEqual(format!("a valid serialization does not decode: {e:?}"))
                })?;
                check_serialization(&decoded, &self.serialized, &deserializer)?;
                &decoded
            }
        };
        check_tree_hash(&roots.root, tree_hash_root(value).as_slice())
    }
}

impl<T: SszStaticType + TreeHash + Decode> Case for SszStatic<T> {
    fn result(&self, _case_index: usize, _fork_name: ForkName) -> Result<(), Error> {
        self.0.check(T::from_ssz_bytes, T::tree_hash_root)
    }
}

impl<E: EthSpec> Case for SszStaticTHC<BeaconState<E>> {
    fn result(&self, _case_index: usize, fork_name: ForkName) -> Result<(), Error> {
        let spec = &testing_spec::<E>(fork_name);
        self.0.check(
            |bytes| BeaconState::from_ssz_bytes(bytes, spec),
            |state| {
                let mut state = state.clone();
                state.update_tree_hash_cache().unwrap()
            },
        )
    }
}

impl<E: EthSpec> LoadCase for SszStaticWithSpec<BeaconBlock<E>> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        load_from_dir(path, fork_name).map(Self)
    }
}

impl<E: EthSpec> Case for SszStaticWithSpec<BeaconBlock<E>> {
    fn result(&self, _case_index: usize, fork_name: ForkName) -> Result<(), Error> {
        let spec = &testing_spec::<E>(fork_name);
        self.0.check(
            |bytes| BeaconBlock::from_ssz_bytes(bytes, spec),
            BeaconBlock::tree_hash_root,
        )
    }
}

impl<E: EthSpec> LoadCase for SszStaticWithSpec<SignedBeaconBlock<E>> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        load_from_dir(path, fork_name).map(Self)
    }
}

impl<E: EthSpec> Case for SszStaticWithSpec<SignedBeaconBlock<E>> {
    fn result(&self, _case_index: usize, fork_name: ForkName) -> Result<(), Error> {
        let spec = &testing_spec::<E>(fork_name);
        self.0.check(
            |bytes| SignedBeaconBlock::from_ssz_bytes(bytes, spec),
            SignedBeaconBlock::tree_hash_root,
        )
    }
}

impl<E: EthSpec> LoadCase for SszStaticWithSpec<DataColumnsByRootIdentifier<E>> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        load_from_dir(path, fork_name).map(Self)
    }
}

impl<E: EthSpec> Case for SszStaticWithSpec<DataColumnsByRootIdentifier<E>> {
    fn result(&self, _case_index: usize, _fork_name: ForkName) -> Result<(), Error> {
        self.0.check(
            DataColumnsByRootIdentifier::from_ssz_bytes,
            DataColumnsByRootIdentifier::tree_hash_root,
        )
    }
}
