use super::*;
use crate::case_result::compare_result;
use crate::decode::{context_yaml_decode_file, snappy_decode_file, yaml_decode_file};
use context_deserialize::ContextDeserialize;
use serde::Deserialize;
use ssz::Decode;
use std::marker::PhantomData;
use tree_hash::TreeHash;
use types::{
    BeaconBlock, BeaconState, DataColumnsByRootIdentifier, ExecutionPayloadEnvelope,
    ForkVersionDecode, Hash256, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
};

#[derive(Debug, Clone, Deserialize)]
struct SszStaticRoots {
    root: String,
    #[serde(rename(deserialize = "signing_root"))]
    _signing_root: Option<String>,
}

/// Runner for types that implement `ssz::Decode`.
#[derive(Debug, Clone)]
pub struct SszStatic<T> {
    roots: Option<SszStaticRoots>,
    serialized: Vec<u8>,
    value: Option<T>,
    known_limit_gap: bool,
}

/// Runner for `BeaconState` (with tree hash cache).
#[derive(Debug, Clone)]
pub struct SszStaticTHC<T> {
    roots: Option<SszStaticRoots>,
    serialized: Vec<u8>,
    value: Option<T>,
    known_limit_gap: bool,
}

/// Runner for the `ssz_limit` cases of a list type, which have bytes and roots but no value.
#[derive(Debug, Clone)]
pub struct SszLimit<T> {
    roots: Option<SszStaticRoots>,
    serialized: Vec<u8>,
    known_limit_gap: bool,
    _phantom: PhantomData<T>,
}

/// Runner for types that require a `ChainSpec` to be decoded (`BeaconBlock`, etc).
#[derive(Debug, Clone)]
pub struct SszStaticWithSpec<T> {
    roots: Option<SszStaticRoots>,
    serialized: Vec<u8>,
    value: Option<T>,
}

/// The parts of an `ssz_static` case: the expected roots, the serialized bytes and the decoded
/// value.
///
/// `ssz_limit` cases have no `value.yaml`: the bytes of a valid case come with roots, and the
/// bytes of an invalid case (`meta.yaml` with `valid: false`) must fail to decode.
type SszStaticParts<T> = (Option<SszStaticRoots>, Vec<u8>, Option<T>);

#[derive(Debug, Clone, Deserialize)]
struct SszStaticMeta {
    valid: bool,
}

fn load_from_dir<T: SszStaticType + for<'de> ContextDeserialize<'de, ForkName>>(
    path: &Path,
    fork_name: ForkName,
) -> Result<SszStaticParts<T>, Error> {
    load_from_dir_with_context(path, fork_name)
}

fn load_from_dir_with_context<T: SszStaticType + for<'de> ContextDeserialize<'de, C>, C>(
    path: &Path,
    context: C,
) -> Result<SszStaticParts<T>, Error> {
    let serialized = snappy_decode_file(&path.join("serialized.ssz_snappy"))?;

    let meta_path = path.join("meta.yaml");
    if meta_path.exists() && !yaml_decode_file::<SszStaticMeta>(&meta_path)?.valid {
        return Ok((None, serialized, None));
    }

    let roots = yaml_decode_file(&path.join("roots.yaml"))?;
    let value_path = path.join("value.yaml");
    let value = if value_path.exists() {
        Some(context_yaml_decode_file(&value_path, context)?)
    } else {
        None
    };

    Ok((Some(roots), serialized, value))
}

/// Over-limit `ssz_limit` cases whose limit Lighthouse cannot enforce at decode time yet.
///
/// v1.7.0-beta.6 gave `AggregationBits` and `Withdrawals` a `LIMIT`, but `ProgressiveBitList`
/// (ethereum_ssz) and milhouse's `ProgressiveList` have no type-level limit, so these bytes
/// still decode. Remove an entry once its library takes an optional limit, as ssz_types'
/// `ProgressiveVariableList` does, and the field uses it.
const KNOWN_LIMIT_GAPS: &[&str] = &[
    "Attestation/ssz_limit/aggregation_bits_over_limit",
    "BeaconState/ssz_limit/payload_expected_withdrawals_over_limit",
    "AggregationBits/ssz_limit/over_limit",
];

fn is_known_limit_gap(path: &Path) -> bool {
    let path = path.to_string_lossy();
    KNOWN_LIMIT_GAPS.iter().any(|case| path.ends_with(case))
}

/// Checks one `ssz_static` case.
///
/// - With a value: it serializes to the bytes, the bytes decode to it, and its root matches.
/// - Without a value (a valid `ssz_limit` case): the bytes decode, re-encode to themselves, and
///   the root matches.
/// - Without roots (an invalid `ssz_limit` case): the bytes fail to decode.
fn check_case<T: SszStaticType>(
    roots: &Option<SszStaticRoots>,
    serialized: &[u8],
    value: &Option<T>,
    decode: impl Fn(&[u8]) -> Result<T, ssz::DecodeError>,
    root_of: impl Fn(&T) -> Hash256,
) -> Result<(), Error> {
    let Some(roots) = roots else {
        return match decode(serialized) {
            Ok(_) => Err(Error::DidntFail(format!(
                "invalid SSZ ({} bytes) decoded successfully",
                serialized.len()
            ))),
            Err(_) => Ok(()),
        };
    };

    let decoded;
    let value = match value {
        Some(value) => {
            check_serialization(value, serialized, decode)?;
            value
        }
        None => {
            decoded = decode(serialized)
                .map_err(|e| Error::NotEqual(format!("valid SSZ failed to decode: {e:?}")))?;
            compare_result::<Vec<u8>, Error>(
                &Ok(decoded.as_ssz_bytes()),
                &Some(serialized.to_vec()),
            )?;
            &decoded
        }
    };
    check_tree_hash(&roots.root, root_of(value).as_slice())
}

impl<T: SszStaticType + for<'de> ContextDeserialize<'de, ForkName>> LoadCase for SszStatic<T> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        load_from_dir(path, fork_name).map(|(roots, serialized, value)| Self {
            roots,
            serialized,
            value,
            known_limit_gap: is_known_limit_gap(path),
        })
    }
}

impl<T: SszStaticType + for<'de> ContextDeserialize<'de, ForkName>> LoadCase for SszStaticTHC<T> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        load_from_dir(path, fork_name).map(|(roots, serialized, value)| Self {
            roots,
            serialized,
            value,
            known_limit_gap: is_known_limit_gap(path),
        })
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

impl<T: SszStaticType + TreeHash + Decode> Case for SszStatic<T> {
    fn result(&self, _case_index: usize, _fork_name: ForkName) -> Result<(), Error> {
        if self.known_limit_gap {
            return Err(Error::SkippedKnownFailure);
        }
        check_case(
            &self.roots,
            &self.serialized,
            &self.value,
            T::from_ssz_bytes,
            |value| value.tree_hash_root(),
        )
    }
}

impl<T: SszStaticType> LoadCase for SszLimit<T> {
    fn load_from_dir(path: &Path, _fork_name: ForkName) -> Result<Self, Error> {
        let serialized = snappy_decode_file(&path.join("serialized.ssz_snappy"))?;
        let meta_path = path.join("meta.yaml");
        let valid = !meta_path.exists() || yaml_decode_file::<SszStaticMeta>(&meta_path)?.valid;
        let roots = if valid {
            Some(yaml_decode_file(&path.join("roots.yaml"))?)
        } else {
            None
        };
        Ok(Self {
            roots,
            serialized,
            known_limit_gap: is_known_limit_gap(path),
            _phantom: PhantomData,
        })
    }
}

impl<T: SszStaticType + TreeHash + Decode> Case for SszLimit<T> {
    fn result(&self, _case_index: usize, _fork_name: ForkName) -> Result<(), Error> {
        if self.known_limit_gap {
            return Err(Error::SkippedKnownFailure);
        }
        check_case::<T>(
            &self.roots,
            &self.serialized,
            &None,
            T::from_ssz_bytes,
            |value| value.tree_hash_root(),
        )
    }
}

impl<E: EthSpec> Case for SszStaticTHC<BeaconState<E>> {
    fn result(&self, _case_index: usize, fork_name: ForkName) -> Result<(), Error> {
        if self.known_limit_gap {
            return Err(Error::SkippedKnownFailure);
        }
        let spec = &testing_spec::<E>(fork_name);
        check_case(
            &self.roots,
            &self.serialized,
            &self.value,
            |bytes| BeaconState::from_ssz_bytes(bytes, spec),
            |state| {
                let mut state = state.clone();
                state
                    .update_tree_hash_cache()
                    .expect("tree hash cache should build")
            },
        )
    }
}

impl<E: EthSpec> LoadCase for SszStaticWithSpec<BeaconBlock<E>> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        load_from_dir(path, fork_name).map(|(roots, serialized, value)| Self {
            roots,
            serialized,
            value,
        })
    }
}

impl<E: EthSpec> Case for SszStaticWithSpec<BeaconBlock<E>> {
    fn result(&self, _case_index: usize, fork_name: ForkName) -> Result<(), Error> {
        let spec = &testing_spec::<E>(fork_name);
        check_case(
            &self.roots,
            &self.serialized,
            &self.value,
            |bytes| BeaconBlock::from_ssz_bytes(bytes, spec),
            |value| value.tree_hash_root(),
        )
    }
}

impl<E: EthSpec> LoadCase for SszStaticWithSpec<SignedBeaconBlock<E>> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        load_from_dir(path, fork_name).map(|(roots, serialized, value)| Self {
            roots,
            serialized,
            value,
        })
    }
}

impl<E: EthSpec> Case for SszStaticWithSpec<SignedBeaconBlock<E>> {
    fn result(&self, _case_index: usize, fork_name: ForkName) -> Result<(), Error> {
        let spec = &testing_spec::<E>(fork_name);
        check_case(
            &self.roots,
            &self.serialized,
            &self.value,
            |bytes| SignedBeaconBlock::from_ssz_bytes(bytes, spec),
            |value| value.tree_hash_root(),
        )
    }
}

impl<E: EthSpec> LoadCase for SszStaticWithSpec<ExecutionPayloadEnvelope<E>> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        load_from_dir(path, fork_name).map(|(roots, serialized, value)| Self {
            roots,
            serialized,
            value,
        })
    }
}

/// [Modified in Heze:EIP8483] the envelope type depends on the fork.
impl<E: EthSpec> Case for SszStaticWithSpec<ExecutionPayloadEnvelope<E>> {
    fn result(&self, _case_index: usize, fork_name: ForkName) -> Result<(), Error> {
        check_case(
            &self.roots,
            &self.serialized,
            &self.value,
            |bytes| ExecutionPayloadEnvelope::from_ssz_bytes_by_fork(bytes, fork_name),
            |value| value.tree_hash_root(),
        )
    }
}

impl<E: EthSpec> LoadCase for SszStaticWithSpec<SignedExecutionPayloadEnvelope<E>> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        load_from_dir(path, fork_name).map(|(roots, serialized, value)| Self {
            roots,
            serialized,
            value,
        })
    }
}

/// [Modified in Heze:EIP8483] the envelope type depends on the fork.
impl<E: EthSpec> Case for SszStaticWithSpec<SignedExecutionPayloadEnvelope<E>> {
    fn result(&self, _case_index: usize, fork_name: ForkName) -> Result<(), Error> {
        check_case(
            &self.roots,
            &self.serialized,
            &self.value,
            |bytes| SignedExecutionPayloadEnvelope::from_ssz_bytes_by_fork(bytes, fork_name),
            |value| value.tree_hash_root(),
        )
    }
}

impl<E: EthSpec> LoadCase for SszStaticWithSpec<DataColumnsByRootIdentifier<E>> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        load_from_dir(path, fork_name).map(|(roots, serialized, value)| Self {
            roots,
            serialized,
            value,
        })
    }
}

impl<E: EthSpec> Case for SszStaticWithSpec<DataColumnsByRootIdentifier<E>> {
    fn result(&self, _case_index: usize, _fork_name: ForkName) -> Result<(), Error> {
        check_case(
            &self.roots,
            &self.serialized,
            &self.value,
            DataColumnsByRootIdentifier::from_ssz_bytes,
            |value| value.tree_hash_root(),
        )
    }
}
