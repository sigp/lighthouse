//! Devnet-only adapter for one local eth2-val-tools 0.25 validator package.
//! The manifest selects cache ranges. Only the supplied genesis authenticates the registry.
//! Sparse records are indexed by ERC-8517 account, not by validator index.
use super::{InitializedValidators, get_lockfile_path};
use account_utils::read_password;
use eth2_keystore::PqKeystore;
use lockfile::Lockfile;
use serde::Deserialize;
use signing_method::{PqSeeds, PqSigner, PqValidatorIdentity};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::ops::RangeInclusive;
use std::path::Path;
use std::sync::Arc;
use types::{BeaconState, ChainSpec, EthSpec, ForkName, xmss_deposit_pubkey};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    leanvm: String,
    xmss_leaves: String,
    vrf_slots: String,
}

struct Windows {
    xmss: RangeInclusive<u32>,
    vrf: RangeInclusive<u32>,
}

fn window(value: &str) -> Result<RangeInclusive<u32>, String> {
    if value == "full" {
        return Ok(0..=u32::MAX);
    }
    let (first, last) = value
        .split_once(':')
        .ok_or("Expected an inclusive first:last cache range")?;
    let first = first
        .parse::<u32>()
        .map_err(|_| "Invalid first cache index")?;
    let last = last
        .parse::<u32>()
        .map_err(|_| "Invalid last cache index")?;
    if first > last {
        return Err("Reversed cache range".into());
    }
    Ok(first..=last)
}

impl Manifest {
    fn windows(self) -> Result<Windows, String> {
        if !matches!(self.leanvm.as_str(), "0.25" | "0.25.0") {
            return Err("Regenerate the key package with leanVM 0.25".into());
        }
        Ok(Windows {
            xmss: window(&self.xmss_leaves)?,
            vrf: window(&self.vrf_slots)?,
        })
    }
}

impl Windows {
    fn xmss_record_len(&self) -> u64 {
        let nodes = u64::from(*self.xmss.end() / 1024 - *self.xmss.start() / 1024) + 1;
        8 + 20 * nodes
    }
    fn vrf_record_len(&self) -> u64 {
        let count = u64::from(*self.vrf.end()) - u64::from(*self.vrf.start()) + 1;
        let height = count.next_power_of_two().ilog2().div_ceil(2);
        let nodes = u64::from((*self.vrf.end() >> height) - (*self.vrf.start() >> height)) + 1;
        40 + 8 + 40 * nodes
    }
}

fn record(manifest: &Path, kind: &str, account: u32, len: u64) -> Result<Vec<u8>, String> {
    let path = manifest.with_extension(kind);
    let mut file = File::open(&path).map_err(|e| format!("Opening {path:?}: {e}"))?;
    let offset = u64::from(account)
        .checked_mul(len)
        .ok_or("Cache offset overflow")?;
    let mut bytes = vec![0; usize::try_from(len).map_err(|_| "Cache record length overflow")?];
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(&mut bytes))
        .map_err(|e| format!("Reading account {account} in {path:?}: {e}"))?;
    Ok(bytes)
}

impl InitializedValidators {
    /// Called on a blocking worker at startup, before slashing registration and duty scheduling.
    /// Consume self so a partial package never escapes after a failed import.
    pub fn with_izar_package<E: EthSpec>(
        mut self,
        manifest: &Path,
        genesis: &BeaconState<E>,
        spec: &ChainSpec,
    ) -> Result<Self, String> {
        if genesis.slot() != spec.genesis_slot
            || genesis.fork_name_unchecked() != ForkName::Izar
            || spec.fork_name_at_slot::<E>(spec.genesis_slot) != ForkName::Izar
        {
            return Err("Izar packages require an Izar genesis".into());
        }
        let dir = manifest.parent().ok_or("Missing manifest directory")?;
        let metadata: Manifest = serde_json::from_reader(
            File::open(manifest).map_err(|e| format!("Opening Izar manifest {manifest:?}: {e}"))?,
        )
        .map_err(|e| format!("Parsing Izar manifest: {e}"))?;
        let windows = metadata.windows()?;
        let mut registry = HashMap::with_capacity(genesis.validators().len());
        for index in 0..genesis.validators().len() {
            let key = genesis
                .get_validator_xmss_pubkey(index)
                .map_err(|e| format!("Invalid XMSS key at {index}: {e:?}"))?;
            let root = genesis
                .get_validator_vrf_root(index)
                .map_err(|e| format!("Invalid VRF root at {index}: {e:?}"))?;
            if registry
                .insert(xmss_deposit_pubkey(&key), (index, root))
                .is_some()
            {
                return Err("Duplicate XMSS key in genesis".into());
            }
        }
        let mut count = 0;
        for entry in
            fs::read_dir(dir.join("keys")).map_err(|e| format!("Reading Izar keys: {e}"))?
        {
            let entry = entry.map_err(|e| format!("Reading Izar keystore directory: {e}"))?;
            if !entry.file_name().to_string_lossy().starts_with("0x") {
                continue;
            }
            let path = entry.path().join("voting-keystore.json");
            let lock = Lockfile::new(get_lockfile_path(&path).ok_or("Invalid Izar keystore path")?)
                .map_err(|e| format!("Locking Izar keystore {path:?}: {e:?}"))?;
            let keystore = PqKeystore::from_json_file(&path)
                .map_err(|e| format!("Invalid Izar keystore {path:?}: {e:?}"))?;
            let identity = PqValidatorIdentity::from_keystore(&keystore);
            let key = identity.xmss_public_key();
            if entry.file_name().to_string_lossy() != key.to_string() {
                return Err(format!("Wrong keystore directory for {key}"));
            }
            identity
                .check_network(spec.deposit_chain_id)
                .map_err(|e| format!("Invalid key path for {key}: {e:?}"))?;
            let account = identity
                .account_index()
                .ok_or("Izar package requires an ERC-8517 account path")?;
            let pubkey = identity.deposit_pubkey();
            let &(index, root) = registry
                .get(&pubkey)
                .ok_or_else(|| format!("Unregistered Izar key {key}"))?;
            let binding = record(manifest, "bin", account, 80)?;
            if !binding.starts_with(key.as_bytes()) || !binding.ends_with(&root.0) {
                return Err(format!(
                    "Izar key package disagrees with genesis for account {account}"
                ));
            }
            let password = read_password(dir.join("secrets").join(entry.file_name()))
                .map_err(|e| format!("Reading password for {key}: {e}"))?;
            let seed = keystore
                .decrypt(password.as_bytes())
                .map_err(|_| format!("Failed to decrypt Izar key {key}"))?;
            let seeds = PqSeeds::from_validator_account_seed(&seed)
                .map_err(|_| format!("Failed to derive keys for {key}"))?;
            let mut signer = PqSigner::for_registry(
                identity,
                seeds,
                windows.xmss.clone(),
                windows.vrf.clone(),
                spec.deposit_chain_id,
                |pk| registry.get(pk).map(|(_, root)| *root),
            )
            .map_err(|e| format!("Izar signer for {key}: {e:?}"))?;
            let xmss = record(manifest, "xmss", account, windows.xmss_record_len())?;
            signer
                .load_registered_xmss_cache(&xmss)
                .map_err(|_| format!("Invalid XMSS cache for {key}"))?;
            let vrf = record(manifest, "vrf", account, windows.vrf_record_len())?;
            let cache = vrf
                .strip_prefix(root.0.as_slice())
                .ok_or_else(|| format!("VRF cache root mismatch for {key}"))?;
            signer
                .load_registered_vrf_cache(cache)
                .map_err(|_| format!("Invalid VRF cache for {key}"))?;
            self.set_pq_signer(pubkey, Arc::new(signer))
                .map_err(|e| format!("Registering {key}: {e:?}"))?;
            self.set_index(&pubkey, index as u64);
            self.izar_locks.push(lock);
            count += 1;
        }
        if count == 0 {
            return Err("No Izar keystores in package".into());
        }
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn manifest(version: &str, leaves: &str, slots: &str) -> Manifest {
        Manifest {
            leanvm: version.into(),
            xmss_leaves: leaves.into(),
            vrf_slots: slots.into(),
        }
    }

    #[test]
    fn rejects_stale_and_reversed_windows() {
        assert!(manifest("0.24", "0:1023", "0:4095").windows().is_err());
        assert!(manifest("0.25", "0:1023", "9:8").windows().is_err());
        assert!(manifest("0.25", "0:4294967296", "full").windows().is_err());
    }

    #[test]
    fn record_sizes_match_eth2_val_tools() {
        let w = manifest("0.25", "0:65535", "0:1048575").windows().unwrap();
        assert_eq!(w.xmss_record_len(), 1288);
        assert_eq!(w.vrf_record_len(), 41008);
        let w = manifest("0.25", "full", "full").windows().unwrap();
        assert_eq!(w.xmss_record_len(), 80 * 1024 * 1024 + 8);
        assert_eq!(w.vrf_record_len(), 40 * 65536 + 48);
        let w = manifest("0.25", "1023:1024", "1:4").windows().unwrap();
        assert_eq!(w.xmss_record_len(), 48);
        assert_eq!(w.vrf_record_len(), 168);
    }

    #[test]
    fn sparse_records_use_account_number() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("package.json");
        let mut file = File::create(manifest.with_extension("bin")).unwrap();
        file.seek(SeekFrom::Start(80 * 137)).unwrap();
        file.write_all(&[43; 80]).unwrap();
        assert_eq!(record(&manifest, "bin", 137, 80).unwrap(), vec![43; 80]);
        assert!(record(&manifest, "bin", 138, 80).is_err());
    }
}
