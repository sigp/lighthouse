//! A cache on disk of the trees of local leanXMSS keys, so that a restart need not build them
//! again.
//!
//! The trees hold no secret, and the cache holds no record of the leaves that a key signed at:
//! that record is in the slashing protection database. Losing or corrupting a cache file costs
//! the time to build its trees again, and nothing else.
//!
//! A file holds the public key of the key and its trees, authenticated with a MAC whose key is
//! derived from the seed. The trees are restored only for that seed, and the public key they
//! are checked against is one that was generated from it.

use parking_lot::Mutex;
use ring::hmac;
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};
use tempfile::NamedTempFile;
use tracing::{debug, warn};
use xmss::{
    MAX_CACHE_SIZE, XMSS_PUBLIC_KEY_BYTES_LEN, XMSS_SECRET_KEY_BYTES_LEN, XmssPublicKey,
    XmssSecretKey, cache_tree_indices,
};

const MAGIC: &[u8; 8] = b"LHXMSS\x00\x02";
const MAC_KEY_DOMAIN: &[u8] = b"Lighthouse leanXMSS disk cache v2";
const TAG_SIZE: usize = 32;
const MAX_FILE_SIZE: usize = MAGIC.len() + XMSS_PUBLIC_KEY_BYTES_LEN + MAX_CACHE_SIZE + TAG_SIZE;

/// The cache file of one leanXMSS key.
pub(super) struct TreeCache {
    path: PathBuf,
    /// The bottom trees that the file holds, `None` if the file was not read or written yet.
    /// Locked for as long as the file is written, which puts the writes for the key in order.
    /// Signing never takes this lock.
    persisted_trees: Mutex<Option<Vec<u32>>>,
}

impl TreeCache {
    /// The cache in `dir` of the key that claims `public_key`, which names the file.
    pub(super) fn new(dir: &Path, public_key: XmssPublicKey) -> Self {
        Self {
            path: dir.join(format!("{public_key}.cache")),
            persisted_trees: Mutex::default(),
        }
    }

    /// The key of `seed` with the trees of the cache file, or `None` if there is no file or it
    /// is not a cache of that key.
    ///
    /// Reads the file and checks its trees: run it off the async executor.
    pub(super) fn load(&self, seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN]) -> Option<XmssSecretKey> {
        let started = Instant::now();
        match self.read(seed) {
            Ok(xmss_key) => {
                debug!(
                    xmss_public_key = %xmss_key.public_key(),
                    elapsed_ms = started.elapsed().as_millis(),
                    "Loaded PQ XMSS validator key from cache"
                );
                Some(xmss_key)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                warn!(path = ?self.path, %error, "Ignoring unusable PQ XMSS cache");
                None
            }
        }
    }

    /// Write the trees that `xmss_key` holds to the file, unless the file holds the same trees.
    ///
    /// `xmss_key` must be the key of `seed`.
    pub(super) fn store(&self, seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN], xmss_key: &XmssSecretKey) {
        if let Err(error) = self.write_if_changed(seed, xmss_key) {
            warn!(
                xmss_public_key = %xmss_key.public_key(),
                %error,
                "Unable to persist PQ XMSS tree cache"
            );
        }
    }

    fn read(&self, seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN]) -> io::Result<XmssSecretKey> {
        let max_file_size = u64::try_from(MAX_FILE_SIZE).unwrap_or(u64::MAX);
        let meta = fs::symlink_metadata(&self.path)?;
        if !meta.is_file() || meta.len() > max_file_size {
            return Err(io::Error::other("invalid XMSS cache file type or size"));
        }
        let mut bytes = Vec::new();
        File::open(&self.path)?
            .take(max_file_size.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FILE_SIZE {
            return Err(io::Error::other("oversized XMSS cache"));
        }
        let (content, tag) = bytes
            .split_last_chunk::<TAG_SIZE>()
            .ok_or_else(|| io::Error::other("truncated XMSS cache"))?;
        let payload = content
            .strip_prefix(MAGIC)
            .ok_or_else(|| io::Error::other("unknown XMSS cache version"))?;
        hmac::verify(&mac_key(seed), content, tag)
            .map_err(|_| io::Error::other("XMSS cache authentication failed"))?;
        let (public_key, trees) = payload
            .split_first_chunk::<XMSS_PUBLIC_KEY_BYTES_LEN>()
            .ok_or_else(|| io::Error::other("truncated XMSS cache"))?;
        let xmss_key =
            XmssSecretKey::from_cache_bytes(seed, XmssPublicKey::from(*public_key), trees)
                .ok_or_else(|| io::Error::other("invalid XMSS cache trees"))?;
        *self.persisted_trees.lock() = cache_tree_indices(trees);
        Ok(xmss_key)
    }

    fn write_if_changed(
        &self,
        seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN],
        xmss_key: &XmssSecretKey,
    ) -> io::Result<()> {
        let mut persisted_trees = self.persisted_trees.lock();
        let trees = xmss_key.cache_to_bytes().map_err(io::Error::other)?;
        let tree_indices = cache_tree_indices(&trees)
            .ok_or_else(|| io::Error::other("invalid XMSS cache snapshot"))?;
        if persisted_trees.as_ref() == Some(&tree_indices) {
            return Ok(());
        }
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(xmss_key.public_key().as_bytes());
        bytes.extend(trees);
        let tag = hmac::sign(&mac_key(seed), &bytes);
        bytes.extend_from_slice(tag.as_ref());

        let parent = self
            .path
            .parent()
            .ok_or_else(|| io::Error::other("XMSS cache has no parent directory"))?;
        fs::create_dir_all(parent)?;
        let mut temp = NamedTempFile::new_in(parent)?;
        temp.write_all(&bytes)?;
        temp.as_file().sync_all()?;
        temp.persist(&self.path)?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        *persisted_trees = Some(tree_indices);
        Ok(())
    }
}

/// The key that authenticates the cache file of the key of `seed`, derived from the seed with a
/// domain of its own.
fn mac_key(seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN]) -> hmac::Key {
    let mac_key = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, seed), MAC_KEY_DOMAIN);
    hmac::Key::new(hmac::HMAC_SHA256, mac_key.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [1; 32];

    #[test]
    fn xmss_cache_reuses_prepared_key_and_recovers_from_corruption() {
        if xmss::FAKE_CRYPTO {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let first = XmssSecretKey::from_seed(&SEED);
        let cache = TreeCache::new(dir.path(), first.public_key());
        assert!(cache.load(&SEED).is_none());
        assert!(!cache.path.exists());

        let leaf = xmss::SUBTREE_LEAVES;
        first.prepare(leaf).unwrap();
        cache.store(&SEED, &first);
        let original = fs::read(&cache.path).unwrap();
        assert_eq!(original.len(), 4_096 + 5_300 + 72);

        // A cache that was not read or written yet holds the same file.
        let reopened = TreeCache::new(dir.path(), first.public_key());
        let restarted = reopened.load(&SEED).unwrap();
        assert_eq!(*reopened.persisted_trees.lock(), Some(vec![1]));
        assert_eq!(restarted.public_key(), first.public_key());
        assert_eq!(
            restarted.cache_to_bytes().unwrap(),
            first.cache_to_bytes().unwrap()
        );
        assert_eq!(
            restarted.sign(&[3; 32], leaf).unwrap(),
            first.sign(&[3; 32], leaf).unwrap(),
        );

        // Trees that the file already holds are not written again.
        fs::remove_file(&cache.path).unwrap();
        reopened.store(&SEED, &restarted);
        assert!(!cache.path.exists());

        let mut stale = original.clone();
        stale[MAGIC.len() - 1] ^= 1;
        fs::write(&cache.path, stale).unwrap();
        assert!(
            cache
                .read(&SEED)
                .unwrap_err()
                .to_string()
                .contains("version")
        );
        fs::write(&cache.path, &original[..MAGIC.len()]).unwrap();
        assert!(cache.read(&SEED).is_err());
        fs::write(&cache.path, vec![0_u8; MAX_FILE_SIZE + 1]).unwrap();
        assert!(cache.read(&SEED).unwrap_err().to_string().contains("size"));

        // The file of another seed, and a file with a changed byte, do not authenticate.
        fs::write(&cache.path, &original).unwrap();
        assert!(
            cache
                .read(&[2; 32])
                .unwrap_err()
                .to_string()
                .contains("authentication")
        );
        let mut corrupted = original.clone();
        corrupted[MAGIC.len() + XMSS_PUBLIC_KEY_BYTES_LEN + 10] ^= 1;
        fs::write(&cache.path, corrupted).unwrap();
        assert!(
            cache
                .read(&SEED)
                .unwrap_err()
                .to_string()
                .contains("authentication")
        );
        assert!(cache.load(&SEED).is_none());

        // A key that is built again writes the same file.
        let repaired_cache = TreeCache::new(dir.path(), first.public_key());
        let repaired = XmssSecretKey::from_seed(&SEED);
        repaired.prepare(leaf).unwrap();
        repaired_cache.store(&SEED, &repaired);
        assert_eq!(fs::read(&cache.path).unwrap(), original);
        assert!(cache.read(&SEED).is_ok());
    }
}
