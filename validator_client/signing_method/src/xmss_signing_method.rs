use lean_vrf::VrfKey;
use lockfile::Lockfile;
use parking_lot::Mutex;
use reqwest::Client;
use std::sync::Arc;
use url::Url;
use xmss::{XmssPublicKey, XmssSecretKey};

/// A method used by a validator to sign messages with its XMSS key. See `SigningMethod` for BLS.
pub enum XmssSigningMethod {
    /// A key that is defined by an ERC-8519 keystore on the local filesystem.
    LocalKeystore {
        key: Arc<XmssSecretKey>,
        vrf_key: Arc<VrfKey>,
        lockfile: Mutex<Option<Lockfile>>,
    },
    /// A key on a remote signer, which picks the leaves and keeps their history.
    ///
    /// See: https://github.com/ethereum/remote-signing-api/pull/40
    Web3Signer {
        signing_url: Url,
        http_client: Client,
        voting_public_key: XmssPublicKey,
    },
}
