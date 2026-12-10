//! Signing with the post-quantum keys of validators, from the Pq fork on.
//!
//! A leanXMSS key must never sign two different messages at one leaf. Every signature here is
//! made at the leaf that the schedule of `types::pq` gives its message, and only after the
//! slashing protection database has committed that the leaf signs that message: see
//! [`LighthouseValidatorStore::sign_pq`]. A second instance of a key breaks that record as it
//! breaks slashing protection, so every signature, slashable or not, waits for doppelganger
//! protection.
//!
//! All work on the keys runs on blocking threads that the work pool of `pq_work` admits.
//!
//! ## Lock ordering
//!
//! No lock here is held while another is taken, or across an `await`:
//!
//! - The validators lock of the store is read to clone a signer, and released.
//! - `Keys::states` is held to look up or insert the state of a signer.
//! - `KeyState::prepared_window` is held to read or write the window.
//! - The lock of a `TreeCache` is held while its file is written. Signing never takes it.
//!
//! A job takes the permits of the work pool before it runs, and the connection of the slashing
//! protection database while it runs, with none of the locks above held.

use super::{
    Config, Error, LighthouseValidatorStore,
    pq_work::{Running, Work, WorkClass},
    xmss_cache::TreeCache,
};
use bls::PublicKeyBytes;
use futures::{Stream, StreamExt, stream};
use logging::crit;
use parking_lot::Mutex;
use signing_method::{Error as SigningError, PqSigner};
use slashing_protection::NotSafe;
use slot_clock::SlotClock;
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use task_executor::RayonPoolType;
use tracing::{debug, info, warn};
use types::{
    AttestationData, Domain, Epoch, EthSpec, Hash256, SignedRoot, SingleAttestationPq, Slot,
    VrfProof, XmssLeafIndexError, XmssPublicKey, XmssSignature, XmssSlotLeaf,
    xmss_attestation_leaf_index, xmss_slot_leaf_index,
};
use validator_store::{AttestationToSign, ValidatorStore};
use xmss::{LeafIndex, SUBTREE_LEAVES, XmssSecretKey};

/// The ranges of leaves that a validator signs in at a slot, each named by its first leaf. A
/// leanXMSS key builds one tree for each range of `SUBTREE_LEAVES` leaves that it signs in,
/// which takes as long as expanding the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PreparationWindow {
    /// The range of the leaves of the slot.
    slot_tree: LeafIndex,
    /// The range of the attestation leaf of the epoch of the slot.
    attestation_tree: LeafIndex,
}

impl PreparationWindow {
    fn new<E: EthSpec>(slot: Slot) -> Result<Self, XmssLeafIndexError> {
        let tree = |leaf_index: LeafIndex| leaf_index.saturating_sub(leaf_index % SUBTREE_LEAVES);
        Ok(Self {
            slot_tree: tree(xmss_slot_leaf_index(slot, XmssSlotLeaf::BlockProposal)?),
            attestation_tree: tree(xmss_attestation_leaf_index(
                slot.epoch(E::slots_per_epoch()),
            )?),
        })
    }

    /// A leaf in each range of the window.
    fn current(self) -> [LeafIndex; 2] {
        [self.slot_tree, self.attestation_tree]
    }

    /// A leaf in each range of the window and in each range that follows one, so that the
    /// tree of a range is built before the first signature in it.
    fn leaves(self) -> impl Iterator<Item = LeafIndex> {
        self.current()
            .into_iter()
            .chain(self.slot_tree.checked_add(SUBTREE_LEAVES))
            .chain(self.attestation_tree.checked_add(SUBTREE_LEAVES))
    }
}

/// What a message that a validator signs with its XMSS key adds to the slashing protection
/// database, next to its leaf.
#[derive(Clone, Copy, Debug)]
pub(super) enum PqSlashable {
    /// A block proposal at `slot`.
    Block { slot: Slot },
    /// An attestation with these source and target epochs.
    Attestation { source: Epoch, target: Epoch },
    /// A message that cannot be slashed.
    No,
}

/// What the store keeps for a signer next to its keys.
struct KeyState {
    /// The cache on disk of the trees of the XMSS key.
    tree_cache: Option<TreeCache>,
    /// The window that the trees of the XMSS key were last prepared for.
    prepared_window: Mutex<Option<PreparationWindow>>,
    /// Whether a failure to prepare the keys was logged, so that it is logged once.
    failure_logged: AtomicBool,
}

impl KeyState {
    /// The XMSS key of `signer`, on first use restored from the tree cache or else expanded
    /// from its seed.
    ///
    /// Blocking.
    fn xmss_key<'a>(&self, signer: &'a PqSigner) -> Result<&'a XmssSecretKey, Error> {
        signer
            .xmss_key_with(|seed| {
                if let Some(xmss_key) = self.tree_cache.as_ref().and_then(|cache| cache.load(seed))
                {
                    return xmss_key;
                }
                let started = Instant::now();
                let xmss_key = XmssSecretKey::from_seed(seed);
                debug!(
                    xmss_public_key = %xmss_key.public_key(),
                    elapsed_ms = started.elapsed().as_millis(),
                    "Derived PQ XMSS validator key"
                );
                xmss_key
            })
            .map_err(Error::SpecificError)
    }

    /// Write the trees that the XMSS key of `signer` holds to the tree cache.
    fn store_trees(&self, signer: &PqSigner, xmss_key: &XmssSecretKey) {
        if let Some(tree_cache) = &self.tree_cache {
            tree_cache.store(signer.xmss_seed(), xmss_key);
        }
    }
}

pub(super) struct Keys {
    work: Work,
    /// The number of CPUs that work on the keys may use at once.
    workers: usize,
    xmss_cache_dir: Option<PathBuf>,
    /// The state of each signer, by the XMSS public key that the signer claims.
    states: Mutex<HashMap<XmssPublicKey, Arc<KeyState>>>,
}

impl Keys {
    pub(super) fn new(config: &Config) -> Self {
        let workers = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        Self {
            work: Work::new(workers),
            workers,
            // The stand-in for leanXMSS of `xmss/fake_crypto` has no trees to cache.
            xmss_cache_dir: config.xmss_cache_dir.clone().filter(|_| !xmss::FAKE_CRYPTO),
            states: Mutex::default(),
        }
    }

    fn state(&self, signer: &PqSigner) -> Arc<KeyState> {
        let xmss_public_key = signer.xmss_public_key();
        self.states
            .lock()
            .entry(xmss_public_key)
            .or_insert_with(|| {
                Arc::new(KeyState {
                    tree_cache: self
                        .xmss_cache_dir
                        .as_deref()
                        .map(|dir| TreeCache::new(dir, xmss_public_key)),
                    prepared_window: Mutex::default(),
                    failure_logged: AtomicBool::new(false),
                })
            })
            .clone()
    }
}

impl<T: SlotClock + 'static, E: EthSpec> LighthouseValidatorStore<T, E> {
    /// The post-quantum signer of `validator_pubkey`, if doppelganger protection lets the
    /// validator sign.
    fn doppelganger_checked_pq_signer(
        &self,
        validator_pubkey: PublicKeyBytes,
    ) -> Result<Arc<PqSigner>, Error> {
        if !self.doppelganger_protection_allows_signing(validator_pubkey) {
            return Err(Error::DoppelgangerProtected(validator_pubkey));
        }
        let signer = self
            .validators
            .read()
            .validator(&validator_pubkey)
            .ok_or(Error::UnknownPubkey(validator_pubkey))?
            .pq_signer()
            .cloned()
            .ok_or(Error::NoPqSigner(validator_pubkey))?;
        // A keystore derived for another network or role never signs.
        signer
            .identity()
            .check_network(self.spec.deposit_chain_id)
            .map_err(|error| Error::SpecificError(SigningError::PqIdentity(error)))?;
        Ok(signer)
    }

    /// Returns an error unless the messages of `epoch` are signed with XMSS keys.
    pub(super) fn check_pq_signing_epoch(&self, epoch: Epoch) -> Result<(), Error> {
        if self.spec.fork_name_at_epoch(epoch).pq_enabled() {
            Ok(())
        } else {
            Err(Error::Middleware(format!(
                "messages of epoch {epoch} are not signed with XMSS keys"
            )))
        }
    }

    /// Run `work` on a blocking thread once the work pool admits a job of `class`.
    async fn run_pq_work<R: Send + 'static>(
        &self,
        class: WorkClass,
        work: impl FnOnce() -> Result<R, Error> + Send + 'static,
    ) -> Result<R, Error> {
        let wait_timer = validator_metrics::start_timer_vec(
            &validator_metrics::PQ_KEY_WORK_WAIT_SECONDS,
            &[class.label()],
        );
        let permit = self
            .pq_keys
            .work
            .admit(class)
            .await
            .map_err(|_| Error::ExecutorError)?;
        drop(wait_timer);
        self.task_executor
            .spawn_blocking_handle(
                move || {
                    let _permit = permit;
                    let _running = Running::new(class);
                    work()
                },
                "pq_validator_key",
            )
            .ok_or(Error::ExecutorError)?
            .await
            .map_err(|_| Error::ExecutorError)?
    }

    /// Derive the VRF tree of `signer` if it is not derived yet.
    ///
    /// The derivation is spread over a rayon pool of the task executor: the low priority pool
    /// for maintenance, and the high priority pool for a proposal that is waiting for it.
    async fn expand_pq_vrf_tree(
        &self,
        signer: &Arc<PqSigner>,
        class: WorkClass,
    ) -> Result<(), Error> {
        if signer.is_vrf_tree_expanded() {
            return Ok(());
        }
        let permit = self
            .pq_keys
            .work
            .admit(class)
            .await
            .map_err(|_| Error::ExecutorError)?;
        let rayon_pool = match class {
            WorkClass::Live => RayonPoolType::HighPriority,
            WorkClass::Preparation | WorkClass::Maintenance => RayonPoolType::LowPriority,
        };
        let signer = signer.clone();
        self.task_executor
            .spawn_blocking_with_rayon_async(rayon_pool, move || {
                let _permit = permit;
                let _running = Running::new(class);
                let started = Instant::now();
                let vrf_root = signer.vrf_root();
                debug!(
                    xmss_public_key = %signer.xmss_public_key(),
                    ?vrf_root,
                    elapsed_ms = started.elapsed().as_millis(),
                    "Derived PQ VRF tree"
                );
            })
            .await
            .map_err(|_| Error::ExecutorError)
    }

    /// Sign `signing_root` at `leaf_index` with the XMSS key of `validator_pubkey`.
    ///
    /// Before the signature is made, one transaction of the slashing protection database
    /// records what `slashable` describes and that the leaf signs `signing_root`. If the key
    /// already signed another message at the leaf, or the message is slashable, nothing is
    /// recorded or signed. The same message can be signed again at its leaf, which gives the
    /// same signature: a leaf whose signature was never released is not lost.
    pub(super) async fn sign_pq(
        &self,
        validator_pubkey: PublicKeyBytes,
        leaf_index: LeafIndex,
        signing_root: Hash256,
        slashable: PqSlashable,
    ) -> Result<XmssSignature, Error> {
        let signer = self.doppelganger_checked_pq_signer(validator_pubkey)?;
        let state = self.pq_keys.state(&signer);
        let slashing_protection = self.slashing_protection.clone();
        self.run_pq_work(WorkClass::Live, move || {
            // The key is checked against the identity that its keystore claims before anything
            // is recorded for it.
            state.xmss_key(&signer)?;
            let xmss_public_key = signer.xmss_public_key();

            // Committed before the signature exists. A failure after this point leaves the
            // leaf reserved for this message.
            slashing_protection
                .with_transaction(|txn| {
                    match slashable {
                        PqSlashable::Block { slot } => {
                            slashing_protection.check_and_insert_block_signing_root_txn(
                                &validator_pubkey,
                                slot,
                                signing_root.into(),
                                txn,
                            )?;
                        }
                        PqSlashable::Attestation { source, target } => {
                            slashing_protection.check_and_insert_attestation_signing_root(
                                &validator_pubkey,
                                source,
                                target,
                                signing_root.into(),
                                txn,
                            )?;
                        }
                        PqSlashable::No => {}
                    }
                    slashing_protection.reserve_xmss_leaf(
                        txn,
                        &validator_pubkey,
                        &xmss_public_key,
                        leaf_index,
                        signing_root,
                    )
                })
                .map_err(Error::Slashable)?;

            let _timer = validator_metrics::start_timer_vec(
                &validator_metrics::SIGNING_TIMES,
                &[validator_metrics::LOCAL_PQ_KEYSTORE],
            );
            signer
                .sign(signing_root, leaf_index)
                .map_err(Error::SpecificError)
        })
        .await
    }

    /// The VRF proof of `validator_pubkey` for `slot`, the RANDAO reveal of its block at that
    /// slot.
    pub(super) async fn pq_vrf_proof(
        &self,
        validator_pubkey: PublicKeyBytes,
        slot: Slot,
    ) -> Result<VrfProof, Error> {
        let signer = self.doppelganger_checked_pq_signer(validator_pubkey)?;
        self.expand_pq_vrf_tree(&signer, WorkClass::Live).await?;
        self.run_pq_work(WorkClass::Live, move || {
            signer.vrf_proof(slot).map_err(Error::SpecificError)
        })
        .await
    }

    /// Sign the attestation with `data` of `validator_pubkey`, at the leaf of its target epoch.
    pub(super) async fn sign_pq_attestation_data(
        &self,
        validator_pubkey: PublicKeyBytes,
        data: &AttestationData,
    ) -> Result<XmssSignature, Error> {
        let target_epoch = data.target.epoch;
        self.check_pq_signing_epoch(target_epoch)?;
        // The leaf of an epoch signs one attestation, so it is not spent on one that no block
        // can include.
        if data.slot.epoch(E::slots_per_epoch()) != target_epoch {
            return Err(Error::Middleware(format!(
                "attestation data of slot {} has target epoch {target_epoch}",
                data.slot
            )));
        }
        let domain = self
            .signing_context(Domain::BeaconAttester, target_epoch)
            .domain_hash(&self.spec);
        self.sign_pq(
            validator_pubkey,
            xmss_attestation_leaf_index(target_epoch).map_err(pq_leaf_error)?,
            data.signing_root(domain),
            PqSlashable::Attestation {
                source: data.source.epoch,
                target: target_epoch,
            },
        )
        .await
    }

    /// Sign a batch of attestations with XMSS keys, each after its slashing protection check.
    ///
    /// Returns the attestations that were signed, in batches, as their signatures are made.
    /// The ones that were not signed are logged and left out.
    pub(super) fn sign_pq_attestation_batch(
        self: Arc<Self>,
        attestations: Vec<AttestationToSign>,
    ) -> impl Stream<Item = Vec<SingleAttestationPq>> + Send {
        let workers = self.pq_keys.workers;
        stream::iter(attestations)
            .map(move |attestation| {
                let store = self.clone();
                async move {
                    let AttestationToSign {
                        attester_index,
                        pubkey,
                        committee_index,
                        data,
                    } = attestation;
                    let result = store.sign_pq_attestation_data(pubkey, &data).await;
                    record_pq_signing_result(
                        &validator_metrics::SIGNED_ATTESTATIONS_TOTAL,
                        "attestation",
                        pubkey,
                        &result,
                    );
                    result.ok().map(|signature| SingleAttestationPq {
                        committee_index,
                        attester_index,
                        data,
                        signature,
                    })
                }
            })
            .buffer_unordered(workers)
            .filter_map(std::future::ready)
            .ready_chunks(workers)
    }

    /// The XMSS public key of `validator_pubkey`, once the key that its seed generates is
    /// known to be the one that its keystore names.
    pub fn pq_xmss_public_key(&self, validator_pubkey: &PublicKeyBytes) -> Option<XmssPublicKey> {
        self.validators
            .read()
            .pq_signer(validator_pubkey)?
            .expanded_xmss_key()
            .map(XmssSecretKey::public_key)
    }

    /// The root of the VRF tree of `validator_pubkey`, once the tree is derived. It must be the
    /// VRF root that the validator registered, or the validator's blocks are invalid.
    pub fn pq_vrf_root(&self, validator_pubkey: &PublicKeyBytes) -> Option<Hash256> {
        let signer = self.validators.read().pq_signer(validator_pubkey)?;
        signer.is_vrf_tree_expanded().then(|| signer.vrf_root())
    }

    fn pq_preparation_window(&self) -> Option<PreparationWindow> {
        PreparationWindow::new::<E>(self.slot_clock.now_or_genesis()?).ok()
    }

    /// Expand the XMSS key of `signer` and build the trees of `window`, with those of the
    /// ranges that follow it if `ahead`.
    async fn prepare_pq_xmss_key(
        &self,
        signer: Arc<PqSigner>,
        window: PreparationWindow,
        ahead: bool,
        class: WorkClass,
    ) -> Result<(), Error> {
        signer
            .identity()
            .check_network(self.spec.deposit_chain_id)
            .map_err(|error| Error::SpecificError(SigningError::PqIdentity(error)))?;
        let state = self.pq_keys.state(&signer);
        self.run_pq_work(class, move || {
            let xmss_key = state.xmss_key(&signer)?;
            let leaves: Vec<LeafIndex> = if ahead {
                window.leaves().collect()
            } else {
                window.current().to_vec()
            };
            for leaf_index in leaves {
                xmss_key
                    .prepare(leaf_index)
                    .map_err(|error| Error::SpecificError(SigningError::Xmss(error)))?;
            }
            state.store_trees(&signer, xmss_key);
            if ahead {
                *state.prepared_window.lock() = Some(window);
            }
            Ok(())
        })
        .await
    }

    /// Log a failure to prepare the keys of a validator, the first time as a warning.
    fn log_pq_preparation_failure(
        &self,
        validator_pubkey: PublicKeyBytes,
        signer: &PqSigner,
        error: &Error,
    ) {
        let state = self.pq_keys.state(signer);
        if state.failure_logged.swap(true, Ordering::Relaxed) {
            debug!(
                ?validator_pubkey,
                ?error,
                "Unable to prepare PQ validator keys"
            );
        } else {
            warn!(
                ?validator_pubkey,
                ?error,
                "Unable to prepare PQ validator keys"
            );
        }
    }

    /// Expand the XMSS keys of the validators that are not expanded yet, and build the trees
    /// that the validators sign with at the current slot. Returns once that is done.
    ///
    /// A key that is already expanded, as that of a signer made from its seeds, still needs
    /// those trees. Building a tree that the key holds costs nothing.
    ///
    /// Call this when validators are loaded, so that their first duty does not wait for it. It
    /// uses every CPU of the work pool that no duty is using.
    pub async fn prepare_pq_keys(&self) {
        let signers = self.validators.read().pq_signers();
        let Some(window) = self.pq_preparation_window() else {
            return;
        };
        if signers.is_empty() {
            return;
        }

        let total = signers.len();
        let started = Instant::now();
        info!(
            total,
            workers = self.pq_keys.workers,
            "Preparing PQ XMSS validator keys"
        );
        let failed = stream::iter(signers)
            .map(|(validator_pubkey, signer)| async move {
                let result = self
                    .prepare_pq_xmss_key(signer.clone(), window, false, WorkClass::Preparation)
                    .await;
                if let Err(error) = &result {
                    self.log_pq_preparation_failure(validator_pubkey, &signer, error);
                }
                result.is_err()
            })
            .buffer_unordered(self.pq_keys.workers)
            .filter(|failed| std::future::ready(*failed))
            .count()
            .await;
        info!(
            total,
            failed,
            elapsed_ms = started.elapsed().as_millis(),
            "Finished preparing PQ XMSS validator keys"
        );
    }

    /// Start the task that keeps the keys of the validators ready: every slot it expands the
    /// keys that are not, derives the VRF trees that are not, and builds the XMSS trees of the
    /// current ranges of leaves and of the ranges that follow them.
    ///
    /// The task runs one job at a time, behind the maintenance gate of the work pool. It does
    /// nothing on a network that does not schedule the Pq fork.
    pub fn start_pq_key_preparation(self: &Arc<Self>) {
        if !self.spec.is_pq_scheduled() {
            return;
        }
        let store = self.clone();
        self.task_executor.spawn(
            async move {
                loop {
                    store.maintain_pq_keys().await;
                    tokio::time::sleep(store.slot_clock.slot_duration()).await;
                }
            },
            "pq_key_preparation",
        );
    }

    /// One pass over the validators of the task of [`Self::start_pq_key_preparation`].
    pub(super) async fn maintain_pq_keys(&self) {
        let signers = self.validators.read().pq_signers();
        let started = Instant::now();
        let mut prepared_keys = 0_usize;
        for (validator_pubkey, signer) in signers {
            let Some(window) = self.pq_preparation_window() else {
                return;
            };
            let state = self.pq_keys.state(&signer);
            let xmss_trees_are_prepared = *state.prepared_window.lock() == Some(window);
            if xmss_trees_are_prepared && signer.is_vrf_tree_expanded() {
                continue;
            }
            let mut result = Ok(());
            if !xmss_trees_are_prepared {
                result = self
                    .prepare_pq_xmss_key(signer.clone(), window, true, WorkClass::Maintenance)
                    .await;
            }
            if result.is_ok() {
                result = self
                    .expand_pq_vrf_tree(&signer, WorkClass::Maintenance)
                    .await;
            }
            match result {
                Ok(()) => prepared_keys = prepared_keys.saturating_add(1),
                Err(error) => self.log_pq_preparation_failure(validator_pubkey, &signer, &error),
            }
        }
        if prepared_keys > 0 {
            info!(
                keys = prepared_keys,
                elapsed_ms = started.elapsed().as_millis(),
                "Prepared PQ validator keys ahead of their use"
            );
        }
    }
}

pub(super) fn pq_leaf_error(error: XmssLeafIndexError) -> Error {
    Error::Middleware(format!("no XMSS leaf: {error:?}"))
}

/// Count the result of signing a slashable message with an XMSS key in `counter`, and log a
/// failure.
pub(super) fn record_pq_signing_result<R>(
    counter: &validator_metrics::Result<validator_metrics::IntCounterVec>,
    kind: &'static str,
    validator_pubkey: PublicKeyBytes,
    result: &Result<R, Error>,
) {
    let status = match result {
        Ok(_) => validator_metrics::SUCCESS,
        Err(Error::Slashable(NotSafe::UnregisteredValidator(_))) => {
            warn!(
                msg = "Carefully consider running with --init-slashing-protection (see --help)",
                kind,
                ?validator_pubkey,
                "Not signing for unregistered validator"
            );
            validator_metrics::UNREGISTERED
        }
        Err(Error::Slashable(error)) => {
            crit!(
                kind,
                ?validator_pubkey,
                ?error,
                "Not signing slashable message"
            );
            validator_metrics::SLASHABLE
        }
        Err(Error::UnknownPubkey(_)) => {
            warn!(
                info = "a validator may have recently been removed from this VC",
                kind,
                ?validator_pubkey,
                "Missing pubkey"
            );
            return;
        }
        Err(Error::DoppelgangerProtected(_)) => {
            debug!(
                kind,
                ?validator_pubkey,
                "Not signing during doppelganger detection"
            );
            return;
        }
        Err(error) => {
            crit!(kind, ?validator_pubkey, ?error, "Failed to sign");
            return;
        }
    };
    validator_metrics::inc_counter_vec(counter, &[status]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::MainnetEthSpec;

    #[test]
    fn rolling_xmss_window_prepares_each_duty_range_ahead_of_its_boundary() {
        let at = |slot| PreparationWindow::new::<MainnetEthSpec>(Slot::new(slot)).unwrap();
        let initial = at(0);
        assert_eq!(initial, at(4_095));
        assert_eq!(
            initial.leaves().collect::<Vec<_>>(),
            [
                initial.slot_tree,
                initial.attestation_tree,
                initial.slot_tree + SUBTREE_LEAVES,
                initial.attestation_tree + SUBTREE_LEAVES,
            ]
        );
        let next_slot_window = at(4_096);
        assert_eq!(
            next_slot_window.slot_tree,
            initial.slot_tree + SUBTREE_LEAVES
        );
        assert_eq!(next_slot_window.attestation_tree, initial.attestation_tree);
        assert!(
            initial
                .leaves()
                .any(|leaf| leaf == next_slot_window.slot_tree)
        );
        assert_eq!(next_slot_window, at(12_287));
        assert_eq!(
            at(12_288).slot_tree,
            next_slot_window.slot_tree + SUBTREE_LEAVES
        );

        let epoch_boundary = (1 << 15) * MainnetEthSpec::slots_per_epoch();
        let previous = at(epoch_boundary - 1);
        let current = at(epoch_boundary);
        assert_eq!(
            current.attestation_tree,
            previous.attestation_tree + SUBTREE_LEAVES
        );
        assert!(
            previous
                .leaves()
                .any(|leaf| leaf == current.attestation_tree)
        );
    }

    #[test]
    fn every_leaf_of_a_slot_is_in_the_range_of_the_window() {
        let slot_leaves = [
            XmssSlotLeaf::BlockProposal,
            XmssSlotLeaf::PayloadAttestation,
            XmssSlotLeaf::ProposerPreferences,
            XmssSlotLeaf::PayloadEnvelope,
        ];
        for slot in [0, 4_095, 4_096, 12_287, 12_288] {
            let slot = Slot::new(slot);
            let window = PreparationWindow::new::<MainnetEthSpec>(slot).unwrap();
            for slot_leaf in slot_leaves {
                let leaf_index = xmss_slot_leaf_index(slot, slot_leaf).unwrap();
                assert_eq!(
                    leaf_index - leaf_index % SUBTREE_LEAVES,
                    window.slot_tree,
                    "{slot} {slot_leaf:?}"
                );
            }
            let attestation_leaf =
                xmss_attestation_leaf_index(slot.epoch(MainnetEthSpec::slots_per_epoch())).unwrap();
            assert_eq!(
                attestation_leaf - attestation_leaf % SUBTREE_LEAVES,
                window.attestation_tree
            );
        }
    }
}
