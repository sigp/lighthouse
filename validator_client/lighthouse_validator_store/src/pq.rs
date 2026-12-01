use super::{
    Config, Error, LighthouseValidatorStore,
    vrf_state::{self, Record, Source},
    xmss_cache::{CacheLoader, CachedSigner},
    xmss_cache_source::{self, RegisteredKey, Registry},
};
use bls::{Keypair, PublicKeyBytes};
use futures::{Stream, StreamExt, stream};
use genesis::pq::{POPULATED_LEAVES, VrfTree};
use parking_lot::Mutex;
use signing_method::SigningMethod;
use slot_clock::SlotClock;
use state_processing::pq;
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::time::Duration;
use std::{
    path::PathBuf,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    sync::{Notify, OnceCell, OwnedSemaphorePermit, oneshot},
    time::{Instant, MissedTickBehavior, interval_at},
};
use tracing::{debug, info, warn};
use types::{
    AggregateAndProof, AggregateAndProofPq, Attestation, AttestationData, AttestationProof,
    BeaconState, Domain, EthSpec, ForkName, Hash256, SignedAggregateAndProof,
    SignedAggregateAndProofPq, SignedRoot, SingleAttestation, SingleAttestationPq, Slot, VrfProof,
    XmssPublicKey, XmssSignature,
};
use validator_store::{AttestationToSign, DoppelgangerStatus, DutyValidity, ValidatorStore};
use xmss::{LeafIndex, SUBTREE_LEAVES};

const PQ_KEY_LOAD_LOG_INTERVAL: Duration = Duration::from_secs(5);
const PQ_XMSS_TREE_LOG_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PreparationWindow {
    slot_tree: LeafIndex,
    attestation_tree: LeafIndex,
}

impl PreparationWindow {
    fn new<E: EthSpec>(slot: Slot) -> Result<Self, Error> {
        let tree = |leaf| {
            LeafIndex::try_from(leaf)
                .map(|leaf| leaf - leaf % SUBTREE_LEAVES)
                .map_err(pq_leaf_error)
        };
        Ok(Self {
            slot_tree: tree(
                pq::slot_leaf_index(slot, pq::LEAF_OFFSET_BEACON_PROPOSER)
                    .map_err(pq_leaf_error)?,
            )?,
            attestation_tree: tree(
                pq::attestation_leaf_index(slot.epoch(E::slots_per_epoch()))
                    .map_err(pq_leaf_error)?,
            )?,
        })
    }

    fn current(self) -> [LeafIndex; 2] {
        [self.slot_tree, self.attestation_tree]
    }

    fn leaves(self) -> impl Iterator<Item = LeafIndex> {
        self.current()
            .into_iter()
            .chain(self.slot_tree.checked_add(SUBTREE_LEAVES))
            .chain(self.attestation_tree.checked_add(SUBTREE_LEAVES))
    }
}

enum KeyLoadOutcome {
    Prepared,
    Skipped,
    Failed,
}

#[derive(Default)]
struct Key {
    xmss: OnceLock<CachedSigner>,
    xmss_ready: AtomicBool,
    prepared_window: Mutex<Option<PreparationWindow>>,
    vrf: OnceCell<VrfTree>,
    vrf_running: AtomicBool,
    vrf_changed: Notify,
    vrf_error: Mutex<Option<String>>,
    registered_vrf_root: OnceLock<Hash256>,
}

impl Key {
    fn mark_xmss_ready(&self, keys_changed: &Notify) {
        if !self.xmss_ready.swap(true, Ordering::Relaxed) {
            keys_changed.notify_one();
        }
    }
}

pub(super) struct Keys {
    entries: Mutex<HashMap<PublicKeyBytes, Arc<Key>>>,
    work: Arc<super::pq_work::Work>,
    workers: usize,
    xmss_registry: OnceLock<Registry>,
    source: Result<Option<Source>, String>,
    vrf_cache_dir: Option<PathBuf>,
    xmss_cache_dir: Option<PathBuf>,
    xmss_cache_source: Option<xmss_cache_source::Source>,
    xmss_keys_changed: Arc<Notify>,
}

impl Keys {
    pub(super) fn new(config: &Config) -> Self {
        let xmss_cache_source = config.xmss_cache_url.as_deref().and_then(|value| {
            if xmss::FAKE_CRYPTO {
                return None;
            }
            match xmss_cache_source::Source::new(value) {
                Ok(source) => Some(source),
                Err(error) => {
                    warn!(%error, "Ignoring unusable pregenerated PQ XMSS cache source");
                    None
                }
            }
        });
        let workers = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        Self {
            entries: Mutex::default(),
            work: Arc::new(super::pq_work::Work::new(workers)),
            workers,
            xmss_registry: OnceLock::new(),
            source: config.vrf_state_url.as_deref().map(Source::new).transpose(),
            vrf_cache_dir: config.vrf_state_cache_dir.clone(),
            xmss_cache_dir: config.xmss_cache_dir.clone(),
            xmss_cache_source,
            xmss_keys_changed: Arc::default(),
        }
    }
}

impl<T: SlotClock + 'static, E: EthSpec> LighthouseValidatorStore<T, E> {
    /// Use the trusted local PQ genesis registry to authenticate distributed XMSS caches.
    pub fn set_pq_cache_registry(&self, mut state: BeaconState<E>) -> Result<(), String> {
        if self.pq_keys.xmss_cache_source.is_none() {
            return Ok(());
        }
        let expected_root = self.genesis_validators_root;
        if !matches!(state, BeaconState::Pq(_))
            || state.genesis_validators_root() != expected_root
            || state
                .update_validators_tree_hash_cache()
                .map_err(|error| format!("{error:?}"))?
                != expected_root
        {
            return Err("PQ XMSS cache requires a matching genesis validator registry".into());
        }
        let registry = Registry::new(state.validators().iter().map(|validator| RegisteredKey {
            public_key: validator.pubkey,
            vrf_root: validator.vrf_root,
        }));
        self.pq_keys
            .xmss_registry
            .set(registry)
            .map_err(|_| "PQ XMSS cache registry already initialized".into())
    }

    async fn with_local_pq_key<R: Send + 'static>(
        &self,
        pubkey: PublicKeyBytes,
        signing_method: Arc<SigningMethod>,
        work: impl FnOnce(&Key, &Keypair) -> Result<R, Error> + Send + 'static,
    ) -> Result<R, Error> {
        self.with_local_pq_key_at(pubkey, signing_method, None, work)
            .await
    }

    async fn with_local_pq_key_at<R: Send + 'static>(
        &self,
        pubkey: PublicKeyBytes,
        signing_method: Arc<SigningMethod>,
        validity: Option<DutyValidity>,
        work: impl FnOnce(&Key, &Keypair) -> Result<R, Error> + Send + 'static,
    ) -> Result<R, Error> {
        if let Some(validity) = validity {
            validity.check(&self.slot_clock)?;
        }
        if !matches!(&*signing_method, SigningMethod::LocalKeystore { .. }) {
            return Err(Error::Middleware(
                "PQ supports local validator keystores only".into(),
            ));
        }
        let key = self
            .pq_keys
            .entries
            .lock()
            .entry(pubkey)
            .or_default()
            .clone();
        let class = if validity.is_some() {
            "live"
        } else {
            "preparation"
        };
        let wait_timer = validator_metrics::start_timer_vec(
            &validator_metrics::PQ_KEY_WORK_WAIT_SECONDS,
            &[class],
        );
        let acquire = self.pq_keys.work.cpu.clone().acquire_owned();
        let permit = if let Some(validity) = validity {
            tokio::time::timeout(validity.remaining(&self.slot_clock)?, acquire)
                .await
                .map_err(|_| self.expired_pq_duty(validity))?
        } else {
            acquire.await
        }
        .map_err(|_| Error::ExecutorError)?;
        drop(wait_timer);
        let clock = self.slot_clock.clone();
        if let Some(validity) = validity {
            validity.check(&clock)?;
        }
        self.task_executor
            .spawn_blocking_handle(
                move || {
                    let _permit = permit;
                    let _running = super::pq_work::Running::new(class);
                    if let Some(validity) = validity {
                        validity.check(&clock)?;
                    }
                    let SigningMethod::LocalKeystore { voting_keypair, .. } = &*signing_method
                    else {
                        return Err(Error::UnknownPubkey(pubkey));
                    };
                    work(&key, voting_keypair)
                },
                "pq_validator_key",
            )
            .ok_or(Error::ExecutorError)?
            .await
            .map_err(|_| Error::ExecutorError)?
    }

    fn expired_pq_duty(&self, validity: DutyValidity) -> Error {
        Error::ExpiredDuty {
            slot: validity.slot(),
            current_slot: self
                .slot_clock
                .now()
                .unwrap_or(Slot::new(validity.slot().as_u64().saturating_add(1))),
        }
    }

    async fn prepare_pq_key(
        &self,
        pubkey: PublicKeyBytes,
        signing_method: Arc<SigningMethod>,
        slot: Slot,
    ) -> Result<(), Error> {
        let cache_dir = self.pq_keys.xmss_cache_dir.clone();
        let (loader, imported) = if let (Some(source), Some(registry)) = (
            &self.pq_keys.xmss_cache_source,
            self.pq_keys.xmss_registry.get(),
        ) {
            let dir = cache_dir.clone();
            let loader = self
                .with_local_pq_key(pubkey, Arc::clone(&signing_method), move |key, bls| {
                    if key.xmss.get().is_some() {
                        return Ok(None);
                    }
                    match CacheLoader::open(&bls.sk, pubkey, dir.as_deref()) {
                        Ok(signer) => {
                            let _ = key.xmss.set(signer);
                            Ok(None)
                        }
                        Err(loader) => Ok(Some(loader)),
                    }
                })
                .await?;
            let mut imported = None;
            if let Some(loader) = &loader
                && let SigningMethod::LocalKeystore {
                    voting_keystore, ..
                } = &*signing_method
            {
                let index = vrf_state::derivation_index(voting_keystore.path().as_deref())
                    .unwrap_or_else(|error| {
                        debug!(?pubkey, %error, "Looking up PQ XMSS cache by registered identity");
                        None
                    });
                if let Some(key) = loader
                    .public_parameter()
                    .and_then(|parameter| registry.identify(parameter))
                {
                    let vrf_source = self.pq_keys.source.as_ref().ok().and_then(Option::as_ref);
                    match source.fetch(key, index, vrf_source).await {
                        Ok(record) => imported = Some(record),
                        Err(error) => warn!(
                            ?pubkey, %error,
                            "Unable to read pregenerated PQ XMSS cache, building locally"
                        ),
                    }
                } else {
                    debug!(
                        ?pubkey,
                        "Validator does not match a unique genesis PQ XMSS key"
                    );
                }
            }
            (loader, imported)
        } else {
            (None, None)
        };

        let keys_changed = Arc::clone(&self.pq_keys.xmss_keys_changed);
        self.with_local_pq_key(pubkey, signing_method, move |key, bls| {
            let signer = key.xmss.get_or_init(|| match loader {
                Some(loader) => loader.finish(pubkey, imported),
                None => CachedSigner::load(&bls.sk, pubkey, cache_dir.as_deref()),
            });
            for leaf in PreparationWindow::new::<E>(slot)?.current() {
                signer.key.prepare(leaf).map_err(pq_leaf_error)?;
            }
            signer.persist(pubkey);
            key.mark_xmss_ready(&keys_changed);
            Ok(())
        })
        .await
    }

    fn local_pq_key_ready(&self, pubkey: &PublicKeyBytes) -> bool {
        self.pq_keys
            .entries
            .lock()
            .get(pubkey)
            .is_some_and(|key| key.xmss_ready.load(Ordering::Relaxed))
    }

    pub(super) async fn load_pq_keys(&self, pubkeys: Vec<PublicKeyBytes>) {
        if pubkeys.iter().all(|pubkey| self.local_pq_key_ready(pubkey)) {
            return;
        }

        let total = pubkeys.len();
        let started = Instant::now();
        let slot = self.slot_clock.now_or_genesis().unwrap_or_default();
        info!(total, workers = self.pq_keys.workers, %slot, "Preparing PQ XMSS validator keys");

        let keys = stream::iter(pubkeys)
            .map(|pubkey| async move {
                if self.local_pq_key_ready(&pubkey) {
                    return KeyLoadOutcome::Skipped;
                }
                let Ok(signing_method) = self.doppelganger_bypassed_signing_method(pubkey) else {
                    return KeyLoadOutcome::Skipped;
                };
                match self.prepare_pq_key(pubkey, signing_method, slot).await {
                    Ok(()) => KeyLoadOutcome::Prepared,
                    Err(error) => {
                        warn!(?pubkey, ?error, "Unable to prepare PQ XMSS validator key");
                        KeyLoadOutcome::Failed
                    }
                }
            })
            .buffer_unordered(self.pq_keys.workers);
        futures::pin_mut!(keys);
        let mut progress =
            interval_at(started + PQ_KEY_LOAD_LOG_INTERVAL, PQ_KEY_LOAD_LOG_INTERVAL);
        progress.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let (mut prepared, mut skipped, mut failed) = (0_usize, 0_usize, 0_usize);
        loop {
            tokio::select! {
                outcome = keys.next() => match outcome {
                    Some(KeyLoadOutcome::Prepared) => prepared += 1,
                    Some(KeyLoadOutcome::Skipped) => skipped += 1,
                    Some(KeyLoadOutcome::Failed) => failed += 1,
                    None => break,
                },
                _ = progress.tick() => info!(
                    total,
                    completed = prepared + skipped + failed,
                    prepared,
                    skipped,
                    failed,
                    elapsed_ms = started.elapsed().as_millis(),
                    "PQ XMSS validator key preparation in progress"
                ),
            }
        }
        info!(
            total,
            completed = prepared + skipped + failed,
            prepared,
            skipped,
            failed,
            elapsed_ms = started.elapsed().as_millis(),
            "Finished preparing PQ XMSS validator keys"
        );
    }

    /// A single background worker prepares rolling signing windows one subtree at a time.
    /// It shares the maintenance gate and CPU budget with VRF preparation and signing.
    pub fn start_pq_xmss_preparation(self: &Arc<Self>) {
        if xmss::FAKE_CRYPTO || !self.spec.is_pq_scheduled() {
            return;
        }
        let store = Arc::clone(self);
        self.task_executor.spawn(
            async move { store.prepare_pq_xmss_windows().await },
            "pq_xmss_preparation",
        );
    }

    async fn prepare_pq_xmss_windows(&self) {
        let mut previous = None;
        let mut keys_changed = true;
        loop {
            let window = self.pq_xmss_window();
            if let Some(window) = window
                && (keys_changed || Some(window) != previous)
            {
                self.prepare_pq_xmss_window(window).await;
            }
            previous = window;

            tokio::select! {
                _ = self.pq_keys.xmss_keys_changed.notified() => keys_changed = true,
                _ = tokio::time::sleep(self.slot_clock.slot_duration()) => keys_changed = false,
            }
        }
    }

    fn pq_xmss_window(&self) -> Option<PreparationWindow> {
        let slot = self.slot_clock.now_or_genesis()?;
        if self.spec.fork_name_at_slot::<E>(slot) != ForkName::Pq {
            return None;
        }
        PreparationWindow::new::<E>(slot).ok()
    }

    async fn prepare_pq_xmss_window(&self, window: PreparationWindow) {
        let pubkeys: Vec<_> = self.voting_pubkeys(DoppelgangerStatus::ignored);
        let pending = {
            let entries = self.pq_keys.entries.lock();
            pubkeys
                .into_iter()
                .filter_map(|pubkey| Some((pubkey, Arc::clone(entries.get(&pubkey)?))))
                .filter(|(_, key)| {
                    key.xmss_ready.load(Ordering::Relaxed)
                        && *key.prepared_window.lock() != Some(window)
                })
                .collect::<Vec<_>>()
        };
        if pending.is_empty() {
            return;
        }

        let total = pending.len();
        let started = Instant::now();
        let mut last_progress = started;
        let (mut prepared, mut failed) = (0_usize, 0_usize);
        info!(
            keys = total,
            slot = ?self.slot_clock.now_or_genesis(),
            ?window,
            "Generating PQ XMSS signing trees"
        );

        for (pubkey, key) in pending {
            if self.pq_xmss_window() != Some(window) {
                info!(
                    keys = total,
                    prepared,
                    failed,
                    elapsed_s = started.elapsed().as_secs(),
                    "Stopped generating PQ XMSS signing trees, signing window changed"
                );
                return;
            }

            let mut complete = true;
            let leaves = window.leaves().collect::<Vec<_>>();
            for (index, leaf) in leaves.iter().copied().enumerate() {
                if self.pq_xmss_window() != Some(window) {
                    return;
                }
                let Ok(maintenance) = self.pq_keys.work.maintenance_permit().await else {
                    return;
                };
                let Ok(cpu) = self.pq_keys.work.cpu.clone().acquire_owned().await else {
                    return;
                };
                let key = Arc::clone(&key);
                let last = index + 1 == leaves.len();
                // Both permits remain in the closure even if shutdown drops its awaiter.
                let (cancel, alive) = oneshot::channel::<()>();
                let Some(work) = self.task_executor.spawn_blocking_handle(
                    move || -> Result<bool, xmss::Error> {
                        let (_maintenance, _cpu) = (maintenance, cpu);
                        let _running = super::pq_work::Running::new("maintenance");
                        let Some(signer) = key.xmss.get() else {
                            return Ok(false);
                        };
                        if !signer
                            .key
                            .prepare_with_cancel(leaf, || cancel.is_closed())?
                            || cancel.is_closed()
                        {
                            return Ok(false);
                        }
                        if last {
                            signer.persist(pubkey);
                            *key.prepared_window.lock() = Some(window);
                        }
                        Ok(true)
                    },
                    "pq_xmss_prepare_window",
                ) else {
                    return;
                };
                let result = work.await;
                drop(alive);
                match result {
                    Ok(Ok(true)) => {}
                    Ok(Err(error)) => {
                        warn!(?pubkey, %error, "Unable to prepare rolling PQ XMSS signing trees");
                        complete = false;
                    }
                    _ => complete = false,
                }
                if !complete {
                    break;
                }
            }
            if complete {
                prepared += 1;
            } else {
                failed += 1;
            }

            if last_progress.elapsed() >= PQ_XMSS_TREE_LOG_INTERVAL {
                last_progress = Instant::now();
                info!(
                    keys = total,
                    prepared,
                    failed,
                    elapsed_s = started.elapsed().as_secs(),
                    "PQ XMSS signing tree generation in progress"
                );
            }
        }

        info!(
            keys = total,
            prepared,
            failed,
            elapsed_s = started.elapsed().as_secs(),
            "Finished generating PQ XMSS signing trees"
        );
    }

    pub(super) fn local_pq_public_key(&self, pubkey: &PublicKeyBytes) -> Option<XmssPublicKey> {
        self.pq_keys
            .entries
            .lock()
            .get(pubkey)?
            .xmss
            .get()
            .map(|signer| signer.key.public_key())
    }

    pub(super) fn has_pq_vrf_root(&self, pubkey: &PublicKeyBytes) -> bool {
        self.pq_keys
            .entries
            .lock()
            .get(pubkey)
            .is_some_and(|key| key.registered_vrf_root.get().is_some())
    }

    pub(super) fn set_pq_vrf_root(&self, pubkey: PublicKeyBytes, root: Hash256) -> bool {
        let key = self
            .pq_keys
            .entries
            .lock()
            .entry(pubkey)
            .or_default()
            .clone();
        if let Err(root) = key.registered_vrf_root.set(root) {
            if key.registered_vrf_root.get() != Some(&root) {
                warn!(
                    ?pubkey,
                    "Beacon node returned a conflicting registered PQ VRF root"
                );
            }
            return false;
        }
        matches!(self.pq_keys.source, Ok(Some(_)))
    }

    pub(super) fn update_pq_proposer_hints(
        &self,
        epoch: types::Epoch,
        duties: Vec<(Slot, PublicKeyBytes)>,
    ) {
        let current = self
            .slot_clock
            .now_or_genesis()
            .unwrap_or_default()
            .epoch(E::slots_per_epoch());
        self.pq_keys.work.hints(epoch, duties, current);
    }

    pub(super) fn pq_proposer_hint(&self, pubkey: &PublicKeyBytes, slot: Slot) -> Option<bool> {
        self.pq_keys
            .work
            .is_proposer(pubkey, slot, slot.epoch(E::slots_per_epoch()))
    }

    pub(super) async fn warm_pq_vrf(&self, pubkey: PublicKeyBytes) {
        self.pq_keys.work.enqueue(
            pubkey,
            None,
            self.slot_clock.now_or_genesis().unwrap_or_default(),
        );
    }

    pub fn start_pq_vrf_preparation(self: &Arc<Self>) {
        if !self.spec.is_pq_scheduled() {
            return;
        }
        if self.pq_keys.workers == 1 {
            warn!("Single CPU: only proposer-prioritized PQ VRF warm-up runs after genesis");
        }
        for urgent in [false, true] {
            let store = Arc::clone(self);
            self.task_executor.spawn(
                async move { store.pq_vrf_worker(urgent).await },
                "pq_vrf_preparation",
            );
        }
    }

    async fn pq_vrf_worker(self: Arc<Self>, urgent: bool) {
        loop {
            let maintenance = if urgent {
                None
            } else {
                match self.pq_keys.work.maintenance_permit().await {
                    Ok(permit) => Some(Arc::new(permit)),
                    Err(()) => return,
                }
            };
            let slot = self.slot_clock.now_or_genesis().unwrap_or_default();
            let speculative =
                self.pq_keys.workers > 1 || self.slot_clock.is_prior_to_genesis() == Some(true);
            let Some((pubkey, urgent_slot)) = self.pq_keys.work.take(urgent, slot, speculative)
            else {
                drop(maintenance);
                self.pq_keys.work.idle().await;
                continue;
            };
            let key = self.pq_keys.entries.lock().get(&pubkey).cloned();
            let Some(key) = key else {
                continue;
            };
            if key.vrf.get().is_some() || key.vrf_running.swap(true, Ordering::AcqRel) {
                continue;
            }
            let result = match self.doppelganger_bypassed_signing_method(pubkey) {
                Ok(method) => self
                    .initialize_pq_vrf_key(
                        pubkey,
                        method,
                        maintenance.clone(),
                        urgent_slot.map(DutyValidity::CurrentSlot),
                    )
                    .await
                    .map(|_| ()),
                Err(error) => Err(error),
            };
            let mut retry_at = None;
            if let Err(error) = result {
                let expired = matches!(
                    error,
                    Error::ExpiredDuty { .. } | Error::GreaterThanCurrentSlot { .. }
                );
                if expired {
                    // An urgent dependency that has not reached CPU admission loses priority.
                    // Its verified state is still useful, but must now use maintenance capacity.
                    *key.vrf_error.lock() = None;
                } else {
                    warn!(?pubkey, ?error, "Unable to prepare full PQ VRF state");
                    *key.vrf_error.lock() = Some(format!("{error:?}"));
                }
                let now = self.slot_clock.now_or_genesis().unwrap_or(slot);
                if self.doppelganger_bypassed_signing_method(pubkey).is_ok() {
                    retry_at = Some(if expired {
                        now
                    } else {
                        Slot::new(now.as_u64().saturating_add(1))
                    });
                }
            } else {
                *key.vrf_error.lock() = None;
            }
            key.vrf_running.store(false, Ordering::Release);
            // Clear ownership before making retries visible to the other coordinator.
            if let Some(retry_at) = retry_at {
                self.pq_keys.work.enqueue(pubkey, None, retry_at);
            }
            key.vrf_changed.notify_waiters();
        }
    }

    async fn pq_vrf_key(&self, pubkey: PublicKeyBytes, slot: Slot) -> Result<Arc<Key>, Error> {
        let validity = DutyValidity::CurrentSlot(slot);
        validity.check(&self.slot_clock)?;
        let key = self
            .pq_keys
            .entries
            .lock()
            .get(&pubkey)
            .cloned()
            .ok_or(Error::UnknownPubkey(pubkey))?;
        if key.registered_vrf_root.get().is_none() {
            return Err(Error::Middleware(
                "registered PQ VRF root has not been resolved".into(),
            ));
        }
        let deadline = tokio::time::Instant::now()
            .checked_add(validity.remaining(&self.slot_clock)?)
            .ok_or_else(|| Error::Middleware("Duty deadline overflow".into()))?;
        loop {
            let changed = key.vrf_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if key.vrf.get().is_some() {
                validity.check(&self.slot_clock)?;
                return Ok(Arc::clone(&key));
            }
            if !key.vrf_running.load(Ordering::Acquire) {
                if let Some(error) = key.vrf_error.lock().clone() {
                    return Err(Error::Middleware(error));
                }
                self.pq_keys.work.enqueue(pubkey, Some(slot), slot);
            }
            tokio::time::timeout_at(deadline, changed)
                .await
                .map_err(|_| self.expired_pq_duty(validity))?;
            validity.check(&self.slot_clock)?;
        }
    }

    async fn initialize_pq_vrf_key(
        &self,
        pubkey: PublicKeyBytes,
        signing_method: Arc<SigningMethod>,
        maintenance: Option<Arc<OwnedSemaphorePermit>>,
        validity: Option<DutyValidity>,
    ) -> Result<Arc<Key>, Error> {
        if let Some(validity) = validity {
            validity.check(&self.slot_clock)?;
        }
        let source = self
            .pq_keys
            .source
            .as_ref()
            .map_err(|error| Error::Middleware(error.clone()))?
            .as_ref()
            .ok_or_else(|| Error::Middleware("PQ proposals require --vrf-state-url".into()))?;
        let SigningMethod::LocalKeystore {
            voting_keystore, ..
        } = &*signing_method
        else {
            return Err(Error::Middleware(
                "PQ VRF requires a local voting keystore".into(),
            ));
        };
        let index = vrf_state::derivation_index(voting_keystore.path().as_deref()).unwrap_or_else(
            |error| {
                debug!(?pubkey, %error, "Looking up PQ VRF state by registered root");
                None
            },
        );
        let key = self
            .pq_keys
            .entries
            .lock()
            .entry(pubkey)
            .or_default()
            .clone();
        let root = *key.registered_vrf_root.get().ok_or_else(|| {
            Error::Middleware("registered PQ VRF root has not been resolved".into())
        })?;
        key.vrf
            .get_or_try_init(|| async {
                let cache_path = self.pq_keys.vrf_cache_dir.as_ref().map(|dir| match index {
                    Some(index) => dir.join(format!("{root:x}-{index}.vrf")),
                    None => dir.join(format!("{root:x}.vrf")),
                });
                let cached = match cache_path.as_deref() {
                    Some(path) => vrf_state::read_cache(path).await,
                    None => None,
                };
                if let Some(bytes) = cached {
                    match self
                        .validate_vrf_record(
                            pubkey,
                            signing_method.clone(),
                            root,
                            &bytes,
                            maintenance.clone(),
                            validity,
                        )
                        .await
                    {
                        Ok(tree) => return Ok::<VrfTree, Error>(tree),
                        Err(
                            error @ (Error::ExpiredDuty { .. }
                            | Error::GreaterThanCurrentSlot { .. }),
                        ) => return Err(error),
                        Err(error) => {
                            warn!(?pubkey, ?error, "Ignoring invalid cached PQ VRF state")
                        }
                    }
                }
                if let Some(validity) = validity {
                    validity.check(&self.slot_clock)?;
                }
                let fetch = source.record_for_validator(index, root);
                let bytes = if let Some(validity) = validity {
                    tokio::time::timeout(validity.remaining(&self.slot_clock)?, fetch)
                        .await
                        .map_err(|_| self.expired_pq_duty(validity))?
                } else {
                    fetch.await
                }
                .map_err(Error::Middleware)?;
                let tree = self
                    .validate_vrf_record(
                        pubkey,
                        signing_method,
                        root,
                        &bytes,
                        maintenance.clone(),
                        validity,
                    )
                    .await?;
                if let Some(path) = cache_path
                    && let Err(error) = vrf_state::write_cache(&path, &bytes).await
                {
                    warn!(?pubkey, ?error, "Unable to persist PQ VRF state");
                }
                Ok(tree)
            })
            .await?;
        Ok(key)
    }

    async fn validate_vrf_record(
        &self,
        pubkey: PublicKeyBytes,
        signing_method: Arc<SigningMethod>,
        root: Hash256,
        bytes: &[u8],
        maintenance: Option<Arc<OwnedSemaphorePermit>>,
        validity: Option<DutyValidity>,
    ) -> Result<VrfTree, Error> {
        let record = Record::decode(bytes, root).map_err(Error::Middleware)?;
        self.with_local_pq_key_at(pubkey, signing_method, validity, move |_, bls| {
            let _maintenance = maintenance;
            let started = Instant::now();
            info!(?pubkey, "Computing PQ RANDAO VRF subtree");
            let tree = VrfTree::from_slot_zero_state(&bls.sk, record.root, &record.branch)
                .map_err(|error| Error::Middleware(error.into()))?;
            info!(
                ?pubkey,
                elapsed_ms = started.elapsed().as_millis(),
                "Verified full PQ RANDAO VRF state"
            );
            Ok(tree)
        })
        .await
    }

    pub(super) async fn pq_vrf_proof(
        &self,
        pubkey: PublicKeyBytes,
        slot: Slot,
    ) -> Result<VrfProof, Error> {
        if slot.as_u64() >= POPULATED_LEAVES {
            return Err(Error::Middleware(
                "slot is outside the first 2^20 leaves covered by PQ VRF state".into(),
            ));
        }
        let signing_method = self.doppelganger_checked_signing_method(pubkey)?;
        let key = self.pq_vrf_key(pubkey, slot).await?;
        self.with_local_pq_key_at(
            pubkey,
            signing_method,
            Some(DutyValidity::CurrentSlot(slot)),
            move |_, _| {
                key.vrf
                    .get()
                    .ok_or_else(|| Error::Middleware("PQ VRF state is unavailable".into()))?
                    .proof(slot)
                    .map_err(|error| Error::Middleware(format!("PQ RANDAO proof: {error:?}")))
            },
        )
        .await
    }

    pub(super) async fn sign_pq(
        &self,
        pubkey: PublicKeyBytes,
        leaf: u64,
        signing_root: Hash256,
        attestation: Option<AttestationData>,
        validity: DutyValidity,
    ) -> Result<XmssSignature, Error> {
        let leaf = LeafIndex::try_from(leaf)
            .map_err(|error| Error::Middleware(format!("PQ signature leaf: {error}")))?;
        let signing_method = self.doppelganger_checked_signing_method(pubkey)?;
        let slashing_protection = self.slashing_protection.clone();
        let cache_dir = self.pq_keys.xmss_cache_dir.clone();
        let keys_changed = Arc::clone(&self.pq_keys.xmss_keys_changed);
        let clock = self.slot_clock.clone();
        self.with_local_pq_key_at(pubkey, signing_method, Some(validity), move |key, bls| {
            validity.check(&clock)?;
            // Commit before touching the signer. A cancellation or failure after this
            // point still reserves the leaf, and only the identical message may retry.
            slashing_protection
                .with_transaction(|txn| {
                    if let Some(data) = attestation {
                        slashing_protection.check_and_insert_attestation_signing_root(
                            &pubkey,
                            data.source.epoch,
                            data.target.epoch,
                            signing_root.into(),
                            txn,
                        )?;
                    }
                    slashing_protection.reserve_xmss_leaf(txn, &pubkey, leaf, signing_root)
                })
                .map_err(Error::Slashable)?;

            let signer = key
                .xmss
                .get_or_init(|| CachedSigner::load(&bls.sk, pubkey, cache_dir.as_deref()));
            validity.check(&clock)?;
            let _timer = validator_metrics::start_timer(&validator_metrics::PQ_XMSS_SIGN_SECONDS);
            let result = signer.key.sign(&signing_root.0, leaf);
            key.mark_xmss_ready(&keys_changed);
            validity.check(&clock)?;
            result.map_err(|error| Error::Middleware(format!("PQ signature: {error:?}")))
        })
        .await
    }

    pub(super) fn sign_pq_attestations(
        self: Arc<Self>,
        attestations: Vec<AttestationToSign>,
    ) -> impl Stream<Item = Vec<SingleAttestation>> + Send {
        let workers = self.pq_keys.workers;
        stream::iter(attestations)
            .map(move |attestation| {
                let store = Arc::clone(&self);
                async move {
                    let AttestationToSign {
                        attester_index,
                        pubkey,
                        committee_index,
                        data,
                    } = attestation;
                    let epoch = data.target.epoch;
                    if store.spec.fork_name_at_epoch(epoch) != ForkName::Pq
                        || data.slot.epoch(E::slots_per_epoch()) != epoch
                        || data.index > 1
                    {
                        warn!(?pubkey, ?data, "Invalid PQ attestation data");
                        return None;
                    }
                    let domain = store
                        .signing_context(Domain::BeaconAttester, epoch)
                        .domain_hash(&store.spec);
                    let result = async {
                        let leaf = pq::attestation_leaf_index(epoch).map_err(pq_leaf_error)?;
                        store
                            .sign_pq(
                                pubkey,
                                leaf,
                                data.signing_root(domain),
                                Some(data.clone()),
                                DutyValidity::CurrentSlot(data.slot),
                            )
                            .await
                    }
                    .await;
                    match result {
                        Ok(signature) => {
                            validator_metrics::inc_counter_vec(
                                &validator_metrics::SIGNED_ATTESTATIONS_TOTAL,
                                &[validator_metrics::SUCCESS],
                            );
                            Some(SingleAttestation::Pq(SingleAttestationPq {
                                committee_index,
                                attester_index,
                                data,
                                signature,
                            }))
                        }
                        Err(error) => {
                            warn!(?pubkey, ?error, "Unable to sign PQ attestation");
                            None
                        }
                    }
                }
            })
            .buffer_unordered(workers)
            .filter_map(std::future::ready)
            .ready_chunks(workers)
    }

    pub(super) async fn sign_pq_aggregate(
        &self,
        pubkey: PublicKeyBytes,
        aggregator_index: u64,
        aggregate: Attestation<E>,
        proof: AttestationProof<E>,
    ) -> Result<SignedAggregateAndProof<E>, Error> {
        let Attestation::Pq(aggregate) = aggregate else {
            return Err(Error::Middleware(
                "Expected a PQ attestation aggregate".into(),
            ));
        };
        let slot = aggregate.data.slot;
        let epoch = slot.epoch(E::slots_per_epoch());
        if self.spec.fork_name_at_epoch(epoch) != ForkName::Pq
            || aggregate.data.target.epoch != epoch
            || aggregate.get_committee_indices().len() != 1
            || proof.is_empty()
        {
            return Err(Error::Middleware("Invalid PQ attestation aggregate".into()));
        }
        let domain = self
            .signing_context(Domain::AggregateAndProof, epoch)
            .domain_hash(&self.spec);
        let message = AggregateAndProof::Pq(AggregateAndProofPq {
            aggregator_index,
            aggregate,
            proof,
        });
        let leaf = pq::slot_leaf_index(slot, pq::LEAF_OFFSET_AGGREGATE_AND_PROOF)
            .map_err(pq_leaf_error)?;
        let signature = self
            .sign_pq(
                pubkey,
                leaf,
                message.signing_root(domain),
                None,
                DutyValidity::CurrentSlot(slot),
            )
            .await?;
        let AggregateAndProof::Pq(message) = message else {
            return Err(Error::Middleware(
                "Expected a PQ aggregate-and-proof".into(),
            ));
        };
        validator_metrics::inc_counter_vec(
            &validator_metrics::SIGNED_AGGREGATES_TOTAL,
            &[validator_metrics::SUCCESS],
        );
        Ok(SignedAggregateAndProof::Pq(SignedAggregateAndProofPq {
            message,
            signature,
        }))
    }
}

pub(super) fn pq_leaf_error(error: impl std::fmt::Debug) -> Error {
    Error::Middleware(format!("PQ signature leaf: {error:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolling_xmss_window_prepares_each_duty_range_ahead_of_its_boundary() {
        use types::MainnetEthSpec;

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
}
