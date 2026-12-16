//! Signing with the post-quantum keys of validators, from the Pq fork on.
//!
//! A leanXMSS key must never sign two different messages at one leaf. The beacon chain accepts a
//! signature at any leaf, so the leaf of a message is the signer's choice: every message here
//! takes the next unused leaf of its key, from the leaf counter that the slashing protection
//! database keeps for the key (the `get_next_xmss_leaf_index` of the spec's validator guide),
//! and is signed only after the database has committed that the leaf signs that message: see
//! [`LighthouseValidatorStore::sign_pq`]. The counter is as good as that database. A second
//! instance of a key, or a database that lost its records or is an older copy, hands out
//! leaves that the key already signed at, so every signature, slashable or not, waits for
//! doppelganger protection.
//!
//! Leaf 0 of a key signs the proof of possession of its registration (EIP-8483), so the
//! counter of a key starts at leaf 1.
//!
//! A key signs only once its counter is started, see
//! [`LighthouseValidatorStore::start_pq_leaf_counters`]: a client whose database has no record
//! of a key cannot know that the key never signed.
//!
//! All work on the keys runs on blocking threads that the work pool of `pq_work` admits.
//!
//! ## Lock ordering
//!
//! The validator registry and `Keys::states` locks each protect a short lookup and are released
//! before taking another lock or awaiting. XMSS preparation takes the per-key async gate before
//! work-pool admission and releases it when the blocking job exits. Signing acquires its own work
//! permit after preparation, then enters the slashing protection transaction.

use super::{
    Error, LighthouseValidatorStore,
    pq_work::{Running, Work, WorkClass},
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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use task_executor::RayonPoolType;
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tracing::{debug, info, warn};
use types::{
    AttestationData, Domain, Epoch, EthSpec, Hash256, SignedRoot, SingleAttestationPq, Slot,
    VrfProof, VrfRoot, XmssPublicKey, XmssSignature,
};
use validator_store::{AttestationToSign, PqDuty, ValidatorStore};
use xmss::{LeafIndex, XmssSecretKey};

/// The leaf of an XMSS key that signs the proof of possession of the key's registration. The
/// leaf counter of a key hands out the leaves after it.
const XMSS_REGISTRATION_LEAF: LeafIndex = 0;

/// What [`LighthouseValidatorStore::start_pq_leaf_counters`] found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PqLeafCounters {
    /// The keys that have a leaf counter and sign.
    pub started: usize,
    /// The keys that have no leaf counter and do not sign.
    pub not_started: usize,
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
    /// Cold callers wait here before joining the CPU queue. The worker holds this until done.
    xmss_preparation: Arc<AsyncMutex<()>>,
    /// Whether a failure to prepare the keys was logged, so that it is logged once.
    failure_logged: AtomicBool,
}

impl KeyState {
    /// The XMSS key of `signer`, on first use expanded from its seed over its leaves.
    ///
    /// Blocking.
    fn xmss_key<'a>(&self, signer: &'a PqSigner) -> Result<&'a XmssSecretKey, Error> {
        if let Some(xmss_key) = signer.expanded_xmss_key() {
            return Ok(xmss_key);
        }
        let started = Instant::now();
        let xmss_key = signer.xmss_key().map_err(Error::SpecificError)?;
        debug!(
            xmss_public_key = %xmss_key.public_key(),
            leaves = ?xmss_key.leaf_indices(),
            elapsed_ms = started.elapsed().as_millis(),
            "Derived PQ XMSS validator key"
        );
        Ok(xmss_key)
    }
}

pub(super) struct Keys {
    work: Work,
    /// The number of CPUs that work on the keys may use at once.
    workers: usize,
    /// The state of each signer, by the XMSS public key that the signer claims.
    states: Mutex<HashMap<XmssPublicKey, Arc<KeyState>>>,
    /// The voting public key of each validator with a signer, by the public key that names it
    /// in the validator registry from Pq on, and the number of signers the map was built for.
    registry_names: Mutex<(usize, HashMap<PublicKeyBytes, PublicKeyBytes>)>,
}

impl Keys {
    pub(super) fn new() -> Self {
        let workers = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        Self {
            work: Work::new(workers),
            workers,
            states: Mutex::default(),
            registry_names: Mutex::default(),
        }
    }

    fn state(&self, signer: &PqSigner) -> Arc<KeyState> {
        let xmss_public_key = signer.xmss_public_key();
        self.states
            .lock()
            .entry(xmss_public_key)
            .or_insert_with(|| {
                Arc::new(KeyState {
                    xmss_preparation: Arc::default(),
                    failure_logged: AtomicBool::new(false),
                })
            })
            .clone()
    }
}

impl<T: SlotClock + 'static, E: EthSpec> LighthouseValidatorStore<T, E> {
    /// Whether the Pq fork is active now, or at genesis if it is yet to come.
    fn is_pq_now(&self) -> bool {
        self.slot_clock
            .now_or_genesis()
            .is_some_and(|slot| self.spec.fork_name_at_slot::<E>(slot).pq_enabled())
    }

    /// The public key that names the validator with the voting public key `validator_pubkey`
    /// in the validator registry: from Pq on, for a validator with a post-quantum signer,
    /// `XMSS_DEPOSIT_PREFIX` followed by its XMSS public key.
    pub(super) fn pq_registry_pubkey(&self, validator_pubkey: &PublicKeyBytes) -> PublicKeyBytes {
        if !self.is_pq_now() {
            return *validator_pubkey;
        }
        self.validators
            .read()
            .pq_signer(validator_pubkey)
            .map_or(*validator_pubkey, |signer| {
                signer.identity().deposit_pubkey()
            })
    }

    /// The voting public key of the validator that `registry_pubkey` names in the validator
    /// registry, if it is the name of the XMSS public key of a signer of this store.
    pub(super) fn pq_voting_pubkey(&self, registry_pubkey: &PublicKeyBytes) -> PublicKeyBytes {
        if types::is_legacy_pubkey(registry_pubkey) {
            return *registry_pubkey;
        }
        let validators = self.validators.read();
        // A PQ-only validator is stored under the identity already returned by the beacon node.
        if validators.pq_signer(registry_pubkey).is_some() {
            return *registry_pubkey;
        }
        let signers = validators.pq_signers();
        drop(validators);
        let mut registry_names = self.pq_keys.registry_names.lock();
        if registry_names.0 != signers.len() {
            *registry_names = (
                signers.len(),
                signers
                    .iter()
                    .map(|(validator_pubkey, signer)| {
                        (signer.identity().deposit_pubkey(), *validator_pubkey)
                    })
                    .collect(),
            );
        }
        registry_names
            .1
            .get(registry_pubkey)
            .copied()
            .unwrap_or(*registry_pubkey)
    }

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

    /// A dropped or expired caller stops waiting. Blocking work already running retains its
    /// permits, and checks that the caller is still waiting before reserving a leaf.
    async fn run_pq_work<R: Send + 'static>(
        &self,
        class: WorkClass,
        duty: Arc<PqDuty>,
        work: impl FnOnce(&dyn Fn() -> Result<(), Error>) -> Result<R, Error> + Send + 'static,
    ) -> Result<R, Error> {
        let worker_duty = duty.clone();
        duty.wait(&self.slot_clock, async {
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
            duty.check(&self.slot_clock).map_err(Error::PqDuty)?;
            let clock = self.slot_clock.clone();
            let (worker, caller) = oneshot::channel::<()>();
            let result = self
                .task_executor
                .spawn_blocking_handle(
                    move || {
                        let _permit = permit;
                        let _running = Running::new(class);
                        let check = || {
                            worker_duty.check(&clock).map_err(Error::PqDuty)?;
                            if worker.is_closed() {
                                return Err(Error::ExecutorError);
                            }
                            Ok(())
                        };
                        check()?;
                        work(&check)
                    },
                    "pq_validator_key",
                )
                .ok_or(Error::ExecutorError)?
                .await
                .map_err(|_| Error::ExecutorError)?;
            drop(caller);
            result
        })
        .await
        .map_err(Error::PqDuty)?
    }

    /// Derive the VRF tree of `signer` if it is not derived yet.
    ///
    /// The derivation is spread over a rayon pool of the task executor: the low priority pool
    /// for maintenance, and the high priority pool for a proposal that is waiting for it.
    async fn expand_pq_vrf_tree(
        &self,
        signer: &Arc<PqSigner>,
        class: WorkClass,
        duty: Arc<PqDuty>,
    ) -> Result<(), Error> {
        if signer.is_vrf_tree_expanded() {
            return Ok(());
        }
        let worker_duty = duty.clone();
        duty.wait(&self.slot_clock, async {
            let permit = self
                .pq_keys
                .work
                .admit(class)
                .await
                .map_err(|_| Error::ExecutorError)?;
            duty.check(&self.slot_clock).map_err(Error::PqDuty)?;
            let rayon_pool = match class {
                WorkClass::Live => RayonPoolType::HighPriority,
                WorkClass::Preparation | WorkClass::Maintenance => RayonPoolType::LowPriority,
            };
            let signer = signer.clone();
            let clock = self.slot_clock.clone();
            self.task_executor
                .spawn_blocking_with_rayon_async(rayon_pool, move || {
                    let _permit = permit;
                    let _running = Running::new(class);
                    worker_duty.check(&clock).map_err(Error::PqDuty)?;
                    let started = Instant::now();
                    let vrf_root = signer.vrf_root().map_err(Error::SpecificError)?;
                    debug!(
                        xmss_public_key = %signer.xmss_public_key(),
                        ?vrf_root,
                        elapsed_ms = started.elapsed().as_millis(),
                        "Derived PQ VRF tree"
                    );
                    Ok(())
                })
                .await
                .map_err(|_| Error::ExecutorError)?
        })
        .await
        .map_err(Error::PqDuty)?
    }

    /// Start the leaf counters of the XMSS keys of the validators, so that the keys sign.
    ///
    /// The slashing protection database is the only record of the leaves that a key has signed
    /// at. A key that it has no record of may still have signed, with a database that was lost
    /// or with another client, and the counter of such a key must not start at its first leaf.
    /// So:
    ///
    /// - A key that the database has a counter for keeps it.
    /// - With `counter_start`, every key gets a counter that hands out no leaf before it, and
    ///   the counters below it are raised to it. Whoever gives it states that no key of this
    ///   client has signed at that leaf or a later one.
    /// - Without it, a key without a counter gets one from its first leaf if the Pq fork has
    ///   not begun, since no key has signed a message of the fork then. Once the fork has
    ///   begun, such a key gets no counter and does not sign.
    ///
    /// Call this when the validators are loaded, before any of them signs.
    pub fn start_pq_leaf_counters(
        &self,
        counter_start: Option<LeafIndex>,
    ) -> Result<PqLeafCounters, Error> {
        let signers = self.validators.read().pq_signers();
        let fork_has_begun = self
            .slot_clock
            .now()
            .is_some_and(|slot| self.spec.fork_name_at_slot::<E>(slot).pq_enabled());
        let slashing_protection = &self.slashing_protection;
        let counters = slashing_protection
            .with_transaction(|txn| {
                let mut counters = PqLeafCounters::default();
                for (_, signer) in &signers {
                    let xmss_public_key = signer.xmss_public_key();
                    if let Some(counter_start) = counter_start {
                        slashing_protection.start_xmss_leaf_counter(
                            txn,
                            &xmss_public_key,
                            counter_start,
                        )?;
                    } else if !slashing_protection.has_xmss_leaf_counter(txn, &xmss_public_key)? {
                        if fork_has_begun {
                            counters.not_started = counters.not_started.saturating_add(1);
                            continue;
                        }
                        slashing_protection.start_xmss_leaf_counter(
                            txn,
                            &xmss_public_key,
                            XMSS_REGISTRATION_LEAF.saturating_add(1),
                        )?;
                    }
                    counters.started = counters.started.saturating_add(1);
                }
                Ok::<_, NotSafe>(counters)
            })
            .map_err(Error::Slashable)?;
        if counters.not_started > 0 {
            crit!(
                keys = counters.not_started,
                "XMSS keys without a leaf counter will not sign. The slashing protection \
                 database has no record of them, and they may have signed before: a key that \
                 signs twice at one leaf is exposed. If you know a leaf that is above every \
                 leaf the keys have signed at, start the client with \
                 --xmss-leaf-counter-start"
            );
        }
        Ok(counters)
    }

    /// Sign `signing_root` with the XMSS key of `validator_pubkey`, at the next unused leaf of
    /// the key.
    ///
    /// Before the signature is made, one transaction of the slashing protection database
    /// records what `slashable` describes, takes the next leaf of the key and records that it
    /// signs `signing_root`. If the message is slashable, or the key has no leaf left or no
    /// leaf counter, nothing is recorded or signed. A message that the key signed before is signed again at the leaf
    /// it has, which gives the same signature: a leaf whose signature was never released is
    /// not lost, and signing a message again uses no leaf.
    pub(super) async fn sign_pq(
        &self,
        validator_pubkey: PublicKeyBytes,
        signing_root: Hash256,
        slashable: PqSlashable,
        duty_slot: Option<Slot>,
    ) -> Result<XmssSignature, Error> {
        let duty = Arc::new(match duty_slot {
            Some(slot) => PqDuty::new(true, slot, &self.slot_clock).map_err(Error::PqDuty)?,
            None => PqDuty::default(),
        });
        let signer = self.doppelganger_checked_pq_signer(validator_pubkey)?;
        self.prepare_pq_xmss_key(signer.clone(), WorkClass::Live, duty.clone())
            .await?;
        let slashing_protection = self.slashing_protection.clone();
        self.run_pq_work(WorkClass::Live, duty, move |check| {
            // Preparation has checked the key against the claimed identity.
            let xmss_key = signer.xmss_key().map_err(Error::SpecificError)?;
            let xmss_public_key = signer.xmss_public_key();
            let (first_leaf, last_leaf) = xmss_key.leaf_indices().into_inner();
            let counter_leaves =
                first_leaf.max(XMSS_REGISTRATION_LEAF.saturating_add(1))..=last_leaf;

            // Committed before the signature exists. A failure after this point leaves the
            // leaf with this message.
            let leaf_index = slashing_protection
                .with_transaction(|txn| {
                    // The exclusive SQLite transaction can take time to enter. An expired
                    // duty leaves this transaction empty, including its slashing records.
                    if let Err(error) = check() {
                        return Ok(Err(error));
                    }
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
                    slashing_protection
                        .next_xmss_leaf(
                            txn,
                            &validator_pubkey,
                            &xmss_public_key,
                            counter_leaves,
                            signing_root,
                        )
                        .map(Ok)
                })
                .map_err(Error::Slashable)??;
            // A reservation that committed before expiry stays with the same signing root.
            check()?;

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
        let duty = Arc::new(PqDuty::new(true, slot, &self.slot_clock).map_err(Error::PqDuty)?);
        let signer = self.doppelganger_checked_pq_signer(validator_pubkey)?;
        self.expand_pq_vrf_tree(&signer, WorkClass::Live, duty.clone())
            .await?;
        self.run_pq_work(WorkClass::Live, duty, move |_| {
            signer.vrf_proof(slot).map_err(Error::SpecificError)
        })
        .await
    }

    /// Sign the attestation with `data` of `validator_pubkey`.
    pub(super) async fn sign_pq_attestation_data(
        &self,
        validator_pubkey: PublicKeyBytes,
        data: &AttestationData,
    ) -> Result<XmssSignature, Error> {
        let target_epoch = data.target.epoch;
        self.check_pq_signing_epoch(target_epoch)?;
        // No leaf, and no target epoch of the slashing protection database, is spent on an
        // attestation that no block can include.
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
            data.signing_root(domain),
            PqSlashable::Attestation {
                source: data.source.epoch,
                target: target_epoch,
            },
            Some(data.slot),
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
    /// VRF root of the validator in the registry, or the validator's blocks are invalid.
    pub fn pq_vrf_root(&self, validator_pubkey: &PublicKeyBytes) -> Option<VrfRoot> {
        let signer = self.validators.read().pq_signer(validator_pubkey)?;
        signer.expanded_vrf_root()
    }

    /// Expand the XMSS key of `signer`.
    async fn prepare_pq_xmss_key(
        &self,
        signer: Arc<PqSigner>,
        class: WorkClass,
        duty: Arc<PqDuty>,
    ) -> Result<(), Error> {
        if signer.expanded_xmss_key().is_some() {
            return Ok(());
        }
        signer
            .identity()
            .check_network(self.spec.deposit_chain_id)
            .map_err(|error| Error::SpecificError(SigningError::PqIdentity(error)))?;
        let state = self.pq_keys.state(&signer);
        let gate = duty
            .wait(
                &self.slot_clock,
                state.xmss_preparation.clone().lock_owned(),
            )
            .await
            .map_err(Error::PqDuty)?;
        if signer.expanded_xmss_key().is_some() {
            return Ok(());
        }
        self.run_pq_work(class, duty, move |_| {
            let _gate = gate;
            state.xmss_key(&signer).map(|_| ())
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

    /// Expand the XMSS keys of the validators that are not expanded yet. Returns once that is
    /// done.
    ///
    /// Call this when validators are loaded, so that their first duty does not wait for it. It
    /// uses every CPU of the work pool that no duty is using.
    pub async fn prepare_pq_keys(&self) {
        let signers = self.validators.read().pq_signers();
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
                    .prepare_pq_xmss_key(signer.clone(), WorkClass::Preparation, Arc::default())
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
    /// XMSS keys that are not, and derives the VRF trees that are not.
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
            let xmss_key_is_expanded = signer.expanded_xmss_key().is_some();
            if xmss_key_is_expanded && signer.is_vrf_tree_expanded() {
                continue;
            }
            let mut result = Ok(());
            if !xmss_key_is_expanded {
                result = self
                    .prepare_pq_xmss_key(signer.clone(), WorkClass::Maintenance, Arc::default())
                    .await;
            }
            if result.is_ok() {
                result = self
                    .expand_pq_vrf_tree(&signer, WorkClass::Maintenance, Arc::default())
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
        Err(Error::Slashable(NotSafe::XmssLeavesExhausted { last_leaf })) => {
            crit!(
                kind,
                ?validator_pubkey,
                last_leaf,
                "Not signing: the XMSS key has signed at all of its leaves"
            );
            return;
        }
        Err(Error::Slashable(NotSafe::XmssLeafCounterNotStarted)) => {
            crit!(
                kind,
                ?validator_pubkey,
                "Not signing: the XMSS key has no leaf counter (see --xmss-leaf-counter-start)"
            );
            return;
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
