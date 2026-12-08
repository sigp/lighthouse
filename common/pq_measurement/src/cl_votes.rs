//! Optional individual-vote observations. The network task owns receipt and subscription state.
//! Producers pass bounded, fixed-size metadata to a worker that constructs OTLP records.
use crate::{GLOBAL, Point, Recorder, cl::missing};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::fmt::Write;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{Notify, mpsc};

const PUBLICATION: &str = "eth.cl.object_publication";
const RECEIPT: &str = "eth.cl.object_received";
const SUBSCRIPTION: &str = "eth.cl.attestation_subscription";
const OBSERVATION_WINDOW: u64 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Ptc,
    Attestation,
}

impl Profile {
    fn object_kind(self) -> &'static str {
        match self {
            Self::Ptc => "payload_attestation_message",
            Self::Attestation => "single_attestation",
        }
    }

    pub(crate) fn context_suffix(self) -> &'static str {
        match self {
            Self::Ptc => "cl-ptc",
            Self::Attestation => "cl-attestation",
        }
    }

    fn capacity(self) -> usize {
        match self {
            Self::Ptc => 4_096,
            Self::Attestation => 16_384,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profiles {
    slots_per_epoch: u64,
    ptc: u64,
    attestation: u64,
}

impl Profiles {
    pub fn parse(
        families: &str,
        ptc: Option<&str>,
        attestation: Option<&str>,
        slots_per_epoch: u64,
    ) -> Result<Self, String> {
        let policy = |profile: Profile, text: Option<&str>, flag: &str| {
            let selector = profile.context_suffix();
            if !families.split(',').any(|family| family == selector) {
                return if text.is_some() {
                    Err(format!(
                        "--{flag} requires {selector} in --telemetry-events"
                    ))
                } else {
                    Ok(0)
                };
            }
            if !(1..=64).contains(&slots_per_epoch) {
                return Err(format!(
                    "{selector} requires an epoch length of 1 through 64"
                ));
            }
            let Some(text) = text else {
                return Ok(u64::MAX >> (64 - slots_per_epoch));
            };
            let mut mask = 0;
            for item in text.split(',') {
                let position = (!item.is_empty() && item.bytes().all(|byte| byte.is_ascii_digit()))
                    .then(|| item.parse::<u64>().ok())
                    .flatten()
                    .filter(|position| *position < slots_per_epoch)
                    .ok_or_else(|| {
                        format!("--{flag} requires decimal slot positions below {slots_per_epoch}")
                    })?;
                let bit = 1 << position;
                if mask & bit != 0 {
                    return Err(format!("--{flag} repeats slot position {position}"));
                }
                mask |= bit;
            }
            Ok(mask)
        };
        Ok(Self {
            slots_per_epoch,
            ptc: policy(Profile::Ptc, ptc, "telemetry-ptc-slots")?,
            attestation: policy(
                Profile::Attestation,
                attestation,
                "telemetry-attestation-slots",
            )?,
        })
    }

    fn mask(self, profile: Profile) -> u64 {
        match profile {
            Profile::Ptc => self.ptc,
            Profile::Attestation => self.attestation,
        }
    }

    pub fn profile_enabled(self, profile: Profile) -> bool {
        self.mask(profile) != 0
    }

    pub fn enabled(self) -> bool {
        self.ptc != 0 || self.attestation != 0
    }

    pub fn includes(self, profile: Profile, slot: u64) -> bool {
        // Invalid deserialized configurations cannot panic on a divide or shift.
        self.mask(profile) != 0
            && (1..=64).contains(&self.slots_per_epoch)
            && self.mask(profile) & (1 << (slot % self.slots_per_epoch)) != 0
    }

    fn context(self, profile: Profile) -> Value {
        let slot_positions = (0..self.slots_per_epoch)
            .filter(|position| self.mask(profile) & (1 << position) != 0)
            .collect::<Vec<_>>();
        json!({"slots_per_epoch":self.slots_per_epoch,"slot_positions":slot_positions})
    }

    pub(crate) fn validate(self) -> bool {
        !self.enabled()
            || ((1..=64).contains(&self.slots_per_epoch)
                && (self.ptc | self.attestation) & !(u64::MAX >> (64 - self.slots_per_epoch)) == 0)
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub profiles: Profiles,
    pub genesis_root: String,
    pub genesis_time: u64,
    pub slot_duration: Duration,
    pub client_revision: String,
    pub deployment_ref: String,
}

impl Config {
    pub(crate) fn contexts(&self) -> impl Iterator<Item = (Profile, Value)> + '_ {
        [Profile::Ptc, Profile::Attestation]
            .into_iter()
            .filter(|profile| self.profiles.mask(*profile) != 0)
            .map(|profile| (profile, self.context(profile)))
    }

    fn context(&self, profile: Profile) -> Value {
        let hook =
            |status: &str, description: &str| json!({"status":status,"description":description});
        let inapplicable = hook(
            "not_applicable",
            "No corresponding operation for an individual gossip vote.",
        );
        let handoff = match profile {
            Profile::Ptc => {
                "http_api::beacon::pool payload-attestation handlers, in http_api::utils::publish_network_message_with_fork before the network channel. Generic HTTP source provenance is unknown. A channel send refusal closes at its actual return."
            }
            Profile::Attestation => {
                "http_api::publish_attestations::verify_and_publish_attestation, in network::observe_publication immediately before the network channel. Includes reprocessed API attestations when actually handed off. Generic HTTP source provenance is unknown."
            }
        };
        let mut data = json!({
            "chain":{"genesis_validators_root":self.genesis_root,"genesis_time_unix_seconds":self.genesis_time,"slot_duration_ns":self.slot_duration.as_nanos().to_string()},
            "client_revision":self.client_revision,
            "instrumentation_revision":"lighthouse CL vote timing registry 0.16.0 (spec 16faded6)",
            "protocol":"gossipsub","protocol_variant":"whole-object-default",
            "gossip_id_rule":"ethereum-altair:sha256(domain4||topic_len_le_u64||topic||uncompressed_ssz)[0..20];lowercase-0x-hex",
            "deployment_ref": self.deployment_ref,
            "clock":{"source_process_id":"initialized-at-start","wall_resolution_ns":"1","monotonic_resolution_ns":"1","monotonic_origin":"Recorder process start Instant"},
            "coverage":[{
                "object_kind":profile.object_kind(),
                "hooks":{
                    "handoff":hook("available",handoff),
                    "network_result":hook("available","lighthouse_network::Network::publish_observed immediately around the synchronous libp2p GossipSub call; acceptance means native peer-queue success, duplicate suppression and errors follow the actual return. No library forwarding or same-handoff cache retries."),
                    "receipt":hook("available","lighthouse_network::Network::inject_gs_event at the complete GossipSub Event::Message delivery, after any native swarm event buffering and before inline SSZ decode, application validation or the aggregator processing filter. Only successfully decoded votes; RPC, API, self, replay, announcements and partial messages are outside coverage. Native GossipSub ID; signed root not exposed."),
                    "decode":hook("not_exposed","Native PubsubMessage::decode runs inline before queueing; decode duration is outside the profile. Unreadable signed votes yield no receipt."),
                    "validation":hook("not_exposed","Native gossip validation follows delivery; individual vote processing is outside the profile."),
                    "import":inapplicable,"payload_available":inapplicable,"execution_validation":inapplicable
                },
                "receipt_after_decompression":"yes","receipt_after_deduplication":"yes","receipt_after_validation_queue":"no",
                "receive_sources":["gossip"],"publication_roles":["api_submission"],"receipt_identity":"gossip_id"
            }],
            "limits":{"dedup_slots":OBSERVATION_WINDOW,"max_tracked_receipts":profile.capacity(),"summary_timeout_slots":2}
        });
        match profile {
            Profile::Ptc => data["ptc_sampling"] = self.profiles.context(profile),
            Profile::Attestation => {
                data["attestation_sampling"] = self.profiles.context(profile);
                data["attestation_subscriptions"] = hook(
                    "available",
                    "lighthouse_network::Network::subscribe/unsubscribe after actual native membership changes, and initial, epoch and recovery snapshots from GossipSub::topics at the transport owner. Electra-style and PQ individual attestation topics only.",
                );
            }
        }
        data
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Stamp {
    unix_ns: u64,
    mono_ns: u64,
}

impl Stamp {
    pub fn capture(recorder: &Recorder, mono: Instant, wall: SystemTime) -> Self {
        Self {
            mono_ns: crate::duration_ns(mono.saturating_duration_since(recorder.origin)),
            unix_ns: crate::unix_ns(wall),
        }
    }

    pub fn now(recorder: &Recorder) -> Self {
        let (mono_ns, unix_ns) = recorder.source_times();
        Self { unix_ns, mono_ns }
    }

    fn point(self, recorder: &Recorder) -> Point {
        Point {
            process_id: recorder.process_id().to_owned(),
            unix_ns: self.unix_ns.to_string(),
            mono_ns: self.mono_ns.to_string(),
        }
    }
}

/// Copy only decoded claims, never the vote, signature or SSZ bytes.
#[derive(Clone, Copy, Debug)]
pub struct Vote {
    pub slot: u64,
    pub beacon_block_root: [u8; 32],
    pub fields: Fields,
}

#[derive(Clone, Copy, Debug)]
pub enum Fields {
    Ptc {
        validator_index: u64,
        payload_present: bool,
        blob_data_available: bool,
    },
    Attestation {
        committee_index: u64,
        attester_index: u64,
    },
}

impl Fields {
    pub fn profile(self) -> Profile {
        match self {
            Self::Ptc { .. } => Profile::Ptc,
            Self::Attestation { .. } => Profile::Attestation,
        }
    }
}

impl Vote {
    fn object(self, digest: Option<[u8; 4]>) -> Value {
        let mut object = json!({
            "kind":self.fields.profile().object_kind(),
            "slot":self.slot,
            "beacon_block_root":hex(&self.beacon_block_root),
            "fork_digest":digest.map_or_else(||missing("not_exposed"), |value|json!(hex(&value))),
            "signed_vote_root":missing("not_exposed"),
        });
        match self.fields {
            Fields::Ptc {
                validator_index,
                payload_present,
                blob_data_available,
            } => {
                object["validator_index"] = json!(validator_index.to_string());
                object["payload_present"] = json!(payload_present);
                object["blob_data_available"] = json!(blob_data_available);
            }
            Fields::Attestation {
                committee_index,
                attester_index,
            } => {
                object["committee_index"] = json!(committee_index.to_string());
                object["attester_index"] = json!(attester_index.to_string());
            }
        }
        object
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(2 + bytes.len() * 2);
    encoded.push_str("0x");
    for byte in bytes {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

#[derive(Clone, Copy, Debug)]
pub struct Route {
    pub digest: [u8; 4],
    pub subnet: Option<u64>,
}

fn add_subnet(data: &mut Value, profile: Profile, route: Option<Route>) {
    if profile == Profile::Attestation {
        data["attestation_subnet"] = route
            .and_then(|route| route.subnet)
            .map_or_else(|| missing("not_exposed"), |subnet| json!(subnet));
    }
}

pub fn recorder() -> Option<&'static Arc<Recorder>> {
    GLOBAL.get().filter(|r| r.votes.is_some())
}

pub fn profiles() -> Profiles {
    recorder()
        .and_then(|r| r.votes.as_ref())
        .map_or_else(Profiles::default, |votes| votes.profiles)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct ReceiptKey {
    // Both supported native topic formats are shorter than 64 bytes.
    topic: [u8; 64],
    id: [u8; 20],
    subnet: Option<u64>,
}

#[derive(Default)]
struct ReceiptPool {
    keys: HashMap<ReceiptKey, bool>,
    expiry: VecDeque<(ReceiptKey, u64)>,
    incomplete_until: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum Reservation {
    First,
    Duplicate,
    Withheld,
    Lost,
}

impl ReceiptPool {
    fn reserve(&mut self, key: ReceiptKey, slot: u64, limit: usize) -> Reservation {
        while self
            .expiry
            .front()
            .is_some_and(|(_, expiry)| *expiry <= slot)
        {
            if let Some((key, _)) = self.expiry.pop_front() {
                self.keys.remove(&key);
            }
        }
        let expiry = slot.saturating_add(OBSERVATION_WINDOW);
        if let Some(withheld) = self.keys.get(&key) {
            // Identical native keys are known copies of an already observed delivery.
            return if *withheld {
                Reservation::Withheld
            } else {
                Reservation::Duplicate
            };
        }
        if self.keys.len() >= limit {
            self.incomplete_until = self.incomplete_until.max(expiry);
            return Reservation::Lost;
        }
        let withheld = slot < self.incomplete_until;
        self.keys.insert(key, withheld);
        self.expiry.push_back((key, expiry));
        if withheld {
            Reservation::Withheld
        } else {
            Reservation::First
        }
    }
}

static RECEIPT_COVERAGE: std::sync::LazyLock<metrics::Result<metrics::IntCounterVec>> =
    std::sync::LazyLock::new(|| {
        metrics::try_create_int_counter_vec(
            "pq_measurement_cl_vote_receipt_coverage_total",
            "CL vote receipt tracking losses and recovery withholdings",
            &["profile", "reason"],
        )
    });

/// Exclusive transport-owner receipt state, with one independently bounded pool per profile.
pub struct Receipts {
    recorder: Arc<Recorder>,
    ptc: ReceiptPool,
    attestation: ReceiptPool,
    receiver_slot: u64,
}

impl Receipts {
    pub fn new(recorder: Arc<Recorder>) -> Self {
        Self {
            recorder,
            ptc: ReceiptPool::default(),
            attestation: ReceiptPool::default(),
            receiver_slot: 0,
        }
    }

    pub fn observe(&mut self, vote: Vote, route: Route, topic: &str, id: &[u8], stamp: Stamp) {
        let Some(capture) = self.recorder.votes.as_ref() else {
            return;
        };
        let profile = vote.fields.profile();
        if !capture.profiles.includes(profile, vote.slot) {
            return;
        }
        let pool = match profile {
            Profile::Ptc => &mut self.ptc,
            Profile::Attestation => &mut self.attestation,
        };
        self.receiver_slot = self.receiver_slot.max(capture.receiver_slot(stamp));
        let mut key_topic = [0; 64];
        let Some(id) = <[u8; 20]>::try_from(id)
            .ok()
            .filter(|_| topic.len() <= key_topic.len())
        else {
            pool.incomplete_until = pool
                .incomplete_until
                .max(self.receiver_slot.saturating_add(OBSERVATION_WINDOW));
            receipt_loss(&self.recorder, profile);
            return;
        };
        key_topic[..topic.len()].copy_from_slice(topic.as_bytes());
        let key = ReceiptKey {
            topic: key_topic,
            id,
            subnet: route.subnet,
        };
        match pool.reserve(key, self.receiver_slot, profile.capacity()) {
            Reservation::Duplicate => {}
            Reservation::Withheld => {
                metrics::inc_counter_vec(&RECEIPT_COVERAGE, &[profile.context_suffix(), "withheld"])
            }
            Reservation::Lost => receipt_loss(&self.recorder, profile),
            Reservation::First => capture.send(
                &self.recorder,
                RECEIPT,
                Command::Receipt {
                    vote,
                    route,
                    topic: topic.into(),
                    id,
                    stamp,
                },
            ),
        }
    }
}

pub fn receipt_loss(recorder: &Recorder, profile: Profile) {
    metrics::inc_counter_vec(
        &RECEIPT_COVERAGE,
        &[profile.context_suffix(), "tracking_loss"],
    );
    recorder.record_summary_eviction(RECEIPT);
}

#[derive(Clone, Copy)]
pub enum Subscription {
    Snapshot(u64),
    Subscribe(u64),
    Unsubscribe(u64),
}

pub fn observe_subscription(
    recorder: &Recorder,
    digest: [u8; 4],
    seq: u64,
    change: Subscription,
    stamp: Stamp,
) -> bool {
    recorder.votes.as_ref().is_some_and(|capture| {
        capture.try_send(
            recorder,
            SUBSCRIPTION,
            Command::Subscription {
                digest,
                seq,
                change,
                stamp,
            },
        )
    })
}

pub fn subscription_epoch(recorder: &Recorder, now: Stamp) -> (u64, Duration) {
    let Some(capture) = &recorder.votes else {
        return (0, Duration::from_secs(1));
    };
    let epoch_ns = capture
        .slot_ns
        .saturating_mul(capture.profiles.slots_per_epoch)
        .max(1);
    let elapsed = now.unix_ns.saturating_sub(capture.genesis_unix_ns);
    let until_next = capture
        .genesis_unix_ns
        .saturating_sub(now.unix_ns)
        .saturating_add(epoch_ns - elapsed % epoch_ns);
    (elapsed / epoch_ns, Duration::from_nanos(until_next))
}

pub fn subscription_loss_generation(recorder: &Recorder) -> u64 {
    recorder.votes.as_ref().map_or(0, |capture| {
        capture.subscription_losses.load(Ordering::Relaxed)
    })
}

struct PublicationData {
    vote: Vote,
    handoff: Stamp,
    invocation: OnceLock<Invocation>,
    completion: OnceLock<Completion>,
    // The outbound network channel can still own a handle after observation expiry.
    // Keep all retained publication metadata covered by the shared permit until it drops.
    _permit: crate::cl::PendingPermit,
}

#[derive(Debug)]
struct Invocation {
    route: Route,
    topic: Box<str>,
    at: Stamp,
}

#[derive(Debug)]
enum Completion {
    Returned {
        id: Option<[u8; 20]>,
        at: Stamp,
        outcome: &'static str,
        reason: &'static str,
    },
    Refused(Stamp),
    Interrupted(Stamp),
}

pub struct Publication {
    recorder: Arc<Recorder>,
    data: Arc<PublicationData>,
}

impl std::fmt::Debug for Publication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Publication")
            .field("vote", &self.data.vote)
            .finish_non_exhaustive()
    }
}

pub fn publication(recorder: &Arc<Recorder>, vote: Vote) -> Option<Publication> {
    let capture = recorder.votes.as_ref()?;
    if !capture.profiles.includes(vote.fields.profile(), vote.slot) {
        return None;
    }
    let handoff = Stamp::now(recorder);
    let Some(permit) = crate::cl::PendingPermit::reserve(recorder) else {
        recorder.record_summary_eviction(PUBLICATION);
        return None;
    };
    let data = Arc::new(PublicationData {
        vote,
        handoff,
        invocation: OnceLock::new(),
        completion: OnceLock::new(),
        _permit: permit,
    });
    capture
        .try_send(recorder, PUBLICATION, Command::Started(data.clone()))
        .then(|| Publication {
            recorder: recorder.clone(),
            data,
        })
}

impl Publication {
    pub fn invoke(&self, route: Route, topic: Box<str>) -> NativeId {
        let native_id = NativeId::start();
        let at = Stamp::now(&self.recorder);
        let _ = self.data.invocation.set(Invocation { route, topic, at });
        native_id
    }

    pub fn stamp(&self) -> Stamp {
        Stamp::now(&self.recorder)
    }

    pub fn returned(self, id: NativeId, at: Stamp, outcome: &'static str, reason: &'static str) {
        self.complete(Completion::Returned {
            id: id.take(),
            at,
            outcome,
            reason,
        });
    }

    pub fn refuse(self) {
        self.complete(Completion::Refused(Stamp::now(&self.recorder)));
    }

    fn complete(&self, completion: Completion) {
        if self.data.completion.set(completion).is_ok()
            && let Some(capture) = &self.recorder.votes
        {
            // Completion remains in the shared object even if the optional wake-up is refused.
            let _ = capture
                .sender
                .try_send(Command::Finished(self.data.clone()));
        }
    }
}

impl Drop for Publication {
    fn drop(&mut self) {
        if self.data.completion.get().is_none() {
            self.complete(Completion::Interrupted(Stamp::now(&self.recorder)));
        }
    }
}

thread_local! {
    static NATIVE_ID: Cell<Option<Option<[u8; 20]>>> = const { Cell::new(None) };
}

/// Scoped to one synchronous native publish call on this thread.
pub struct NativeId(std::marker::PhantomData<std::rc::Rc<()>>);
impl NativeId {
    fn start() -> Self {
        NATIVE_ID.set(Some(None));
        Self(std::marker::PhantomData)
    }

    fn take(self) -> Option<[u8; 20]> {
        NATIVE_ID.take().flatten()
    }
}

impl Drop for NativeId {
    fn drop(&mut self) {
        NATIVE_ID.set(None);
    }
}

pub fn observe_native_id(id: &[u8]) {
    NATIVE_ID.with(|value| {
        if value.get().is_some() {
            value.set(Some(id.try_into().ok()));
        }
    });
}

enum Command {
    Receipt {
        vote: Vote,
        route: Route,
        topic: Box<str>,
        id: [u8; 20],
        stamp: Stamp,
    },
    Started(Arc<PublicationData>),
    Finished(Arc<PublicationData>),
    Subscription {
        digest: [u8; 4],
        seq: u64,
        change: Subscription,
        stamp: Stamp,
    },
}

pub(crate) struct Capture {
    profiles: Profiles,
    genesis_unix_ns: u64,
    slot_ns: u64,
    sender: mpsc::Sender<Command>,
    subscription_losses: AtomicU64,
    stop: Notify,
    stopped: Notify,
}

impl Capture {
    pub(crate) fn new(config: &Config, capacity: usize) -> (Self, Worker) {
        let (sender, receiver) = mpsc::channel(capacity);
        (
            Self {
                profiles: config.profiles,
                genesis_unix_ns: config.genesis_time.saturating_mul(1_000_000_000),
                slot_ns: crate::duration_ns(config.slot_duration),
                sender,
                subscription_losses: AtomicU64::new(0),
                stop: Notify::new(),
                stopped: Notify::new(),
            },
            Worker {
                receiver,
                pending: HashMap::new(),
            },
        )
    }

    fn receiver_slot(&self, stamp: Stamp) -> u64 {
        stamp.unix_ns.saturating_sub(self.genesis_unix_ns) / self.slot_ns.max(1)
    }

    fn send(&self, recorder: &Recorder, event: &'static str, command: Command) {
        self.try_send(recorder, event, command);
    }

    fn try_send(&self, recorder: &Recorder, event: &'static str, command: Command) -> bool {
        if self.sender.try_send(command).is_ok() {
            true
        } else {
            recorder.record_summary_eviction(event);
            false
        }
    }

    pub(crate) async fn shutdown(&self, timeout: Duration) -> bool {
        self.stop.notify_one();
        tokio::time::timeout(timeout, self.stopped.notified())
            .await
            .is_ok()
    }
}

pub(crate) struct Worker {
    receiver: mpsc::Receiver<Command>,
    pending: HashMap<usize, Arc<PublicationData>>,
}

impl Worker {
    pub(crate) async fn run(mut self, recorder: Arc<Recorder>) {
        let Some(capture) = &recorder.votes else {
            return;
        };
        let mut interval = tokio::time::interval(Duration::from_millis(100));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = capture.stop.notified() => break,
                _ = interval.tick() => self.sweep(&recorder, capture, false),
                Some(command) = self.receiver.recv() => self.handle(&recorder, capture, command),
            }
        }
        self.receiver.close();
        while let Ok(command) = self.receiver.try_recv() {
            self.handle(&recorder, capture, command);
        }
        self.sweep(&recorder, capture, true);
        capture.stopped.notify_one();
    }

    fn handle(&mut self, recorder: &Recorder, capture: &Capture, command: Command) {
        match command {
            Command::Started(data) => {
                if !Self::close(recorder, capture, &data, false) {
                    self.pending.insert(Arc::as_ptr(&data) as usize, data);
                }
            }
            Command::Finished(data) => {
                if self
                    .pending
                    .remove(&(Arc::as_ptr(&data) as usize))
                    .is_some()
                {
                    Self::close(recorder, capture, &data, false);
                }
            }
            Command::Receipt {
                vote,
                route,
                topic,
                id,
                stamp,
            } => {
                let profile = vote.fields.profile();
                let received = stamp.point(recorder);
                let mut data = json!({
                    "receipt":recorder.reference(),"object_kind":profile.object_kind(),
                    "object":vote.object(Some(route.digest)),
                    "message":{"topic":topic,"gossip_id":hex(&id)},
                    "source":"gossip","received":received
                });
                add_subnet(&mut data, profile, Some(route));
                recorder.emit_vote(profile, RECEIPT, &received, data);
            }
            Command::Subscription {
                digest,
                seq,
                change,
                stamp,
            } => {
                let at = stamp.point(recorder);
                let (operation, subnets) = match change {
                    Subscription::Snapshot(mask) => (
                        "snapshot",
                        (0..64).filter(|subnet| mask & (1 << subnet) != 0).collect(),
                    ),
                    Subscription::Subscribe(subnet) => ("subscribe", vec![subnet]),
                    Subscription::Unsubscribe(subnet) => ("unsubscribe", vec![subnet]),
                };
                if !recorder.emit_vote(Profile::Attestation, SUBSCRIPTION, &at, json!({
                    "fork_digest":hex(&digest),"subscription_seq":seq,"observed":at,"operation":operation,"subnets":subnets,
                })) {
                    capture.subscription_losses.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn sweep(&mut self, recorder: &Recorder, capture: &Capture, stopping: bool) {
        self.pending
            .retain(|_, data| !Self::close(recorder, capture, data, stopping));
    }

    fn close(
        recorder: &Recorder,
        capture: &Capture,
        data: &PublicationData,
        stopping: bool,
    ) -> bool {
        let (stamp, cause, result, id, refused) = match data.completion.get() {
            Some(Completion::Returned {
                id,
                at,
                outcome,
                reason,
            }) => (
                *at,
                "resolved",
                json!({"stage":"network","outcome":outcome,"at":at.point(recorder),"reason":reason}),
                *id,
                false,
            ),
            Some(Completion::Refused(at)) => (
                *at,
                "resolved",
                json!({"stage":"local","outcome":"failed","at":at.point(recorder),"reason":"shutdown"}),
                None,
                true,
            ),
            Some(Completion::Interrupted(at)) => (
                *at,
                "interrupted",
                json!({"outcome":"unknown"}),
                None,
                false,
            ),
            None => {
                if recorder.monotonic_ns().saturating_sub(data.handoff.mono_ns)
                    >= capture.slot_ns.saturating_mul(2)
                {
                    (
                        Stamp::now(recorder),
                        "expired",
                        json!({"outcome":"unknown"}),
                        None,
                        false,
                    )
                } else if stopping {
                    (
                        Stamp::now(recorder),
                        "interrupted",
                        json!({"outcome":"unknown"}),
                        None,
                        false,
                    )
                } else {
                    return false;
                }
            }
        };
        let invoked = data
            .invocation
            .get()
            .filter(|invoked| invoked.at.mono_ns <= stamp.mono_ns);
        let profile = data.vote.fields.profile();
        let at = stamp.point(recorder);
        let route = invoked.map(|invoked| invoked.route);
        let mut record = json!({
            "publication":recorder.reference(),"object_kind":profile.object_kind(),
            "object":data.vote.object(route.map(|route|route.digest)),
            "message":invoked.zip(id).map_or_else(||missing("not_exposed"),
                |(invoked,id)|json!({"topic":invoked.topic,"gossip_id":hex(&id)})),
            "role":"api_submission","origin":{"basis":"unknown"},
            "handoff":data.handoff.point(recorder),
            "invoked":invoked.map_or_else(||missing(if refused {"not_reached"} else {"not_exposed"}),
                |invoked|json!(invoked.at.point(recorder))),
            "result":result,"closed":{"at":at,"cause":cause}
        });
        add_subnet(&mut record, profile, route);
        recorder.emit_vote(profile, PUBLICATION, &at, record);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{collector, collector_protobuf, collector_records};

    #[test]
    fn policies_are_independent_and_canonical_in_the_actual_epoch() {
        let profiles =
            Profiles::parse("cl-ptc,cl-attestation", Some("06,0,3"), Some("3,1"), 8).unwrap();
        assert_eq!(
            profiles.context(Profile::Ptc),
            json!({"slots_per_epoch":8,"slot_positions":[0,3,6]})
        );
        assert_eq!(
            profiles.context(Profile::Attestation),
            json!({"slots_per_epoch":8,"slot_positions":[1,3]})
        );
        assert!(profiles.includes(Profile::Ptc, 8 + 6));
        assert!(!profiles.includes(Profile::Attestation, 8 + 6));
        assert!(profiles.includes(Profile::Ptc, 8 + 3));
        assert!(profiles.includes(Profile::Attestation, 8 + 3));

        for len in [1, 8, 32, 64] {
            let all = Profiles::parse("cl-attestation", None, None, len).unwrap();
            assert!((0..2 * len).all(|slot| all.includes(Profile::Attestation, slot)));
            assert!(!all.profile_enabled(Profile::Ptc));
            assert_eq!(
                all.context(Profile::Attestation)["slot_positions"],
                json!((0..len).collect::<Vec<_>>())
            );
        }
        for bad in [
            "",
            ",",
            "0,",
            "1,,2",
            "1,01",
            "0,00",
            "8",
            "１",
            " 1",
            "1 ",
            "+1",
            "-0",
            "18446744073709551616",
        ] {
            assert!(
                Profiles::parse("cl-ptc", Some(bad), None, 8).is_err(),
                "{bad}"
            );
            assert!(
                Profiles::parse("cl-attestation", None, Some(bad), 8).is_err(),
                "{bad}"
            );
        }
        assert!(Profiles::parse("cl-ptc", None, Some("1"), 8).is_err());
        assert!(Profiles::parse("cl-attestation", Some("1"), None, 8).is_err());
        assert!(Profiles::parse("cl-ptc", None, None, 0).is_err());
        assert!(Profiles::parse("cl-attestation", None, None, 65).is_err());
        assert!(
            !Profiles::parse("cl,bandwidth", None, None, 32)
                .unwrap()
                .enabled()
        );
    }

    fn key(id: u8) -> ReceiptKey {
        ReceiptKey {
            topic: [0; 64],
            id: [id; 20],
            subnet: Some(0),
        }
    }

    #[test]
    fn first_receipts_are_route_scoped_and_recover_after_bounded_loss() {
        let mut pool = ReceiptPool::default();
        assert_eq!(pool.reserve(key(0), 5, 2), Reservation::First);
        assert_eq!(pool.reserve(key(0), 6, 2), Reservation::Duplicate);
        let different_route = ReceiptKey {
            subnet: Some(1),
            ..key(0)
        };
        assert_eq!(pool.reserve(different_route, 7, 2), Reservation::First);
        assert_eq!(pool.reserve(key(1), 8, 2), Reservation::Lost);
        assert_eq!(pool.reserve(key(1), 9, 2), Reservation::Withheld);
        assert_eq!(pool.reserve(key(2), 12, 2), Reservation::First);
        assert_eq!(pool.reserve(key(1), 12, 2), Reservation::Withheld);
        assert_eq!(pool.reserve(key(1), 13, 2), Reservation::First);
        assert_eq!(pool.keys.len(), 2);
        assert_eq!(pool.expiry.len(), 2);
        assert_eq!(Profile::Ptc.capacity(), 4096);
        assert_eq!(Profile::Attestation.capacity(), 16384);
    }

    const PTC_TOPIC: &str = "/eth2/01020304/payload_attestation_message/ssz_snappy";
    const ATT_TOPIC: &str = "/eth2/01020304/beacon_attestation_0/ssz_snappy";
    const ATT_OTHER_SUBNET: &str = "/eth2/01020304/beacon_attestation_1/ssz_snappy";

    fn config(endpoint: String, schedules: Profiles, slot_duration: Duration) -> crate::Config {
        let mut config =
            crate::Config::new(endpoint, "vote-fixture-node", "lighthouse-bn", json!({})).unwrap();
        config.pq_enabled = false;
        config.vote_config = Some(Config {
            profiles: schedules,
            genesis_root: format!("0x{:064x}", 1),
            genesis_time: SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                - 1200,
            slot_duration,
            client_revision: "test".into(),
            deployment_ref: "test-run/nodes.json".into(),
        });
        config
    }

    fn ptc(slot: u64) -> Vote {
        Vote {
            slot,
            beacon_block_root: [1; 32],
            fields: Fields::Ptc {
                validator_index: 0,
                payload_present: false,
                blob_data_available: true,
            },
        }
    }

    fn attestation(slot: u64) -> Vote {
        Vote {
            slot,
            beacon_block_root: [2; 32],
            fields: Fields::Attestation {
                committee_index: u64::MAX,
                attester_index: 0,
            },
        }
    }

    #[tokio::test]
    async fn vote_profiles_export_canonical_records_with_exact_source_boundaries() {
        let (endpoint, collector, stop) = collector().await;
        let profiles = Profiles::parse(
            "cl-ptc,cl-attestation",
            Some("26,006,18,10"),
            Some("24,16,4,8"),
            32,
        )
        .unwrap();
        let recorder =
            Recorder::start(config(endpoint, profiles, Duration::from_secs(12))).unwrap();
        let mut receipts = Receipts::new(recorder.clone());
        let digest = [1, 2, 3, 4];
        let ptc_route = Route {
            digest,
            subnet: None,
        };
        let att_route = Route {
            digest,
            subnet: Some(0),
        };
        let att_other_route = Route {
            digest,
            subnet: Some(1),
        };

        assert!(observe_subscription(
            &recorder,
            digest,
            0,
            Subscription::Snapshot(0),
            Stamp::now(&recorder)
        ));
        assert!(observe_subscription(
            &recorder,
            digest,
            1,
            Subscription::Subscribe(0),
            Stamp::now(&recorder)
        ));

        let ptc_pub = publication(&recorder, ptc(38)).unwrap();
        let native_id = ptc_pub.invoke(ptc_route, PTC_TOPIC.into());
        observe_native_id(&[0xab; 20]);
        let returned = ptc_pub.stamp();
        ptc_pub.returned(native_id, returned, "accepted", "none");
        assert!(publication(&recorder, ptc(36)).is_none());

        let att_pub = publication(&recorder, attestation(36)).unwrap();
        let native_id = att_pub.invoke(att_route, ATT_TOPIC.into());
        observe_native_id(&[0xcd; 20]);
        let returned = att_pub.stamp();
        att_pub.returned(native_id, returned, "duplicate_suppressed", "duplicate");
        publication(&recorder, attestation(40)).unwrap().refuse();

        // Deliver after the configured object epoch. Use the real local source clocks; selection
        // is independent of the current receiver timeline and retains the signed vote slot.
        let received = Stamp::now(&recorder);
        receipts.observe(ptc(38), ptc_route, PTC_TOPIC, &[0xab; 20], received);
        receipts.observe(ptc(38), ptc_route, PTC_TOPIC, &[0xab; 20], received);
        receipts.observe(ptc(36), ptc_route, PTC_TOPIC, &[0x12; 20], received);
        receipts.observe(attestation(36), att_route, ATT_TOPIC, &[0xcd; 20], received);
        receipts.observe(
            attestation(36),
            att_other_route,
            ATT_OTHER_SUBNET,
            &[0xcd; 20],
            received,
        );
        receipts.observe(attestation(38), att_route, ATT_TOPIC, &[0x34; 20], received);
        assert!(observe_subscription(
            &recorder,
            digest,
            2,
            Subscription::Unsubscribe(0),
            Stamp::now(&recorder)
        ));
        assert!(observe_subscription(
            &recorder,
            digest,
            3,
            Subscription::Snapshot(0),
            Stamp::now(&recorder)
        ));

        assert!(recorder.shutdown(Duration::from_secs(3)).await);
        let records = collector_records(&collector);
        let contexts: Vec<_> = records
            .iter()
            .filter(|r| r["event_name"] == "eth.cl.context")
            .collect();
        assert_eq!(contexts.len(), 2);
        assert_eq!(
            contexts[0]["data"]["ptc_sampling"]["slot_positions"],
            json!([6, 10, 18, 26])
        );
        assert_eq!(
            contexts[1]["data"]["attestation_sampling"]["slot_positions"],
            json!([4, 8, 16, 24])
        );
        assert_ne!(contexts[0]["context_id"], contexts[1]["context_id"]);
        assert_eq!(contexts[0]["process_id"], contexts[1]["process_id"]);
        let received_records: Vec<_> = records
            .iter()
            .filter(|r| r["event_name"] == RECEIPT)
            .collect();
        assert_eq!(received_records.len(), 3);
        let received_unix_ns = received.unix_ns.to_string();
        let received_mono_ns = received.mono_ns.to_string();
        assert!(
            received_records
                .iter()
                .all(|r| r["timestamp_unix_ns"].as_str() == Some(received_unix_ns.as_str()))
        );
        assert!(
            received_records
                .iter()
                .all(|r| r["data"]["received"]["mono_ns"].as_str()
                    == Some(received_mono_ns.as_str()))
        );
        assert!(
            received_records
                .iter()
                .all(|r| r["data"]["object"]["signed_vote_root"] == missing("not_exposed"))
        );
        assert!(
            received_records
                .iter()
                .any(|r| r["data"]["attestation_subnet"] == 0)
        );
        assert!(
            received_records
                .iter()
                .any(|r| r["data"]["attestation_subnet"] == 1)
        );
        let publications: Vec<_> = records
            .iter()
            .filter(|r| r["event_name"] == PUBLICATION)
            .collect();
        assert_eq!(publications.len(), 3);
        assert!(
            publications
                .iter()
                .all(|r| r["data"]["role"] == "api_submission")
        );
        assert!(
            publications
                .iter()
                .any(|r| r["data"]["result"]["outcome"] == "accepted")
        );
        assert!(
            publications
                .iter()
                .any(|r| r["data"]["result"]["outcome"] == "duplicate_suppressed")
        );
        assert!(
            publications
                .iter()
                .any(|r| r["data"]["result"]["stage"] == "local"
                    && r["data"]["message"] == missing("not_exposed")
                    && r["data"]["attestation_subnet"] == missing("not_exposed"))
        );
        let history: Vec<_> = records
            .iter()
            .filter(|r| r["event_name"] == SUBSCRIPTION)
            .collect();
        assert_eq!(
            history
                .iter()
                .map(|r| r["data"]["subscription_seq"].as_u64().unwrap())
                .collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
        assert!(
            records
                .iter()
                .all(|r| r["event_name"].as_str().unwrap().starts_with("eth.cl."))
        );
        if let Some(dir) = std::env::var_os("LIGHTHOUSE_VOTE_TEST_CAPTURE_DIR") {
            let dir = std::path::Path::new(&dir);
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(
                dir.join("records.json"),
                serde_json::to_vec_pretty(&records).unwrap(),
            )
            .unwrap();
            for (index, request) in collector_protobuf(&collector).iter().enumerate() {
                std::fs::write(dir.join(format!("request-{index:02}.pb")), request).unwrap();
            }
        }
        let _ = stop.send(());
    }

    #[tokio::test]
    async fn expiry_closes_once_before_a_late_publish_result() {
        let (endpoint, collector, stop) = collector().await;
        let profiles = Profiles::parse("cl-ptc", None, None, 32).unwrap();
        let recorder =
            Recorder::start(config(endpoint, profiles, Duration::from_millis(10))).unwrap();
        let publication = publication(&recorder, ptc(38)).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while recorder
                .snapshot()
                .families
                .iter()
                .all(|(name, counters)| *name != PUBLICATION || counters.generated == 0)
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        // The timed-out record closes, but the queued native handoff still retains its permit.
        assert_eq!(recorder.cl_pending.load(Ordering::Relaxed), 1);
        let scope = publication.invoke(
            Route {
                digest: [1, 2, 3, 4],
                subnet: None,
            },
            PTC_TOPIC.into(),
        );
        observe_native_id(&[0xab; 20]);
        let returned = publication.stamp();
        publication.returned(scope, returned, "accepted", "none");
        assert!(recorder.shutdown(Duration::from_secs(3)).await);
        assert_eq!(recorder.cl_pending.load(Ordering::Relaxed), 0);
        let records = collector_records(&collector);
        let publications: Vec<_> = records
            .iter()
            .filter(|r| r["event_name"] == PUBLICATION)
            .collect();
        assert_eq!(publications.len(), 1);
        let event = &publications[0]["data"];
        assert_eq!(event["closed"]["cause"], "expired");
        assert_eq!(event["result"], json!({"outcome":"unknown"}));
        assert_eq!(event["invoked"], missing("not_exposed"));
        let mono = |value: &Value| value["mono_ns"].as_str().unwrap().parse::<u64>().unwrap();
        assert!(mono(&event["closed"]["at"]) - mono(&event["handoff"]) >= 20_000_000);
        let _ = stop.send(());
    }

    #[tokio::test]
    async fn full_capture_queue_counts_loss_and_shuts_down_without_blocking_sources() {
        let (endpoint, collector, stop) = collector().await;
        let profiles = Profiles::parse("cl-ptc", None, None, 32).unwrap();
        let mut config = config(endpoint, profiles, Duration::from_secs(12));
        config.queue_capacity = 1;
        config.batch_size = 1;
        let recorder = Recorder::start(config).unwrap();
        let mut receipts = Receipts::new(recorder.clone());
        let route = Route {
            digest: [1, 2, 3, 4],
            subnet: None,
        };
        let stamp = Stamp::now(&recorder);
        // Current-thread runtime means the staging worker cannot run until the first await.
        receipts.observe(ptc(38), route, PTC_TOPIC, &[1; 20], stamp);
        receipts.observe(ptc(38), route, PTC_TOPIC, &[2; 20], stamp);
        receipts.observe(ptc(38), route, PTC_TOPIC, &[2; 20], stamp);
        let counters = recorder
            .snapshot()
            .families
            .into_iter()
            .find_map(|(name, counters)| (name == RECEIPT).then_some(counters))
            .unwrap();
        assert_eq!(counters.summary_evictions, 1);
        assert_eq!(counters.generated, 0);
        assert!(recorder.shutdown(Duration::from_secs(3)).await);
        let records = collector_records(&collector);
        assert_eq!(
            records
                .iter()
                .filter(|r| r["event_name"] == RECEIPT)
                .count(),
            1
        );
        assert_eq!(
            records[0]["data"]["ptc_sampling"]["slot_positions"]
                .as_array()
                .unwrap()
                .len(),
            32
        );
        let _ = stop.send(());
    }
}
