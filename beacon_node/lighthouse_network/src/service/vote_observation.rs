//! Serialized GossipSub membership and vote observation at the network owner.
use crate::types::{GossipKind, GossipTopic};
use libp2p::gossipsub::TopicHash;
use pq_measurement::{
    Recorder,
    cl_votes::{self, Profile, Profiles, Receipts, Route, Stamp, Subscription, Vote},
};
use std::{
    collections::BTreeMap,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use tokio::time::{Sleep, sleep};
use types::{ForkContext, ForkName};

pub(super) struct Observer {
    recorder: Arc<Recorder>,
    pub profiles: Profiles,
    receipts: Receipts,
    history: Option<History>,
}

impl Observer {
    pub fn new() -> Option<Self> {
        let recorder = cl_votes::recorder()?.clone();
        let profiles = cl_votes::profiles();
        Some(Self {
            history: profiles
                .profile_enabled(Profile::Attestation)
                .then(History::new),
            receipts: Receipts::new(recorder.clone()),
            recorder,
            profiles,
        })
    }

    pub fn received(
        &mut self,
        vote: Vote,
        route: Route,
        native_topic: &str,
        id: &[u8],
        mono: Instant,
        wall: SystemTime,
    ) {
        let stamp = Stamp::capture(&self.recorder, mono, wall);
        self.receipts.observe(vote, route, native_topic, id, stamp);
    }

    pub fn decode_failed(&self, profile: Profile) {
        if self.profiles.profile_enabled(profile) {
            self.recorder
                .record_summary_eviction("eth.cl.object_received");
        }
    }

    pub fn refresh<'a>(
        &mut self,
        current: [u8; 4],
        target: Option<[u8; 4]>,
        forks: &ForkContext,
        topics: impl Iterator<Item = &'a TopicHash>,
    ) {
        let Some(history) = &mut self.history else {
            return;
        };
        let recorder = &self.recorder;
        let now = Stamp::now(recorder);
        let (epoch, until_next) = cl_votes::subscription_epoch(recorder, now);
        let epoch = epoch.max(history.epoch.unwrap_or_default());
        let losses = cl_votes::subscription_loss_generation(recorder);
        let recovered = losses != history.losses;
        let needs_target = target.is_some_and(|digest| {
            !history
                .streams
                .get(&digest)
                .is_some_and(|stream| stream.active)
        });
        let refresh = history.epoch != Some(epoch)
            || history.current != Some(current)
            || recovered
            || history.dirty
            || needs_target;
        if !refresh {
            history.reset_timer(until_next);
            return;
        }

        history.epoch = Some(epoch);
        history.current = Some(current);
        history.losses = losses;
        history.dirty = false;
        // GossipSub's current topics are native membership. NetworkGlobals also
        // includes requested subscriptions rejected by the native transport.
        let mut memberships = BTreeMap::<[u8; 4], u64>::new();
        for digest in [Some(current), target].into_iter().flatten() {
            if forks
                .get_fork_from_context_bytes(digest)
                .is_some_and(|fork| fork.electra_enabled())
            {
                memberships.insert(digest, 0);
            }
        }
        for native_topic in topics {
            if let Ok(topic) = GossipTopic::decode(native_topic.as_str())
                && let Some((
                    Profile::Attestation,
                    Route {
                        digest,
                        subnet: Some(subnet),
                    },
                )) = route(&topic, forks)
                && let Some(bit) = 1_u64.checked_shl(u32::try_from(subnet).unwrap_or(u32::MAX))
            {
                *memberships.entry(digest).or_default() |= bit;
            }
        }
        // No asynchronous operation occurs between inspecting membership and stamping it.
        let observed = Stamp::now(recorder);
        for (digest, stream) in &mut history.streams {
            if stream.active && !memberships.contains_key(digest) {
                stream.active = false;
            }
        }
        for (digest, members) in memberships {
            let stream = history.streams.entry(digest).or_default();
            if stream.next_seq != 0 && (!stream.active || stream.members != members) {
                // Actual membership disagreed with our continuous observations, or the stream
                // had stopped. This gap leaves the preceding interval unknown before recovery.
                recorder.record_summary_eviction("eth.cl.attestation_subscription");
                stream.next_seq = stream.next_seq.saturating_add(1);
            }
            stream.active = true;
            stream.members = members;
            history.dirty |=
                !stream.emit(recorder, digest, Subscription::Snapshot(members), observed);
        }
        history.reset_timer(until_next);
    }

    pub fn changed(&mut self, digest: [u8; 4], subnet: u64, subscribed: bool) {
        let Some(history) = &mut self.history else {
            return;
        };
        let observed = Stamp::now(&self.recorder);
        let Some(stream) = history.streams.get_mut(&digest) else {
            return;
        };
        let Some(bit) = 1_u64.checked_shl(u32::try_from(subnet).unwrap_or(u32::MAX)) else {
            self.recorder
                .record_summary_eviction("eth.cl.attestation_subscription");
            stream.next_seq = stream.next_seq.saturating_add(1);
            history.dirty = true;
            return;
        };
        let change = if subscribed {
            stream.members |= bit;
            Subscription::Subscribe(subnet)
        } else {
            stream.members &= !bit;
            Subscription::Unsubscribe(subnet)
        };
        history.dirty |= !stream.emit(&self.recorder, digest, change, observed);
    }

    pub fn subscriptions_enabled(&self) -> bool {
        self.history.is_some()
    }
}

struct History {
    timer: Pin<Box<Sleep>>,
    epoch: Option<u64>,
    current: Option<[u8; 4]>,
    losses: u64,
    dirty: bool,
    // Only known digests from the pinned, finite fork schedule enter this map.
    // Retired streams retain their sequence if native membership later resumes.
    streams: BTreeMap<[u8; 4], Stream>,
}

impl History {
    fn new() -> Self {
        Self {
            timer: Box::pin(sleep(Duration::ZERO)),
            epoch: None,
            current: None,
            losses: 0,
            dirty: false,
            streams: BTreeMap::new(),
        }
    }

    fn reset_timer(&mut self, until_next: Duration) {
        self.timer
            .as_mut()
            .reset(tokio::time::Instant::now() + until_next.min(Duration::from_secs(1)));
    }
}

#[derive(Default)]
struct Stream {
    next_seq: u64,
    members: u64,
    active: bool,
}

impl Stream {
    fn emit(
        &mut self,
        recorder: &Recorder,
        digest: [u8; 4],
        change: Subscription,
        observed: Stamp,
    ) -> bool {
        let seq = self.next_seq;
        self.next_seq = seq.saturating_add(1);
        cl_votes::observe_subscription(recorder, digest, seq, change, observed)
    }
}

pub(super) async fn wait_tick(observer: &mut Option<Observer>) {
    match observer
        .as_mut()
        .and_then(|observer| observer.history.as_mut())
    {
        Some(history) => history.timer.as_mut().await,
        None => std::future::pending().await,
    }
}

pub(super) fn route(topic: &GossipTopic, forks: &ForkContext) -> Option<(Profile, Route)> {
    let (profile, subnet) = match topic.kind() {
        GossipKind::Attestation(subnet) => (Profile::Attestation, Some(u64::from(*subnet))),
        GossipKind::PayloadAttestation => (Profile::Ptc, None),
        _ => return None,
    };
    let fork = *forks.get_fork_from_context_bytes(topic.fork_digest)?;
    let supported = match profile {
        Profile::Attestation => fork.electra_enabled(),
        Profile::Ptc => fork == ForkName::Pq || fork.gloas_enabled(),
    };
    supported.then_some((
        profile,
        Route {
            digest: topic.fork_digest,
            subnet,
        },
    ))
}
