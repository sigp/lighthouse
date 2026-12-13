//! Optional covering-proof experiment. The native task owns every request and
//! expiry. A signed header alone never suppresses publication.
use super::{Aggregate, EthSpec, Hash256, Header, Instant, TopicPeers, wap};
use super::{PeerId, PieceSender, ProofChunkBitmap, ProofChunkMetadata, hedging, piece_bits};
use beacon_chain::{WapDuties, WapDuty};
use ssz::{Decode, Encode};
use std::{
    sync::{Arc, Weak, atomic::Ordering},
    time::Duration,
};

pub(super) struct Experiment<E: EthSpec> {
    pub duties: WapDuties<E>,
}

impl<E: EthSpec> Experiment<E> {
    /// Clone the snapshot and release the watch guard before any network work.
    pub fn snapshot(&self) -> Arc<[Weak<WapDuty<E>>]> {
        Arc::clone(&self.duties.borrow())
    }

    pub async fn changed(experiment: &mut Option<Self>) -> bool {
        match experiment {
            Some(exp) => exp.duties.changed().await.is_ok(),
            None => std::future::pending().await,
        }
    }
}

pub(super) enum Cover<E: EthSpec> {
    /// Only a valid remote signature and its actual committee can enter this state.
    Verified(Hash256),
    Eligible {
        duty: Weak<WapDuty<E>>,
        stopped: Arc<std::sync::OnceLock<wap::End>>,
        deadline: Instant,
        selected: bool,
        activated: bool,
    },
    Ended,
}

impl<E: EthSpec> Cover<E> {
    pub(super) fn expired(&self, now: Instant) -> Option<wap::End> {
        let Self::Eligible {
            deadline,
            duty,
            stopped,
            ..
        } = self
        else {
            return None;
        };
        if now >= *deadline {
            return Some(wap::End::Deadline);
        }
        stopped
            .get()
            .copied()
            .or_else(|| (duty.strong_count() == 0).then_some(wap::End::Superseded))
    }
}

impl<E: EthSpec> Aggregate<E> {
    /// Apply the same queued-bitmap hygiene to every arm after qualification,
    /// even after the cutoff when the tracker returns to ordinary credits.
    pub(super) fn qualified(&self) -> bool {
        matches!(self.cover, Some(Cover::Eligible { .. } | Cover::Ended))
    }

    /// The native scheduler retains the last provider for timeout preference.
    /// It no longer consumes a credit, so do not let coalescing bring its stale
    /// bits back into a later frame. Never add a frame or touch flushed requests.
    pub(super) fn retire_expired_bitmap(
        &mut self,
        peer: PeerId,
        sender: &PieceSender,
        missing: &ProofChunkBitmap<E>,
    ) {
        let chunks = &self.chunks;
        let hedges = &mut self.hedges;
        let requests = self.reception.as_mut().and_then(|r| r.requests());
        let _ = sender.update_metadata_observed(self.object_id.clone(), |unsent| {
            let Some(mut metadata) = unsent
                .as_deref()
                .and_then(|bytes| ProofChunkMetadata::<E>::from_ssz_bytes(bytes).ok())
            else {
                return ((), None);
            };
            metadata.request = metadata
                .request
                .intersection(&Self::live_requests(chunks, hedges.as_deref(), peer))
                .difference(missing);
            *unsent = Some(metadata.as_ssz_bytes().into());
            let observation = hedging::request_observer(
                hedges.as_deref_mut(),
                requests.as_deref(),
                peer,
                piece_bits(metadata.request.iter()),
            );
            ((), observation)
        });
    }

    fn snapshot(&self, peers: &TopicPeers) -> wap::Snapshot {
        let have = self.have();
        let remaining = have.iter().filter(|held| !held).count();
        // A held header means assumes_header no longer excludes a provider.
        let best_provider = self
            .peers
            .iter()
            .filter_map(|(id, provider)| {
                if provider.banned {
                    return None;
                }
                peers.get(id)?.sender()?;
                Some(
                    provider
                        .has
                        .as_ref()?
                        .iter()
                        .zip(have.iter())
                        .filter(|(has, held)| *has && !*held)
                        .count(),
                )
            })
            .max()
            .unwrap_or_default();
        wap::Snapshot {
            remaining,
            best_provider,
        }
    }

    /// Check on verified header arrival and on preparation, whichever comes last.
    /// The scheduler retains the only long-lived strong reference to each duty.
    pub(super) fn consider_cover(
        &mut self,
        peers: &TopicPeers,
        duties: &[Weak<WapDuty<E>>],
        wall_time: Option<Duration>,
        already_covered: impl FnOnce(&types::AttestationPq<E>) -> bool,
    ) -> bool {
        let now = Instant::now();
        self.expire_cover(now, peers);
        let (
            Some(strategy),
            Some(Cover::Verified(assignment)),
            Header::Held(header),
            Some(wall_time),
        ) = (self.covering_strategy, &self.cover, &self.header, wall_time)
        else {
            return false;
        };
        if self.invalid
            || self.complete
            || self
                .chunks
                .iter()
                .all(|chunk| matches!(chunk, super::Chunk::Valid { .. }))
        {
            return false;
        }
        let remote = &header.message.aggregate;
        let Some(duty) = duties
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|duty| {
                duty.deadline > wall_time
                    && duty.stopped.get().is_none()
                    && duty.validator != self.id.aggregator_index
                    && duty.covered_by(remote, *assignment)
            })
            .min_by_key(|duty| (duty.deadline, duty.position, duty.validator))
        else {
            return false;
        };
        let Some(deadline) = now.checked_add(duty.deadline.saturating_sub(wall_time)) else {
            return false;
        };
        let Some(committee) = remote.committee_index() else {
            return false;
        };
        // Timestamp the instant the trigger is established, before consulting
        // the cache of fully verified proofs (which can require a write lock).
        if self
            .reception
            .as_ref()
            .is_some_and(|r| r.observes_acceleration())
            && let Some(point) = pq_measurement::point()
        {
            let snapshot = self.snapshot(peers);
            if let Some(capture) = self.reception.as_mut().and_then(|r| r.acceleration()) {
                capture.eligible(committee, duty.trace.clone(), point, snapshot);
            }
        }
        // The first matching tracker takes the one available priority slot. Every
        // other tracker remains eligible for measurement but gets ordinary credits.
        // A valid local superset may cover the prepared input without covering
        // every additional signer advertised by this particular remote header.
        let superseded = self.superseded || already_covered(&duty.input);
        let selected = !superseded && !duty.claimed.swap(true, Ordering::Relaxed);
        self.cover = Some(Cover::Eligible {
            duty: Arc::downgrade(&duty),
            stopped: Arc::clone(&duty.stopped),
            deadline,
            selected,
            activated: false,
        });
        if superseded {
            self.end_cover(wap::End::Superseded, peers);
        }
        if selected && strategy.hedged() {
            self.hedges
                .get_or_insert_with(Default::default)
                .start(deadline, strategy);
        } else {
            self.hedges = None;
        }
        if selected {
            self.requests_pending = true;
        }
        selected
    }

    pub(super) fn cover_deadline(&self) -> Option<Instant> {
        match &self.cover {
            Some(Cover::Eligible { deadline, .. }) => Some(*deadline),
            _ => None,
        }
    }

    pub(super) fn expire_cover(&mut self, now: Instant, peers: &TopicPeers) {
        if let Some(reason) = self.cover.as_ref().and_then(|cover| cover.expired(now)) {
            self.end_cover(reason, peers);
        }
    }

    pub(super) fn end_cover(&mut self, reason: wap::End, peers: &TopicPeers) {
        if matches!(self.cover, Some(Cover::Eligible { .. })) {
            if let Some(capture) = self.reception.as_mut().and_then(|r| r.acceleration())
                && let Some(at) = pq_measurement::point()
            {
                capture.end(&at, reason);
            }
            // A new unique piece may have been advertised while every credit
            // to its provider was occupied by an alternate. Revisit that
            // tracker promptly without advancing unrelated download timers.
            self.requests_pending |= self.hedges.as_ref().is_some_and(|h| h.has_pending());
            self.cancel_hedges(peers, |_, _| true);
            self.hedges = None;
            self.cover = Some(Cover::Ended);
        }
    }

    pub(super) fn parallel_pass(&mut self, peers: &TopicPeers) -> bool {
        let Some(Cover::Eligible {
            selected: true,
            activated,
            ..
        }) = &mut self.cover
        else {
            return false;
        };
        let first = !std::mem::replace(activated, true);
        if first
            && self
                .reception
                .as_ref()
                .is_some_and(|r| r.observes_acceleration())
            && let Some(point) = pq_measurement::point()
        {
            let snapshot = self.snapshot(peers);
            if let Some(capture) = self.reception.as_mut().and_then(|r| r.acceleration()) {
                capture.activate(point, snapshot);
            }
        }
        true
    }

    pub(super) fn accelerating(&self) -> bool {
        matches!(
            self.cover,
            Some(Cover::Eligible {
                activated: true,
                ..
            })
        )
    }
}
