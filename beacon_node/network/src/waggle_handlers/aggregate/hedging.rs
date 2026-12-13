//! Deadline-limited duplicate requests for a selected covering proof.
//!
//! The primary keeps its original timeout and its place in the native scheduler.
//! An alternate is subordinate to that attempt. On primary expiry, cancellation,
//! cutoff or retention, its credit and any still-queued bit retire together.
//! The lifetime budget never refills, even on a failed delivery.
use super::{
    Aggregate, Chunk, EthSpec, FlushObserver, HashMap, Instant, Peer, PeerId, ProofChunkBitmap,
    RequestCandidate, Reservation, TopicPeers, WapFlush, metrics, piece_bits, wap,
};
use rand::seq::SliceRandom;
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

// A flush callback or an alternate becoming free need not produce a topic event.
// Only the selected tracker wakes and only until the budget or window is spent.
const RECHECK: Duration = Duration::from_millis(10);

pub(super) type WriteStamp = Arc<OnceLock<std::time::Instant>>;

pub(super) struct Hedges {
    /// One independent stamp per final outbound frame. Never read telemetry.
    /// Replacement or retry detaches the previous stamp from the piece, so late
    /// callbacks cannot turn a newer admission into a successful write.
    writes: [Option<WriteStamp>; wap::PIECES],
    budget: usize,
    used: u64,
    pending: Vec<(usize, PeerId)>,
    next: Option<Instant>,
}

impl Default for Hedges {
    fn default() -> Self {
        Self {
            writes: std::array::from_fn(|_| None),
            budget: 0,
            used: 0,
            pending: Vec::new(),
            next: None,
        }
    }
}

impl Hedges {
    pub(super) fn start(&mut self, now: Instant, deadline: Instant, strategy: wap::Strategy) {
        // A duty can become eligible with part of its hedge window already elapsed.
        let window = Duration::from_millis(strategy.hedge_window_ms());
        self.budget = strategy.hedge_budget();
        self.next = Some(deadline.checked_sub(window).unwrap_or(now).max(now));
    }

    fn remaining(&self) -> usize {
        self.budget.saturating_sub(self.used.count_ones() as usize)
    }

    pub(super) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub(super) fn pending_mask(&self, peer: PeerId) -> u64 {
        self.pending.iter().fold(0, |mask, &(index, provider)| {
            if provider == peer {
                mask | (1u64 << index)
            } else {
                mask
            }
        })
    }

    pub(super) fn admit(&mut self, peer: PeerId, mask: u64) {
        self.used |= mask;
        for index in 0..wap::PIECES {
            if mask & (1u64 << index) != 0 {
                self.pending.push((index, peer));
            }
        }
        if self.remaining() == 0 {
            self.next = None;
        }
    }

    pub(super) fn count_outstanding(&self, outstanding: &mut HashMap<PeerId, usize>) {
        for &(_, id) in &self.pending {
            *outstanding.entry(id).or_default() += 1;
        }
    }

    #[cfg(test)]
    pub(super) fn stamp(&self, index: usize) -> WriteStamp {
        self.writes[index].clone().unwrap()
    }

    fn watch_primary(&mut self, peer: PeerId, mask: u64) -> Option<WriteStamp> {
        let primary = mask & !self.pending_mask(peer);
        if primary == 0 {
            return None;
        }
        let stamp = WriteStamp::default();
        for (index, write) in self.writes.iter_mut().enumerate() {
            if primary & (1u64 << index) != 0 {
                *write = Some(stamp.clone());
            }
        }
        Some(stamp)
    }
}

/// Every path that replaces queued metadata must replace both observers together.
/// Only the operational stamp is required to schedule an alternate.
pub(super) fn request_observer(
    hedges: Option<&mut Hedges>,
    requests: Option<&wap::Requests>,
    peer: PeerId,
    mask: u64,
) -> Option<Box<dyn FlushObserver>> {
    if mask == 0 {
        return None;
    }
    let write = hedges.and_then(|h| h.watch_primary(peer, mask));
    let frame = requests.and_then(|r| r.frame(mask));
    (write.is_some() || frame.is_some()).then(|| WapFlush::Request { frame, write }.boxed())
}

impl<E: EthSpec> Aggregate<E> {
    pub(super) fn next_hedge_at(&self) -> Option<Instant> {
        self.hedges.as_ref()?.next
    }

    pub(super) fn cancel_stale_hedges(&mut self, peers: &TopicPeers) {
        let Some(h) = &self.hedges else { return };
        let mut stale = 0u64;
        for &(index, id) in &h.pending {
            if self.peers.get(&id).is_none_or(|s| s.banned)
                || peers.get(&id).and_then(Peer::sender).is_none()
                || !matches!(
                    self.chunks.get(index),
                    Some(Chunk::Unknown { requested: Some(_) })
                )
            {
                stale |= 1u64 << index;
            }
        }
        if stale != 0 {
            self.cancel_hedges(peers, |i, _| stale & (1u64 << i) != 0);
        }
    }

    /// Retire only the selected alternates. Keep other unsent requests to the
    /// same peer, including primaries, intact on the outgoing bitmap.
    pub(super) fn cancel_hedges(
        &mut self,
        peers: &TopicPeers,
        mut cancel: impl FnMut(usize, PeerId) -> bool,
    ) {
        let Some(h) = self.hedges.as_mut() else {
            return;
        };
        let mut retired = Vec::new();
        h.pending.retain(|&(index, peer)| {
            if cancel(index, peer) {
                retired.push(peer);
                false
            } else {
                true
            }
        });
        retired.sort_unstable();
        retired.dedup();
        for id in retired {
            if let Some(sender) = peers.get(&id).and_then(Peer::sender) {
                self.retire_expired_bitmap(id, sender, &ProofChunkBitmap::<E>::new());
            }
        }
    }

    /// Reserve spare credits only after ordinary requests have been served.
    pub(super) fn request_hedges(&mut self, peers: &TopicPeers, now: Instant) {
        self.expire_cover(now, peers);
        let Some(deadline) = self.cover_deadline() else {
            return;
        };
        let Some(h) = self.hedges.as_mut() else {
            return;
        };
        if h.next.is_none_or(|at| at > now) {
            return;
        }
        h.next = now.checked_add(RECHECK).filter(|t| *t < deadline);
        let left = h.remaining();
        let Some(strategy) = self.covering_strategy else {
            return;
        };
        if left == 0 || !self.accelerating() || !self.requestable() {
            return;
        }
        let Some(h) = self.hedges.as_ref() else {
            return;
        };
        let timeout = self.request_timeout();
        let mut outstanding = HashMap::new();
        h.count_outstanding(&mut outstanding);
        let mut pending = Vec::new();
        for (index, (chunk, stamp)) in self.chunks.iter().zip(&h.writes).enumerate() {
            let Chunk::Unknown {
                requested: Some((primary, at)),
            } = chunk
            else {
                continue;
            };
            // A timed-out request can retain its old provider for retry
            // preference. It neither consumes credit nor qualifies for overlap.
            if now.saturating_duration_since(*at) >= timeout {
                continue;
            }
            *outstanding.entry(*primary).or_default() += 1;
            if h.used & (1u64 << index) == 0
                && let Some(write) = stamp.as_ref().and_then(|v| v.get())
            {
                pending.push((*write, index, *primary));
            }
        }
        if pending.is_empty() {
            return;
        }
        pending.sort_unstable();
        let limit = strategy.limit();
        let mut candidates = peers
            .iter()
            .filter_map(|(&id, peer)| {
                let state = self.peers.get(&id)?;
                let outstanding = outstanding.get(&id).copied().unwrap_or_default();
                if state.banned || outstanding >= limit {
                    return None;
                }
                Some(RequestCandidate::<E> {
                    peer_id: id,
                    sender: peer.sender()?,
                    has: state.has.clone()?,
                    unanswered: peer.unanswered_requests,
                    outstanding,
                    request: ProofChunkBitmap::<E>::new(),
                })
            })
            .collect::<Vec<_>>();
        candidates.shuffle(&mut rand::rng());
        let mut planned = 0;
        for (_, index, primary) in pending {
            let Some(alt) = candidates
                .iter_mut()
                .filter(|p| p.peer_id != primary && p.outstanding < limit && p.has_chunk(index))
                .min_by_key(|p| (p.unanswered, p.outstanding))
            else {
                continue;
            };
            let _ = alt.request.set(index, true);
            alt.outstanding += 1;
            planned += 1;
            if planned == left {
                break;
            }
        }
        let have = self.have();
        for alt in candidates {
            if alt.request.is_zero() {
                continue;
            }
            // Recheck even after a failed admission, which may have closed the episode.
            self.expire_cover(Instant::now(), peers);
            if !self.accelerating() {
                break;
            }
            if let Some(bytes) = self.update_metadata(
                alt.peer_id,
                alt.sender,
                &have,
                Some(Reservation {
                    pieces: &alt.request,
                    peers,
                    providers: None,
                    hedge: true,
                }),
                "request",
            ) {
                self.observe_sent(0, bytes);
                let count = piece_bits(alt.request.iter()).count_ones() as u64;
                metrics::inc_counter_by(&metrics::AGGREGATE_DISSEMINATION_CHUNKS_REQUESTED, count);
            }
        }
    }
}
