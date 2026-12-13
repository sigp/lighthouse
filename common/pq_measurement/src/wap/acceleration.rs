//! Optional per-duty diagnostics on the native tracker. Never feeds back into scheduling.
use super::{PIECES, Requests, loss};
use crate::{Point, Reference};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

/// Shared deterministic assignment. This computation requires no recorder, wall
/// clock, peer identity, secret seed, or mutable RNG. It can also be replayed by
/// sorting [1,2,4,8] by (sha256(b"lighthouse/wap/v1" + epoch.to_bytes(8,
/// "little") + bytes([cap])).digest(), cap) and taking (vote_slot % 32) // 8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Strategy {
    Baseline = 1,
    Parallel2 = 2,
    Parallel4 = 4,
    Parallel8 = 8,
}

impl Strategy {
    pub const ALL: [Self; 4] = [
        Self::Baseline,
        Self::Parallel2,
        Self::Parallel4,
        Self::Parallel8,
    ];

    pub fn limit(self) -> usize {
        self as usize
    }

    pub fn for_vote_slot(slot: u64) -> Self {
        let epoch = (slot / 32).to_le_bytes();
        let mut ranks = Self::ALL.map(|arm| {
            let score: [u8; 32] = Sha256::new()
                .chain_update(b"lighthouse/wap/v1")
                .chain_update(epoch)
                .chain_update([arm as u8])
                .finalize()
                .into();
            (score, arm)
        });
        ranks.sort_unstable_by_key(|&(score, arm)| (score, arm as u8));
        let [a, b, c, d] = ranks;
        match slot % 32 {
            0..=7 => a.1,
            8..=15 => b.1,
            16..=23 => c.1,
            _ => d.1,
        }
    }

    fn label(self) -> &'static str {
        if self == Self::Baseline {
            "baseline"
        } else {
            "parallel"
        }
    }

    pub(crate) fn context() -> Value {
        json!({
            "coverage": "observed",
            "strategies": ["baseline", "parallel"],
            "description": "Vote slot: four 8-slot blocks per 32. Sort per-peer/tracker caps 1,2,4,8 by SHA256(ASCII lighthouse/wap/v1 + LE64(epoch) + U8(cap)), then cap. 1 baseline. Duty/both: verified header matching pending prepared data, ordered committee and signer superset. Tie by due, position, validator. First tracker per duty (oldest on late prep) activates at request pass. Admission before coalescing. End at due, revocation, supersession, final piece or closure. Duty ref pinned at prep if known.",
        })
    }
}

static ACCELERATION: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_wap_acceleration_total",
        "Duty-sampled covering-proof observations by assigned arm and capture boundary",
        &["strategy", "cap", "outcome"],
    )
});

impl Strategy {
    pub(crate) fn count(self, outcome: &'static str) {
        let cap = match self {
            Self::Baseline => "1",
            Self::Parallel2 => "2",
            Self::Parallel4 => "4",
            Self::Parallel8 => "8",
        };
        metrics::inc_counter_vec(&ACCELERATION, &[self.label(), cap, outcome]);
    }
}

/// Both counts refer to the same missing-index set, including in-flight pieces.
#[derive(Debug, Clone, Copy)]
pub struct Snapshot {
    pub remaining: usize,
    pub best_provider: usize,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum End {
    Complete,
    Deadline,
    Superseded,
    Cancelled,
    Ineligible,
    TrackerClosed,
}

#[derive(Debug)]
struct Episode {
    committee: u64,
    duty: Option<(Reference, u64)>,
    eligible: (Point, Snapshot),
    activated: Option<(Point, Snapshot)>,
    ended: Option<(Point, End)>,
    accelerated: u64,
    providers: u16,
}

#[derive(Debug)]
pub struct Acceleration {
    pub(crate) strategy: Strategy,
    first_batch: [u8; PIECES],
    advertisers: [u16; PIECES],
    episode: Option<Episode>,
    valid: bool,
}

impl Acceleration {
    pub(crate) fn new(strategy: Strategy) -> Box<Self> {
        Box::new(Self {
            strategy,
            first_batch: [0; PIECES],
            advertisers: [0; PIECES],
            episode: None,
            valid: true,
        })
    }

    pub fn eligible(
        &mut self,
        committee: u64,
        duty: Option<(Reference, u64)>,
        point: Point,
        snapshot: Snapshot,
    ) {
        if self.episode.is_none() {
            self.strategy.count("eligible");
            self.episode = Some(Episode {
                committee,
                duty,
                eligible: (point, snapshot),
                activated: None,
                ended: None,
                accelerated: 0,
                providers: 0,
            });
        }
    }

    pub fn activate(&mut self, point: Point, snapshot: Snapshot) {
        if self.strategy != Strategy::Baseline
            && let Some(episode) = self.episode.as_mut()
            && episode.activated.is_none()
            && episode.ended.is_none()
        {
            self.strategy.count("activated");
            episode.activated = Some((point, snapshot));
        }
    }

    pub fn end(&mut self, point: &Point, reason: End) {
        if let Some(episode) = self.episode.as_mut()
            && episode.ended.is_none()
        {
            episode.ended = Some((point.clone(), reason));
        }
    }

    pub(crate) fn eligible_observed(&self) -> bool {
        self.episode.is_some()
    }

    fn reservation(&mut self, mask: u64, first_peer: bool, advertisers: &[usize; PIECES]) {
        for (i, &count) in advertisers.iter().enumerate() {
            if mask & (1u64 << i) != 0 && self.first_batch[i] == 0 {
                self.first_batch[i] = mask.count_ones() as u8;
                if let Ok(count) = u16::try_from(count) {
                    self.advertisers[i] = count;
                } else {
                    self.valid = false;
                }
            }
        }
        if let Some(episode) = self.episode.as_mut()
            && episode.activated.is_some()
            && episode.ended.is_none()
        {
            episode.accelerated |= mask;
            if first_peer {
                if let Some(count) = episode.providers.checked_add(1) {
                    episode.providers = count;
                } else {
                    self.valid = false;
                }
            }
        }
    }

    pub(crate) fn data(&self, terminal: &Point) -> Option<Value> {
        let episode = self.episode.as_ref()?;
        if !self.valid {
            loss("acceleration", "overflow");
            return None;
        }
        let (ended, termination) = episode
            .ended
            .as_ref()
            .map_or((terminal, End::TrackerClosed), |(at, reason)| (at, *reason));
        // Native Chunk::Unknown records one peer. An expiry retires the old
        // attempt before a retry, so an admitted index has a lifetime peak of one.
        let concurrent = self.first_batch.map(|count| u8::from(count > 0));
        let (eligible, snapshot) = &episode.eligible;
        let mut data = json!({
            "strategy": self.strategy.label(),
            "committee_index": episode.committee,
            "eligible_at": eligible,
            "ended_at": ended,
            "termination": termination,
            "pieces_remaining": snapshot.remaining,
            "max_provider_coverage_at_eligibility": snapshot.best_provider,
            "max_outstanding_per_peer": self.strategy.limit(),
            "distinct_providers_used": episode.providers,
            "accelerated_requests": format!("0x{:016x}", episode.accelerated.swap_bytes()),
            "redundant_requests": "0x0000000000000000",
            "first_request_batch_size": self.first_batch.as_slice(),
            "advertising_providers": self.advertisers.as_slice(),
            "max_concurrent_requests": concurrent.as_slice(),
        });
        if let Some((duty, revision)) = &episode.duty {
            data["duty"] = json!(duty);
            data["duty_revision"] = json!(revision);
        } else {
            data["duty"] = json!({"missing":"not_exposed"});
        }
        if let Some((at, active)) = &episode.activated {
            data["activated_at"] = json!(at);
            data["pieces_remaining_at_activation"] = json!(active.remaining);
            data["max_provider_coverage_at_activation"] = json!(active.best_provider);
        }
        Some(data)
    }
}

impl Requests {
    /// Exactly one new reservation batch, excluding older bits retained on replacement.
    pub fn admitted_batch(
        &mut self,
        mut mask: u64,
        providers: &[usize; PIECES],
        advertisers: &[usize; PIECES],
        first_accelerated_peer: bool,
    ) {
        if mask == 0 {
            return;
        }
        if let Some(capture) = self.acceleration.as_mut() {
            capture.reservation(mask, first_accelerated_peer, advertisers);
        }
        self.admitted(std::iter::from_fn(|| {
            if mask == 0 {
                return None;
            }
            let i = mask.trailing_zeros() as usize;
            mask &= mask.saturating_sub(1);
            Some((i, providers[i]))
        }));
    }
}
