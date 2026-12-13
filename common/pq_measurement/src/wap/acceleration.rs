//! Optional per-duty diagnostics on the native tracker. Never feeds back into scheduling.
use super::{PIECES, Requests, flush::indices, loss};
use crate::{Point, Reference};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

const STRATEGY_LABEL: &str = "hedged";

/// Shared deterministic assignment. This computation requires no recorder, wall
/// clock, peer identity, secret seed, or mutable RNG. It can also be replayed by
/// sorting [1,2,4,8] by (sha256(b"lighthouse/wap/v1" + epoch.to_bytes(8,
/// "little") + bytes([key])).digest(), key) and taking (vote_slot % 32) // 8.
/// The keys retain the previous permutation and identify arms A, B, C and D.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Strategy {
    Hedged8Window150 = 1,
    Hedged8Window250 = 2,
    Hedged16Window250 = 4,
    Hedged16Window250Budget64 = 8,
}

impl Strategy {
    pub const ALL: [Self; 4] = [
        Self::Hedged8Window150,
        Self::Hedged8Window250,
        Self::Hedged16Window250,
        Self::Hedged16Window250Budget64,
    ];

    pub fn limit(self) -> usize {
        match self {
            Self::Hedged8Window150 | Self::Hedged8Window250 => 8,
            Self::Hedged16Window250 | Self::Hedged16Window250Budget64 => 16,
        }
    }

    /// Lifetime alternate piece admissions per selected covering proof.
    pub fn hedge_budget(self) -> usize {
        match self {
            Self::Hedged8Window150 | Self::Hedged8Window250 | Self::Hedged16Window250 => 32,
            Self::Hedged16Window250Budget64 => 64,
        }
    }

    pub fn hedge_window_ms(self) -> u64 {
        match self {
            Self::Hedged8Window150 => 150,
            Self::Hedged8Window250 | Self::Hedged16Window250 | Self::Hedged16Window250Budget64 => {
                250
            }
        }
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

    /// Recover the arm from the vote slot, including observations without
    /// activation or a duty reference. The attachment carries the peer cap.
    pub(crate) fn for_attachment(data: &Value) -> Option<Self> {
        let observation = data.get("wap_acceleration")?;
        let arm = Self::for_vote_slot(data.get("message")?.get("slot")?.as_u64()?);
        (observation["strategy"] == STRATEGY_LABEL
            && observation["max_outstanding_per_peer"] == arm.limit())
        .then_some(arm)
    }

    pub(crate) fn context() -> Value {
        let settings = Self::ALL
            .map(|arm| {
                format!(
                    "{}/{}/{}",
                    arm.limit(),
                    arm.hedge_budget(),
                    arm.hedge_window_ms()
                )
            })
            .join(",");
        json!({
            "coverage": "observed",
            "strategies": [STRATEGY_LABEL],
            "description": format!("Vote slot s. A/B/C/D keys 1/2/4/8, peer cap/proof budget/window ms {settings}. Rank SHA256(ASCII lighthouse/wap/v1+LE64(s//32)+U8(key)), then key. Use (s%32)//8. Hedge after primary flush until scheduled publication, one/piece. Duty/both observes verified duty cover claims. Tie by due, position, validator. First tracker activates at request pass. Count pre-coalescing. End at due, revoke, supersede, final piece or close. Duty ref if known."),
        })
    }
}

static ACCELERATION: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_wap_acceleration_total",
        "Duty-sampled covering-proof observations by assigned arm and capture boundary",
        &[
            "strategy",
            "cap",
            "overlap_budget",
            "hedge_window_ms",
            "outcome",
        ],
    )
});

impl Strategy {
    pub(crate) fn count(self, outcome: &'static str) {
        let (cap, budget, window) = match self {
            Self::Hedged8Window150 => ("8", "32", "150"),
            Self::Hedged8Window250 => ("8", "32", "250"),
            Self::Hedged16Window250 => ("16", "32", "250"),
            Self::Hedged16Window250Budget64 => ("16", "64", "250"),
        };
        metrics::inc_counter_vec(
            &ACCELERATION,
            &[STRATEGY_LABEL, cap, budget, window, outcome],
        );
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
    redundant: u64,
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
                redundant: 0,
                providers: 0,
            });
        }
    }

    pub fn activate(&mut self, point: Point, snapshot: Snapshot) {
        if let Some(episode) = self.episode.as_mut()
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
        // This runs under the stream writer's metadata lock. Visit only newly
        // admitted indices, not every piece in a proof.
        let batch_size = mask.count_ones() as u8;
        for i in indices(mask) {
            if self.first_batch[i] == 0 {
                self.first_batch[i] = batch_size;
                if let Ok(count) = u16::try_from(advertisers[i]) {
                    self.advertisers[i] = count;
                } else {
                    self.valid = false;
                }
            }
        }
        self.accelerated_batch(mask, first_peer, false);
    }

    fn accelerated_batch(&mut self, mask: u64, first_peer: bool, redundant: bool) {
        if let Some(episode) = self.episode.as_mut()
            && episode.activated.is_some()
            && episode.ended.is_none()
        {
            episode.accelerated |= mask;
            if redundant {
                episode.redundant |= mask;
            }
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
        // At most one alternate per index, admitted only alongside a live primary.
        let concurrent: [u8; PIECES] = std::array::from_fn(|i| {
            u8::from(self.first_batch[i] > 0) + u8::from(episode.redundant & (1u64 << i) != 0)
        });
        let (eligible, snapshot) = &episode.eligible;
        let mut data = json!({
            "strategy": STRATEGY_LABEL,
            "committee_index": episode.committee,
            "eligible_at": eligible,
            "ended_at": ended,
            "termination": termination,
            "pieces_remaining": snapshot.remaining,
            "max_provider_coverage_at_eligibility": snapshot.best_provider,
            "max_outstanding_per_peer": self.strategy.limit(),
            "distinct_providers_used": episode.providers,
            "accelerated_requests": format!("0x{:016x}", episode.accelerated.swap_bytes()),
            "redundant_requests": format!("0x{:016x}", episode.redundant.swap_bytes()),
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
    /// An alternate is another admission in the wire retries vector. It never
    /// changes the primary's timeout or its first-admission observations.
    pub fn admitted_hedge(&mut self, mask: u64, first_accelerated_peer: bool) {
        if mask == 0 {
            return;
        }
        if let Some(capture) = self.acceleration.as_mut() {
            capture.accelerated_batch(mask, first_accelerated_peer, true);
        }
        for i in indices(mask) {
            self.valid &= !self.needs_providers(i) && super::increment(&mut self.retries, i);
        }
    }

    /// Exactly one new reservation batch, excluding older bits retained on replacement.
    pub fn admitted_batch(
        &mut self,
        mask: u64,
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
        self.admitted(indices(mask).map(|i| (i, providers[i])));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hedged_assignment_and_counters_are_distinct_before_activation() {
        let context = Strategy::context();
        let description = context["description"].as_str().unwrap();
        assert_eq!(context["strategies"], json!(["hedged"]));
        assert!(description.contains("A/B/C/D keys 1/2/4/8"));
        assert!(description.contains("8/32/150,8/32/250,16/32/250,16/64/250"));
        assert!(description.contains("(s%32)//8"));
        let counters = [
            (16, Strategy::Hedged8Window150, "8", "32", "150"),
            (0, Strategy::Hedged8Window250, "8", "32", "250"),
            (8, Strategy::Hedged16Window250, "16", "32", "250"),
            (24, Strategy::Hedged16Window250Budget64, "16", "64", "250"),
        ]
        .map(|(slot, expected, cap, budget, window)| {
            let record = json!({
                "message": {"slot":slot},
                "wap_acceleration": {
                    "strategy": "hedged",
                    "max_outstanding_per_peer":cap.parse::<usize>().unwrap(),
                    "redundant_requests":"0x0000000000000000",
                    "distinct_providers_used":0
                }
            });
            let arm = Strategy::for_attachment(&record).unwrap();
            assert_eq!(arm, expected);
            let count =
                metrics::get_int_counter(&ACCELERATION, &["hedged", cap, budget, window, "test"])
                    .unwrap();
            let before = count.get();
            (arm, count, before)
        });
        for (arm, _, _) in &counters {
            arm.count("test");
        }
        for (_, count, before) in counters {
            assert_eq!(count.get(), before + 1);
        }
        let missing =
            json!({"wap_acceleration":{"strategy":"hedged", "max_outstanding_per_peer":16}});
        assert!(Strategy::for_attachment(&missing).is_none());
        let mismatched_cap = json!({
            "message": {"slot":16},
            "wap_acceleration": {"strategy":"hedged", "max_outstanding_per_peer":16}
        });
        assert!(Strategy::for_attachment(&mismatched_cap).is_none());
    }
}
