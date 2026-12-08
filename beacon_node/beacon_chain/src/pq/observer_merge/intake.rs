use super::{CHILDREN, CUTOFF_SLOTS, Point};
use operation_pool::CompactIndexedAttestationPq;
use serde::Serialize;
use std::{collections::BTreeMap, sync::Arc};
use types::{ChainSpec, EthSpec, Hash256, Slot};

pub(super) const MAX_RETAINED_BYTES: usize = 64 << 20;
pub(super) const MAX_RETAINED_ENTRIES: usize = 112;
pub(super) const MAX_VARIANTS: usize = 2;
pub(super) const ROTATION_EPOCHS: u64 = 8;

pub(super) struct Schedule {
    pub rotation: Vec<u64>,
    pub fork_slot: Slot,
    pub slots_per_epoch: u64,
}

impl Schedule {
    pub fn new<E: EthSpec>(spec: &ChainSpec) -> Option<Self> {
        Some(Self {
            rotation: spec.x_committee_counts.clone(),
            fork_slot: spec.pq_fork_epoch?.start_slot(E::slots_per_epoch()),
            slots_per_epoch: E::slots_per_epoch(),
        })
    }

    pub fn geometry(&self, slot: Slot, actual_count: Option<u64>) -> Option<Geometry> {
        if slot < self.fork_slot {
            return None;
        }
        let stage_length = self.slots_per_epoch
            * if self.rotation.is_empty() {
                1
            } else {
                ROTATION_EPOCHS
            };
        let stage = slot.as_u64() / stage_length;
        let committees = if self.rotation.is_empty() {
            actual_count?
        } else {
            *self.rotation.get(stage as usize % self.rotation.len())?
        };
        let children = CHILDREN as u64;
        let span = children.checked_div(committees)?;
        Some(Geometry {
            stage,
            start: Slot::new(stage * stage_length),
            end: Slot::new(stage.saturating_add(1).saturating_mul(stage_length)),
            committees,
            // A zero span denotes a count unsupported by the fixed sixteen-child workload.
            span: if children.is_multiple_of(committees) {
                span
            } else {
                0
            },
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(super) struct Geometry {
    pub stage: u64,
    pub start: Slot,
    pub end: Slot,
    pub committees: u64,
    pub span: u64,
}

impl Geometry {
    pub fn cadence(self) -> u64 {
        self.span.max(3)
    }

    /// First complete window starts at the stage boundary. Later windows are disjoint.
    pub fn covering(self, vote: Slot) -> Option<Window> {
        let phase = vote.as_u64().checked_sub(self.start.as_u64())?;
        let first_end = self.span.checked_sub(1)?;
        let end_phase =
            first_end + phase.saturating_sub(first_end).div_ceil(self.cadence()) * self.cadence();
        let end = self.start.saturating_add(end_phase);
        let start = end.saturating_sub(first_end);
        (start <= vote && end < self.end).then_some(Window {
            start,
            end,
            geometry: self,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(super) struct Window {
    pub start: Slot,
    pub end: Slot,
    pub geometry: Geometry,
}

impl Window {
    pub fn cutoff(self) -> Slot {
        self.end.saturating_add(CUTOFF_SLOTS)
    }
}

pub(super) struct Candidate<E: EthSpec> {
    pub entry: Arc<CompactIndexedAttestationPq<E>>,
    pub observed: Point,
    pub id: u64,
}

impl<E: EthSpec> Candidate<E> {
    fn signer_count(&self) -> usize {
        self.entry.statement.pubkeys.len()
    }
}

#[derive(Default, Serialize)]
pub(super) struct IntakeCounts {
    inactive: u64,
    outside_window: u64,
    after_cutoff: u64,
    wrong_shape: u64,
    duplicate_or_smaller: u64,
    variant_limit: u64,
    capacity: u64,
    retained: u64,
    replaced: u64,
    pruned: u64,
}

pub(super) enum Offer {
    Inactive,
    OutsideWindow,
    AfterCutoff,
    WrongShape,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub(super) struct VoteRoot {
    pub slot: Slot,
    pub root: Hash256,
    pub skipped_block: Option<bool>,
}

pub(super) struct Selection<E: EthSpec> {
    pub items: Vec<(u64, Candidate<E>)>,
    pub verified_masks: Vec<u32>,
    pub canonical_masks: Vec<u32>,
    pub noncanonical_variants: usize,
    pub retained_bytes: usize,
}

pub(super) struct Intake<E: EthSpec> {
    buckets: BTreeMap<(Slot, u64), Vec<Candidate<E>>>,
    bytes: usize,
    entries: usize,
    in_flight: (usize, usize),
    pub live_from: Option<Slot>,
    pub generation: u64,
    pub counts: IntakeCounts,
    pub static_counts: [Option<(u64, u64)>; 2],
}

impl<E: EthSpec> Default for Intake<E> {
    fn default() -> Self {
        Self {
            buckets: BTreeMap::new(),
            bytes: 0,
            entries: 0,
            in_flight: (0, 0),
            live_from: None,
            generation: 0,
            counts: IntakeCounts::default(),
            static_counts: [None; 2],
        }
    }
}

impl<E: EthSpec> Intake<E> {
    pub fn pause(&mut self) {
        if self.live_from.take().is_some() {
            self.generation = self.generation.saturating_add(1);
            self.prune_before(Slot::new(u64::MAX));
        }
    }

    pub fn prune_before(&mut self, oldest: Slot) {
        let Self {
            buckets,
            entries,
            bytes,
            counts,
            ..
        } = self;
        buckets.retain(|(slot, _), variants| {
            if *slot >= oldest {
                return true;
            }
            for candidate in variants {
                *bytes = bytes.saturating_sub(candidate.entry.retained_bytes());
                *entries = entries.saturating_sub(1);
                counts.pruned = counts.pruned.saturating_add(1);
            }
            false
        });
    }

    pub fn reject(&mut self, reason: Offer) {
        let count = match reason {
            Offer::Inactive => &mut self.counts.inactive,
            Offer::OutsideWindow => &mut self.counts.outside_window,
            Offer::AfterCutoff => &mut self.counts.after_cutoff,
            Offer::WrongShape => &mut self.counts.wrong_shape,
        };
        *count = count.saturating_add(1);
    }

    pub fn retain(
        &mut self,
        slot: Slot,
        committee: u64,
        entry: &Arc<CompactIndexedAttestationPq<E>>,
        observed: Point,
    ) {
        let len = entry.retained_bytes();
        let signers = entry.statement.pubkeys.len();
        let key = (slot, committee);
        let variants = self.buckets.get(&key).map_or(&[][..], Vec::as_slice);
        let same = variants
            .iter()
            .position(|candidate| candidate.entry.statement.message == entry.statement.message);
        let replace = if let Some(index) = same {
            if variants
                .get(index)
                .is_some_and(|old| old.signer_count() >= signers)
            {
                self.counts.duplicate_or_smaller =
                    self.counts.duplicate_or_smaller.saturating_add(1);
                return;
            }
            Some(index)
        } else if variants.len() >= MAX_VARIANTS {
            let Some((index, weakest)) =
                variants.iter().enumerate().min_by_key(|(_, candidate)| {
                    (candidate.signer_count(), std::cmp::Reverse(candidate.id))
                })
            else {
                return;
            };
            self.counts.variant_limit = self.counts.variant_limit.saturating_add(1);
            if weakest.signer_count() >= signers {
                return;
            }
            Some(index)
        } else {
            None
        };

        let old_bytes = replace
            .and_then(|i| variants.get(i))
            .map_or(0, |old| old.entry.retained_bytes());
        let ready_bytes = self.bytes.saturating_sub(old_bytes).saturating_add(len);
        let ready_count = self.entries.saturating_add(usize::from(replace.is_none()));
        if ready_bytes.saturating_add(self.in_flight.0) > MAX_RETAINED_BYTES
            || ready_count.saturating_add(self.in_flight.1) > MAX_RETAINED_ENTRIES
        {
            self.counts.capacity = self.counts.capacity.saturating_add(1);
            return;
        }
        self.counts.retained = self.counts.retained.saturating_add(1);
        let candidate = Candidate {
            entry: Arc::clone(entry),
            observed,
            id: self.counts.retained,
        };
        let variants = self.buckets.entry(key).or_default();
        if let Some(old) = replace.and_then(|i| variants.get_mut(i)) {
            *old = candidate;
            self.counts.replaced = self.counts.replaced.saturating_add(1);
        } else {
            variants.push(candidate);
        }
        self.bytes = ready_bytes;
        self.entries = ready_count;
    }

    pub fn freeze(&mut self, window: Window, roots: Option<&[VoteRoot]>) -> Selection<E> {
        let mut result = Selection {
            items: Vec::with_capacity(CHILDREN),
            verified_masks: Vec::with_capacity(window.geometry.span as usize),
            canonical_masks: Vec::with_capacity(window.geometry.span as usize),
            noncanonical_variants: 0,
            retained_bytes: 0,
        };
        for slot in window.start.as_u64()..=window.end.as_u64() {
            let slot = Slot::new(slot);
            let canonical =
                roots.and_then(|roots| roots.get((slot.as_u64() - window.start.as_u64()) as usize));
            let mut verified_mask = 0;
            let mut canonical_mask = 0;
            for committee in 0..window.geometry.committees {
                let Some(variants) = self.buckets.remove(&(slot, committee)) else {
                    continue;
                };
                verified_mask |= 1u32 << committee;
                for candidate in &variants {
                    self.entries = self.entries.saturating_sub(1);
                    self.bytes = self.bytes.saturating_sub(candidate.entry.retained_bytes());
                }
                let selected = variants
                    .into_iter()
                    .filter(|candidate| {
                        let matches = canonical.is_some_and(|root| {
                            candidate.entry.attestation.data.beacon_block_root == root.root
                        });
                        if !matches && canonical.is_some() {
                            result.noncanonical_variants += 1;
                        }
                        matches
                    })
                    .max_by_key(|candidate| {
                        (candidate.signer_count(), std::cmp::Reverse(candidate.id))
                    });
                if let Some(candidate) = selected {
                    canonical_mask |= 1u32 << committee;
                    result.retained_bytes += candidate.entry.retained_bytes();
                    result.items.push((committee, candidate));
                }
            }
            result.verified_masks.push(verified_mask);
            result.canonical_masks.push(canonical_mask);
        }
        self.prune_before(window.end.saturating_add(1u64));
        result
    }

    pub fn admission_skip(
        &self,
        window: Window,
        selected_children: usize,
        worker_busy: bool,
        ordinary_prover_ready: bool,
    ) -> Option<&'static str> {
        if worker_busy {
            Some("experiment_worker_busy")
        } else if !ordinary_prover_ready {
            Some("ordinary_prover_unavailable_or_busy")
        } else if self.live_from.is_none_or(|start| window.start < start) {
            Some("warmup")
        } else if selected_children != CHILDREN {
            Some("insufficient_canonical_coverage")
        } else {
            None
        }
    }

    pub fn is_live_generation(&self, generation: u64) -> bool {
        self.live_from.is_some() && self.generation == generation
    }

    pub fn set_in_flight(&mut self, selection: &Selection<E>) {
        self.in_flight = (selection.retained_bytes, selection.items.len());
    }

    pub fn clear_in_flight(&mut self) {
        self.in_flight = (0, 0);
    }

    pub fn held(&self) -> (usize, usize) {
        (
            self.bytes + self.in_flight.0,
            self.entries + self.in_flight.1,
        )
    }
}
