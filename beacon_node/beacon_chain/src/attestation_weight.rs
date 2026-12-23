//! Attestation weight per block for the current and next slot, served by
//! `GET lighthouse/attestation_weight`.
//!
//! Fork choice queues each attestation for its current slot or later until it ticks past the
//! attestation's slot (`ForkChoice::queued_attestations`). The weights are computed from that queue
//! when the route is called, so nothing runs while nobody calls it. Once fork choice ticks past a
//! slot, it moves that slot's votes into each validator's latest message, where they are no longer
//! grouped by slot, so that slot isn't served any more. The state advance timer ticks fork choice
//! about 500 ms early on mainnet (`FORK_CHOICE_LOOKAHEAD_FACTOR`).

use bitvec::vec::BitVec;
use eth2::lighthouse::{AttestationWeights, BlockAttestationWeight, SlotAttestationWeight};
use fork_choice::QueuedAttestation;
use proto_array::JustifiedBalances;
use std::collections::{BTreeMap, BTreeSet};
use types::{ChainSpec, EthSpec, Slot};

/// The weights of the queued attestations for `current_slot` and the slot after it (votes that
/// arrive up to the gossip clock disparity early).
///
/// Each validator counts once per slot, with its effective balance in the justified state.
/// Validators fork choice knows to have equivocated get no block weight, as fork choice gives their
/// votes none; their balance goes to the slot's `equivocating_weight_gwei` instead.
pub fn attestation_weights<E: EthSpec>(
    queued_attestations: &BTreeMap<Slot, Vec<QueuedAttestation>>,
    current_slot: Slot,
    justified_balances: &JustifiedBalances,
    equivocating_indices: &BTreeSet<u64>,
    spec: &ChainSpec,
) -> AttestationWeights {
    let next_slot = current_slot.saturating_add(1u64);
    let mut observed_validators = BitVec::<usize>::new();
    let slots = queued_attestations
        .range(current_slot..=next_slot)
        .map(|(&slot, attestations)| {
            let payload_votes = spec.fork_name_at_slot::<E>(slot).gloas_enabled();
            observed_validators.clear();
            observed_validators.resize(justified_balances.effective_balances.len(), false);
            let mut voters = 0u64;
            let mut equivocating_weight_gwei = 0u64;
            let mut weights = Vec::<BlockAttestationWeight>::new();
            for attestation in attestations {
                let mut added_gwei = 0u64;
                for &validator_index in &attestation.attesting_indices {
                    let index = validator_index as usize;
                    if observed_validators.len() <= index {
                        observed_validators.resize(index.saturating_add(1), false);
                    }
                    if observed_validators.replace(index, true) {
                        continue;
                    }
                    let fork_choice_balance =
                        justified_balances.effective_balances.get(index).copied();
                    if equivocating_indices.contains(&validator_index) {
                        // Once its slashing is in the justified state, an equivocating validator
                        // has no fork choice balance, but it sits in committees until it exits.
                        let balance = justified_balances
                            .slashed_balances
                            .get(&validator_index)
                            .copied()
                            .or(fork_choice_balance)
                            .unwrap_or(0);
                        equivocating_weight_gwei = equivocating_weight_gwei.saturating_add(balance);
                        continue;
                    }
                    // A validator activated after the justified epoch has no balance, as in fork
                    // choice.
                    let balance = fork_choice_balance.unwrap_or(0);
                    voters = voters.saturating_add(1);
                    added_gwei = added_gwei.saturating_add(balance);
                }
                if added_gwei == 0 {
                    continue;
                }
                let payload_present = payload_votes.then_some(attestation.payload_present);
                match weights.iter_mut().find(|block| {
                    block.block_root == attestation.block_root
                        && block.payload_present == payload_present
                }) {
                    Some(block) => block.weight_gwei = block.weight_gwei.saturating_add(added_gwei),
                    None => weights.push(BlockAttestationWeight {
                        block_root: attestation.block_root,
                        payload_present,
                        weight_gwei: added_gwei,
                    }),
                }
            }
            SlotAttestationWeight {
                slot,
                voters,
                equivocating_weight_gwei,
                weights,
            }
        })
        .collect();

    AttestationWeights {
        committee_weight_gwei: justified_balances.total_effective_balance / E::slots_per_epoch(),
        slots,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bls::FixedBytesExtended;
    use types::{Epoch, ForkName, Hash256, MainnetEthSpec};

    type E = MainnetEthSpec;

    const GWEI_32_ETH: u64 = 32_000_000_000;

    fn queued(slot: u64, root: u64, payload_present: bool, indices: &[u64]) -> QueuedAttestation {
        QueuedAttestation {
            slot: Slot::new(slot),
            attesting_indices: indices.to_vec(),
            block_root: Hash256::from_low_u64_be(root),
            target_epoch: Epoch::new(0),
            payload_present,
        }
    }

    fn queue(
        attestations: impl IntoIterator<Item = QueuedAttestation>,
    ) -> BTreeMap<Slot, Vec<QueuedAttestation>> {
        let mut queue = BTreeMap::<_, Vec<_>>::new();
        for attestation in attestations {
            queue.entry(attestation.slot).or_default().push(attestation);
        }
        queue
    }

    /// 64 validators of 32 ETH.
    fn balances() -> JustifiedBalances {
        JustifiedBalances {
            effective_balances: vec![GWEI_32_ETH; 64],
            total_effective_balance: 64 * GWEI_32_ETH,
            num_active_validators: 64,
            slashed_balances: <_>::default(),
        }
    }

    fn weights_with(
        queue: &BTreeMap<Slot, Vec<QueuedAttestation>>,
        current_slot: u64,
        equivocating: &[u64],
        spec: &ChainSpec,
    ) -> AttestationWeights {
        attestation_weights::<E>(
            queue,
            Slot::new(current_slot),
            &balances(),
            &equivocating.iter().copied().collect(),
            spec,
        )
    }

    fn weights(
        queue: &BTreeMap<Slot, Vec<QueuedAttestation>>,
        current_slot: u64,
    ) -> AttestationWeights {
        weights_with(queue, current_slot, &[], &E::default_spec())
    }

    #[test]
    fn sums_justified_balances_per_block() {
        let queue = queue([
            queued(1, 1, false, &[1, 2]),
            queued(1, 2, false, &[3]),
            queued(1, 1, false, &[4]),
        ]);
        let weights = weights(&queue, 1);
        assert_eq!(weights.committee_weight_gwei, 2 * GWEI_32_ETH);
        assert_eq!(
            weights.slots,
            [SlotAttestationWeight {
                slot: Slot::new(1),
                voters: 4,
                equivocating_weight_gwei: 0,
                weights: vec![
                    BlockAttestationWeight {
                        block_root: Hash256::from_low_u64_be(1),
                        payload_present: None,
                        weight_gwei: 3 * GWEI_32_ETH,
                    },
                    BlockAttestationWeight {
                        block_root: Hash256::from_low_u64_be(2),
                        payload_present: None,
                        weight_gwei: GWEI_32_ETH,
                    },
                ],
            }]
        );
    }

    #[test]
    fn counts_validator_once() {
        // the same vote on its own and in an aggregate; index 100 is beyond the justified balances,
        // like a validator activated since
        let queue = queue([
            queued(1, 1, false, &[3]),
            queued(1, 1, false, &[1, 2, 3, 100]),
        ]);
        let slot = &weights(&queue, 1).slots[0];
        assert_eq!(slot.voters, 4);
        assert_eq!(slot.weights[0].weight_gwei, 3 * GWEI_32_ETH);
    }

    #[test]
    fn serves_current_and_next_slot() {
        // slot 1 is still queued when fork choice hasn't ticked to slot 2 yet
        let queue = queue([
            queued(1, 1, false, &[1]),
            queued(2, 2, false, &[1]),
            queued(3, 3, false, &[1]),
            queued(4, 4, false, &[1]),
        ]);
        let slots = weights(&queue, 2)
            .slots
            .iter()
            .map(|slot| slot.slot.as_u64())
            .collect::<Vec<_>>();
        assert_eq!(slots, [2, 3]);
    }

    #[test]
    fn skips_equivocating_validators() {
        let queue = queue([queued(1, 1, false, &[1, 2]), queued(1, 2, false, &[2, 3])]);
        let slot = &weights_with(&queue, 1, &[2], &E::default_spec()).slots[0];
        assert_eq!(slot.voters, 2);
        assert_eq!(slot.weights[0].weight_gwei, GWEI_32_ETH);
        assert_eq!(slot.weights[1].weight_gwei, GWEI_32_ETH);
        // validator 2 voted for both blocks but counts once
        assert_eq!(slot.equivocating_weight_gwei, GWEI_32_ETH);
    }

    #[test]
    fn equivocating_weight_is_per_slot() {
        // index 100 is beyond the justified balances, so it adds nothing
        let queue = queue([
            queued(1, 1, false, &[1, 2, 100]),
            queued(1, 2, false, &[3]),
            queued(2, 2, false, &[1, 3]),
        ]);
        let slots = weights_with(&queue, 1, &[2, 3, 100], &E::default_spec()).slots;
        assert_eq!(slots[0].voters, 1);
        assert_eq!(slots[0].equivocating_weight_gwei, 2 * GWEI_32_ETH);
        assert_eq!(slots[0].weights.len(), 1);
        assert_eq!(slots[0].weights[0].weight_gwei, GWEI_32_ETH);
        assert_eq!(slots[1].voters, 1);
        assert_eq!(slots[1].equivocating_weight_gwei, GWEI_32_ETH);

        let slot = &weights(&queue, 1).slots[0];
        assert_eq!(slot.equivocating_weight_gwei, 0);
    }

    #[test]
    fn equivocating_weight_counts_slashed_balance() {
        // validator 2's slashing is in the justified state: no fork choice balance, but still
        // active
        let mut balances = balances();
        balances.effective_balances[2] = 0;
        balances.total_effective_balance -= GWEI_32_ETH;
        balances.slashed_balances.insert(2, GWEI_32_ETH);
        let queue = queue([queued(1, 1, false, &[1, 2])]);
        let slot = &attestation_weights::<E>(
            &queue,
            Slot::new(1),
            &balances,
            &[2].into_iter().collect(),
            &E::default_spec(),
        )
        .slots[0];
        assert_eq!(slot.equivocating_weight_gwei, GWEI_32_ETH);
        assert_eq!(slot.weights[0].weight_gwei, GWEI_32_ETH);
    }

    #[test]
    fn counts_first_vote_of_double_voter() {
        // validator 2 votes for two blocks in the same slot and isn't known to have equivocated
        // yet: fork choice applies its first queued vote, so only that one is counted
        let queue = queue([queued(1, 1, false, &[1, 2]), queued(1, 2, false, &[2, 3])]);
        let slot = &weights(&queue, 1).slots[0];
        assert_eq!(slot.voters, 3);
        assert_eq!(slot.weights[0].weight_gwei, 2 * GWEI_32_ETH);
        assert_eq!(slot.weights[1].weight_gwei, GWEI_32_ETH);
    }

    #[test]
    fn splits_by_payload_present_from_gloas() {
        let queue = queue([queued(1, 1, true, &[1, 2]), queued(1, 1, false, &[3])]);
        let gloas = ForkName::Gloas.make_genesis_spec(E::default_spec());
        let blocks = &weights_with(&queue, 1, &[], &gloas).slots[0].weights;
        assert_eq!(blocks[0].payload_present, Some(true));
        assert_eq!(blocks[0].weight_gwei, 2 * GWEI_32_ETH);
        assert_eq!(blocks[1].payload_present, Some(false));
        assert_eq!(blocks[1].weight_gwei, GWEI_32_ETH);

        // before Gloas, `data.index` is a committee index, so there's no payload vote
        let blocks = &weights(&queue, 1).slots[0].weights;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].payload_present, None);
        assert_eq!(blocks[0].weight_gwei, 3 * GWEI_32_ETH);
    }
}
