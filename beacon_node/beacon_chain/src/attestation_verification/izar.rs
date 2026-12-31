use super::{
    Error, verify_attestation_is_finalized_checkpoint_or_descendant,
    verify_attestation_target_root, verify_propagation_slot_range,
};
use crate::{BeaconChain, BeaconChainError, BeaconChainTypes};
use fork_choice::AttestationFromBlock;
use proto_array::ExecutionStatus;
use state_processing::{
    VerifySignatures, per_block_processing::is_valid_indexed_attestation,
    state_advance::complete_state_advance,
};
use tree_hash::TreeHash;
use types::{
    EthSpec, IndexedAttestation, IndexedAttestationIzar, RelativeEpoch, SingleAttestationIzar,
    SubnetId,
};

/// A single Izar attestation verified against the attested block's chain.
pub struct VerifiedSingleAttestationIzar<E: EthSpec> {
    indexed: IndexedAttestation<E>,
    single: SingleAttestationIzar,
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    pub fn verify_izar_single_for_gossip(
        &self,
        attestation: &SingleAttestationIzar,
        subnet: SubnetId,
    ) -> Result<VerifiedSingleAttestationIzar<T::EthSpec>, Error> {
        let data = &attestation.data;
        let target = data.target.epoch;
        let index = attestation.attester_index;
        let root = data.beacon_block_root;
        let is_seen = self
            .observed_gossip_attesters
            .read()
            .validator_has_been_observed(target, index as usize)
            .map_err(BeaconChainError::from)?;
        if is_seen && self.slasher.is_none() {
            return Err(Error::PriorAttestationKnown {
                validator_index: index,
                epoch: target,
            });
        }
        if data.index > 1 {
            return Err(Error::CommitteeIndexInvalid);
        }

        let block = self
            .canonical_head
            .fork_choice_read_lock()
            .get_block(&root)
            .ok_or(Error::UnknownHeadBlock {
                beacon_block_root: root,
            })?;
        verify_propagation_slot_range::<_, T::EthSpec>(&self.slot_clock, data, &self.spec)?;
        if target != data.slot.epoch(T::EthSpec::slots_per_epoch()) {
            return Err(Error::BadTargetEpoch);
        }
        if !self.spec.fork_name_at_epoch(target).izar_enabled() {
            return Err(Error::PreIzarAttestation { epoch: target });
        }
        let block_epoch = block.slot.epoch(T::EthSpec::slots_per_epoch());
        if target.saturating_add(1_u64) < block_epoch {
            return Err(Error::ExpiredAttestingSet { epoch: target });
        }

        let target_slot = target.start_slot(T::EthSpec::slots_per_epoch());
        let (state_root, mut state) = if target > block_epoch {
            self.store
                .get_advanced_hot_state(root, target_slot, block.state_root)
                .map_err(BeaconChainError::from)?
                .ok_or(BeaconChainError::MissingBeaconState(block.state_root))?
        } else {
            let state = self
                .store
                .get_state(&block.state_root, Some(block.slot), true)
                .map_err(BeaconChainError::from)?
                .ok_or(BeaconChainError::MissingBeaconState(block.state_root))?;
            (block.state_root, state)
        };
        if state.slot() < target_slot {
            complete_state_advance(&mut state, Some(state_root), target_slot, None, &self.spec)
                .map_err(BeaconChainError::from)?;
        }
        let relative_epoch = RelativeEpoch::from_epoch(state.current_epoch(), target)
            .map_err(types::BeaconStateError::from)
            .map_err(BeaconChainError::from)?;
        state
            .build_committee_cache(relative_epoch, &self.spec)
            .map_err(BeaconChainError::from)?;

        let committee = state
            .get_beacon_committee(data.slot, attestation.committee_index)
            .map_err(|_| Error::NoCommitteeForSlotAndIndex {
                slot: data.slot,
                index: attestation.committee_index,
            })?;
        let zero_subnet = SubnetId::from(0);
        if subnet != zero_subnet {
            return Err(Error::InvalidSubnetId {
                received: subnet,
                expected: zero_subnet,
            });
        }
        if !committee.committee.contains(&(index as usize)) {
            return Err(Error::AttesterNotInCommittee {
                attester_index: index,
                committee_index: attestation.committee_index,
                slot: data.slot,
            });
        }

        let indexed = IndexedAttestation::Izar(IndexedAttestationIzar {
            attesting_indices: vec![index].try_into()?,
            data: data.clone(),
            signature: vec![attestation.signature.clone()].try_into()?,
        });
        verify_attestation_target_root::<T::EthSpec>(&block, data)?;
        if !verify_attestation_is_finalized_checkpoint_or_descendant(data, self) {
            return Err(Error::HeadBlockFinalized {
                beacon_block_root: root,
            });
        }
        if block.slot > data.slot {
            return Err(Error::AttestsToFutureBlock {
                block: block.slot,
                attestation: data.slot,
            });
        }
        if data.index == 1 {
            if block.slot == data.slot {
                return Err(Error::CommitteeIndexNonZero(1));
            }
            match block.execution_status {
                ExecutionStatus::Invalid(_) => {
                    return Err(Error::InvalidPayload {
                        beacon_block_root: root,
                    });
                }
                ExecutionStatus::Optimistic(_) => {
                    return Err(Error::OptimisticPayload {
                        beacon_block_root: root,
                    });
                }
                _ => (),
            }
            if !block.payload_received {
                return Err(Error::UnknownPayloadEnvelope {
                    beacon_block_root: root,
                });
            }
        }
        let observation = self
            .slasher
            .as_ref()
            .map(|slasher| (slasher, data.tree_hash_root()));
        if let Some((slasher, data_root)) = observation
            && is_seen
            && !slasher.reserve_izar_vote(data_root, index, target, self.epoch()?)
        {
            return Err(Error::PriorAttestationKnown {
                validator_index: index,
                epoch: target,
            });
        }
        is_valid_indexed_attestation(&state, indexed.to_ref(), VerifySignatures::True, &self.spec)
            .map_err(|_| Error::InvalidSignature)?;

        if let Some((slasher, data_root)) = observation
            && (is_seen || slasher.reserve_izar_vote(data_root, index, target, self.epoch()?))
        {
            slasher.accept_attestation(indexed.clone());
        }

        if self
            .observed_gossip_attesters
            .write()
            .observe_validator(target, index as usize)
            .map_err(BeaconChainError::from)?
        {
            return Err(Error::PriorAttestationKnown {
                validator_index: index,
                epoch: target,
            });
        }

        Ok(VerifiedSingleAttestationIzar {
            indexed,
            single: attestation.clone(),
        })
    }

    pub fn apply_izar_single_to_fork_choice(
        &self,
        verified: &VerifiedSingleAttestationIzar<T::EthSpec>,
    ) -> Result<(), BeaconChainError> {
        self.canonical_head
            .fork_choice_write_lock()
            .on_attestation(
                self.slot()?,
                verified.indexed.to_ref(),
                AttestationFromBlock::False,
                &self.spec,
            )?;
        self.op_pool
            .insert_izar_attestation(verified.single.clone());
        Ok(())
    }
}
