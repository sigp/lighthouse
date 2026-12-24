//! Compare the three duties endpoints with the same Izar registry and assigned committees.
use beacon_chain::test_utils::{BeaconChainHarness, EphemeralHarnessType, HARNESS_GENESIS_TIME};
use state_processing::per_epoch_processing::izar::initialize_attesting_sets;
use types::{
    BeaconState, EthSpec, ForkName, Hash256, MinimalEthSpec, RelativeEpoch, Slot, VrfRoot,
    XmssPublicKey, test_utils::izar::empty_izar_state_bytes,
};

#[tokio::test]
async fn izar_duties_match_registry_and_assignments() {
    type E = MinimalEthSpec;
    let mut spec = ForkName::Izar.make_genesis_spec(E::default_spec());
    spec.core_size = 16;
    spec.orbit_size = 16;
    let epoch = E::genesis_epoch();
    let mut state = BeaconState::<E>::from_ssz_bytes(&empty_izar_state_bytes(), &spec).unwrap();
    for seed in 1..=48 {
        let index = state
            .add_izar_validator_to_registry(
                &XmssPublicKey::from([seed; 40]),
                VrfRoot::ZERO,
                Hash256::ZERO,
                32_000_000_000,
                &spec,
            )
            .unwrap();
        let validator = state.get_validator_mut(index).unwrap();
        validator.activation_epoch = epoch;
        validator.activation_eligibility_epoch = epoch;
    }
    *state.fork_mut() = spec.fork_at_epoch(epoch);
    *state.genesis_time_mut() = HARNESS_GENESIS_TIME;
    *state.genesis_validators_root_mut() = state.update_validators_tree_hash_cache().unwrap();
    initialize_attesting_sets(&mut state, &spec).unwrap();
    state
        .build_committee_cache(RelativeEpoch::Current, &spec)
        .unwrap();
    let proposers = state.compute_beacon_proposer_indices(epoch, &spec).unwrap();
    for (i, &proposer) in proposers.iter().enumerate() {
        *state.proposer_lookahead_mut().unwrap().get_mut(i).unwrap() = proposer as u64;
        let ptc = state
            .compute_ptc_with_cache(
                Slot::new(i as u64),
                state.committee_cache(RelativeEpoch::Current).unwrap(),
                &[32_000_000_000; 48],
                &spec,
            )
            .unwrap();
        let entry = state
            .ptc_window_izar_mut()
            .unwrap()
            .get_mut(E::slots_per_epoch() as usize + i)
            .unwrap();
        for (index, member) in entry.iter_mut().zip(ptc.0) {
            *index = member as u64;
        }
    }
    state.latest_block_header_mut().body_root =
        state_processing::genesis::genesis_block(&state, &spec)
            .unwrap()
            .body_root();
    let harness = BeaconChainHarness::<EphemeralHarnessType<E>>::builder(E::default())
        .spec(spec.clone().into())
        .deterministic_keypairs(48)
        .genesis_state_ephemeral_store(state)
        .mock_execution_layer()
        .build();
    let chain = &harness.chain;
    let state = harness.get_current_state();
    let indices = (0..48).collect::<Vec<_>>();
    let proposer_duties = crate::proposer_duties::proposer_duties_v2(epoch, chain).unwrap();
    assert!(!proposer_duties.data.is_empty());
    for duty in proposer_duties.data {
        let i = proposers[duty.slot.as_usize()];
        assert_eq!(duty.validator_index, i as u64);
        assert_eq!(duty.pubkey, state.get_validator(i).unwrap().pubkey);
    }
    let attesters = crate::attester_duties::attester_duties(epoch, &indices, chain).unwrap();
    assert_eq!(attesters.data.len(), 32);
    for duty in attesters.data {
        let committee = state
            .get_beacon_committee(duty.slot, duty.committee_index)
            .unwrap();
        let i = committee.committee[duty.validator_committee_index as usize];
        assert_eq!(duty.validator_index, i as u64);
        assert_eq!(duty.pubkey, state.get_validator(i).unwrap().pubkey);
    }
    let ptc = crate::ptc_duties::ptc_duties(epoch, &indices, chain).unwrap();
    assert!(!ptc.data.is_empty());
    for duty in ptc.data {
        let i = duty.validator_index as usize;
        assert_eq!(
            state.get_ptc_assignment(i, epoch, &spec).unwrap(),
            Some(duty.slot)
        );
        assert_eq!(duty.pubkey, state.get_validator(i).unwrap().pubkey);
    }
}
