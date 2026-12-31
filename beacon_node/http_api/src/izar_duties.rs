use crate::state_id::StateId;
use beacon_chain::{BeaconChain, BeaconChainError, BeaconChainTypes, WhenSlotSkipped};
use eth2::types::DutiesResponse;
use types::{BeaconState, Epoch, EthSpec, Hash256, RelativeEpoch};

pub struct DutyState<E: EthSpec> {
    pub state: BeaconState<E>,
    pub block_root: Hash256,
    pub dependent_root: Option<Hash256>,
    pub execution_optimistic: bool,
}

impl<E: EthSpec> DutyState<E> {
    pub fn relative_epoch(&self, epoch: Epoch) -> Result<RelativeEpoch, warp::reject::Rejection> {
        RelativeEpoch::from_epoch(self.state.current_epoch(), epoch)
            .map_err(BeaconChainError::IncorrectStateForAttestation)
            .map_err(warp_utils::reject::unhandled_error)
    }

    pub fn response<D: serde::Serialize + serde::de::DeserializeOwned>(
        &self,
        dependent_root: Hash256,
        data: D,
    ) -> DutiesResponse<D> {
        DutiesResponse {
            dependent_root: self.dependent_root.unwrap_or(dependent_root),
            execution_optimistic: Some(self.execution_optimistic),
            data,
        }
    }
}

/// Pick the state for an Izar duty. In particular, the fork-epoch state must have been
/// prepared for the current head root by the state advance timer.
pub fn duty_state<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    epoch: Epoch,
) -> Result<DutyState<T::EthSpec>, warp::reject::Rejection> {
    let unavailable = || {
        warp_utils::reject::service_unavailable(
            "Izar duties are waiting for the advanced state of the selected head".into(),
        )
    };
    let (head, verdict) = chain
        .canonical_head
        .head_and_execution_status()
        .map_err(warp_utils::reject::unhandled_error)?;
    let root = head.head_block_root();
    let fork_epoch = chain.spec.izar_fork_epoch.ok_or_else(unavailable)?;
    let fork_slot = fork_epoch.start_slot(T::EthSpec::slots_per_epoch());

    if epoch < head.snapshot.beacon_state.current_epoch() {
        let slot = epoch.start_slot(T::EthSpec::slots_per_epoch());
        let (state, execution_optimistic, _) = StateId::from_slot(slot).state(chain)?;
        let block_root = chain
            .block_root_at_slot(slot, WhenSlotSkipped::Prev)
            .map_err(warp_utils::reject::unhandled_error)?
            .ok_or_else(unavailable)?;
        let dependent_root = if epoch == fork_epoch && epoch != 0 {
            Some(
                *state
                    .get_block_root(fork_slot - 1)
                    .map_err(warp_utils::reject::beacon_state_error)?,
            )
        } else {
            None
        };
        return Ok(DutyState {
            state,
            block_root,
            dependent_root,
            execution_optimistic,
        });
    }

    let state = if head
        .snapshot
        .beacon_state
        .fork_name_unchecked()
        .izar_enabled()
    {
        head.snapshot.beacon_state.clone()
    } else {
        let (_, state) = chain
            .store
            .get_advanced_hot_state_from_cache(root, fork_slot)
            .filter(|(_, state)| {
                state.slot() == fork_slot && state.fork_name_unchecked().izar_enabled()
            })
            .ok_or_else(unavailable)?;
        state
    };
    if epoch > state.current_epoch().saturating_add(1_u64) {
        return Err(unavailable());
    }
    let dependent_root = if epoch == fork_epoch && epoch != 0 {
        Some(
            *state
                .get_block_root(fork_slot - 1)
                .map_err(warp_utils::reject::beacon_state_error)?,
        )
    } else {
        None
    };
    Ok(DutyState {
        state,
        block_root: root,
        dependent_root,
        execution_optimistic: verdict.is_optimistic_or_invalid(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{task_spawner::TaskSpawner, validator::get_validator_duties_proposer};
    use beacon_chain::test_utils::{
        BeaconChainHarness, EphemeralHarnessType, HARNESS_GENESIS_TIME,
    };
    use eth2::{V2, types::ProposerData};
    use execution_layer::test_utils::generate_genesis_header;
    use genesis::{DEFAULT_ETH1_BLOCK_HASH, InteropGenesisBuilder};
    use state_processing::state_advance::complete_state_advance;
    use std::sync::Arc;
    use types::{
        Bytes80, ForkName, MinimalEthSpec, Slot, ValidatorPqRegistration, ValidatorPubkey,
    };
    use warp::Filter;

    #[tokio::test]
    async fn izar_proposer_http_duties_require_the_prepared_selected_head() {
        type E = MinimalEthSpec;
        let fork_epoch = Epoch::new(1);
        let fork_slot = fork_epoch.start_slot(E::slots_per_epoch());
        let mut spec = ForkName::Heze.make_genesis_spec(E::default_spec());
        spec.izar_fork_epoch = Some(fork_epoch);
        let spec = Arc::new(spec);
        let bls_keys = types::test_utils::generate_deterministic_keypairs(8);
        let mut genesis = InteropGenesisBuilder::default()
            .set_opt_execution_payload_header(generate_genesis_header(&spec))
            .build_genesis_state(
                &bls_keys,
                HARNESS_GENESIS_TIME,
                Hash256::from_slice(DEFAULT_ETH1_BLOCK_HASH),
                &spec,
            )
            .unwrap();
        let BeaconState::Heze(heze) = &mut genesis else {
            panic!("expected Heze fixture state");
        };
        for index in 0..bls_keys.len() as u64 {
            let pq_data = Bytes80::from([index as u8 + 1; 80]);
            heze.validator_pq_registrations
                .push(ValidatorPqRegistration {
                    validator_index: index,
                    pq_data,
                    target_index: index,
                    sweep_threshold: 32,
                    slot: Slot::new(0),
                })
                .unwrap();
        }
        let harness = BeaconChainHarness::<EphemeralHarnessType<E>>::builder(E::default())
            .spec(spec.clone())
            .keypairs(bls_keys)
            .genesis_state_ephemeral_store(genesis)
            .mock_execution_layer()
            .mock_execution_layer_all_payloads_valid()
            .build();
        harness
            .execution_block_generator()
            .set_generate_blobs(false);

        let chain = harness.chain.clone();
        let route = get_validator_duties_proposer(
            warp::path("eth").and(warp::path("v2")).map(|| V2).boxed(),
            warp::any().map(move || chain.clone()).boxed(),
            warp::any().map(|| Ok(())).boxed(),
            warp::any().map(|| TaskSpawner::<E>::new(None)).boxed(),
        );
        let get = || warp::test::request().path("/eth/v2/validator/duties/proposer/1");
        let slot = Slot::new(1);
        let mut candidates = Vec::new();
        for _ in 0..2 {
            let (contents, envelope, state) = harness
                .make_block_with_envelope(harness.get_current_state(), slot)
                .await;
            candidates.push((
                contents.0.canonical_root(),
                contents,
                envelope.unwrap(),
                state,
            ));
        }
        candidates.sort_by_key(|(root, _, _, _)| *root);

        let mut old_root = None;
        harness.set_current_slot(fork_slot - 1);
        for (root, block, envelope, mut state) in candidates {
            harness.process_block_result(block.clone()).await.unwrap();
            harness
                .process_envelope(root, envelope, &state, block.0.state_root())
                .await;
            harness.chain.recompute_head_at_current_slot().await;
            assert_eq!(
                harness.chain.canonical_head.cached_head().head_block_root(),
                root
            );
            let cache_len = harness.chain.store.state_cache_len();
            let (first, second) = tokio::join!(get().reply(&route), get().reply(&route));
            assert_eq!(first.status(), 503);
            assert_eq!(second.status(), 503);
            assert_eq!(harness.chain.store.state_cache_len(), cache_len);

            complete_state_advance(&mut state, None, fork_slot, None, &spec).unwrap();
            let state_root = state.canonical_root().unwrap();
            harness.chain.store.put_state(&state_root, &state).unwrap();
            let cache_len = harness.chain.store.state_cache_len();
            let (first, second) = tokio::join!(get().reply(&route), get().reply(&route));
            assert_eq!(first.status(), 200);
            assert_eq!(first.body(), second.body());
            let response: DutiesResponse<Vec<ProposerData<ValidatorPubkey>>> =
                serde_json::from_slice(first.body()).unwrap();
            assert_eq!(response.dependent_root, root);
            assert_eq!(response.data.len(), E::slots_per_epoch() as usize);
            assert!(
                response
                    .data
                    .iter()
                    .all(|duty| duty.pubkey.as_xmss().is_some())
            );
            assert_eq!(harness.chain.store.state_cache_len(), cache_len);
            assert_ne!(old_root, Some(root));
            old_root = Some(root);
        }
    }
}
