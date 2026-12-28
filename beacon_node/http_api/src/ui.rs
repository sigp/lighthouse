use beacon_chain::{
    BeaconChain, BeaconChainError, BeaconChainTypes, validator_monitor::HISTORIC_EPOCHS,
};
use eth2::types::{Epoch, ValidatorStatus};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use types::{BeaconState, EthSpec};
use warp_utils::reject::unhandled_error;

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidatorCountResponse {
    pub active_ongoing: u64,
    pub active_exiting: u64,
    pub active_slashed: u64,
    pub pending_initialized: u64,
    pub pending_queued: u64,
    pub withdrawal_possible: u64,
    pub withdrawal_done: u64,
    pub exited_unslashed: u64,
    pub exited_slashed: u64,
}

fn validator_count_from_state<E: EthSpec>(
    state: &BeaconState<E>,
    far_future_epoch: Epoch,
) -> ValidatorCountResponse {
    let mut response = ValidatorCountResponse::default();
    let epoch = state.current_epoch();
    for (validator, &balance) in state.validators().iter().zip(state.balances().iter()) {
        let status = ValidatorStatus::from_validator(validator, balance, epoch, far_future_epoch);

        match status {
            ValidatorStatus::ActiveOngoing => response.active_ongoing += 1,
            ValidatorStatus::ActiveExiting => response.active_exiting += 1,
            ValidatorStatus::ActiveSlashed => response.active_slashed += 1,
            ValidatorStatus::PendingInitialized => response.pending_initialized += 1,
            ValidatorStatus::PendingQueued => response.pending_queued += 1,
            ValidatorStatus::WithdrawalPossible => response.withdrawal_possible += 1,
            ValidatorStatus::WithdrawalDone => response.withdrawal_done += 1,
            ValidatorStatus::ExitedUnslashed => response.exited_unslashed += 1,
            ValidatorStatus::ExitedSlashed => response.exited_slashed += 1,
            // Since we are not invoking `superset`, all other variants will be 0.
            _ => (),
        }
    }
    response
}

pub fn get_validator_count<T: BeaconChainTypes>(
    chain: Arc<BeaconChain<T>>,
) -> Result<ValidatorCountResponse, warp::Rejection> {
    let spec = &chain.spec;
    chain
        .with_head(|head| {
            Ok::<ValidatorCountResponse, BeaconChainError>(validator_count_from_state(
                &head.beacon_state,
                spec.far_future_epoch,
            ))
        })
        .map_err(unhandled_error)
}

#[derive(PartialEq, Serialize, Deserialize)]
pub struct ValidatorInfoRequestData {
    #[serde(with = "serde_utils::quoted_u64_vec")]
    indices: Vec<u64>,
}

#[derive(PartialEq, Serialize, Deserialize)]
pub struct ValidatorInfoValues {
    #[serde(with = "serde_utils::quoted_u64")]
    epoch: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    total_balance: u64,
}

#[derive(PartialEq, Serialize, Deserialize)]
pub struct ValidatorInfo {
    info: Vec<ValidatorInfoValues>,
}

#[derive(PartialEq, Serialize, Deserialize)]
pub struct ValidatorInfoResponse {
    validators: HashMap<String, ValidatorInfo>,
}

pub fn get_validator_info<T: BeaconChainTypes>(
    request_data: ValidatorInfoRequestData,
    chain: Arc<BeaconChain<T>>,
) -> Result<ValidatorInfoResponse, warp::Rejection> {
    let current_epoch = chain.epoch().map_err(unhandled_error)?;

    let epochs = current_epoch.saturating_sub(HISTORIC_EPOCHS).as_u64()..=current_epoch.as_u64();

    let validator_ids = chain
        .validator_monitor
        .read()
        .get_all_monitored_validators()
        .iter()
        .cloned()
        .collect::<HashSet<String>>();

    let indices = request_data
        .indices
        .iter()
        .map(|index| index.to_string())
        .collect::<HashSet<String>>();

    let ids = validator_ids
        .intersection(&indices)
        .collect::<HashSet<&String>>();

    let mut validators = HashMap::new();

    for id in ids {
        if let Ok(index) = id.parse::<u64>()
            && let Some(validator) = chain
                .validator_monitor
                .read()
                .get_monitored_validator(index)
        {
            let mut info = vec![];
            for epoch in epochs.clone() {
                if let Some(total_balance) = validator.get_total_balance(Epoch::new(epoch)) {
                    info.push(ValidatorInfoValues {
                        epoch,
                        total_balance,
                    });
                }
            }
            validators.insert(id.clone(), ValidatorInfo { info });
        }
    }

    Ok(ValidatorInfoResponse { validators })
}

#[derive(PartialEq, Serialize, Deserialize)]
pub struct ValidatorMetricsRequestData {
    indices: Vec<u64>,
}

#[derive(PartialEq, Serialize, Deserialize)]
pub struct ValidatorMetrics {
    attestation_hits: u64,
    attestation_misses: u64,
    attestation_hit_percentage: f64,
    attestation_head_hits: u64,
    attestation_head_misses: u64,
    attestation_head_hit_percentage: f64,
    attestation_target_hits: u64,
    attestation_target_misses: u64,
    attestation_target_hit_percentage: f64,
    latest_attestation_inclusion_distance: u64,
}

#[derive(PartialEq, Serialize, Deserialize)]
pub struct ValidatorMetricsResponse {
    validators: HashMap<String, ValidatorMetrics>,
}

pub fn post_validator_monitor_metrics<T: BeaconChainTypes>(
    request_data: ValidatorMetricsRequestData,
    chain: Arc<BeaconChain<T>>,
) -> Result<ValidatorMetricsResponse, warp::Rejection> {
    let validator_ids = chain
        .validator_monitor
        .read()
        .get_all_monitored_validators()
        .iter()
        .cloned()
        .collect::<HashSet<String>>();

    let indices = request_data
        .indices
        .iter()
        .map(|index| index.to_string())
        .collect::<HashSet<String>>();

    let ids = validator_ids
        .intersection(&indices)
        .collect::<HashSet<&String>>();

    let mut validators = HashMap::new();

    for id in ids {
        if let Ok(index) = id.parse::<u64>()
            && let Some(validator) = chain
                .validator_monitor
                .read()
                .get_monitored_validator(index)
        {
            let val_metrics = validator.metrics.read();
            let attestation_hits = val_metrics.attestation_hits;
            let attestation_misses = val_metrics.attestation_misses;
            let attestation_head_hits = val_metrics.attestation_head_hits;
            let attestation_head_misses = val_metrics.attestation_head_misses;
            let attestation_target_hits = val_metrics.attestation_target_hits;
            let attestation_target_misses = val_metrics.attestation_target_misses;
            let latest_attestation_inclusion_distance =
                val_metrics.latest_attestation_inclusion_distance;
            drop(val_metrics);

            let attestations = attestation_hits + attestation_misses;
            let attestation_hit_percentage: f64 = (100 * attestation_hits)
                .checked_div(attestations)
                .map(|f| f as f64)
                .unwrap_or(0.0);

            let head_attestations = attestation_head_hits + attestation_head_misses;
            let attestation_head_hit_percentage: f64 = (100 * attestation_head_hits)
                .checked_div(head_attestations)
                .map(|f| f as f64)
                .unwrap_or(0.0);

            let target_attestations = attestation_target_hits + attestation_target_misses;
            let attestation_target_hit_percentage: f64 = (100 * attestation_target_hits)
                .checked_div(target_attestations)
                .map(|f| f as f64)
                .unwrap_or(0.0);

            let metrics = ValidatorMetrics {
                attestation_hits,
                attestation_misses,
                attestation_hit_percentage,
                attestation_head_hits,
                attestation_head_misses,
                attestation_head_hit_percentage,
                attestation_target_hits,
                attestation_target_misses,
                attestation_target_hit_percentage,
                latest_attestation_inclusion_distance,
            };

            validators.insert(id.clone(), metrics);
        }
    }

    Ok(ValidatorMetricsResponse { validators })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bls::PublicKeyBytes;
    use types::{Eth1Data, Hash256, MinimalEthSpec, Validator};

    #[test]
    fn validator_count_withdrawal_status_uses_balance() {
        let spec = MinimalEthSpec::default_spec();
        let mut state = BeaconState::<MinimalEthSpec>::new(0, Eth1Data::default(), &spec);
        let epoch = state.current_epoch();

        // Fully withdrawn validator (balance == 0, effective_balance still 32 ETH).
        state
            .validators_mut()
            .push(Validator {
                pubkey: PublicKeyBytes::empty(),
                withdrawal_credentials: Hash256::repeat_byte(0x01),
                effective_balance: 32_000_000_000,
                slashed: false,
                activation_eligibility_epoch: Epoch::new(0),
                activation_epoch: Epoch::new(0),
                exit_epoch: epoch,
                withdrawable_epoch: epoch,
            })
            .unwrap();
        state.balances_mut().push(0).unwrap();

        // Withdrawable validator with small balance credit (balance > 0, effective_balance == 0).
        state
            .validators_mut()
            .push(Validator {
                pubkey: PublicKeyBytes::empty(),
                withdrawal_credentials: Hash256::repeat_byte(0x01),
                effective_balance: 0,
                slashed: false,
                activation_eligibility_epoch: Epoch::new(0),
                activation_epoch: Epoch::new(0),
                exit_epoch: epoch,
                withdrawable_epoch: epoch,
            })
            .unwrap();
        state.balances_mut().push(500_000_000).unwrap();

        // Active validator for baseline sanity.
        state
            .validators_mut()
            .push(Validator {
                pubkey: PublicKeyBytes::empty(),
                withdrawal_credentials: Hash256::repeat_byte(0x01),
                effective_balance: 32_000_000_000,
                slashed: false,
                activation_eligibility_epoch: Epoch::new(0),
                activation_epoch: Epoch::new(0),
                exit_epoch: spec.far_future_epoch,
                withdrawable_epoch: spec.far_future_epoch,
            })
            .unwrap();
        state.balances_mut().push(32_000_000_000).unwrap();

        let counts = validator_count_from_state(&state, spec.far_future_epoch);
        assert_eq!(counts.withdrawal_done, 1);
        assert_eq!(counts.withdrawal_possible, 1);
        assert_eq!(counts.active_ongoing, 1);
        assert_eq!(counts.exited_unslashed, 0);
    }
}
