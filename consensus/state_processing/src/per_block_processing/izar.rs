//! Izar operations. Registration requests are only handled before Izar.
use super::{errors::BlockProcessingError, process_operations::initiate_builder_exit};
use safe_arith::SafeArith;
use types::{
    BeaconState, BeaconStateError, BuilderDepositRequest, ChainSpec, DepositRequest, EthSpec,
    PendingDeposit, compute_deposit_pubkey, consts::gloas::PAYLOAD_BUILDER_VERSION,
    is_builder_withdrawal_credential, is_legacy_pubkey, xmss_deposit_pubkey,
};

/// Legacy keys are ignored on the request path. Already-pending deposits can still use them.
pub fn process_deposit_request_izar<E: EthSpec>(
    state: &mut BeaconState<E>,
    deposit_request: &DepositRequest,
) -> Result<(), BlockProcessingError> {
    if is_legacy_pubkey(&deposit_request.pubkey) {
        return Ok(());
    }
    let slot = state.slot();
    state.pending_deposits_mut()?.push(PendingDeposit {
        pubkey: deposit_request.pubkey,
        withdrawal_credentials: deposit_request.withdrawal_credentials,
        amount: deposit_request.amount,
        signature: deposit_request.signature.clone(),
        slot,
    })?;

    Ok(())
}

/// Builder deposits credit an XMSS identity. Newly created legacy builders exit immediately.
pub fn process_builder_deposit_request_izar<E: EthSpec>(
    state: &mut BeaconState<E>,
    request: &BuilderDepositRequest,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    if !is_builder_withdrawal_credential(request.withdrawal_credentials, spec) {
        return Ok(());
    }

    let xmss_pubkey = compute_deposit_pubkey(&request.pubkey, &request.withdrawal_credentials);
    let builder_pubkey = xmss_deposit_pubkey(&xmss_pubkey);
    let builder_index = state
        .builders()?
        .iter()
        .position(|builder| builder.pubkey == builder_pubkey);

    match builder_index {
        None => {
            let slot = state.slot();
            let builder_index = state.add_builder_to_registry(
                builder_pubkey,
                PAYLOAD_BUILDER_VERSION,
                request.withdrawal_credentials,
                request.amount,
                slot,
                spec,
            )?;
            if is_legacy_pubkey(&request.pubkey) {
                initiate_builder_exit(state, builder_index, spec)?;
            }
        }
        Some(builder_index) => {
            let current_epoch = state.current_epoch();
            let builder = state
                .builders_mut()?
                .into_get_mut(builder_index)
                .ok_or(BeaconStateError::UnknownBuilder(builder_index as u64))?;

            if is_legacy_pubkey(&request.pubkey)
                && builder.execution_address
                    != types::Address::from_word(request.withdrawal_credentials)
            {
                return Ok(());
            }
            if builder.withdrawable_epoch != spec.far_future_epoch && builder.balance == 0 {
                builder.withdrawable_epoch =
                    current_epoch.safe_add(spec.min_builder_withdrawability_delay)?;
            }

            builder.balance.safe_add_assign(request.amount)?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{
        Address, ForkName, Hash256, MinimalEthSpec, VrfRoot, XmssPublicKey,
        test_utils::izar::empty_izar_state_bytes,
    };
    const ETH: u64 = 1_000_000_000;
    type E = MinimalEthSpec;

    #[test]
    fn initial_threshold_caps_effective_balance_and_sweeps_excess() {
        let spec = ForkName::Izar.make_genesis_spec(E::default_spec());
        let mut state = BeaconState::<E>::from_ssz_bytes(&empty_izar_state_bytes(), &spec).unwrap();
        for (increments, expected) in [
            (0u16, 8192),
            (31, 8192),
            (32, 32),
            (2049, 2049),
            (8192, 8192),
            (8193, 8192),
        ] {
            let mut credentials = Hash256::repeat_byte(1);
            credentials[1..3].copy_from_slice(&increments.to_le_bytes());
            let mut key = [0; 40];
            key[..2].copy_from_slice(&increments.to_le_bytes());
            let index = state
                .add_izar_validator_to_registry(
                    &XmssPublicKey::from(key),
                    VrfRoot::ZERO,
                    credentials,
                    9000 * ETH,
                    &spec,
                )
                .unwrap();
            let v = state.get_validator(index).unwrap();
            assert_eq!(v.execution_address, Address::repeat_byte(1));
            assert_eq!(v.withdrawal_credentials, Hash256::ZERO);
            assert_eq!(v.max_effective_balance, expected * ETH);
            assert_eq!(v.effective_balance, expected * ETH);
            assert!(v.is_partially_withdrawable_validator(9000 * ETH, &spec, ForkName::Izar));
        }
    }

    fn active_pair(epoch: u64) -> (BeaconState<E>, ChainSpec) {
        let mut spec = ForkName::Izar.make_genesis_spec(E::default_spec());
        spec.shard_committee_period = 256;
        spec.consolidation_churn_limit_quotient = 1;
        let mut state = BeaconState::<E>::from_ssz_bytes(&empty_izar_state_bytes(), &spec).unwrap();
        for i in [1, 2] {
            let mut credentials = Hash256::ZERO;
            credentials[1] = 64;
            credentials[12..].fill(i);
            let index = state
                .add_izar_validator_to_registry(
                    &XmssPublicKey::from([i; 40]),
                    VrfRoot::ZERO,
                    credentials,
                    32 * ETH,
                    &spec,
                )
                .unwrap();
            state.get_validator_mut(index).unwrap().activation_epoch = types::Epoch::new(0);
        }
        *state.slot_mut() = types::Epoch::new(epoch).start_slot(E::slots_per_epoch());
        state.set_total_active_balance(state.current_epoch(), 64 * ETH, &spec);
        (state, spec)
    }

    #[test]
    fn full_withdrawal_requires_authorization_and_a_full_committee_period() {
        use crate::per_block_processing::process_operations::process_withdrawal_requests;
        for epoch in [255, 256] {
            let (mut state, spec) = active_pair(epoch);
            let mut request = types::WithdrawalRequest {
                source_address: Address::repeat_byte(2),
                validator_pubkey: state.get_validator(0).unwrap().pubkey,
                amount: spec.full_exit_request_amount,
            };
            process_withdrawal_requests(&mut state, std::slice::from_ref(&request), &spec).unwrap();
            assert_eq!(
                state.get_validator(0).unwrap().exit_epoch,
                spec.far_future_epoch
            );
            request.source_address = Address::repeat_byte(1);
            process_withdrawal_requests(&mut state, &[request], &spec).unwrap();
            assert_eq!(
                state.get_validator(0).unwrap().exit_epoch != spec.far_future_epoch,
                epoch == 256
            );
        }
    }

    #[test]
    fn consolidation_accepts_exactly_one_increment_in_excess() {
        use crate::per_block_processing::process_operations::process_consolidation_request;
        for extra in [ETH, ETH + 1] {
            let (mut state, spec) = active_pair(256);
            *state.get_balance_mut(0).unwrap() += extra;
            let mut request = types::ConsolidationRequest {
                source_address: Address::repeat_byte(2),
                source_pubkey: state.get_validator(0).unwrap().pubkey,
                target_pubkey: state.get_validator(1).unwrap().pubkey,
            };
            process_consolidation_request(&mut state, &request, &spec).unwrap();
            assert!(state.pending_consolidations().unwrap().is_empty());
            request.source_address = Address::repeat_byte(1);
            process_consolidation_request(&mut state, &request, &spec).unwrap();
            assert_eq!(
                !state.pending_consolidations().unwrap().is_empty(),
                extra == ETH
            );
        }
    }
}
