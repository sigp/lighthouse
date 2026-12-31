use types::{
    Address, BeaconState, BeaconStateError, BuilderIndex, BuilderPendingWithdrawal, ChainSpec,
    EthSpec, Hash256, consts::gloas::BUILDER_INDEX_FLAG,
};

pub const BUILDER_INDEX_DEPOSIT_REFUND: BuilderIndex = BUILDER_INDEX_FLAG - 1;

pub fn is_builder_index(validator_index: u64) -> bool {
    validator_index & BUILDER_INDEX_FLAG != 0
}

pub fn convert_builder_index_to_validator_index(builder_index: BuilderIndex) -> u64 {
    builder_index | BUILDER_INDEX_FLAG
}

pub fn convert_validator_index_to_builder_index(validator_index: u64) -> BuilderIndex {
    validator_index & !BUILDER_INDEX_FLAG
}

pub fn queue_legacy_deposit_refund<E: EthSpec>(
    state: &mut BeaconState<E>,
    credentials: Hash256,
    amount: u64,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    let bytes = credentials.as_slice();
    let Some(&prefix) = bytes.first() else {
        return Err(BeaconStateError::WithdrawalCredentialMissingAddress);
    };
    if ![
        spec.eth1_address_withdrawal_prefix_byte,
        spec.compounding_withdrawal_prefix_byte,
        spec.builder_withdrawal_prefix_byte,
    ]
    .contains(&prefix)
    {
        return Ok(());
    }
    let fee_recipient = bytes
        .get(12..)
        .and_then(|bytes| Address::try_from(bytes).ok())
        .ok_or(BeaconStateError::WithdrawalCredentialMissingAddress)?;
    state
        .builder_pending_withdrawals_mut()?
        .push(BuilderPendingWithdrawal {
            builder_index: BUILDER_INDEX_DEPOSIT_REFUND,
            fee_recipient,
            amount,
        })?;
    Ok(())
}
