use ssz::{Decode, Encode};
use ssz_types::{
    ProgressiveVariableList,
    typenum::{U0, Unsigned},
};
use types::{test_utils::test_arbitrary_instance, *};

fn round_trip<T: Encode + Decode>(value: &T) -> Result<T, ssz::DecodeError> {
    T::from_ssz_bytes(&value.as_ssz_bytes())
}

fn check_over_limit<T: Clone + Encode + Decode + 'static, N: Unsigned>(
    list: &ProgressiveVariableList<T, N>,
    item: T,
) {
    let mut values = list.clone().into_vec();
    values.push(item);
    // Encode the oversized list as a Vec: the bounded list cannot be constructed anymore.
    assert!(ProgressiveVariableList::<T, N>::from_ssz_bytes(&values.as_ssz_bytes()).is_err());
    assert!(ProgressiveVariableList::<T, N>::new(values).is_err());
}

fn check_limits<E: EthSpec>() {
    // Exercise the enclosing wire containers, including nested variable-length lists.
    macro_rules! check {
        ($container:expr, $($field:ident).+, $limit:ty) => {{
            let mut value = $container.clone();
            let item = test_arbitrary_instance();
            value.$($field).+ = ProgressiveVariableList::new(vec![item; <$limit>::to_usize()]).unwrap();
            assert!(round_trip(&value).is_ok(), stringify!($($field).+));
            check_over_limit(&value.$($field).+, test_arbitrary_instance());
            assert!(value.$($field).+.push(test_arbitrary_instance()).is_err());
            assert_eq!(value.$($field).+.len(), <$limit>::to_usize());
            assert!(round_trip(&value).is_ok(), stringify!($($field).+));
        }};
    }

    let spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
    let block = BeaconBlockGloas::<E>::empty(&spec);
    check!(block, body.proposer_slashings, E::MaxProposerSlashings);
    check!(
        block,
        body.attester_slashings,
        E::MaxAttesterSlashingsElectra
    );
    check!(block, body.attestations, E::MaxAttestationsElectra);
    // Gloas removed legacy deposits, so the list only permits the empty list.
    check!(block, body.deposits, U0);
    check!(block, body.voluntary_exits, E::MaxVoluntaryExits);
    check!(
        block,
        body.bls_to_execution_changes,
        E::MaxBlsToExecutionChanges
    );
    check!(block, body.payload_attestations, E::MaxPayloadAttestations);
    check!(
        block,
        body.signed_execution_payload_bid
            .message
            .blob_kzg_commitments,
        E::MaxBlobCommitmentsPerBlock
    );

    // The lists of a Pq body hold the Pq operations, with the limits of the Gloas lists but
    // for the attestations.
    let spec = ForkName::Pq.make_genesis_spec(E::default_spec());
    let block = BeaconBlockPq::<E>::empty(&spec);
    check!(block, body.proposer_slashings, E::MaxProposerSlashings);
    check!(
        block,
        body.attester_slashings,
        E::MaxAttesterSlashingsElectra
    );
    check!(block, body.attestations, E::MaxAttestationsPq);
    check!(
        block,
        body.signed_execution_payload_bid
            .message
            .blob_kzg_commitments,
        E::MaxBlobCommitmentsPerBlock
    );
    check!(
        block,
        body.parent_execution_requests.withdrawals,
        E::MaxWithdrawalRequestsPerPayload
    );

    let envelope = ExecutionPayloadEnvelopeGloas::<E>::empty();
    check!(envelope, payload.withdrawals, E::MaxWithdrawalsPerPayload);
    check!(
        envelope,
        execution_requests.withdrawals,
        E::MaxWithdrawalRequestsPerPayload
    );
    check!(
        envelope,
        execution_requests.consolidations,
        E::MaxConsolidationRequestsPerPayload
    );
    check!(
        envelope,
        execution_requests.builder_deposits,
        E::MaxBuilderDepositRequestsPerPayload
    );
    check!(
        envelope,
        execution_requests.builder_exits,
        E::MaxBuilderExitRequestsPerPayload
    );

    // Gloas deliberately removed the Electra deposit-request limit.
    let mut envelope = envelope;
    envelope.execution_requests.deposits = ProgressiveVariableList::new(vec![
        test_arbitrary_instance(); E::max_deposit_requests_per_payload() + 1
    ])
    .unwrap();
    assert!(round_trip(&envelope).is_ok());

    let envelope = ExecutionPayloadEnvelopePq::<E>::empty();
    check!(envelope, payload.withdrawals, E::MaxWithdrawalsPerPayload);
    check!(
        envelope,
        execution_requests.withdrawals,
        E::MaxWithdrawalRequestsPerPayload
    );
    check!(
        envelope,
        execution_requests.consolidations,
        E::MaxConsolidationRequestsPerPayload
    );
    check!(
        envelope,
        execution_requests.builder_deposits,
        E::MaxBuilderDepositRequestsPerPayload
    );
    check!(
        envelope,
        execution_requests.builder_exits,
        E::MaxBuilderExitRequestsPerPayload
    );
    check!(
        envelope,
        execution_requests.validator_pq_registrations,
        E::MaxValidatorPqRegistrationRequestsPerPayload
    );
    check!(
        envelope,
        execution_requests.builder_pq_registrations,
        E::MaxBuilderPqRegistrationRequestsPerPayload
    );
    check!(
        envelope,
        execution_requests.validator_preregistrations,
        E::MaxValidatorPreregistrationRequestsPerPayload
    );
    check!(
        envelope,
        execution_requests.builder_preregistrations,
        E::MaxBuilderPreregistrationRequestsPerPayload
    );
    check!(
        envelope,
        execution_requests.voluntary_exits,
        E::MaxVoluntaryExitRequestsPerPayload
    );

    // As in Gloas, deposit requests have no limit.
    let mut envelope = envelope;
    envelope.execution_requests.deposits = ProgressiveVariableList::new(vec![
        test_arbitrary_instance(); E::max_deposit_requests_per_payload() + 1
    ])
    .unwrap();
    assert!(round_trip(&envelope).is_ok());

    let attestation: IndexedAttestationGloas<E> = test_arbitrary_instance();
    check!(attestation, attesting_indices, E::MaxValidatorsPerSlot);
    let column: DataColumnSidecarGloas<E> = test_arbitrary_instance();
    check!(column, column, E::MaxBlobCommitmentsPerBlock);
    check!(column, kzg_proofs, E::MaxBlobCommitmentsPerBlock);
    let partial_column: PartialDataColumnSidecarGloas<E> = test_arbitrary_instance();
    check!(partial_column, column, E::MaxBlobCommitmentsPerBlock);
    check!(partial_column, kzg_proofs, E::MaxBlobCommitmentsPerBlock);
}

#[test]
fn progressive_list_limits() {
    check_limits::<MainnetEthSpec>();
    check_limits::<MinimalEthSpec>();
    check_limits::<GnosisEthSpec>();
}

#[test]
fn progressive_block_body_errors_propagate() {
    type E = Spec;
    for fork in [ForkName::Gloas, ForkName::Heze] {
        let spec = fork.make_genesis_spec(E::default_spec());
        let mut block = BeaconBlock::<E>::empty(&spec);
        let mut body = block.body_mut();
        // The deposits list has a limit of zero from Gloas onwards.
        body.set_deposits_from_iter(vec![]).unwrap();
        assert!(matches!(
            body.deposits_push(test_arbitrary_instance()),
            Err(BeaconStateError::SszTypesError(_))
        ));
        assert!(matches!(
            body.set_deposits_from_iter(vec![test_arbitrary_instance()]),
            Err(BeaconStateError::SszTypesError(_))
        ));

        for _ in 0..<E as EthSpec>::MaxProposerSlashings::to_usize() {
            body.proposer_slashings_push(test_arbitrary_instance())
                .unwrap();
        }
        assert!(matches!(
            body.proposer_slashings_push(test_arbitrary_instance()),
            Err(BeaconStateError::SszTypesError(_))
        ));

        for _ in 0..<E as EthSpec>::MaxVoluntaryExits::to_usize() {
            body.voluntary_exits_push(test_arbitrary_instance())
                .unwrap();
        }
        assert!(matches!(
            body.voluntary_exits_push(test_arbitrary_instance()),
            Err(BeaconStateError::SszTypesError(_))
        ));
        assert!(block.body().deposits().is_empty());
    }
}

/// A Pq body has no deposits or voluntary exits, and its proposer slashings are of XMSS-signed
/// headers: the mutators of the lists of the earlier forks return an error for it.
#[test]
fn pq_block_body_has_no_bls_operation_lists() {
    type E = Spec;
    let spec = ForkName::Pq.make_genesis_spec(E::default_spec());
    let mut block = BeaconBlock::<E>::empty(&spec);
    let mut body = block.body_mut();

    for result in [
        body.set_deposits_from_iter(vec![]),
        body.deposits_push(test_arbitrary_instance()),
        body.proposer_slashings_push(test_arbitrary_instance()),
        body.voluntary_exits_push(test_arbitrary_instance()),
    ] {
        assert_eq!(result, Err(BeaconStateError::IncorrectStateVariant));
    }
    assert!(body.voluntary_exits_mut().is_empty());

    assert!(block.body().deposits().is_empty());
    assert_eq!(block.body().proposer_slashings_len(), 0);
}

#[test]
fn progressive_column_min_size_matches_encoding() {
    type E = Spec;
    let sidecar = DataColumnSidecarGloas::<E> {
        index: 0,
        column: ProgressiveVariableList::new(vec![Cell::<E>::default()]).unwrap(),
        kzg_proofs: ProgressiveVariableList::new(vec![KzgProof::empty()]).unwrap(),
        slot: Slot::new(0),
        beacon_block_root: Hash256::ZERO,
    };
    assert_eq!(
        DataColumnSidecarGloas::<E>::min_size(),
        sidecar.as_ssz_bytes().len()
    );
}
