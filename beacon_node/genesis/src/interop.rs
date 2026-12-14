use crate::common::genesis_deposits;
use crate::pq::{INTEROP_VRF_TREE_DEPTH, interop_pq_keys};
use bls::{Keypair, PublicKey, Signature};
use ethereum_hashing::hash;
use rayon::prelude::*;
use ssz::Encode;
use state_processing::initialize_beacon_state_from_eth1_with_pq_data;
use types::{BeaconState, ChainSpec, DepositData, EthSpec, ExecutionPayloadHeader, Hash256};

pub const DEFAULT_ETH1_BLOCK_HASH: &[u8] = &[0x42; 32];

pub fn bls_withdrawal_credentials(pubkey: &PublicKey, spec: &ChainSpec) -> Hash256 {
    let mut credentials = hash(&pubkey.as_ssz_bytes());
    credentials[0] = spec.bls_withdrawal_prefix_byte;
    Hash256::from_slice(&credentials)
}

fn eth1_withdrawal_credentials(pubkey: &PublicKey, spec: &ChainSpec) -> Hash256 {
    let fake_execution_address = &hash(&pubkey.as_ssz_bytes())[0..20];
    let mut credentials = [0u8; 32];
    credentials[0] = spec.eth1_address_withdrawal_prefix_byte;
    credentials[12..].copy_from_slice(fake_execution_address);
    Hash256::from_slice(&credentials)
}

pub type WithdrawalCredentialsFn =
    Box<dyn for<'a> Fn(usize, &'a PublicKey, &'a ChainSpec) -> Hash256>;

/// Builds a genesis state as defined by the Eth2 interop procedure (see below).
///
/// Reference:
/// https://github.com/ethereum/eth2.0-pm/tree/6e41fcf383ebeb5125938850d8e9b4e9888389b4/interop/mocked_start
#[derive(Default)]
pub struct InteropGenesisBuilder<E: EthSpec> {
    /// Mapping from validator index to initial balance for each validator.
    ///
    /// If `None`, then the default balance of 32 ETH will be used.
    initial_balance_fn: Option<Box<dyn Fn(usize) -> u64>>,

    /// Mapping from validator index and pubkey to withdrawal credentials for each validator.
    ///
    /// If `None`, then default BLS withdrawal credentials will be used.
    withdrawal_credentials_fn: Option<WithdrawalCredentialsFn>,

    /// The execution payload header to embed in the genesis state.
    execution_payload_header: Option<ExecutionPayloadHeader<E>>,

    /// The depth of the populated part of the VRF trees of the validators, if Pq is active
    /// from genesis.
    ///
    /// If `None`, then `INTEROP_VRF_TREE_DEPTH` will be used.
    vrf_tree_depth: Option<usize>,
}

impl<E: EthSpec> InteropGenesisBuilder<E> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_initial_balance_fn(mut self, initial_balance_fn: Box<dyn Fn(usize) -> u64>) -> Self {
        self.initial_balance_fn = Some(initial_balance_fn);
        self
    }

    pub fn set_withdrawal_credentials_fn(
        mut self,
        withdrawal_credentials_fn: WithdrawalCredentialsFn,
    ) -> Self {
        self.withdrawal_credentials_fn = Some(withdrawal_credentials_fn);
        self
    }

    pub fn set_alternating_eth1_withdrawal_credentials(self) -> Self {
        self.set_withdrawal_credentials_fn(Box::new(alternating_eth1_withdrawal_credentials_fn))
    }

    pub fn set_execution_payload_header(
        self,
        execution_payload_header: ExecutionPayloadHeader<E>,
    ) -> Self {
        self.set_opt_execution_payload_header(Some(execution_payload_header))
    }

    pub fn set_opt_execution_payload_header(
        mut self,
        execution_payload_header: Option<ExecutionPayloadHeader<E>>,
    ) -> Self {
        self.execution_payload_header = execution_payload_header;
        self
    }

    pub fn set_vrf_tree_depth(mut self, vrf_tree_depth: usize) -> Self {
        self.vrf_tree_depth = Some(vrf_tree_depth);
        self
    }

    pub fn build_genesis_state(
        self,
        keypairs: &[Keypair],
        genesis_time: u64,
        eth1_block_hash: Hash256,
        spec: &ChainSpec,
    ) -> Result<BeaconState<E>, String> {
        let pq_at_genesis = spec.pq_fork_epoch == Some(E::genesis_epoch());

        // Generate withdrawal credentials using provided function, or default BLS.
        //
        // From Pq on nothing changes BLS withdrawal credentials, so the default is an execution
        // address if Pq is active from genesis.
        let withdrawal_credentials_fn = self.withdrawal_credentials_fn.unwrap_or_else(|| {
            if pq_at_genesis {
                Box::new(|_, pubkey, spec| eth1_withdrawal_credentials(pubkey, spec))
            } else {
                Box::new(|_, pubkey, spec| bls_withdrawal_credentials(pubkey, spec))
            }
        });

        // If Pq is active from genesis, each validator has the XMSS public key and the VRF root
        // derived from its BLS secret key.
        let pq_data = if pq_at_genesis {
            interop_pq_keys(
                keypairs,
                self.vrf_tree_depth.unwrap_or(INTEROP_VRF_TREE_DEPTH),
            )
            .map_err(|e| format!("Unable to expand interop PQ keys: {e}"))?
            .iter()
            .map(|keys| keys.pq_data())
            .collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };

        let withdrawal_credentials = keypairs
            .iter()
            .map(|key| &key.pk)
            .enumerate()
            .map(|(i, pubkey)| withdrawal_credentials_fn(i, pubkey, spec))
            .collect::<Vec<_>>();

        // Generate initial balances.
        let initial_balance_fn = self
            .initial_balance_fn
            .unwrap_or_else(|| Box::new(|_| spec.max_effective_balance));

        let eth1_timestamp = 2_u64.pow(40);

        let initial_balances = (0..keypairs.len())
            .map(initial_balance_fn)
            .collect::<Vec<_>>();

        let datas = keypairs
            .into_par_iter()
            .zip(withdrawal_credentials.into_par_iter())
            .zip(initial_balances.into_par_iter())
            .map(|((keypair, withdrawal_credentials), amount)| {
                let mut data = DepositData {
                    withdrawal_credentials,
                    pubkey: keypair.pk.clone().into(),
                    amount,
                    signature: Signature::empty().into(),
                };

                data.signature = data.create_signature(&keypair.sk, spec);

                data
            })
            .collect::<Vec<_>>();

        let mut state = initialize_beacon_state_from_eth1_with_pq_data(
            eth1_block_hash,
            eth1_timestamp,
            genesis_deposits(datas, spec)?,
            self.execution_payload_header,
            &pq_data,
            spec,
        )
        .map_err(|e| format!("Unable to initialize genesis state: {:?}", e))?;

        *state.genesis_time_mut() = genesis_time;

        // Invalidate all the caches after all the manual state surgery.
        state
            .drop_all_caches()
            .map_err(|e| format!("Unable to drop caches: {:?}", e))?;

        Ok(state)
    }
}

pub fn interop_genesis_state<E: EthSpec>(
    keypairs: &[Keypair],
    genesis_time: u64,
    eth1_block_hash: Hash256,
    execution_payload_header: Option<ExecutionPayloadHeader<E>>,
    spec: &ChainSpec,
) -> Result<BeaconState<E>, String> {
    InteropGenesisBuilder::new()
        .set_opt_execution_payload_header(execution_payload_header)
        .build_genesis_state(keypairs, genesis_time, eth1_block_hash, spec)
}

fn alternating_eth1_withdrawal_credentials_fn<'a>(
    index: usize,
    pubkey: &'a PublicKey,
    spec: &'a ChainSpec,
) -> Hash256 {
    if index.is_multiple_of(2) {
        bls_withdrawal_credentials(pubkey, spec)
    } else {
        eth1_withdrawal_credentials(pubkey, spec)
    }
}

// returns an interop genesis state except every other
// validator has eth1 withdrawal credentials
pub fn interop_genesis_state_with_eth1<E: EthSpec>(
    keypairs: &[Keypair],
    genesis_time: u64,
    eth1_block_hash: Hash256,
    execution_payload_header: Option<ExecutionPayloadHeader<E>>,
    spec: &ChainSpec,
) -> Result<BeaconState<E>, String> {
    InteropGenesisBuilder::new()
        .set_alternating_eth1_withdrawal_credentials()
        .set_opt_execution_payload_header(execution_payload_header)
        .build_genesis_state(keypairs, genesis_time, eth1_block_hash, spec)
}

#[cfg(test)]
mod test {
    use super::*;
    use types::{Spec, test_utils::generate_deterministic_keypairs};

    type TestEthSpec = Spec;

    #[test]
    fn interop_state() {
        let validator_count = 16;
        let genesis_time = 42;
        let spec = &TestEthSpec::default_spec();

        let keypairs = generate_deterministic_keypairs(validator_count);

        let state = interop_genesis_state::<TestEthSpec>(
            &keypairs,
            genesis_time,
            Hash256::from_slice(DEFAULT_ETH1_BLOCK_HASH),
            None,
            spec,
        )
        .expect("should build state");

        assert_eq!(
            state.eth1_data().unwrap().block_hash,
            Hash256::from_slice(&[0x42; 32]),
            "eth1 block hash should be co-ordinated junk"
        );

        assert_eq!(
            state.genesis_time(),
            genesis_time,
            "genesis time should be as specified"
        );

        for b in state.balances() {
            assert_eq!(
                *b, spec.max_effective_balance,
                "validator balances should be max effective balance"
            );
        }

        for v in state.validators() {
            let creds = v.withdrawal_credentials;
            assert_eq!(
                creds.as_slice()[0],
                spec.bls_withdrawal_prefix_byte,
                "first byte of withdrawal creds should be bls prefix"
            );
            assert_eq!(
                &creds.as_slice()[1..],
                &hash(&v.pubkey.as_ssz_bytes())[1..],
                "rest of withdrawal creds should be pubkey hash"
            )
        }

        assert_eq!(
            state.balances().len(),
            validator_count,
            "validator balances len should be correct"
        );

        assert_eq!(
            state.validators().len(),
            validator_count,
            "validator count should be correct"
        );
    }

    /// Verify the derived `progressive_container` root of a Gloas `BeaconState` against a manual
    /// computation from its 46 field roots (EIP-7688).
    ///
    /// This guards against the `active_fields` attribute silently dropping trailing fields: if
    /// the derive hashed fewer (or more) fields than listed here, the roots would differ.
    #[test]
    fn gloas_state_progressive_container_root() {
        use tree_hash::TreeHash;

        let validator_count = 2 * TestEthSpec::slots_per_epoch() as usize;
        let genesis_time = 42;
        let spec = &types::ForkName::Gloas.make_genesis_spec(TestEthSpec::default_spec());

        let keypairs = generate_deterministic_keypairs(validator_count);

        let mut state = interop_genesis_state::<TestEthSpec>(
            &keypairs,
            genesis_time,
            Hash256::from_slice(DEFAULT_ETH1_BLOCK_HASH),
            None,
            spec,
        )
        .expect("should build state");

        // Apply pending mutations and compute the root via the derived implementation.
        let derived_root = state.canonical_root().expect("should compute root");

        let gloas = state.as_gloas().expect("should be a Gloas state");

        // All 46 spec fields, in container order.
        let field_roots = [
            gloas.genesis_time.tree_hash_root(),
            gloas.genesis_validators_root.tree_hash_root(),
            gloas.slot.tree_hash_root(),
            gloas.fork.tree_hash_root(),
            gloas.latest_block_header.tree_hash_root(),
            gloas.block_roots.tree_hash_root(),
            gloas.state_roots.tree_hash_root(),
            gloas.historical_roots.tree_hash_root(),
            gloas.eth1_data.tree_hash_root(),
            gloas.eth1_data_votes.tree_hash_root(),
            gloas.eth1_deposit_index.tree_hash_root(),
            gloas.validators.tree_hash_root(),
            gloas.balances.tree_hash_root(),
            gloas.randao_mixes.tree_hash_root(),
            gloas.slashings.tree_hash_root(),
            gloas.previous_epoch_participation.tree_hash_root(),
            gloas.current_epoch_participation.tree_hash_root(),
            gloas.justification_bits.tree_hash_root(),
            gloas.previous_justified_checkpoint.tree_hash_root(),
            gloas.current_justified_checkpoint.tree_hash_root(),
            gloas.finalized_checkpoint.tree_hash_root(),
            gloas.inactivity_scores.tree_hash_root(),
            gloas.current_sync_committee.tree_hash_root(),
            gloas.next_sync_committee.tree_hash_root(),
            gloas.latest_block_hash.tree_hash_root(),
            gloas.next_withdrawal_index.tree_hash_root(),
            gloas.next_withdrawal_validator_index.tree_hash_root(),
            gloas.historical_summaries.tree_hash_root(),
            gloas.deposit_requests_start_index.tree_hash_root(),
            gloas.deposit_balance_to_consume.tree_hash_root(),
            gloas.exit_balance_to_consume.tree_hash_root(),
            gloas.earliest_exit_epoch.tree_hash_root(),
            gloas.consolidation_balance_to_consume.tree_hash_root(),
            gloas.earliest_consolidation_epoch.tree_hash_root(),
            gloas.pending_deposits.tree_hash_root(),
            gloas.pending_partial_withdrawals.tree_hash_root(),
            gloas.pending_consolidations.tree_hash_root(),
            gloas.proposer_lookahead.tree_hash_root(),
            gloas.builders.tree_hash_root(),
            gloas.next_withdrawal_builder_index.tree_hash_root(),
            gloas.execution_payload_availability.tree_hash_root(),
            gloas.builder_pending_payments.tree_hash_root(),
            gloas.builder_pending_withdrawals.tree_hash_root(),
            gloas.latest_execution_payload_bid.tree_hash_root(),
            gloas.payload_expected_withdrawals.tree_hash_root(),
            gloas.ptc_window.tree_hash_root(),
        ];
        assert_eq!(field_roots.len(), 46);

        let mut hasher = tree_hash::ProgressiveMerkleHasher::new();
        for root in &field_roots {
            hasher.write(root.as_slice()).unwrap();
        }
        let container_root = hasher.finish().unwrap();

        // `active_fields = [1] * 46`.
        let mut active_fields = [0u8; 32];
        active_fields[..5].fill(0xff);
        active_fields[5] = 0x3f;
        let expected = tree_hash::mix_in_active_fields(&container_root, active_fields);

        assert_eq!(derived_root, expected);
    }

    #[test]
    fn pq_interop_state() {
        use state_processing::{GloasVerificationContext, per_slot_processing};
        use types::{Epoch, Slot};

        // Enough validators for a committee at every slot, of which the PTC is drawn.
        let validator_count = 2 * TestEthSpec::slots_per_epoch() as usize;
        let spec = &types::ForkName::Pq.make_genesis_spec(TestEthSpec::default_spec());
        let keypairs = generate_deterministic_keypairs(validator_count);

        let mut state = InteropGenesisBuilder::<TestEthSpec>::new()
            .set_vrf_tree_depth(6)
            .build_genesis_state(
                &keypairs,
                42,
                Hash256::from_slice(DEFAULT_ETH1_BLOCK_HASH),
                spec,
            )
            .expect("should build state");
        assert!(state.as_pq().is_ok());

        // Every validator has its keys and is in the core of the attesting set, with an
        // execution withdrawal address.
        let keys = interop_pq_keys(&keypairs, 6).unwrap();
        state.build_caches(spec).unwrap();
        let attesting_set = state.get_attesting_set(Epoch::new(0)).unwrap();
        assert_eq!(attesting_set.core().len(), validator_count);
        assert!(attesting_set.orbit().is_empty());
        for (index, keys) in keys.iter().enumerate() {
            assert_eq!(
                state.get_validator_xmss_pubkey(index).unwrap(),
                keys.xmss_pubkey()
            );
            assert_eq!(
                state.get_validator_vrf_root(index).unwrap(),
                keys.vrf_root()
            );
            assert!(
                state
                    .get_validator(index)
                    .unwrap()
                    .has_execution_withdrawal_credential(spec)
            );
        }
        assert_eq!(
            state
                .get_active_validator_indices(Epoch::new(0), spec)
                .unwrap(),
            (0..validator_count).collect::<Vec<_>>()
        );
        assert_eq!(
            state.get_total_active_balance().unwrap(),
            validator_count as u64 * spec.max_effective_balance
        );

        // Proposers and payload timeliness committees are drawn from the validators.
        let slots_per_epoch = TestEthSpec::slots_per_epoch();
        for slot in (0..slots_per_epoch).map(Slot::new) {
            assert!(state.get_beacon_proposer_index(slot, spec).unwrap() < validator_count);
            let ptc = state.get_ptc(slot, spec).unwrap();
            assert_eq!(ptc.0.len(), TestEthSpec::ptc_size_pq());
            assert!(ptc.0.iter().all(|&index| index < validator_count));
        }

        // The state advances through empty epochs, and the attesting set stays.
        for _ in 0..3 * slots_per_epoch {
            per_slot_processing(
                &mut state,
                None,
                GloasVerificationContext::FullVerification,
                spec,
            )
            .unwrap();
        }
        assert_eq!(state.current_epoch(), Epoch::new(3));
        assert_eq!(
            state.get_attesting_set(Epoch::new(3)).unwrap().core().len(),
            validator_count
        );
        assert_eq!(
            state
                .get_active_validator_indices(Epoch::new(3), spec)
                .unwrap()
                .len(),
            validator_count
        );
        let proposer = state.get_beacon_proposer_index(state.slot(), spec).unwrap();
        assert!(proposer < validator_count);
    }

    /// A Pq genesis state that is read back from its SSZ encoding, as a node that starts from a
    /// `genesis.ssz` reads it, is the state that was written.
    #[test]
    fn pq_interop_state_is_read_back_from_ssz() {
        use types::Epoch;

        let slots_per_epoch = TestEthSpec::slots_per_epoch();
        let validator_count = 2 * slots_per_epoch as usize;
        let mut spec = types::ForkName::Pq.make_genesis_spec(TestEthSpec::default_spec());
        spec.core_size = slots_per_epoch;
        spec.orbit_size = slots_per_epoch / 2;
        let spec = &spec;
        let keypairs = generate_deterministic_keypairs(validator_count);

        let mut state = InteropGenesisBuilder::<TestEthSpec>::new()
            .set_vrf_tree_depth(6)
            .build_genesis_state(
                &keypairs,
                42,
                Hash256::from_slice(DEFAULT_ETH1_BLOCK_HASH),
                spec,
            )
            .expect("should build state");
        let bytes = state.as_ssz_bytes();

        let mut decoded =
            BeaconState::<TestEthSpec>::from_ssz_bytes(&bytes, spec).expect("should decode");
        assert!(decoded.as_pq().is_ok());
        assert_eq!(decoded.as_ssz_bytes(), bytes);
        assert_eq!(
            decoded.update_tree_hash_cache().unwrap(),
            state.update_tree_hash_cache().unwrap()
        );
        assert_eq!(
            decoded.genesis_validators_root(),
            state.genesis_validators_root()
        );

        // The caches that a node builds on the state it starts from.
        state.build_caches(spec).unwrap();
        decoded.build_caches(spec).unwrap();
        for epoch in [0, 1].map(Epoch::new) {
            assert_eq!(
                decoded.get_attesting_set(epoch).unwrap(),
                state.get_attesting_set(epoch).unwrap()
            );
            assert_eq!(
                decoded.get_active_validator_indices(epoch, spec).unwrap(),
                state.get_active_validator_indices(epoch, spec).unwrap()
            );
        }
        assert_eq!(
            decoded.get_validator_xmss_pubkey(0).unwrap(),
            state.get_validator_xmss_pubkey(0).unwrap()
        );
        assert_eq!(
            decoded.get_validator_vrf_root(0).unwrap(),
            state.get_validator_vrf_root(0).unwrap()
        );
    }

    /// With more validators than `CORE_SIZE`, the genesis attesting sets have a core of that
    /// size and an orbit drawn from the others, and so do the sets of the epochs after.
    #[test]
    fn pq_interop_state_with_orbit() {
        use state_processing::{GloasVerificationContext, per_slot_processing};
        use types::Epoch;

        let slots_per_epoch = TestEthSpec::slots_per_epoch();
        let validator_count = 2 * slots_per_epoch as usize;
        let mut spec = types::ForkName::Pq.make_genesis_spec(TestEthSpec::default_spec());
        // A committee at every slot, of which the PTC is drawn.
        spec.core_size = slots_per_epoch;
        spec.orbit_size = slots_per_epoch / 2;
        let spec = &spec;
        let keypairs = generate_deterministic_keypairs(validator_count);

        let mut state = InteropGenesisBuilder::<TestEthSpec>::new()
            .set_vrf_tree_depth(6)
            .build_genesis_state(
                &keypairs,
                42,
                Hash256::from_slice(DEFAULT_ETH1_BLOCK_HASH),
                spec,
            )
            .expect("should build state");
        state.build_caches(spec).unwrap();

        let check_attesting_set = |state: &BeaconState<TestEthSpec>, epoch: u64| {
            let attesting_set = state.get_attesting_set(Epoch::new(epoch)).unwrap();
            assert_eq!(attesting_set.core().len() as u64, spec.core_size);
            assert_eq!(attesting_set.orbit().len() as u64, spec.orbit_size);
            assert_eq!(
                attesting_set.orbit_candidate_count,
                validator_count as u64 - spec.core_size
            );
            assert!(
                attesting_set
                    .orbit()
                    .iter()
                    .all(|validator_index| !attesting_set.is_core(*validator_index))
            );
            // The orbit is in the order of the validator indices, the core in rank order.
            assert!(attesting_set.orbit().is_sorted());
        };
        check_attesting_set(&state, 0);
        check_attesting_set(&state, 1);
        assert_eq!(
            state.get_attesting_set(Epoch::new(0)).unwrap().core(),
            state.get_attesting_set(Epoch::new(1)).unwrap().core()
        );
        assert_eq!(
            state.get_total_active_balance().unwrap(),
            (spec.core_size + spec.orbit_size) * spec.max_effective_balance
        );
        assert_eq!(state.core_entry_balance().unwrap(), 0);

        // The state advances through empty epochs with an attesting set for each.
        for _ in 0..3 * slots_per_epoch {
            per_slot_processing(
                &mut state,
                None,
                GloasVerificationContext::FullVerification,
                spec,
            )
            .unwrap();
        }
        assert_eq!(state.current_epoch(), Epoch::new(3));
        for epoch in 2..=4 {
            check_attesting_set(&state, epoch);
        }
        assert!(state.get_attesting_set(Epoch::new(1)).is_err());
        assert_eq!(
            state
                .get_active_validator_indices(Epoch::new(3), spec)
                .unwrap()
                .len() as u64,
            spec.core_size + spec.orbit_size
        );
    }

    #[test]
    fn interop_state_with_eth1() {
        let validator_count = 16;
        let genesis_time = 42;
        let spec = &TestEthSpec::default_spec();

        let keypairs = generate_deterministic_keypairs(validator_count);

        let state = interop_genesis_state_with_eth1::<TestEthSpec>(
            &keypairs,
            genesis_time,
            Hash256::from_slice(DEFAULT_ETH1_BLOCK_HASH),
            None,
            spec,
        )
        .expect("should build state");

        assert_eq!(
            state.eth1_data().unwrap().block_hash,
            Hash256::from_slice(&[0x42; 32]),
            "eth1 block hash should be co-ordinated junk"
        );

        assert_eq!(
            state.genesis_time(),
            genesis_time,
            "genesis time should be as specified"
        );

        for b in state.balances() {
            assert_eq!(
                *b, spec.max_effective_balance,
                "validator balances should be max effective balance"
            );
        }

        for (index, v) in state.validators().iter().enumerate() {
            let withdrawal_credientials = v.withdrawal_credentials;
            let creds = withdrawal_credientials.as_slice();
            if index % 2 == 0 {
                assert_eq!(
                    creds[0], spec.bls_withdrawal_prefix_byte,
                    "first byte of withdrawal creds should be bls prefix"
                );
                assert_eq!(
                    &creds[1..],
                    &hash(&v.pubkey.as_ssz_bytes())[1..],
                    "rest of withdrawal creds should be pubkey hash"
                );
            } else {
                assert_eq!(
                    creds[0], spec.eth1_address_withdrawal_prefix_byte,
                    "first byte of withdrawal creds should be eth1 prefix"
                );
                assert_eq!(
                    creds[1..12],
                    [0u8; 11],
                    "bytes [1:12] of withdrawal creds must be zero"
                );
                assert_eq!(
                    &creds[12..],
                    &hash(&v.pubkey.as_ssz_bytes())[0..20],
                    "rest of withdrawal creds should be first 20 bytes of pubkey hash"
                )
            }
        }

        assert_eq!(
            state.balances().len(),
            validator_count,
            "validator balances len should be correct"
        );

        assert_eq!(
            state.validators().len(),
            validator_count,
            "validator count should be correct"
        );
    }
}
