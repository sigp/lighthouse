use super::common::{load_config, testing_spec_with_config};
use super::*;
use crate::bls_setting::BlsSetting;
use crate::case_result::compare_beacon_state_results_without_caches;
use crate::decode::{ssz_decode_state, yaml_decode_file};
use crate::type_name;
use serde::Deserialize;
use state_processing::EpochProcessingError;
use state_processing::common::update_progressive_balances_cache::initialize_progressive_balances_cache;
use state_processing::epoch_cache::initialize_epoch_cache;
use state_processing::per_epoch_processing::capella::process_historical_summaries_update;
use state_processing::per_epoch_processing::effective_balance_updates::{
    process_effective_balance_updates, process_effective_balance_updates_slow,
};
use state_processing::per_epoch_processing::pq::{
    exit_unseated_entrants, process_preregistration_expiry, process_seat_updates,
};
use state_processing::per_epoch_processing::process_epoch;
use state_processing::per_epoch_processing::single_pass::{
    SinglePassConfig, process_epoch_single_pass, process_proposer_lookahead, process_ptc_window,
};
use state_processing::per_epoch_processing::{
    altair, base,
    historical_roots_update::process_historical_roots_update,
    process_registry_updates, process_registry_updates_slow, process_slashings,
    process_slashings_slow,
    resets::{process_eth1_data_reset, process_randao_mixes_reset, process_slashings_reset},
};
use std::marker::PhantomData;
use types::BeaconState;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Metadata {
    pub description: Option<String>,
    pub bls_setting: Option<BlsSetting>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(bound = "E: EthSpec")]
pub struct EpochProcessing<E: EthSpec, T: EpochTransition<E>> {
    pub path: PathBuf,
    pub metadata: Metadata,
    pub config: Option<types::Config>,
    pub pre: BeaconState<E>,
    pub post: Option<BeaconState<E>>,
    pub pre_epoch: Option<BeaconState<E>>,
    pub post_epoch: Option<BeaconState<E>>,
    #[serde(skip_deserializing)]
    _phantom: PhantomData<T>,
}

pub trait EpochTransition<E: EthSpec>: TypeName + Debug + Sync {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError>;
}

#[derive(Debug)]
pub struct JustificationAndFinalization;
#[derive(Debug)]
pub struct RewardsAndPenalties;
#[derive(Debug)]
pub struct RegistryUpdates;
#[derive(Debug)]
pub struct Slashings;
#[derive(Debug)]
pub struct Eth1DataReset;
#[derive(Debug)]
pub struct PendingBalanceDeposits;
#[derive(Debug)]
pub struct PendingDepositsChurn;
#[derive(Debug)]
pub struct PendingConsolidations;
#[derive(Debug)]
pub struct EffectiveBalanceUpdates;
#[derive(Debug)]
pub struct SlashingsReset;
#[derive(Debug)]
pub struct RandaoMixesReset;
#[derive(Debug)]
pub struct HistoricalRootsUpdate;
#[derive(Debug)]
pub struct HistoricalSummariesUpdate;
#[derive(Debug)]
pub struct ParticipationRecordUpdates;
#[derive(Debug)]
pub struct SyncCommitteeUpdates;
#[derive(Debug)]
pub struct InactivityUpdates;
#[derive(Debug)]
pub struct ParticipationFlagUpdates;
#[derive(Debug)]
pub struct ProposerLookahead;
#[derive(Debug)]
pub struct PtcWindow;
#[derive(Debug)]
pub struct BuilderPendingPayments;
#[derive(Debug)]
pub struct ReserveRewards;
#[derive(Debug)]
pub struct SeatUpdates;
#[derive(Debug)]
pub struct ExitUnseatedEntrants;
#[derive(Debug)]
pub struct PreregistrationExpiry;

type_name!(
    JustificationAndFinalization,
    "justification_and_finalization"
);
type_name!(RewardsAndPenalties, "rewards_and_penalties");
type_name!(RegistryUpdates, "registry_updates");
type_name!(Slashings, "slashings");
type_name!(Eth1DataReset, "eth1_data_reset");
type_name!(PendingBalanceDeposits, "pending_deposits");
type_name!(PendingDepositsChurn, "pending_deposits_churn");
type_name!(PendingConsolidations, "pending_consolidations");
type_name!(EffectiveBalanceUpdates, "effective_balance_updates");
type_name!(SlashingsReset, "slashings_reset");
type_name!(RandaoMixesReset, "randao_mixes_reset");
type_name!(HistoricalRootsUpdate, "historical_roots_update");
type_name!(HistoricalSummariesUpdate, "historical_summaries_update");
type_name!(ParticipationRecordUpdates, "participation_record_updates");
type_name!(SyncCommitteeUpdates, "sync_committee_updates");
type_name!(InactivityUpdates, "inactivity_updates");
type_name!(ParticipationFlagUpdates, "participation_flag_updates");
type_name!(ProposerLookahead, "proposer_lookahead");
type_name!(PtcWindow, "ptc_window");
type_name!(BuilderPendingPayments, "builder_pending_payments");
type_name!(ReserveRewards, "reserve_rewards");
type_name!(SeatUpdates, "seat_updates");
type_name!(ExitUnseatedEntrants, "exit_unseated_entrants");
type_name!(PreregistrationExpiry, "preregistration_expiry");

impl<E: EthSpec> EpochTransition<E> for JustificationAndFinalization {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        if state.fork_name_unchecked().altair_enabled() {
            initialize_progressive_balances_cache(state, spec)?;
            let justification_and_finalization_state =
                altair::process_justification_and_finalization(state)?;
            justification_and_finalization_state.apply_changes_to_state(state);
            Ok(())
        } else {
            let mut validator_statuses = base::ValidatorStatuses::new(state, spec)?;
            validator_statuses.process_attestations(state)?;
            let justification_and_finalization_state =
                base::process_justification_and_finalization(
                    state,
                    &validator_statuses.total_balances,
                    spec,
                )?;
            justification_and_finalization_state.apply_changes_to_state(state);
            Ok(())
        }
    }
}

impl<E: EthSpec> EpochTransition<E> for RewardsAndPenalties {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        if state.fork_name_unchecked().altair_enabled() {
            altair::process_rewards_and_penalties_slow(state, spec)
        } else {
            let mut validator_statuses = base::ValidatorStatuses::new(state, spec)?;
            validator_statuses.process_attestations(state)?;
            base::process_rewards_and_penalties(state, &validator_statuses, spec)
        }
    }
}

impl<E: EthSpec> EpochTransition<E> for RegistryUpdates {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        initialize_epoch_cache(state, spec)?;

        if let BeaconState::Base(_) = state {
            process_registry_updates(state, spec)
        } else {
            process_registry_updates_slow(state, spec)
        }
    }
}

impl<E: EthSpec> EpochTransition<E> for Slashings {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        if state.fork_name_unchecked().altair_enabled() {
            process_slashings_slow(state, spec)?;
        } else {
            let mut validator_statuses = base::ValidatorStatuses::new(state, spec)?;
            validator_statuses.process_attestations(state)?;
            process_slashings(
                state,
                validator_statuses.total_balances.current_epoch(),
                spec,
            )?;
        }
        Ok(())
    }
}

impl<E: EthSpec> EpochTransition<E> for Eth1DataReset {
    fn run(state: &mut BeaconState<E>, _spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        process_eth1_data_reset(state)
    }
}

impl<E: EthSpec> EpochTransition<E> for PendingBalanceDeposits {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        process_epoch_single_pass(
            state,
            spec,
            SinglePassConfig {
                pending_deposits: true,
                ..SinglePassConfig::disable_all()
            },
        )
        .map(|_| ())
    }
}

impl<E: EthSpec> EpochTransition<E> for PendingDepositsChurn {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        process_epoch_single_pass(
            state,
            spec,
            SinglePassConfig {
                pending_deposits: true,
                ..SinglePassConfig::disable_all()
            },
        )
        .map(|_| ())
    }
}

impl<E: EthSpec> EpochTransition<E> for PendingConsolidations {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        initialize_epoch_cache(state, spec)?;
        process_epoch_single_pass(
            state,
            spec,
            SinglePassConfig {
                pending_consolidations: true,
                ..SinglePassConfig::disable_all()
            },
        )
        .map(|_| ())
    }
}

impl<E: EthSpec> EpochTransition<E> for EffectiveBalanceUpdates {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        if let BeaconState::Base(_) = state {
            process_effective_balance_updates(state, spec)
        } else {
            process_effective_balance_updates_slow(state, spec)
        }
    }
}

impl<E: EthSpec> EpochTransition<E> for SlashingsReset {
    fn run(state: &mut BeaconState<E>, _spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        process_slashings_reset(state)
    }
}

impl<E: EthSpec> EpochTransition<E> for RandaoMixesReset {
    fn run(state: &mut BeaconState<E>, _spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        process_randao_mixes_reset(state)
    }
}

impl<E: EthSpec> EpochTransition<E> for HistoricalRootsUpdate {
    fn run(state: &mut BeaconState<E>, _spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        match state {
            BeaconState::Base(_) | BeaconState::Altair(_) | BeaconState::Bellatrix(_) => {
                process_historical_roots_update(state)
            }
            _ => Ok(()),
        }
    }
}

impl<E: EthSpec> EpochTransition<E> for HistoricalSummariesUpdate {
    fn run(state: &mut BeaconState<E>, _spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        if state.fork_name_unchecked().capella_enabled() {
            process_historical_summaries_update(state)
        } else {
            Ok(())
        }
    }
}

impl<E: EthSpec> EpochTransition<E> for ParticipationRecordUpdates {
    fn run(state: &mut BeaconState<E>, _spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        if let BeaconState::Base(_) = state {
            base::process_participation_record_updates(state)
        } else {
            Ok(())
        }
    }
}

impl<E: EthSpec> EpochTransition<E> for SyncCommitteeUpdates {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        if state.fork_name_unchecked().altair_enabled() {
            altair::process_sync_committee_updates(state, spec)
        } else {
            Ok(())
        }
    }
}

impl<E: EthSpec> EpochTransition<E> for InactivityUpdates {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        if state.fork_name_unchecked().altair_enabled() {
            altair::process_inactivity_updates_slow(state, spec)
        } else {
            Ok(())
        }
    }
}

impl<E: EthSpec> EpochTransition<E> for ParticipationFlagUpdates {
    fn run(state: &mut BeaconState<E>, _: &ChainSpec) -> Result<(), EpochProcessingError> {
        if state.fork_name_unchecked().altair_enabled() {
            altair::process_participation_flag_updates(state)
        } else {
            Ok(())
        }
    }
}

impl<E: EthSpec> EpochTransition<E> for ProposerLookahead {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        if state.fork_name_unchecked().fulu_enabled() {
            process_proposer_lookahead(state, spec)
        } else {
            Ok(())
        }
    }
}

impl<E: EthSpec> EpochTransition<E> for PtcWindow {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        if state.fork_name_unchecked().gloas_enabled() {
            process_ptc_window(state, spec).map(|_| ())
        } else {
            Ok(())
        }
    }
}

impl<E: EthSpec> EpochTransition<E> for BuilderPendingPayments {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        process_epoch_single_pass(
            state,
            spec,
            SinglePassConfig {
                builder_pending_payments: true,
                ..SinglePassConfig::disable_all()
            },
        )
        .map(|_| ())
    }
}

impl<E: EthSpec> EpochTransition<E> for ReserveRewards {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        process_epoch_single_pass(
            state,
            spec,
            SinglePassConfig {
                reserve_rewards: true,
                ..SinglePassConfig::disable_all()
            },
        )
        .map(|_| ())
    }
}

impl<E: EthSpec> EpochTransition<E> for SeatUpdates {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        state.build_total_active_balance_cache(spec)?;
        state.update_pq_registration_cache()?;
        process_seat_updates(state, spec)
    }
}

impl<E: EthSpec> EpochTransition<E> for ExitUnseatedEntrants {
    fn run(state: &mut BeaconState<E>, spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        state.update_pq_registration_cache()?;
        exit_unseated_entrants(state, spec)
    }
}

impl<E: EthSpec> EpochTransition<E> for PreregistrationExpiry {
    fn run(state: &mut BeaconState<E>, _spec: &ChainSpec) -> Result<(), EpochProcessingError> {
        process_preregistration_expiry(state)
    }
}

impl<E: EthSpec, T: EpochTransition<E>> LoadCase for EpochProcessing<E, T> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        let config = load_config::<E>(path, fork_name)?;
        let spec = &testing_spec_with_config::<E>(fork_name, config.as_ref())?;
        let metadata_path = path.join("meta.yaml");
        let metadata: Metadata = if metadata_path.is_file() {
            yaml_decode_file(&metadata_path)?
        } else {
            Metadata::default()
        };
        let pre = ssz_decode_state(&path.join("pre.ssz_snappy"), spec)?;
        let post_file = path.join("post.ssz_snappy");
        let post = if post_file.is_file() {
            Some(ssz_decode_state(&post_file, spec)?)
        } else {
            None
        };

        let pre_epoch_file = path.join("pre_epoch.ssz_snappy");
        let pre_epoch = if pre_epoch_file.is_file() {
            Some(ssz_decode_state(&pre_epoch_file, spec)?)
        } else {
            None
        };
        let post_epoch_file = path.join("post_epoch.ssz_snappy");
        let post_epoch = if post_epoch_file.is_file() {
            Some(ssz_decode_state(&post_epoch_file, spec)?)
        } else {
            None
        };

        Ok(Self {
            path: path.into(),
            metadata,
            config,
            pre,
            post,
            pre_epoch,
            post_epoch,
            _phantom: PhantomData,
        })
    }
}

impl<E: EthSpec, T: EpochTransition<E>> Case for EpochProcessing<E, T> {
    fn description(&self) -> String {
        self.metadata.description.clone().unwrap_or_default()
    }

    fn is_enabled_for_fork(fork_name: ForkName) -> bool {
        if !fork_name.altair_enabled()
            && (T::name() == "sync_committee_updates"
                || T::name() == "inactivity_updates"
                || T::name() == "participation_flag_updates")
        {
            return false;
        }

        if fork_name.altair_enabled() && T::name() == "participation_record_updates" {
            return false;
        }

        if !fork_name.capella_enabled() && T::name() == "historical_summaries_update" {
            return false;
        }

        if fork_name.capella_enabled() && T::name() == "historical_roots_update" {
            return false;
        }

        if !fork_name.electra_enabled()
            && (T::name() == "pending_consolidations" || T::name() == "pending_deposits")
        {
            return false;
        }

        if !fork_name.fulu_enabled() && T::name() == "proposer_lookahead" {
            return false;
        }

        if !fork_name.gloas_enabled()
            && (T::name() == "builder_pending_payments"
                || T::name() == "ptc_window"
                || T::name() == "pending_deposits_churn")
        {
            return false;
        }

        // The `eth1_data` votes (EIP-8015) and the sync committees are removed in Pq.
        if fork_name.pq_enabled()
            && (T::name() == "eth1_data_reset" || T::name() == "sync_committee_updates")
        {
            return false;
        }

        if !fork_name.pq_enabled()
            && (T::name() == "reserve_rewards"
                || T::name() == "seat_updates"
                || T::name() == "exit_unseated_entrants"
                || T::name() == "preregistration_expiry")
        {
            return false;
        }

        true
    }

    fn result(&self, _case_index: usize, fork_name: ForkName) -> Result<(), Error> {
        self.metadata.bls_setting.unwrap_or_default().check()?;

        let spec = &testing_spec_with_config::<E>(fork_name, self.config.as_ref())?;
        let mut pre_state = self.pre.clone();

        // Processing requires the committee caches.
        pre_state.build_all_committee_caches(spec).unwrap();

        // Proposer index computation (e.g. proposer lookahead) requires the slashings cache post-Gloas
        pre_state.build_slashings_cache().unwrap();
        // ... and the registrations from Pq on.
        pre_state.update_pq_registration_cache().unwrap();

        let mut state = pre_state.clone();
        let mut expected = self.post.clone();

        let mut result = T::run(&mut state, spec).map(|_| state);

        compare_beacon_state_results_without_caches(&mut result, &mut expected)?;

        if let Some(pre_epoch_state) = &self.pre_epoch {
            // fake_crypto aggregates pubkeys to INFINITY_PUBLIC_KEY, so a transition that rotates
            // the sync committee can't reproduce `post_epoch`. Covered by the blst run.
            let rotates_sync_committee = pre_epoch_state.fork_name_unchecked().altair_enabled()
                && pre_epoch_state.next_epoch().unwrap().as_u64()
                    % spec.epochs_per_sync_committee_period.as_u64()
                    == 0;

            let skip_full_epoch_transition =
                cfg!(feature = "fake_crypto") && rotates_sync_committee;

            if !skip_full_epoch_transition {
                let mut pre_epoch_state = pre_epoch_state.clone();
                // No `post_epoch` means the spec expects the transition to abort (the `invalid_*` cases).
                let mut expected_post_epoch_state = self.post_epoch.clone();

                // Proposer index computation (e.g. proposer lookahead) requires the slashings cache post-Gloas
                pre_epoch_state.build_slashings_cache().unwrap();

                let mut result = process_epoch(&mut pre_epoch_state, spec).map(|_| pre_epoch_state);
                compare_beacon_state_results_without_caches(
                    &mut result,
                    &mut expected_post_epoch_state,
                )
                .map_err(|e| Error::NotEqual(format!("full epoch transition: {e:?}")))?;
            }
        }

        Ok(())
    }
}
