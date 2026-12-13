use crate::chain_config::PqProverConfig;
use pq_prover::{ProverBackend, ReferenceBackend};
use prover_scheduler::ProverScheduler;
use std::sync::Arc;
use types::EthSpec;

pub(crate) mod attestation_preparation;
pub(crate) mod common_measurement;
pub(crate) mod duties;
pub(crate) mod measurement;
pub(crate) mod observer_merge;
pub(crate) mod prover_scheduler;
pub(crate) mod signature_pool;

/// Fingerprint exactly the ordered assignment used for preparation or signature
/// validation. Same slot, committee number and bit length alone cannot prove this.
pub(crate) fn assignment_hash(members: &[usize]) -> types::Hash256 {
    let bytes: Vec<u8> = members
        .iter()
        .flat_map(|index| (*index as u64).to_le_bytes())
        .collect();
    types::Hash256::from_slice(&ethereum_hashing::hash(&bytes))
}

/// This branch runs the experiment only on pq-devnet-4. Devnets 2, 3 and 4
/// share CONFIG_NAME, chain ID and validators. The two fork versions below
/// identify the WAP network in network-configs/devnet-4/metadata/config.yaml.
pub(crate) fn covering_enabled<E: EthSpec>(spec: &types::ChainSpec) -> bool {
    WAGGLE_PUSH_PHASE.is_zero()
        && WAGGLE_REQUEST_DELAY.is_zero()
        && E::slots_per_epoch() == 32
        && spec.genesis_fork_version == [0x10, 0x30, 0x88, 0x02]
        && spec.pq_fork_version == [0xe0, 0x30, 0x88, 0x02]
        && spec.pq_fork_epoch == Some(types::Epoch::new(0))
        && spec.deposit_chain_id == 708_091_750
}

impl<T: crate::BeaconChainTypes> crate::BeaconChain<T> {
    pub fn wap_duties(&self) -> Option<prover_scheduler::WapDuties<T::EthSpec>> {
        if !covering_enabled::<T::EthSpec>(&self.spec) {
            return None;
        }
        Some(self.pq_provers.as_ref()?.scheduler.subscribe_wap())
    }
}

pub(crate) struct Provers<E: EthSpec> {
    pub(crate) aggregate: Arc<dyn ProverBackend>,
    pub(crate) block: Arc<dyn ProverBackend>,
    pub(crate) scheduler: Arc<ProverScheduler<E>>,
    local_duties: duties::LocalDuties,
}

impl<E: EthSpec> Provers<E> {
    pub(crate) fn connect(config: &PqProverConfig) -> Result<Self, String> {
        match config {
            PqProverConfig::Reference => Ok(Self {
                aggregate: Arc::new(ReferenceBackend),
                block: Arc::new(ReferenceBackend),
                scheduler: Arc::default(),
                local_duties: duties::LocalDuties::default(),
            }),
            PqProverConfig::InProcess { threads } => {
                let backend = Arc::new(
                    pq_prover::InProcessBackend::new(*threads, 2)
                        .map_err(|error| format!("Unable to initialize leanVM: {error}"))?,
                );
                tracing::info!(
                    leanvm_revision = pq_prover::LEANVM_REV,
                    protocol_version = backend.protocol_version(),
                    configured_threads = threads,
                    "Initialized in-process PQ prover"
                );
                Ok(Self {
                    aggregate: backend.clone(),
                    block: backend,
                    scheduler: Arc::default(),
                    local_duties: duties::LocalDuties::default(),
                })
            }
        }
    }
}

// The native WOOF topic service and its measurement context use the same effective policy.
pub const WAGGLE_PUSH_PHASE: std::time::Duration = std::time::Duration::from_millis(0);
pub const WAGGLE_REQUEST_DELAY: std::time::Duration = std::time::Duration::from_millis(0);

#[cfg(test)]
mod tests {
    use super::covering_enabled;
    use types::{ChainSpec, Epoch, MainnetEthSpec, MinimalEthSpec};

    #[test]
    fn wap_schedule_activates_only_on_the_announce_pull_devnet_without_flags() {
        let mut spec = ChainSpec::mainnet();
        assert!(!covering_enabled::<MainnetEthSpec>(&spec));
        spec.config_name = Some("testnet".to_string());
        spec.deposit_chain_id = 708_091_750;
        spec.pq_fork_epoch = Some(Epoch::new(0));
        for (genesis, pq, active) in [
            (0x10770090_u32, 0xe0770090_u32, false),
            (0x10397780, 0xe0397780, false),
            (0x10308802, 0xe0308802, true),
        ] {
            spec.genesis_fork_version = genesis.to_be_bytes();
            spec.pq_fork_version = pq.to_be_bytes();
            assert_eq!(covering_enabled::<MainnetEthSpec>(&spec), active);
        }
        assert!(!covering_enabled::<MinimalEthSpec>(&spec));
        spec.pq_fork_epoch = None;
        assert!(!covering_enabled::<MainnetEthSpec>(&spec));
    }
}
