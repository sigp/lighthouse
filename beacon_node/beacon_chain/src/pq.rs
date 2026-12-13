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

impl<T: crate::BeaconChainTypes> crate::BeaconChain<T> {
    pub fn wap_duties(&self) -> Option<prover_scheduler::WapDuties<T::EthSpec>> {
        self.config.wap_covering_proof?;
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
