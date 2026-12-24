use crate::task_spawner::{Priority, TaskSpawner};
use crate::utils::{
    ChainFilter, EthV1Filter, NetworkTxFilter, OptionalConsensusVersionHeaderFilter,
    ResponseFilter, TaskSpawnerFilter,
};
use crate::version::{
    ResponseIncludesVersion, V1, V2, add_consensus_version_header, add_ssz_content_type_header,
    beacon_response, unsupported_version_rejection,
};
use crate::{sync_committees, utils};
use beacon_chain::observed_operations::ObservationOutcome;
use beacon_chain::payload_attestation_verification::Error as PayloadAttestationError;
use beacon_chain::{BeaconChain, BeaconChainTypes};
use bytes::Bytes;
use context_deserialize::ContextDeserialize;
use eth2::CONSENSUS_VERSION_HEADER;
use eth2::types::{
    Accept, AttestationPoolQuery, EndpointVersion, Failure, GenericResponse,
    PayloadAttestationMessages, PayloadAttestationPoolQuery, SingleAttestations,
};
use lighthouse_network::PubsubMessage;
use network::NetworkMessage;
use operation_pool::ReceivedPreCapella;
use serde::{Deserialize, Serialize};
use slot_clock::SlotClock;
use ssz::{Decode, Encode};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedSender;
use tracing::{debug, error, info, warn};
use types::{
    Attestation, AttestationData, AttesterSlashing, ForkName, PayloadAttestationMessage,
    PayloadAttestationMessageIzar, ProposerSlashing, ProposerSlashingIzar,
    SignedBlsToExecutionChange, SignedVoluntaryExit, SyncCommitteeMessage,
};
use warp::filters::BoxedFilter;
use warp::http::response::Builder;
use warp::{Filter, Reply};
use warp_utils::reject::convert_rejection;

pub type BeaconPoolPathFilter<T> = BoxedFilter<(
    TaskSpawner<<T as BeaconChainTypes>::EthSpec>,
    Arc<BeaconChain<T>>,
)>;
pub type BeaconPoolPathV2Filter<T> = BoxedFilter<(
    TaskSpawner<<T as BeaconChainTypes>::EthSpec>,
    Arc<BeaconChain<T>>,
)>;
pub type BeaconPoolPathAnyFilter<T> = BoxedFilter<(
    EndpointVersion,
    TaskSpawner<<T as BeaconChainTypes>::EthSpec>,
    Arc<BeaconChain<T>>,
)>;

/// POST beacon/pool/bls_to_execution_changes
pub fn post_beacon_pool_bls_to_execution_changes<T: BeaconChainTypes>(
    network_tx_filter: &NetworkTxFilter<T>,
    beacon_pool_path: &BeaconPoolPathFilter<T>,
) -> ResponseFilter {
    beacon_pool_path
        .clone()
        .and(warp::path("bls_to_execution_changes"))
        .and(warp::path::end())
        .and(warp_utils::json::json())
        .and(network_tx_filter.clone())
        .then(
            |task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             address_changes: Vec<SignedBlsToExecutionChange>,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    utils::reject_if_removed_in_izar_now(&chain, "BLS to execution changes")?;
                    let mut failures = vec![];

                    for (index, address_change) in address_changes.into_iter().enumerate() {
                        let validator_index = address_change.message.validator_index;

                        match chain.verify_bls_to_execution_change_for_http_api(address_change) {
                            Ok(ObservationOutcome::New(verified_address_change)) => {
                                let validator_index =
                                    verified_address_change.as_inner().message.validator_index;
                                let address = verified_address_change
                                    .as_inner()
                                    .message
                                    .to_execution_address;

                                // New to P2P *and* op pool, gossip immediately if post-Capella.
                                let received_pre_capella =
                                    if chain.current_slot_is_post_capella().unwrap_or(false) {
                                        ReceivedPreCapella::No
                                    } else {
                                        ReceivedPreCapella::Yes
                                    };
                                if matches!(received_pre_capella, ReceivedPreCapella::No) {
                                    utils::publish_pubsub_message(
                                        &network_tx,
                                        PubsubMessage::BlsToExecutionChange(Box::new(
                                            verified_address_change.as_inner().clone(),
                                        )),
                                    )?;
                                }

                                // Import to op pool (may return `false` if there's a race).
                                let imported = chain.import_bls_to_execution_change(
                                    verified_address_change,
                                    received_pre_capella,
                                );

                                info!(
                                    %validator_index,
                                    ?address,
                                    published =
                                        matches!(received_pre_capella, ReceivedPreCapella::No),
                                    imported,
                                    "Processed BLS to execution change"
                                );
                            }
                            Ok(ObservationOutcome::AlreadyKnown) => {
                                debug!(%validator_index, "BLS to execution change already known");
                            }
                            Err(e) => {
                                warn!(
                                    validator_index,
                                    reason = ?e,
                                    source = "HTTP",
                                    "Invalid BLS to execution change"
                                );
                                failures.push(Failure::new(index, format!("invalid: {e:?}")));
                            }
                        }
                    }

                    if failures.is_empty() {
                        Ok(())
                    } else {
                        Err(warp_utils::reject::indexed_bad_request(
                            "some BLS to execution changes failed to verify".into(),
                            failures,
                        ))
                    }
                })
            },
        )
        .boxed()
}

/// GET beacon/pool/bls_to_execution_changes
pub fn get_beacon_pool_bls_to_execution_changes<T: BeaconChainTypes>(
    beacon_pool_path: &BeaconPoolPathFilter<T>,
) -> ResponseFilter {
    beacon_pool_path
        .clone()
        .and(warp::path("bls_to_execution_changes"))
        .and(warp::path::end())
        .then(
            |task_spawner: TaskSpawner<T::EthSpec>, chain: Arc<BeaconChain<T>>| {
                task_spawner.blocking_json_task(Priority::P1, move || {
                    let address_changes = chain.op_pool.get_all_bls_to_execution_changes();
                    Ok(GenericResponse::from(address_changes))
                })
            },
        )
        .boxed()
}

/// POST beacon/pool/sync_committees
pub fn post_beacon_pool_sync_committees<T: BeaconChainTypes>(
    network_tx_filter: &NetworkTxFilter<T>,
    beacon_pool_path: &BeaconPoolPathFilter<T>,
) -> ResponseFilter {
    beacon_pool_path
        .clone()
        .and(warp::path("sync_committees"))
        .and(warp::path::end())
        .and(warp_utils::json::json())
        .and(network_tx_filter.clone())
        .then(
            |task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             signatures: Vec<SyncCommitteeMessage>,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    utils::reject_if_removed_in_izar_now(&chain, "sync committee messages")?;
                    sync_committees::process_sync_committee_signatures(
                        signatures, network_tx, &chain,
                    )?;
                    Ok(GenericResponse::from(()))
                })
            },
        )
        .boxed()
}

/// GET beacon/pool/voluntary_exits
pub fn get_beacon_pool_voluntary_exits<T: BeaconChainTypes>(
    beacon_pool_path: &BeaconPoolPathFilter<T>,
) -> ResponseFilter {
    beacon_pool_path
        .clone()
        .and(warp::path("voluntary_exits"))
        .and(warp::path::end())
        .then(
            |task_spawner: TaskSpawner<T::EthSpec>, chain: Arc<BeaconChain<T>>| {
                task_spawner.blocking_json_task(Priority::P1, move || {
                    let attestations = chain.op_pool.get_all_voluntary_exits();
                    Ok(GenericResponse::from(attestations))
                })
            },
        )
        .boxed()
}

/// POST beacon/pool/voluntary_exits
pub fn post_beacon_pool_voluntary_exits<T: BeaconChainTypes>(
    network_tx_filter: &NetworkTxFilter<T>,
    beacon_pool_path: &BeaconPoolPathFilter<T>,
) -> ResponseFilter {
    beacon_pool_path
        .clone()
        .and(warp::path("voluntary_exits"))
        .and(warp::path::end())
        .and(warp_utils::json::json())
        .and(network_tx_filter.clone())
        .then(
            |task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             exit: SignedVoluntaryExit,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    // From Izar on a voluntary exit is an execution request.
                    utils::reject_if_removed_in_izar_now(&chain, "signed voluntary exits")?;
                    let outcome = chain
                        .verify_voluntary_exit_for_gossip(exit.clone())
                        .map_err(|e| {
                            warp_utils::reject::object_invalid(format!(
                                "gossip verification failed: {:?}",
                                e
                            ))
                        })?;

                    // Notify the validator monitor.
                    chain
                        .validator_monitor
                        .read()
                        .register_api_voluntary_exit(&exit.message);

                    if let ObservationOutcome::New(exit) = outcome {
                        utils::publish_pubsub_message(
                            &network_tx,
                            PubsubMessage::VoluntaryExit(Box::new(exit.clone().into_inner())),
                        )?;

                        chain.import_voluntary_exit(exit);
                    }

                    Ok(())
                })
            },
        )
        .boxed()
}

/// A proposer slashing as the pool endpoints take it: with the BLS signatures of its headers,
/// or with their XMSS signatures from Izar on. The two differ in the length of the signatures.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum AnyProposerSlashing {
    Bls(Box<ProposerSlashing>),
    Izar(Box<ProposerSlashingIzar>),
}

/// The proposer slashings of the pool, as the fork at the current slot signs them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum AnyProposerSlashings {
    Bls(Vec<ProposerSlashing>),
    Izar(Vec<ProposerSlashingIzar>),
}

/// GET beacon/pool/proposer_slashings
pub fn get_beacon_pool_proposer_slashings<T: BeaconChainTypes>(
    beacon_pool_path: &BeaconPoolPathFilter<T>,
) -> ResponseFilter {
    beacon_pool_path
        .clone()
        .and(warp::path("proposer_slashings"))
        .and(warp::path::end())
        .then(
            |task_spawner: TaskSpawner<T::EthSpec>, chain: Arc<BeaconChain<T>>| {
                task_spawner.blocking_json_task(Priority::P1, move || {
                    let slashings = if utils::izar_enabled_now(&chain) {
                        AnyProposerSlashings::Izar(chain.op_pool.get_all_proposer_slashings_izar())
                    } else {
                        AnyProposerSlashings::Bls(chain.op_pool.get_all_proposer_slashings())
                    };
                    Ok(GenericResponse::from(slashings))
                })
            },
        )
        .boxed()
}

/// POST beacon/pool/proposer_slashings
pub fn post_beacon_pool_proposer_slashings<T: BeaconChainTypes>(
    network_tx_filter: &NetworkTxFilter<T>,
    beacon_pool_path: &BeaconPoolPathFilter<T>,
) -> ResponseFilter {
    beacon_pool_path
        .clone()
        .and(warp::path("proposer_slashings"))
        .and(warp::path::end())
        .and(warp_utils::json::json())
        .and(network_tx_filter.clone())
        .then(
            |task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             slashing: AnyProposerSlashing,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    // The chain refuses a slashing whose signatures are not those of the fork
                    // at the current slot.
                    let slashing = match slashing {
                        AnyProposerSlashing::Bls(slashing) => *slashing,
                        AnyProposerSlashing::Izar(slashing) => {
                            return post_proposer_slashing_izar(&chain, *slashing, &network_tx);
                        }
                    };
                    let outcome = chain
                        .verify_proposer_slashing_for_gossip(slashing.clone())
                        .map_err(|e| {
                            warp_utils::reject::object_invalid(format!(
                                "gossip verification failed: {:?}",
                                e
                            ))
                        })?;

                    // Notify the validator monitor.
                    chain
                        .validator_monitor
                        .read()
                        .register_api_proposer_slashing(&slashing);

                    if let ObservationOutcome::New(slashing) = outcome {
                        utils::publish_pubsub_message(
                            &network_tx,
                            PubsubMessage::ProposerSlashing(Box::new(
                                slashing.clone().into_inner(),
                            )),
                        )?;

                        chain.import_proposer_slashing(slashing);
                    }

                    Ok(())
                })
            },
        )
        .boxed()
}

/// Verifies a proposer slashing of the Izar fork as gossip does, publishes it and adds it to the
/// operation pool.
fn post_proposer_slashing_izar<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    slashing: ProposerSlashingIzar,
    network_tx: &UnboundedSender<NetworkMessage<T::EthSpec>>,
) -> Result<(), warp::Rejection> {
    let outcome = chain
        .verify_proposer_slashing_izar_for_gossip(slashing.clone())
        .map_err(|e| {
            warp_utils::reject::object_invalid(format!("gossip verification failed: {:?}", e))
        })?;

    // Notify the validator monitor.
    chain
        .validator_monitor
        .read()
        .register_api_proposer_slashing_izar(&slashing);

    if let ObservationOutcome::New(slashing) = outcome {
        utils::publish_pubsub_message(
            network_tx,
            PubsubMessage::ProposerSlashingIzar(Box::new(slashing.clone().into_inner())),
        )?;

        chain.import_proposer_slashing_izar(slashing);
    }

    Ok(())
}

/// GET beacon/pool/attester_slashings
pub fn get_beacon_pool_attester_slashings<T: BeaconChainTypes>(
    beacon_pool_path_any: &BeaconPoolPathAnyFilter<T>,
) -> ResponseFilter {
    beacon_pool_path_any
        .clone()
        .and(warp::path("attester_slashings"))
        .and(warp::path::end())
        .then(
            |endpoint_version: EndpointVersion,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>| {
                task_spawner.blocking_response_task(Priority::P1, move || {
                    let slashings = chain.op_pool.get_all_attester_slashings();

                    // Use the current slot to find the fork version, and convert all messages to the
                    // current fork's format. This is to ensure consistent message types matching
                    // `Eth-Consensus-Version`.
                    let current_slot =
                        chain
                            .slot_clock
                            .now()
                            .ok_or(warp_utils::reject::custom_server_error(
                                "unable to read slot clock".to_string(),
                            ))?;
                    let fork_name = chain.spec.fork_name_at_slot::<T::EthSpec>(current_slot);
                    let slashings = slashings
                        .into_iter()
                        .filter(|slashing| {
                            if fork_name.izar_enabled() {
                                matches!(slashing, AttesterSlashing::Izar(_))
                            } else if fork_name.gloas_enabled() {
                                matches!(slashing, AttesterSlashing::Gloas(_))
                            } else if fork_name.electra_enabled() {
                                matches!(slashing, AttesterSlashing::Electra(_))
                            } else {
                                matches!(slashing, AttesterSlashing::Base(_))
                            }
                        })
                        .collect::<Vec<_>>();

                    let require_version = match endpoint_version {
                        V1 => ResponseIncludesVersion::No,
                        V2 => ResponseIncludesVersion::Yes(fork_name),
                        _ => return Err(unsupported_version_rejection(endpoint_version)),
                    };

                    let res = beacon_response(require_version, &slashings);
                    Ok(add_consensus_version_header(
                        warp::reply::json(&res).into_response(),
                        fork_name,
                    ))
                })
            },
        )
        .boxed()
}

// POST beacon/pool/attester_slashings
pub fn post_beacon_pool_attester_slashings<T: BeaconChainTypes>(
    network_tx_filter: &NetworkTxFilter<T>,
    beacon_pool_path_any: &BeaconPoolPathAnyFilter<T>,
) -> ResponseFilter {
    beacon_pool_path_any
        .clone()
        .and(warp::path("attester_slashings"))
        .and(warp::path::end())
        .and(warp_utils::json::json())
        .and(warp::header::optional::<ForkName>(CONSENSUS_VERSION_HEADER))
        .and(network_tx_filter.clone())
        .then(
            // V1 and V2 are identical except V2 has a consensus version header in the request.
            // The header (or, failing that, the fork at the current wall-clock slot) decides which
            // slashing variant to deserialize: from Gloas onwards (EIP-7688) the variants are
            // structurally identical in JSON but merkleize differently, so untagged deserialization
            // cannot distinguish them. The chain refuses a variant whose signatures are not those
            // of the fork at the current slot: XMSS signatures from Izar on, BLS signatures before.
            |_endpoint_version: EndpointVersion,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             slashing_json: serde_json::Value,
             consensus_version: Option<ForkName>,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    let fork_name = match consensus_version {
                        Some(fork_name) => fork_name,
                        None => chain
                            .slot_clock
                            .now()
                            .map(|slot| chain.spec.fork_name_at_slot::<T::EthSpec>(slot))
                            .ok_or_else(|| {
                                warp_utils::reject::custom_server_error(
                                    "unable to read slot clock".to_string(),
                                )
                            })?,
                    };
                    let slashing = AttesterSlashing::<T::EthSpec>::context_deserialize(
                        &slashing_json,
                        fork_name,
                    )
                    .map_err(|e| {
                        warp_utils::reject::custom_bad_request(format!(
                            "invalid attester slashing: {e:?}"
                        ))
                    })?;
                    let outcome = chain
                        .verify_attester_slashing_for_gossip(slashing.clone())
                        .map_err(|e| {
                            warp_utils::reject::object_invalid(format!(
                                "gossip verification failed: {:?}",
                                e
                            ))
                        })?;

                    // Notify the validator monitor.
                    chain
                        .validator_monitor
                        .read()
                        .register_api_attester_slashing(slashing.to_ref());

                    if let ObservationOutcome::New(slashing) = outcome {
                        utils::publish_pubsub_message(
                            &network_tx,
                            PubsubMessage::AttesterSlashing(Box::new(
                                slashing.clone().into_inner(),
                            )),
                        )?;

                        chain.import_attester_slashing(slashing);
                    }

                    Ok(())
                })
            },
        )
        .boxed()
}

/// GET beacon/pool/attestations?committee_index,slot
pub fn get_beacon_pool_attestations<T: BeaconChainTypes>(
    beacon_pool_path_any: &BeaconPoolPathAnyFilter<T>,
) -> ResponseFilter {
    beacon_pool_path_any
        .clone()
        .and(warp::path("attestations"))
        .and(warp::path::end())
        .and(warp::query::<AttestationPoolQuery>())
        .then(
            |endpoint_version: EndpointVersion,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             query: AttestationPoolQuery| {
                task_spawner.blocking_response_task(Priority::P1, move || {
                    let query_filter = |data: &AttestationData, committee_indices: HashSet<u64>| {
                        query.slot.is_none_or(|slot| slot == data.slot)
                            && query
                                .committee_index
                                .is_none_or(|index| committee_indices.contains(&index))
                    };

                    let mut attestations = chain.op_pool.get_filtered_attestations(query_filter);
                    attestations.extend(
                        chain
                            .naive_aggregation_pool
                            .read()
                            .iter()
                            .filter(|&att| {
                                query_filter(att.data(), att.get_committee_indices_map())
                            })
                            .cloned(),
                    );
                    // Use the current slot to find the fork version, and convert all messages to the
                    // current fork's format. This is to ensure consistent message types matching
                    // `Eth-Consensus-Version`.
                    let current_slot =
                        chain
                            .slot_clock
                            .now()
                            .ok_or(warp_utils::reject::custom_server_error(
                                "unable to read slot clock".to_string(),
                            ))?;
                    let fork_name = chain.spec.fork_name_at_slot::<T::EthSpec>(current_slot);
                    let attestations = attestations
                        .into_iter()
                        .filter(|att| {
                            if fork_name.gloas_enabled() {
                                matches!(att, Attestation::Gloas(_))
                            } else if fork_name.electra_enabled() {
                                matches!(att, Attestation::Electra(_))
                            } else {
                                matches!(att, Attestation::Base(_))
                            }
                        })
                        .collect::<Vec<_>>();

                    let require_version = match endpoint_version {
                        V1 => ResponseIncludesVersion::No,
                        V2 => ResponseIncludesVersion::Yes(fork_name),
                        _ => return Err(unsupported_version_rejection(endpoint_version)),
                    };

                    let res = beacon_response(require_version, &attestations);
                    Ok(add_consensus_version_header(
                        warp::reply::json(&res).into_response(),
                        fork_name,
                    ))
                })
            },
        )
        .boxed()
}

pub fn post_beacon_pool_attestations_v2<T: BeaconChainTypes>(
    network_tx_filter: &NetworkTxFilter<T>,
    optional_consensus_version_header_filter: OptionalConsensusVersionHeaderFilter,
    beacon_pool_path_v2: &BeaconPoolPathV2Filter<T>,
) -> ResponseFilter {
    beacon_pool_path_v2
        .clone()
        .and(warp::path("attestations"))
        .and(warp::path::end())
        .and(warp_utils::json::json::<SingleAttestations>())
        .and(optional_consensus_version_header_filter)
        .and(network_tx_filter.clone())
        .then(
            |task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             attestations: SingleAttestations,
             _fork_name: Option<ForkName>,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>| async move {
                // The attestations of the Izar fork carry XMSS signatures. An attestation whose
                // signature is not of the scheme of the fork of its slot fails verification.
                let result = match attestations {
                    SingleAttestations::Bls(attestations) => {
                        crate::publish_attestations::publish_attestations(
                            task_spawner,
                            chain,
                            attestations,
                            network_tx,
                            true,
                        )
                        .await
                    }
                    SingleAttestations::Izar(attestations) => {
                        crate::publish_attestations::publish_attestations(
                            task_spawner,
                            chain,
                            attestations,
                            network_tx,
                            true,
                        )
                        .await
                    }
                }
                .map(|()| warp::reply::json(&()));
                convert_rejection(result).await
            },
        )
        .boxed()
}

/// GET beacon/pool/payload_attestations?slot
pub fn get_beacon_pool_payload_attestations<T: BeaconChainTypes>(
    beacon_pool_path: &BeaconPoolPathFilter<T>,
) -> ResponseFilter {
    beacon_pool_path
        .clone()
        .and(warp::path("payload_attestations"))
        .and(warp::path::end())
        .and(warp::query::<PayloadAttestationPoolQuery>())
        .and(warp::header::optional::<Accept>("accept"))
        .then(
            |task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             query: PayloadAttestationPoolQuery,
             accept_header: Option<Accept>| {
                task_spawner.blocking_response_task(Priority::P1, move || {
                    let payload_attestations = chain.op_pool.get_all_payload_attestations(|data| {
                        query.slot.is_none_or(|slot| data.slot == slot)
                    });

                    // Hardcode Gloas: using the current slot's fork would return Fulu before the
                    // Gloas fork, and the response fork becomes ambiguous once the pool holds
                    // payload attestations from multiple forks. Revisit when Heze is added.
                    let fork_name = ForkName::Gloas;

                    match accept_header {
                        Some(Accept::Ssz) => Builder::new()
                            .status(200)
                            .body(payload_attestations.as_ssz_bytes())
                            .map(add_ssz_content_type_header)
                            .map_err(|e| {
                                warp_utils::reject::custom_server_error(format!(
                                    "failed to create response: {}",
                                    e
                                ))
                            }),
                        _ => {
                            let res = beacon_response(
                                ResponseIncludesVersion::Yes(fork_name),
                                &payload_attestations,
                            );
                            Ok(warp::reply::json(&res).into_response())
                        }
                    }
                    .map(|resp| add_consensus_version_header(resp, fork_name))
                })
            },
        )
        .boxed()
}

/// POST beacon/pool/payload_attestations (JSON)
pub fn post_beacon_pool_payload_attestations<T: BeaconChainTypes>(
    network_tx_filter: &NetworkTxFilter<T>,
    optional_consensus_version_header_filter: OptionalConsensusVersionHeaderFilter,
    beacon_pool_path: &BeaconPoolPathFilter<T>,
) -> ResponseFilter {
    beacon_pool_path
        .clone()
        .and(warp::path("payload_attestations"))
        .and(warp::path::end())
        .and(warp_utils::json::json())
        .and(optional_consensus_version_header_filter)
        .and(network_tx_filter.clone())
        .then(
            |task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             messages: PayloadAttestationMessages,
             _fork_name: Option<ForkName>,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>| {
                task_spawner.blocking_json_task(Priority::P0, move || match messages {
                    PayloadAttestationMessages::Bls(messages) => {
                        publish_payload_attestation_messages(&chain, &network_tx, messages)
                    }
                    PayloadAttestationMessages::Izar(messages) => {
                        publish_payload_attestation_messages_izar(&chain, &network_tx, messages)
                    }
                })
            },
        )
        .boxed()
}

/// POST beacon/pool/payload_attestations (SSZ)
pub fn post_beacon_pool_payload_attestations_ssz<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    task_spawner_filter: TaskSpawnerFilter<T>,
    chain_filter: ChainFilter<T>,
    network_tx_filter: NetworkTxFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("beacon"))
        .and(warp::path("pool"))
        .and(warp::path("payload_attestations"))
        .and(warp::path::end())
        .and(warp::body::bytes())
        .and(task_spawner_filter)
        .and(chain_filter)
        .and(network_tx_filter)
        .then(
            |body_bytes: Bytes,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    // A payload attestation message is for the current slot, so the fork of
                    // that slot says which signature scheme the messages of the body use.
                    let izar_enabled = chain.slot().is_ok_and(|current_slot| {
                        chain
                            .spec
                            .fork_name_at_slot::<T::EthSpec>(current_slot)
                            .izar_enabled()
                    });
                    if izar_enabled {
                        let messages = decode_ssz_items::<PayloadAttestationMessageIzar>(
                            &body_bytes,
                            "PayloadAttestationMessage",
                        )?;
                        return publish_payload_attestation_messages_izar(
                            &chain,
                            &network_tx,
                            messages,
                        );
                    }

                    let messages = decode_ssz_items::<PayloadAttestationMessage>(
                        &body_bytes,
                        "PayloadAttestationMessage",
                    )?;
                    publish_payload_attestation_messages(&chain, &network_tx, messages)
                })
            },
        )
        .boxed()
}

/// The items of fixed-size type `I` that `bytes` concatenates.
fn decode_ssz_items<I: Decode + Encode>(
    bytes: &[u8],
    type_name: &str,
) -> Result<Vec<I>, warp::Rejection> {
    let item_len = <I as Encode>::ssz_fixed_len();
    if !bytes.len().is_multiple_of(item_len) {
        return Err(warp_utils::reject::custom_bad_request(format!(
            "SSZ body length {} is not a multiple of {type_name} size {item_len}",
            bytes.len(),
        )));
    }
    bytes
        .chunks(item_len)
        .map(|chunk| {
            I::from_ssz_bytes(chunk)
                .map_err(|e| warp_utils::reject::custom_bad_request(format!("invalid SSZ: {e:?}")))
        })
        .collect()
}

/// Verifies the payload attestation messages of the Izar fork as gossip does, publishes them and
/// applies them to fork choice. Blocks carry no payload attestations from Izar on, so there is
/// no pool for them.
fn publish_payload_attestation_messages_izar<T: BeaconChainTypes>(
    chain: &Arc<BeaconChain<T>>,
    network_tx: &UnboundedSender<NetworkMessage<T::EthSpec>>,
    messages: Vec<PayloadAttestationMessageIzar>,
) -> Result<(), warp::Rejection> {
    let mut failures = vec![];
    let mut num_already_known = 0;

    for (index, message) in messages.into_iter().enumerate() {
        match chain.verify_payload_attestation_message_izar_for_gossip(message.clone()) {
            Ok(verified) => {
                utils::publish_pubsub_message(
                    network_tx,
                    PubsubMessage::PayloadAttestationIzar(Box::new(message)),
                )?;

                if let Err(e) =
                    chain.apply_payload_attestation_message_izar_to_fork_choice(&verified)
                {
                    warn!(
                        error = ?e,
                        request_index = index,
                        "Payload attestation invalid for fork choice"
                    );
                }
            }
            Err(PayloadAttestationError::PriorPayloadAttestationMessageKnown { .. }) => {
                num_already_known += 1;
            }
            Err(e) => {
                error!(
                    error = ?e,
                    request_index = index,
                    "Failure verifying payload attestation for gossip"
                );
                failures.push(Failure::new(index, format!("{e:?}")));
            }
        }
    }

    if num_already_known > 0 {
        debug!(
            count = num_already_known,
            "Some payload attestations already known"
        );
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(warp_utils::reject::indexed_bad_request(
            "error processing payload attestations".to_string(),
            failures,
        ))
    }
}

fn publish_payload_attestation_messages<T: BeaconChainTypes>(
    chain: &Arc<BeaconChain<T>>,
    network_tx: &UnboundedSender<NetworkMessage<T::EthSpec>>,
    messages: Vec<PayloadAttestationMessage>,
) -> Result<(), warp::Rejection> {
    let mut failures = vec![];
    let mut num_already_known = 0;

    for (index, message) in messages.into_iter().enumerate() {
        match chain.verify_payload_attestation_message_for_gossip(message.clone()) {
            Ok(verified) => {
                utils::publish_pubsub_message(
                    network_tx,
                    PubsubMessage::PayloadAttestation(Box::new(message)),
                )?;

                if let Err(e) = chain.apply_payload_attestation_to_fork_choice(
                    verified.indexed_payload_attestation(),
                    verified.ptc(),
                ) {
                    warn!(
                        error = ?e,
                        request_index = index,
                        "Payload attestation invalid for fork choice"
                    );
                }

                if let Err(e) = chain.add_payload_attestation_to_pool(&verified) {
                    warn!(
                        reason = ?e,
                        "Failed to add payload attestation to pool"
                    );
                }
            }
            Err(PayloadAttestationError::PriorPayloadAttestationMessageKnown { .. }) => {
                num_already_known += 1;
            }
            // TODO(gloas): requeue for reprocessing like attestations do.
            Err(e) => {
                error!(
                    error = ?e,
                    request_index = index,
                    "Failure verifying payload attestation for gossip"
                );
                failures.push(Failure::new(index, format!("{e:?}")));
            }
        }
    }

    if num_already_known > 0 {
        debug!(
            count = num_already_known,
            "Some payload attestations already known"
        );
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(warp_utils::reject::indexed_bad_request(
            "error processing payload attestations".to_string(),
            failures,
        ))
    }
}
