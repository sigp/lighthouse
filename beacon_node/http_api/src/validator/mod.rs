use crate::produce_block::{
    produce_blinded_block_v2, produce_block_v2, produce_block_v3, produce_block_v4,
};
use crate::task_spawner::{Priority, TaskSpawner};
use crate::utils::{
    AggregateDisseminationFilter, AnyVersionFilter, ChainFilter, EthV1Filter, NetworkTxFilter,
    NotWhileSyncingFilter, ResponseFilter, TaskSpawnerFilter, ValidatorSubscriptionTxFilter,
    publish_network_message_with_fork,
};
use crate::version::{V1, V2, V3, add_ssz_content_type_header, unsupported_version_rejection};
use crate::{StateId, attester_duties, metrics, proposer_duties, ptc_duties, sync_committees};
use beacon_chain::attestation_verification::{VerifiedAttestation, WapVerification};
use beacon_chain::inclusion_list_store::InsertOutcome;
use beacon_chain::inclusion_list_verification::InclusionListVerificationError;
use beacon_chain::proposer_preferences_verification::ProposerPreferencesError;
use beacon_chain::{AttestationError, BeaconChain, BeaconChainError, BeaconChainTypes};
use bytes::Bytes;
use context_deserialize::ContextDeserialize;
use eth2::types::{
    Accept, BeaconCommitteeSubscription, BuilderConfig, BuilderPreferenceEntry, EndpointVersion,
    Failure, GenericResponse, MAX_SUBMITTED_BUILDER_PREFERENCES, StandardLivenessResponseData,
    StateId as CoreStateId, ValidatorAggregateAttestationQuery, ValidatorAttestationDataQuery,
    ValidatorBlocksQuery, ValidatorBlocksV4Query, ValidatorIndexData,
    ValidatorPayloadAttestationDataQuery, ValidatorStatus,
};
use eth2::{CONSENSUS_VERSION_HEADER, CONTENT_TYPE_HEADER, SSZ_CONTENT_TYPE_HEADER};
use lighthouse_network::PubsubMessage;
use network::{
    AggregateDisseminationSenders, NetworkMessage, NewAggregate, ValidatorSubscriptionMessage,
};
use reqwest::StatusCode;
use slot_clock::SlotClock;
use ssz::{Decode, Encode};
use std::sync::Arc;
use tokio::sync::mpsc::{Sender, UnboundedSender};
use tokio::sync::oneshot;
use tracing::{debug, error, info, warn};
use types::{
    Epoch, EthSpec, ForkName, ProposerPreparationData, SignedAggregateAndProof,
    SignedContributionAndProof, SignedInclusionList, SignedProposerPreferences,
    SignedProposerPreferencesGloas, SignedProposerPreferencesPq, SignedValidatorRegistrationData,
    Slot, SyncContributionData, ValidatorSubscription,
};
use warp::{Filter, Rejection, Reply, http::response::Builder};
use warp_utils::reject::convert_rejection;

pub mod execution_payload_envelopes;

// GET validator/sync_committee_contribution
pub fn get_validator_sync_committee_contribution<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    chain_filter: ChainFilter<T>,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("sync_committee_contribution"))
        .and(warp::path::end())
        .and(warp::query::<SyncContributionData>())
        .and(not_while_syncing_filter)
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .then(
            |sync_committee_data: SyncContributionData,
             not_synced_filter: Result<(), Rejection>,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    not_synced_filter?;
                    chain
                        .get_aggregated_sync_committee_contribution(&sync_committee_data)
                        .map_err(|e| {
                            warp_utils::reject::custom_bad_request(format!(
                                "unable to fetch sync contribution: {:?}",
                                e
                            ))
                        })?
                        .map(GenericResponse::from)
                        .ok_or_else(|| {
                            warp_utils::reject::custom_not_found(
                                "no matching sync contribution found".to_string(),
                            )
                        })
                })
            },
        )
        .boxed()
}

// POST validator/duties/sync/{epoch}
pub fn post_validator_duties_sync<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    chain_filter: ChainFilter<T>,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("duties"))
        .and(warp::path("sync"))
        .and(warp::path::param::<Epoch>().or_else(|_| async {
            Err(warp_utils::reject::custom_bad_request(
                "Invalid epoch".to_string(),
            ))
        }))
        .and(warp::path::end())
        .and(not_while_syncing_filter)
        .and(warp_utils::json::json())
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .then(
            |epoch: Epoch,
             not_synced_filter: Result<(), Rejection>,
             indices: ValidatorIndexData,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    not_synced_filter?;
                    sync_committees::sync_committee_duties(epoch, &indices.0, &chain)
                })
            },
        )
        .boxed()
}

// POST validator/duties/attester/{epoch}
pub fn post_validator_duties_attester<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    chain_filter: ChainFilter<T>,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("duties"))
        .and(warp::path("attester"))
        .and(warp::path::param::<Epoch>().or_else(|_| async {
            Err(warp_utils::reject::custom_bad_request(
                "Invalid epoch".to_string(),
            ))
        }))
        .and(warp::path::end())
        .and(not_while_syncing_filter.clone())
        .and(warp_utils::json::json())
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .then(
            |epoch: Epoch,
             not_synced_filter: Result<(), Rejection>,
             indices: ValidatorIndexData,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    not_synced_filter?;
                    let duties = attester_duties::attester_duties(epoch, &indices.0, &chain)?;
                    chain.refresh_pq_attester_duties(epoch, &indices.0);
                    Ok(duties)
                })
            },
        )
        .boxed()
}

// POST validator/duties/ptc/{epoch}
pub fn post_validator_duties_ptc<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    chain_filter: ChainFilter<T>,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("duties"))
        .and(warp::path("ptc"))
        .and(warp::path::param::<Epoch>().or_else(|_| async {
            Err(warp_utils::reject::custom_bad_request(
                "Invalid epoch".to_string(),
            ))
        }))
        .and(warp::path::end())
        .and(not_while_syncing_filter.clone())
        .and(warp_utils::json::json())
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .then(
            |epoch: Epoch,
             not_synced_filter: Result<(), Rejection>,
             indices: ValidatorIndexData,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    not_synced_filter?;
                    ptc_duties::ptc_duties(epoch, &indices.0, &chain)
                })
            },
        )
        .boxed()
}

// GET validator/aggregate_attestation?attestation_data_root,slot
pub fn get_validator_aggregate_attestation<T: BeaconChainTypes>(
    any_version: AnyVersionFilter,
    chain_filter: ChainFilter<T>,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    any_version
        .and(warp::path("validator"))
        .and(warp::path("aggregate_attestation"))
        .and(warp::path::end())
        .and(warp::query::<ValidatorAggregateAttestationQuery>())
        .and(not_while_syncing_filter.clone())
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .and(warp::header::optional::<Accept>("accept"))
        .then(
            |endpoint_version: EndpointVersion,
             query: ValidatorAggregateAttestationQuery,
             not_synced_filter: Result<(), Rejection>,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             accept_header: Option<Accept>| async move {
                if not_synced_filter.is_ok()
                    && endpoint_version == V2
                    && query.wait_for_pq == Some(true)
                    && chain.spec.fork_name_at_slot::<T::EthSpec>(query.slot) == ForkName::Pq
                    && let Some(committee) = query.committee_index
                {
                    chain
                        .wait_for_pq_aggregate(
                            query.slot,
                            query.attestation_data_root,
                            committee,
                            query.aggregator_position.unwrap_or(0),
                            query.validator_index,
                        )
                        .await;
                }
                task_spawner
                    .blocking_response_task(Priority::P0, move || {
                        not_synced_filter?;
                        crate::aggregate_attestation::get_aggregate_attestation(
                            query,
                            endpoint_version,
                            chain,
                            accept_header,
                        )
                    })
                    .await
            },
        )
        .boxed()
}

// GET validator/attestation_data?slot,committee_index
pub fn get_validator_attestation_data<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    chain_filter: ChainFilter<T>,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("attestation_data"))
        .and(warp::path::end())
        .and(warp::query::<ValidatorAttestationDataQuery>())
        .and(not_while_syncing_filter.clone())
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .and(warp::header::optional::<Accept>("accept"))
        .then(
            |query: ValidatorAttestationDataQuery,
             not_synced_filter: Result<(), Rejection>,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             accept_header: Option<Accept>| {
                task_spawner.blocking_response_task(Priority::P0, move || {
                    not_synced_filter?;

                    let current_slot = chain.slot().map_err(warp_utils::reject::unhandled_error)?;

                    // allow a tolerance of one slot to account for clock skew
                    if query.slot > current_slot + 1 {
                        return Err(warp_utils::reject::custom_bad_request(format!(
                            "request slot {} is more than one slot past the current slot {}",
                            query.slot, current_slot
                        )));
                    }

                    // Always use committee_index 0 regardless of the query parameter, since
                    // attestation data does not depend on the committee index post-Electra.

                    // capture the attestation data first
                    let attestation_data = chain
                        .produce_unaggregated_attestation(query.slot, 0)
                        .map(|attestation| attestation.data().clone())
                        .map_err(warp_utils::reject::unhandled_error)?;

                    match accept_header {
                        Some(Accept::Ssz) => Builder::new()
                            .status(200)
                            .body(attestation_data.as_ssz_bytes())
                            .map(add_ssz_content_type_header)
                            .map_err(|e| {
                                warp_utils::reject::custom_server_error(format!(
                                    "failed to create response: {}",
                                    e
                                ))
                            }),
                        _ => Ok(warp::reply::json(&GenericResponse::from(attestation_data))
                            .into_response()),
                    }
                })
            },
        )
        .boxed()
}

// GET validator/payload_attestation_data?slot
pub fn get_validator_payload_attestation_data<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    chain_filter: ChainFilter<T>,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    use eth2::beacon_response::{EmptyMetadata, ForkVersionedResponse};
    use ssz::Encode;

    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("payload_attestation_data"))
        .and(warp::path::end())
        .and(warp::query::<ValidatorPayloadAttestationDataQuery>())
        .and(warp::header::optional::<Accept>("accept"))
        .and(not_while_syncing_filter)
        .and(task_spawner_filter)
        .and(chain_filter)
        .then(
            |query: ValidatorPayloadAttestationDataQuery,
             accept_header: Option<Accept>,
             not_synced_filter: Result<(), Rejection>,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>| {
                task_spawner.blocking_response_task(Priority::P0, move || {
                    not_synced_filter?;

                    let slot = query.slot;
                    let fork_name = chain.spec.fork_name_at_slot::<T::EthSpec>(slot);

                    // Payload attestations are only valid for Gloas and later forks
                    if !fork_name.gloas_enabled() {
                        return Err(warp_utils::reject::custom_bad_request(format!(
                            "Payload attestations are not supported for fork: {fork_name}"
                        )));
                    }

                    let payload_attestation_data =
                        match chain.produce_payload_attestation_data(slot) {
                            Ok(data) => data,
                            // VC can skip the payload attestation if there is no block at that slot
                            Err(BeaconChainError::NoBlockForSlot(_)) => {
                                return Ok(StatusCode::NO_CONTENT.into_response());
                            }
                            Err(e @ BeaconChainError::InvalidSlot(_)) => {
                                return Err(warp_utils::reject::custom_bad_request(format!(
                                    "Unable to produce payload attestation data: {e:?}"
                                )));
                            }
                            Err(e) => {
                                return Err(warp_utils::reject::custom_server_error(format!(
                                    "Unable to produce payload attestation data: {e:?}"
                                )));
                            }
                        };

                    match accept_header {
                        Some(Accept::Ssz) => Builder::new()
                            .status(200)
                            .header("Content-Type", "application/octet-stream")
                            .header("Eth-Consensus-Version", fork_name.to_string())
                            .body(payload_attestation_data.as_ssz_bytes())
                            .map(|res| res.into_response())
                            .map_err(|e| {
                                warp_utils::reject::custom_server_error(format!(
                                    "Failed to build SSZ response: {e}"
                                ))
                            }),
                        _ => {
                            let json_response = ForkVersionedResponse {
                                version: fork_name,
                                metadata: EmptyMetadata {},
                                data: payload_attestation_data,
                            };
                            Builder::new()
                                .status(200)
                                .header("Content-Type", "application/json")
                                .header("Eth-Consensus-Version", fork_name.to_string())
                                .body(serde_json::to_string(&json_response).map_err(|e| {
                                    warp_utils::reject::custom_server_error(format!(
                                        "Failed to serialize response: {e}"
                                    ))
                                })?)
                                .map(|res| res.into_response())
                                .map_err(|e| {
                                    warp_utils::reject::custom_server_error(format!(
                                        "Failed to build JSON response: {e}"
                                    ))
                                })
                        }
                    }
                })
            },
        )
        .boxed()
}

// GET validator/blinded_blocks/{slot}
pub fn get_validator_blinded_blocks<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    chain_filter: ChainFilter<T>,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("blinded_blocks"))
        .and(warp::path::param::<Slot>().or_else(|_| async {
            Err(warp_utils::reject::custom_bad_request(
                "Invalid slot".to_string(),
            ))
        }))
        .and(warp::path::end())
        .and(not_while_syncing_filter.clone())
        .and(warp::query::<ValidatorBlocksQuery>())
        .and(warp::header::optional::<Accept>("accept"))
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .then(
            |slot: Slot,
             not_synced_filter: Result<(), Rejection>,
             query: ValidatorBlocksQuery,
             accept_header: Option<Accept>,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>| {
                task_spawner.spawn_async_with_rejection(Priority::P0, async move {
                    not_synced_filter?;
                    produce_blinded_block_v2(accept_header, chain, slot, query).await
                })
            },
        )
        .boxed()
}

// GET validator/blocks/{slot}
pub fn get_validator_blocks<T: BeaconChainTypes>(
    any_version: AnyVersionFilter,
    chain_filter: ChainFilter<T>,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    any_version
        .and(warp::path("validator"))
        .and(warp::path("blocks"))
        .and(warp::path::param::<Slot>().or_else(|_| async {
            Err(warp_utils::reject::custom_bad_request(
                "Invalid slot".to_string(),
            ))
        }))
        .and(warp::path::end())
        .and(warp::header::optional::<Accept>("accept"))
        .and(not_while_syncing_filter)
        .and(warp::query::<ValidatorBlocksQuery>())
        .and(task_spawner_filter)
        .and(chain_filter)
        .then(
            |endpoint_version: EndpointVersion,
             slot: Slot,
             accept_header: Option<Accept>,
             not_synced_filter: Result<(), Rejection>,
             query: ValidatorBlocksQuery,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>| {
                task_spawner.spawn_async_with_rejection(Priority::P0, async move {
                    debug!(?slot, "Block production request from HTTP API");

                    not_synced_filter?;

                    // Gloas block production is served via `POST v4/validator/blocks`.
                    let fork_name = chain.spec.fork_name_at_slot::<T::EthSpec>(slot);
                    if fork_name.gloas_enabled() {
                        Err(warp_utils::reject::custom_bad_request(
                            "Gloas block production requires POST v4/validator/blocks".to_string(),
                        ))
                    } else if endpoint_version == V3 {
                        produce_block_v3(accept_header, chain, slot, query).await
                    } else {
                        produce_block_v2(accept_header, chain, slot, query).await
                    }
                })
            },
        )
        .boxed()
}

/// Does the request's `Content-Type` header select SSZ?
///
/// Tolerates media-type parameters (`application/octet-stream; ...`) and surrounding whitespace;
/// anything else (including an absent header) selects JSON.
fn is_ssz_content_type(content_type: Option<&str>) -> bool {
    content_type
        .and_then(|header| header.split(';').next())
        .is_some_and(|media_type| media_type.trim() == SSZ_CONTENT_TYPE_HEADER)
}

// POST v4/validator/blocks/{slot}
//
// The Gloas block-production endpoint. Carries the validator's resolved `BuilderConfig` as the
// request body, accepted as either JSON or SSZ (selected by `Content-Type`; `application/octet-stream`
// => SSZ). The `Eth-Consensus-Version` request header is required (per beacon-APIs #630); the body
// is not fork-versioned, so like the builder-preferences endpoint the header is validated but only
// logged.
pub fn post_validator_blocks_v4<T: BeaconChainTypes>(
    eth_v4: EthV1Filter,
    chain_filter: ChainFilter<T>,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    eth_v4
        .and(warp::path("validator"))
        .and(warp::path("blocks"))
        .and(warp::path::param::<Slot>().or_else(|_| async {
            Err(warp_utils::reject::custom_bad_request(
                "Invalid slot".to_string(),
            ))
        }))
        .and(warp::path::end())
        .and(warp::header::optional::<Accept>("accept"))
        .and(warp::header::<ForkName>(CONSENSUS_VERSION_HEADER))
        .and(not_while_syncing_filter)
        .and(warp::query::<ValidatorBlocksV4Query>())
        .and(
            warp::header::optional::<String>(CONTENT_TYPE_HEADER)
                .and(warp::body::bytes())
                .and_then(|content_type: Option<String>, body: Bytes| async move {
                    let builder_config: BuilderConfig =
                        if is_ssz_content_type(content_type.as_deref()) {
                            BuilderConfig::from_ssz_bytes(&body).map_err(|e| {
                                warp_utils::reject::custom_bad_request(format!(
                                    "invalid SSZ: {e:?}"
                                ))
                            })?
                        } else {
                            serde_json::from_slice(&body).map_err(|e| {
                                warp_utils::reject::custom_deserialize_error(format!("{e:?}"))
                            })?
                        };
                    // A zero-length `url` or auth `data` makes the body itself invalid (beacon-APIs
                    // #630) — a 400, unlike per-entry bid failures, which are isolated.
                    for entry in builder_config.builders.iter() {
                        entry.validate().map_err(|e| {
                            warp_utils::reject::custom_bad_request(format!(
                                "invalid builder entry: {e}"
                            ))
                        })?;
                    }
                    Ok::<_, Rejection>(builder_config)
                }),
        )
        .and(task_spawner_filter)
        .and(chain_filter)
        .then(
            |slot: Slot,
             accept_header: Option<Accept>,
             consensus_version: ForkName,
             not_synced_filter: Result<(), Rejection>,
             query: ValidatorBlocksV4Query,
             builder_config: BuilderConfig,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>| {
                task_spawner.spawn_async_with_rejection(Priority::P0, async move {
                    debug!(
                        ?slot,
                        %consensus_version,
                        "Block production request from HTTP API (v4)"
                    );
                    not_synced_filter?;
                    produce_block_v4(accept_header, chain, slot, query, builder_config).await
                })
            },
        )
        .boxed()
}

// POST validator/liveness/{epoch}
pub fn post_validator_liveness_epoch<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    chain_filter: ChainFilter<T>,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("liveness"))
        .and(warp::path::param::<Epoch>())
        .and(warp::path::end())
        .and(warp_utils::json::json())
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .then(
            |epoch: Epoch,
             indices: ValidatorIndexData,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    // Ensure the request is for either the current, previous or next epoch.
                    let current_epoch =
                        chain.epoch().map_err(warp_utils::reject::unhandled_error)?;
                    let prev_epoch = current_epoch.saturating_sub(Epoch::new(1));
                    let next_epoch = current_epoch.saturating_add(Epoch::new(1));

                    if epoch < prev_epoch || epoch > next_epoch {
                        return Err(warp_utils::reject::custom_bad_request(format!(
                            "request epoch {} is more than one epoch from the current epoch {}",
                            epoch, current_epoch
                        )));
                    }

                    let liveness: Vec<StandardLivenessResponseData> = indices
                        .0
                        .iter()
                        .cloned()
                        .map(|index| {
                            let is_live = chain.validator_seen_at_epoch(index as usize, epoch);
                            StandardLivenessResponseData { index, is_live }
                        })
                        .collect();

                    Ok(GenericResponse::from(liveness))
                })
            },
        )
        .boxed()
}

// POST validator/sync_committee_subscriptions
pub fn post_validator_sync_committee_subscriptions<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    chain_filter: ChainFilter<T>,
    validator_subscription_tx_filter: ValidatorSubscriptionTxFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("sync_committee_subscriptions"))
        .and(warp::path::end())
        .and(warp_utils::json::json())
        .and(validator_subscription_tx_filter)
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .then(
            |subscriptions: Vec<types::SyncCommitteeSubscription>,
             validator_subscription_tx: Sender<ValidatorSubscriptionMessage>,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
            | {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    for subscription in subscriptions {
                        chain
                            .validator_monitor
                            .write()
                            .auto_register_local_validator(subscription.validator_index);

                        let message = ValidatorSubscriptionMessage::SyncCommitteeSubscribe {
                            subscriptions: vec![subscription],
                        };
                        if let Err(e) = validator_subscription_tx.try_send(message) {
                            warn!(
                                info = "the host may be overloaded or resource-constrained",
                                error = ?e,
                                "Unable to process sync subscriptions"
                            );
                            return Err(warp_utils::reject::custom_server_error(
                                "unable to queue subscription, host may be overloaded or shutting down".to_string(),
                            ));
                        }
                    }

                    Ok(())
                })
            },
        ).boxed()
}

// POST validator/register_validator
pub fn post_validator_register_validator<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    chain_filter: ChainFilter<T>,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("register_validator"))
        .and(warp::path::end())
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .and(warp_utils::json::json())
        .then(
            |task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             register_val_data: Vec<SignedValidatorRegistrationData>| async {
                let (tx, rx) = oneshot::channel();

                let initial_result = task_spawner
                    .spawn_async_with_rejection_no_conversion(Priority::P0, async move {
                        let execution_layer = chain
                            .execution_layer
                            .as_ref()
                            .ok_or(BeaconChainError::ExecutionLayerMissing)
                            .map_err(warp_utils::reject::unhandled_error)?;
                        let current_slot = chain
                            .slot_clock
                            .now_or_genesis()
                            .ok_or(BeaconChainError::UnableToReadSlot)
                            .map_err(warp_utils::reject::unhandled_error)?;
                        if chain.spec.fork_name_at_slot::<T::EthSpec>(current_slot) == ForkName::Pq
                            && !register_val_data.is_empty()
                        {
                            return Err(crate::validators::bls_id_unsupported());
                        }
                        let current_epoch = current_slot.epoch(T::EthSpec::slots_per_epoch());

                        debug!(
                            count = register_val_data.len(),
                            "Received register validator request"
                        );

                        let head_snapshot = chain.head_snapshot();
                        let spec = &chain.spec;

                        let (preparation_data, filtered_registration_data): (
                            Vec<(ProposerPreparationData, Option<u64>)>,
                            Vec<SignedValidatorRegistrationData>,
                        ) = register_val_data
                            .into_iter()
                            .filter_map(|register_data| {
                                chain
                                    .validator_index(&types::compute_deposit_pubkey(
                                        &register_data.message.pubkey,
                                    ))
                                    .ok()
                                    .flatten()
                                    .and_then(|validator_index| {
                                        let validator = head_snapshot
                                            .beacon_state
                                            .get_validator(validator_index)
                                            .ok()?;
                                        let validator_status = ValidatorStatus::from_validator(
                                            validator,
                                            current_epoch,
                                            spec.far_future_epoch,
                                        )
                                        .superstatus();
                                        let is_active_or_pending =
                                            matches!(validator_status, ValidatorStatus::Pending)
                                                || matches!(
                                                    validator_status,
                                                    ValidatorStatus::Active
                                                );

                                        // Filter out validators who are not 'active' or 'pending'.
                                        is_active_or_pending.then_some({
                                            (
                                                (
                                                    ProposerPreparationData {
                                                        validator_index: validator_index as u64,
                                                        fee_recipient: register_data
                                                            .message
                                                            .fee_recipient,
                                                    },
                                                    Some(register_data.message.gas_limit),
                                                ),
                                                register_data,
                                            )
                                        })
                                    })
                            })
                            .unzip();

                        // Update the prepare beacon proposer cache based on this request.
                        // This data will get picked up by the next scheduled run of
                        // `prepare_beacon_proposer`.
                        execution_layer
                            .update_proposer_preparation(
                                current_epoch,
                                preparation_data.iter().map(|(data, limit)| (data, limit)),
                            )
                            .await;
                        chain.refresh_pq_local_duties();

                        info!(
                            count = filtered_registration_data.len(),
                            "Forwarding register validator request to connected builder"
                        );

                        // It's a waste of a `BeaconProcessor` worker to just
                        // wait on a response from the builder (especially since
                        // they have frequent timeouts). Spawn a new task and
                        // send the response back to our original HTTP request
                        // task via a channel.
                        let builder_future = async move {
                            let arc_builder = chain
                                .execution_layer
                                .as_ref()
                                .ok_or(BeaconChainError::ExecutionLayerMissing)
                                .map_err(warp_utils::reject::unhandled_error)?
                                .builder();
                            let builder = arc_builder
                                .as_ref()
                                .ok_or(BeaconChainError::BuilderMissing)
                                .map_err(warp_utils::reject::unhandled_error)?;
                            builder
                                .post_builder_validators(&filtered_registration_data)
                                .await
                                .map(|resp| warp::reply::json(&resp).into_response())
                                .map_err(|e| {
                                    warn!(
                                        num_registrations = filtered_registration_data.len(),
                                        error = ?e,
                                        "Relay error when registering validator(s)"
                                    );
                                    // Forward the HTTP status code if we are able to, otherwise fall back
                                    // to a server error.
                                    if let eth2::Error::ServerMessage(message) = e {
                                        if message.code == StatusCode::BAD_REQUEST.as_u16() {
                                            return warp_utils::reject::custom_bad_request(
                                                message.message,
                                            );
                                        } else {
                                            // According to the spec this response should only be a 400 or 500,
                                            // so we fall back to a 500 here.
                                            return warp_utils::reject::custom_server_error(
                                                message.message,
                                            );
                                        }
                                    }
                                    warp_utils::reject::custom_server_error(format!("{e:?}"))
                                })
                        };
                        tokio::task::spawn(async move { tx.send(builder_future.await) });

                        // Just send a generic 200 OK from this closure. We'll
                        // ignore the `Ok` variant and form a proper response
                        // from what is sent back down the channel.
                        Ok(warp::reply::reply().into_response())
                    })
                    .await;

                if initial_result.is_err() {
                    return convert_rejection(initial_result).await;
                }

                // Await a response from the builder without blocking a
                // `BeaconProcessor` worker.
                convert_rejection(rx.await.unwrap_or_else(|_| {
                    Ok(warp::reply::with_status(
                        warp::reply::json(&"No response from channel"),
                        warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                    )
                    .into_response())
                }))
                .await
            },
        )
        .boxed()
}

// POST validator/builder_preferences
//
// Accepts the `BuilderPreferenceEntry` list as either JSON or SSZ. A required
// `Eth-Consensus-Version` header carries the consensus version the preferences belong to (per
// beacon-APIs #630); it is not needed to decode the (currently single-fork) body, so it is only
// logged.
pub fn post_validator_builder_preferences<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    chain_filter: ChainFilter<T>,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("builder_preferences"))
        .and(warp::path::end())
        .and(warp::header::<ForkName>(CONSENSUS_VERSION_HEADER))
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .and(
            warp::header::optional::<String>(CONTENT_TYPE_HEADER)
                .and(warp::body::bytes())
                .and_then(|content_type: Option<String>, body: Bytes| async move {
                    let entries: Vec<BuilderPreferenceEntry> =
                        if is_ssz_content_type(content_type.as_deref()) {
                            Vec::from_ssz_bytes(&body).map_err(|e| {
                                warp_utils::reject::custom_bad_request(format!(
                                    "invalid SSZ: {e:?}"
                                ))
                            })?
                        } else {
                            serde_json::from_slice(&body).map_err(|e| {
                                warp_utils::reject::custom_deserialize_error(format!("{e:?}"))
                            })?
                        };
                    // The submission list is bounded (SSZ `List[BuilderPreferencesEntry, 4096]`,
                    // JSON `maxItems: 4096`, per beacon-APIs #630); a longer body is invalid.
                    if entries.len() > MAX_SUBMITTED_BUILDER_PREFERENCES {
                        return Err(warp_utils::reject::custom_bad_request(format!(
                            "too many builder preference entries: {} exceeds the limit of {}",
                            entries.len(),
                            MAX_SUBMITTED_BUILDER_PREFERENCES
                        )));
                    }
                    // A zero-length `url` or auth `data` makes the body itself invalid (beacon-APIs
                    // #630) — a 400, unlike per-entry submission failures, which are isolated.
                    for entry in &entries {
                        entry.validate().map_err(|e| {
                            warp_utils::reject::custom_bad_request(format!(
                                "invalid builder preference entry: {e}"
                            ))
                        })?;
                    }
                    Ok::<_, Rejection>(entries)
                }),
        )
        .then(
            |consensus_version: ForkName,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             entries: Vec<BuilderPreferenceEntry>| async move {
                let (tx, rx) = oneshot::channel();

                let initial_result = task_spawner
                    .spawn_async_with_rejection_no_conversion(Priority::P0, async move {
                        // The builder service is only present when the Gloas fork is scheduled; a
                        // node without one can't submit preferences anywhere, which is the
                        // caller's misconfiguration (not a server fault), so reject with a 400.
                        let builders = chain
                            .builders
                            .as_ref()
                            .ok_or_else(|| {
                                warp_utils::reject::custom_bad_request(
                                    "this beacon node has no builder service (the Gloas fork is \
                                     not scheduled on its network)"
                                        .to_string(),
                                )
                            })?
                            .clone();

                        debug!(
                            count = entries.len(),
                            %consensus_version,
                            "Received submit builder preferences request"
                        );

                        // Keep the entries for the bid streams of this node's upcoming proposals. A
                        // validator client submits the current and next epoch. This is best-effort
                        // and doesn't hold up the submission to the builders.
                        if let Some(bid_streams) = builders.bid_streams() {
                            match chain.slot() {
                                Ok(current_slot) => {
                                    let max_slot = current_slot.saturating_add(
                                        T::EthSpec::slots_per_epoch().saturating_mul(2),
                                    );
                                    bid_streams.store_preferences(&entries, current_slot, max_slot);
                                }
                                Err(error) => debug!(
                                    ?error,
                                    "Unable to read the slot; not storing builder preferences \
                                     for bid streams"
                                ),
                            }
                        }

                        // Submitting to a builder can be slow (they frequently time out), so the
                        // fan-out runs in a detached task rather than holding a `BeaconProcessor`
                        // worker. The service submits each entry independently and best-effort,
                        // returning the failures by index (per beacon-APIs #630).
                        tokio::task::spawn(async move {
                            let response = match builders
                                .submit_builder_preferences(entries, consensus_version)
                                .await
                            {
                                Ok(()) => Ok(warp::reply::reply().into_response()),
                                Err(failures) => Err(warp_utils::reject::indexed_bad_request(
                                    "error submitting builder preferences".to_string(),
                                    failures
                                        .into_iter()
                                        .map(|f| Failure::new(f.index, f.error.to_string()))
                                        .collect(),
                                )),
                            };
                            let _ = tx.send(response);
                        });

                        Ok(warp::reply::reply().into_response())
                    })
                    .await;

                if initial_result.is_err() {
                    return convert_rejection(initial_result).await;
                }

                convert_rejection(rx.await.unwrap_or_else(|_| {
                    Ok(warp::reply::with_status(
                        warp::reply::json(&"No response from channel"),
                        warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                    )
                    .into_response())
                }))
                .await
            },
        )
        .boxed()
}

// POST validator/prepare_beacon_proposer
pub fn post_validator_prepare_beacon_proposer<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    chain_filter: ChainFilter<T>,
    network_tx_filter: NetworkTxFilter<T>,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("prepare_beacon_proposer"))
        .and(warp::path::end())
        .and(not_while_syncing_filter.clone())
        .and(network_tx_filter.clone())
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .and(warp_utils::json::json())
        .and(warp::header::headers_cloned())
        .then(
            |not_synced_filter: Result<(), Rejection>,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             preparation_data: Vec<ProposerPreparationData>,
             measurement_headers: warp::http::HeaderMap| {
                task_spawner.spawn_async_with_rejection(Priority::P0, async move {
                    not_synced_filter?;
                    let current_slot = chain
                        .slot_clock
                        .now_or_genesis()
                        .ok_or(BeaconChainError::UnableToReadSlot)
                        .map_err(warp_utils::reject::unhandled_error)?;
                    let current_epoch = current_slot.epoch(T::EthSpec::slots_per_epoch());
                    if let Some(header) = measurement_headers
                        .get(pq_measurement::handoff::HEADER)
                        .and_then(|value| value.to_str().ok())
                    {
                        pq_measurement::handoff::import(header, |entry| {
                            entry.is_proposal()
                                && entry.slot().is_some_and(|slot| {
                                    slot >= current_slot.as_u64()
                                        && slot
                                            <= current_slot.as_u64().saturating_add(
                                                T::EthSpec::slots_per_epoch().saturating_mul(2),
                                            )
                                })
                                && preparation_data
                                    .iter()
                                    .any(|item| Some(item.validator_index) == entry.validator_index)
                        });
                    }

                    debug!(
                        count = preparation_data.len(),
                        "Received proposer preparation data"
                    );

                    if let Some(execution_layer) = chain.execution_layer.as_ref() {
                        execution_layer
                            .update_proposer_preparation(
                                current_epoch,
                                preparation_data.iter().map(|data| (data, &None)),
                            )
                            .await;
                        chain.refresh_pq_local_duties();
                    }

                    // TODO(gloas): verify this is correct. We skip proposer preparation for
                    // Gloas because the execution payload is no longer embedded in the beacon
                    // block (it's in the payload envelope), so the head block's
                    // execution_payload() is unavailable.
                    let next_slot = current_slot + 1;
                    if !chain
                        .spec
                        .fork_name_at_slot::<T::EthSpec>(next_slot)
                        .gloas_enabled()
                    {
                        chain
                            .prepare_beacon_proposer(current_slot)
                            .await
                            .map_err(|e| {
                                warp_utils::reject::custom_bad_request(format!(
                                    "error updating proposer preparations: {:?}",
                                    e
                                ))
                            })?;
                    }

                    if chain.spec.is_peer_das_scheduled() {
                        let (finalized_beacon_state, _, _) =
                            StateId(CoreStateId::Finalized).state(&chain)?;
                        let validators_and_balances = preparation_data
                            .iter()
                            .filter_map(|preparation| {
                                if let Ok(effective_balance) = finalized_beacon_state
                                    .get_effective_balance(preparation.validator_index as usize)
                                {
                                    Some((preparation.validator_index as usize, effective_balance))
                                } else {
                                    None
                                }
                            })
                            .collect::<Vec<_>>();

                        let current_slot = chain
                            .slot_clock
                            .now_or_genesis()
                            .ok_or(BeaconChainError::UnableToReadSlot)
                            .map_err(warp_utils::reject::unhandled_error)?;
                        if let Some(cgc_change) = chain
                            .custody_context
                            .register_validators(validators_and_balances, current_slot)
                        {
                            chain.update_data_column_custody_info(Some(
                                cgc_change
                                    .effective_epoch
                                    .start_slot(T::EthSpec::slots_per_epoch()),
                            ));

                            network_tx.send(NetworkMessage::CustodyCountChanged {
                                new_custody_group_count: cgc_change.new_custody_group_count,
                                sampling_count: cgc_change.sampling_count,
                            }).unwrap_or_else(|e| {
                                debug!(error = %e, "Could not send message to the network service. \
                                Likely shutdown")
                            });

                            // Write the updated custody context to disk. This happens at most 128
                            // times ever, so the I/O burden should be extremely minimal. Without a
                            // write here we risk forgetting custody backfill progress upon an
                            // unclean shutdown. The custody context is otherwise only persisted in
                            // `BeaconChain::drop`.
                            if let Err(error) = chain.persist_custody_context() {
                                error!(
                                    ?error,
                                    "Failed to persist custody context after CGC update"
                                );
                            }
                        }
                    }

                    Ok::<_, warp::reject::Rejection>(warp::reply::json(&()).into_response())
                })
            },
        )
        .boxed()
}

// POST validator/beacon_committee_subscriptions
pub fn post_validator_beacon_committee_subscriptions<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    chain_filter: ChainFilter<T>,
    validator_subscription_tx_filter: ValidatorSubscriptionTxFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("beacon_committee_subscriptions"))
        .and(warp::path::end())
        .and(warp_utils::json::json())
        .and(validator_subscription_tx_filter.clone())
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .and(warp::header::headers_cloned())
        .then(
            |committee_subscriptions: Vec<BeaconCommitteeSubscription>,
             validator_subscription_tx: Sender<ValidatorSubscriptionMessage>,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             measurement_headers: warp::http::HeaderMap| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    if let Some(header) = measurement_headers
                        .get(pq_measurement::handoff::HEADER)
                        .and_then(|value| value.to_str().ok())
                    {
                        pq_measurement::handoff::import(header, |entry| {
                            !entry.is_proposal()
                                && committee_subscriptions.iter().any(|item| {
                                    item.is_aggregator
                                        && Some(item.slot.as_u64()) == entry.slot()
                                        && Some(item.committee_index) == entry.committee()
                                        && Some(item.validator_index) == entry.validator_index
                                })
                        });
                    }
                    let subscriptions: std::collections::BTreeSet<_> = committee_subscriptions
                        .iter()
                        .map(|subscription| {
                            chain.register_pq_aggregation_duty(
                                subscription.slot,
                                subscription.committee_index,
                                subscription.validator_index,
                            );
                            chain
                                .validator_monitor
                                .write()
                                .auto_register_local_validator(subscription.validator_index);
                            ValidatorSubscription {
                                attestation_committee_index: subscription.committee_index,
                                slot: subscription.slot,
                                committee_count_at_slot: subscription.committees_at_slot,
                                is_aggregator: subscription.is_aggregator,
                            }
                        })
                        .collect();

                    let message =
                        ValidatorSubscriptionMessage::AttestationSubscribe { subscriptions };
                    if let Err(e) = validator_subscription_tx.try_send(message) {
                        warn!(
                            info = "the host may be overloaded or resource-constrained",
                            error = ?e,
                            "Unable to process committee subscriptions"
                        );
                        return Err(warp_utils::reject::custom_server_error(
                            "unable to queue subscription, host may be overloaded or shutting down"
                                .to_string(),
                        ));
                    }
                    Ok(())
                })
            },
        )
        .boxed()
}

pub fn post_validator_contribution_and_proofs<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    chain_filter: ChainFilter<T>,
    network_tx_filter: NetworkTxFilter<T>,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("contribution_and_proofs"))
        .and(warp::path::end())
        .and(not_while_syncing_filter.clone())
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .and(warp_utils::json::json())
        .and(network_tx_filter.clone())
        .then(
            |not_synced_filter: Result<(), Rejection>,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             contributions: Vec<SignedContributionAndProof<T::EthSpec>>,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    not_synced_filter?;
                    sync_committees::process_signed_contribution_and_proofs(
                        contributions,
                        network_tx,
                        &chain,
                    )?;
                    Ok(GenericResponse::from(()))
                })
            },
        )
        .boxed()
}

// POST validator/aggregate_and_proofs
pub fn post_validator_aggregate_and_proofs<T: BeaconChainTypes>(
    any_version: AnyVersionFilter,
    chain_filter: ChainFilter<T>,
    network_tx_filter: NetworkTxFilter<T>,
    aggregate_dissemination_filter: AggregateDisseminationFilter<T>,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    any_version
        .and(warp::path("validator"))
        .and(warp::path("aggregate_and_proofs"))
        .and(warp::path::end())
        .and(not_while_syncing_filter.clone())
        .and(task_spawner_filter.clone())
        .and(chain_filter.clone())
        .and(warp_utils::json::json())
        .and(warp::header::optional::<ForkName>(CONSENSUS_VERSION_HEADER))
        .and(network_tx_filter.clone())
        .and(aggregate_dissemination_filter.clone())
        .and(warp::header::headers_cloned())
        .then(
            // V1 and V2 are identical except V2 has a consensus version header in the request.
            // The header (or, failing that, the fork at the current wall-clock slot) decides
            // which attestation variant to deserialize: from Gloas onwards (EIP-7688) the
            // variants are structurally identical in JSON but merkleize differently, so untagged
            // deserialization cannot distinguish them.
            |_endpoint_version: EndpointVersion,
             not_synced_filter: Result<(), Rejection>,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             aggregates_json: serde_json::Value,
             consensus_version: Option<ForkName>,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>,
             aggregate_dissemination: AggregateDisseminationSenders<T::EthSpec>,
             measurement_headers: warp::http::HeaderMap| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    not_synced_filter?;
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
                    let aggregates = Vec::<SignedAggregateAndProof<T::EthSpec>>::context_deserialize(
                        &aggregates_json,
                        fork_name,
                    )
                    .map_err(|e| {
                        warp_utils::reject::custom_bad_request(format!(
                            "invalid aggregate and proofs: {e:?}"
                        ))
                    })?;
                    let seen_timestamp = chain.slot_clock.now_duration().unwrap_or_default();
                    let observe_wap = pq_measurement::wap::enabled() && fork_name == ForkName::Pq;
                    let mut imported_duties = Vec::new();
                    if let Some(header) = measurement_headers.get(pq_measurement::handoff::HEADER).and_then(|value|value.to_str().ok()) {
                        pq_measurement::handoff::import_observed(
                            header,
                            |entry| !entry.is_proposal() && aggregates.iter().any(|item|
                                Some(item.message().aggregate().data().slot.as_u64())==entry.slot()
                                && item.message().aggregate().committee_index()==entry.committee()
                                && Some(item.message().aggregator_index())==entry.validator_index),
                            |entry| {
                                if observe_wap
                                    && let Some(duty) = pq_measurement::duty::CommitteeDuty::imported(entry)
                                {
                                    imported_duties.push(duty);
                                }
                            },
                        );
                    }
                    let mut verified_aggregates = Vec::with_capacity(aggregates.len());
                    let mut messages = Vec::with_capacity(aggregates.len());
                    let mut new_aggregates = Vec::new();
                    let mut failures = Vec::new();

                    // Verify that all messages in the post are valid before processing further
                    for (index, aggregate) in aggregates.iter().enumerate() {
                        let duty = if observe_wap {
                            let message = aggregate.message();
                            message.aggregate().committee_index().and_then(|committee| {
                                pq_measurement::duty::committee_for_wap(
                                    &imported_duties,
                                    message.aggregate().data().slot.as_u64(),
                                    committee,
                                    message.aggregator_index(),
                                )
                            })
                        } else {
                            None
                        };
                        let mut checked_at = None;
                        let mut unbound_decision = false;
                        let mut capture_check = |decision| {
                            if duty.is_some() {
                                checked_at = pq_measurement::wap::Suppression::observe(decision);
                            } else {
                                unbound_decision = true;
                            }
                        };
                        let observation = observe_wap.then_some(WapVerification::LocalPublication(&mut capture_check));
                        let verified = chain.verify_aggregated_attestation_observed(aggregate, observation);
                        if unbound_decision {
                            pq_measurement::wap::record_unbound_decision();
                        }
                        let mut checked = duty.zip(checked_at).map(|(duty, check)| duty.checked(check));
                        match verified {
                            Ok(verified_aggregate) => {
                                match verified_aggregate.aggregate() {
                                    // [Modified in Pq:EIP8529] The aggregates of the PQ fork are
                                    // disseminated over waggle, as their header and the chunks of
                                    // their proof. The signature that was just verified is over
                                    // that header.
                                    SignedAggregateAndProof::Pq(aggregate) => {
                                        match NewAggregate::new(aggregate) {
                                            Ok(mut new_aggregate) => {
                                                if let Some(checked) = checked.take() {
                                                    new_aggregate.attach_wap(checked);
                                                }
                                                new_aggregates.push((index, new_aggregate))
                                            }
                                            Err(e) => {
                                                if let Some(checked) = checked.take()
                                                    && let Some(terminal) = pq_measurement::point()
                                                {
                                                    checked.finish(&terminal, "failed", "invalid", None, None);
                                                }
                                                error!(
                                                    error = ?e,
                                                    request_index = index,
                                                    "Failure splitting the proof of an aggregate into chunks"
                                                );
                                                failures.push(Failure::new(
                                                    index,
                                                    format!("Chunking: {:?}", e),
                                                ));
                                            }
                                        }
                                    }
                                    aggregate => {
                                        messages.push(PubsubMessage::AggregateAndProofAttestation(
                                            Box::new(aggregate.clone()),
                                        ))
                                    }
                                }

                                // Notify the validator monitor.
                                chain
                                    .validator_monitor
                                    .read()
                                    .register_api_aggregated_attestation(
                                        seen_timestamp,
                                        verified_aggregate.aggregate(),
                                        verified_aggregate.indexed_attestation(),
                                        &chain.slot_clock,
                                        &chain.spec,
                                    );

                                verified_aggregates.push((index, verified_aggregate));
                            }
                            // If we already know the attestation, don't broadcast it or attempt to
                            // further verify it. Return success.
                            //
                            // It's reasonably likely that two different validators produce
                            // identical aggregates, especially if they're using the same beacon
                            // node.
                            Err(AttestationError::AttestationSupersetKnown(_)) => {
                                if let Some(checked) = checked
                                    && let Some(terminal) = pq_measurement::point()
                                {
                                    checked.finish(&terminal, "suppressed", "already_covered", None, None);
                                } else if !observe_wap && pq_measurement::global().is_some() && fork_name == ForkName::Pq {
                                    let slot = aggregate.message().aggregate().data().slot.as_u64();
                                    let validator = aggregate.message().aggregator_index();
                                    if let Some(committee) = aggregate.message().aggregate().committee_index() {
                                        pq_measurement::duty::committee_suppressed(slot, committee, validator);
                                    }
                                }
                                continue;
                            },
                            // If we've already seen this aggregator produce an aggregate, just
                            // skip this one.
                            //
                            // We're likely to see this with VCs that use fallback BNs. The first
                            // BN might time-out *after* publishing the aggregate and then the
                            // second BN will indicate it's already seen the aggregate.
                            //
                            // There's no actual error for the user or the network since the
                            // aggregate has been successfully published by some other node.
                            Err(AttestationError::AggregatorAlreadyKnown(_)) => continue,
                            Err(e) => {
                                if let Some(checked) = checked
                                    && let Some(terminal) = pq_measurement::point()
                                {
                                    checked.finish(&terminal, "failed", "invalid", None, None);
                                }
                                error!(
                                    error = ?e,
                                    request_index = index,
                                    aggregator_index = aggregate.message().aggregator_index(),
                                    attestation_index = aggregate.message().aggregate().committee_index(),
                                    attestation_slot = %aggregate.message().aggregate().data().slot,
                                    "Failure verifying aggregate and proofs"
                                );
                                failures.push(Failure::new(index, format!("Verification: {:?}", e)));
                            }
                        }
                    }

                    // Publish aggregate attestations to the libp2p network
                    if !messages.is_empty() {
                        publish_network_message_with_fork(
                            &network_tx,
                            NetworkMessage::Publish { messages },
                            pq_measurement::global().map(|_| chain.enr_fork_id().fork_digest),
                        )?;
                    }
                    for (index, new_aggregate) in new_aggregates {
                        if let Err(e) = aggregate_dissemination.publish(new_aggregate) {
                            error!(
                                error = ?e,
                                request_index = index,
                                "Failure publishing aggregate"
                            );
                            failures.push(Failure::new(index, format!("Publication: {:?}", e)));
                        }
                    }

                    // Import aggregate attestations
                    for (index, verified_aggregate) in verified_aggregates {
                        if let Err(e) = chain.apply_attestation_to_fork_choice(&verified_aggregate) {
                            error!(
                                error = ?e,
                                request_index = index,
                                aggregator_index = verified_aggregate.aggregate().message().aggregator_index(),
                                attestation_index = verified_aggregate.attestation().committee_index(),
                                attestation_slot = %verified_aggregate.attestation().data().slot,
                                    "Failure applying verified aggregate attestation to fork choice"
                                );
                            failures.push(Failure::new(index, format!("Fork choice: {:?}", e)));
                        }
                        if let Err(e) = chain.add_to_block_inclusion_pool(verified_aggregate) {
                            warn!(
                                error = ?e,
                                request_index = index,
                                "Could not add verified aggregate attestation to the inclusion pool"
                            );
                            failures.push(Failure::new(index, format!("Op pool: {:?}", e)));
                        }
                    }

                    if !failures.is_empty() {
                        Err(warp_utils::reject::indexed_bad_request("error processing aggregate and proofs".to_string(),
                                                                    failures,
                        ))
                    } else {
                        Ok(())
                    }
                })
            },
        ).boxed()
}

// GET validator/duties/proposer/{epoch}
pub fn get_validator_duties_proposer<T: BeaconChainTypes>(
    any_version: AnyVersionFilter,
    chain_filter: ChainFilter<T>,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
) -> ResponseFilter {
    any_version
        .and(warp::path("validator"))
        .and(warp::path("duties"))
        .and(warp::path("proposer"))
        .and(warp::path::param::<Epoch>().or_else(|_| async {
            Err(warp_utils::reject::custom_bad_request(
                "Invalid epoch".to_string(),
            ))
        }))
        .and(warp::path::end())
        .and(not_while_syncing_filter)
        .and(task_spawner_filter)
        .and(chain_filter)
        .then(
            |endpoint_version: EndpointVersion,
             epoch: Epoch,
             not_synced_filter: Result<(), Rejection>,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>| {
                task_spawner.blocking_json_task(Priority::P0, move || {
                    not_synced_filter?;
                    if endpoint_version == V1 {
                        proposer_duties::proposer_duties(epoch, &chain)
                    } else if endpoint_version == V2 {
                        proposer_duties::proposer_duties_v2(epoch, &chain)
                    } else {
                        Err(unsupported_version_rejection(endpoint_version))
                    }
                })
            },
        )
        .boxed()
}

/// POST validator/proposer_preferences (JSON)
pub fn post_validator_proposer_preferences<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    task_spawner_filter: TaskSpawnerFilter<T>,
    chain_filter: ChainFilter<T>,
    network_tx_filter: NetworkTxFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("proposer_preferences"))
        .and(warp::path::end())
        .and(warp_utils::json::json())
        .and(warp::header::<ForkName>(CONSENSUS_VERSION_HEADER))
        .and(task_spawner_filter)
        .and(chain_filter)
        .and(network_tx_filter)
        .then(
            |preferences: Vec<SignedProposerPreferences>,
             fork_name: ForkName,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>| {
                task_spawner.blocking_response_task(Priority::P0, move || {
                    if fork_name == ForkName::Pq {
                        let preferences = preferences
                            .into_iter()
                            .map(|item| match item {
                                SignedProposerPreferences::Pq(item) => Ok(item),
                                _ => Err(warp_utils::reject::custom_bad_request(
                                    "expected PQ proposer preferences".into(),
                                )),
                            })
                            .collect::<Result<Vec<_>, _>>()?;
                        publish_pq_proposer_preferences(&chain, &network_tx, preferences)?;
                    } else {
                        let preferences = preferences
                            .into_iter()
                            .map(|item| match item {
                                SignedProposerPreferences::Gloas(item) => Ok(item),
                                _ => Err(warp_utils::reject::custom_bad_request(
                                    "expected BLS proposer preferences".into(),
                                )),
                            })
                            .collect::<Result<Vec<_>, _>>()?;
                        publish_proposer_preferences(&chain, &network_tx, preferences)?;
                    }
                    Ok(warp::reply())
                })
            },
        )
        .boxed()
}

/// POST validator/proposer_preferences (SSZ)
pub fn post_validator_proposer_preferences_ssz<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    task_spawner_filter: TaskSpawnerFilter<T>,
    chain_filter: ChainFilter<T>,
    network_tx_filter: NetworkTxFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("proposer_preferences"))
        .and(warp::path::end())
        .and(warp::body::bytes())
        .and(warp::header::<ForkName>(CONSENSUS_VERSION_HEADER))
        .and(task_spawner_filter)
        .and(chain_filter)
        .and(network_tx_filter)
        .then(
            |body_bytes: Bytes,
             fork_name: ForkName,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>| {
                task_spawner.blocking_response_task(Priority::P0, move || {
                    if fork_name == ForkName::Pq {
                        let preferences =
                            Vec::<SignedProposerPreferencesPq>::from_ssz_bytes(&body_bytes)
                                .map_err(|error| {
                                    warp_utils::reject::custom_bad_request(format!(
                                        "invalid PQ proposer preferences: {error:?}"
                                    ))
                                })?;
                        publish_pq_proposer_preferences(&chain, &network_tx, preferences)?;
                        return Ok(warp::reply());
                    }
                    let preferences =
                        Vec::<SignedProposerPreferencesGloas>::from_ssz_bytes(&body_bytes)
                            .map_err(|e| {
                                warp_utils::reject::custom_bad_request(format!(
                                    "invalid SSZ: {e:?}"
                                ))
                            })?;
                    publish_proposer_preferences(&chain, &network_tx, preferences)?;
                    Ok(warp::reply())
                })
            },
        )
        .boxed()
}

fn publish_pq_proposer_preferences<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    network_tx: &UnboundedSender<NetworkMessage<T::EthSpec>>,
    preferences: Vec<SignedProposerPreferencesPq>,
) -> Result<(), warp::Rejection> {
    let mut failures = Vec::new();
    for (index, preferences) in preferences.into_iter().enumerate() {
        let preferences = Arc::new(preferences);
        match chain.verify_pq_proposer_preferences_for_gossip(preferences.clone()) {
            Ok(()) => crate::utils::publish_pubsub_message(
                network_tx,
                PubsubMessage::ProposerPreferencesPq(preferences),
            )?,
            Err(ProposerPreferencesError::AlreadySeen { .. }) => {}
            Err(error) => failures.push(Failure::new(index, format!("{error:?}"))),
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(warp_utils::reject::indexed_bad_request(
            "error processing PQ proposer preferences".into(),
            failures,
        ))
    }
}

fn publish_proposer_preferences<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    network_tx: &UnboundedSender<NetworkMessage<T::EthSpec>>,
    preferences_list: Vec<SignedProposerPreferencesGloas>,
) -> Result<(), warp::Rejection> {
    let mut failures = vec![];
    let mut num_already_known = 0;

    for (index, preferences) in preferences_list.into_iter().enumerate() {
        let validator_index = preferences.message.validator_index;
        match chain.verify_proposer_preferences_for_gossip(Arc::new(preferences)) {
            Ok(verified) => {
                crate::utils::publish_pubsub_message(
                    network_tx,
                    PubsubMessage::ProposerPreferences(verified.signed_preferences),
                )?;
            }
            Err(ProposerPreferencesError::AlreadySeen { .. }) => {
                num_already_known += 1;
            }
            Err(e) => {
                error!(
                    error = ?e,
                    %validator_index,
                    "Failure verifying proposer preferences for gossip"
                );
                failures.push(Failure::new(index, format!("{e:?}")));
            }
        }
    }

    if num_already_known > 0 {
        debug!(
            count = num_already_known,
            "Some proposer preferences already known"
        );
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(warp_utils::reject::indexed_bad_request(
            "error processing proposer preferences".to_string(),
            failures,
        ))
    }
}

/// POST validator/inclusion_list (JSON)
pub fn post_validator_inclusion_list<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
    chain_filter: ChainFilter<T>,
    network_tx_filter: NetworkTxFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("inclusion_list"))
        .and(warp::path::end())
        .and(warp_utils::json::json())
        .and(warp::header::<ForkName>(CONSENSUS_VERSION_HEADER))
        .and(not_while_syncing_filter)
        .and(task_spawner_filter)
        .and(chain_filter)
        .and(network_tx_filter)
        .then(
            |request_body: GenericResponse<SignedInclusionList>,
             fork_name: ForkName,
             not_synced_filter: Result<(), Rejection>,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>| {
                task_spawner.blocking_response_task(Priority::P0, move || {
                    not_synced_filter?;
                    ensure_post_heze_consensus_version(fork_name)?;
                    publish_inclusion_list(&chain, &network_tx, request_body.data)?;
                    Ok(warp::reply())
                })
            },
        )
        .boxed()
}

/// POST validator/inclusion_list (SSZ)
pub fn post_validator_inclusion_list_ssz<T: BeaconChainTypes>(
    eth_v1: EthV1Filter,
    not_while_syncing_filter: NotWhileSyncingFilter,
    task_spawner_filter: TaskSpawnerFilter<T>,
    chain_filter: ChainFilter<T>,
    network_tx_filter: NetworkTxFilter<T>,
) -> ResponseFilter {
    eth_v1
        .and(warp::path("validator"))
        .and(warp::path("inclusion_list"))
        .and(warp::path::end())
        .and(warp::body::bytes())
        .and(warp::header::<ForkName>(CONSENSUS_VERSION_HEADER))
        .and(not_while_syncing_filter)
        .and(task_spawner_filter)
        .and(chain_filter)
        .and(network_tx_filter)
        .then(
            |body_bytes: Bytes,
             fork_name: ForkName,
             not_synced_filter: Result<(), Rejection>,
             task_spawner: TaskSpawner<T::EthSpec>,
             chain: Arc<BeaconChain<T>>,
             network_tx: UnboundedSender<NetworkMessage<T::EthSpec>>| {
                task_spawner.blocking_response_task(Priority::P0, move || {
                    not_synced_filter?;
                    ensure_post_heze_consensus_version(fork_name)?;
                    let signed_inclusion_list = SignedInclusionList::from_ssz_bytes(&body_bytes)
                        .map_err(|e| {
                            warp_utils::reject::custom_bad_request(format!("invalid SSZ: {e:?}"))
                        })?;
                    publish_inclusion_list(&chain, &network_tx, signed_inclusion_list)?;
                    Ok(warp::reply())
                })
            },
        )
        .boxed()
}

fn ensure_post_heze_consensus_version(fork_name: ForkName) -> Result<(), Rejection> {
    if !fork_name.heze_enabled() {
        return Err(warp_utils::reject::custom_bad_request(format!(
            "Eth-Consensus-Version {fork_name} is not supported for inclusion lists"
        )));
    }
    Ok(())
}

fn publish_inclusion_list<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    network_tx: &UnboundedSender<NetworkMessage<T::EthSpec>>,
    signed_inclusion_list: SignedInclusionList,
) -> Result<(), warp::Rejection> {
    let slot = signed_inclusion_list.message.slot;
    let validator_index = signed_inclusion_list.message.validator_index;
    let fork_name = chain.spec.fork_name_at_slot::<T::EthSpec>(slot);

    if !fork_name.heze_enabled() {
        return Err(warp_utils::reject::custom_bad_request(
            "Inclusion lists publishing is not supported before the Heze fork".into(),
        ));
    }

    let seen_timestamp = chain.slot_clock.now_duration().unwrap_or_default();
    match chain.verify_inclusion_list_for_gossip(signed_inclusion_list, seen_timestamp) {
        Ok(verified_inclusion_list) => {
            // The import decides whether this is the first or second valid list from the validator,
            // so only publish based on its outcome.
            let signed_inclusion_list = verified_inclusion_list.signed_inclusion_list.clone();
            let outcome = chain.import_inclusion_list(verified_inclusion_list);
            debug!(%slot, %validator_index, ?outcome, "Imported inclusion list");
            let publish = match outcome {
                InsertOutcome::New | InsertOutcome::Equivocating => true,
                InsertOutcome::Seen
                | InsertOutcome::SubsequentEquivocation
                | InsertOutcome::Old => false,
            };
            if publish {
                crate::utils::publish_pubsub_message(
                    network_tx,
                    PubsubMessage::InclusionList(Box::new(signed_inclusion_list)),
                )?;
                metrics::inc_counter(&metrics::INCLUSION_LISTS_PUBLISHED_TOTAL);
            }
            Ok(())
        }
        Err(InclusionListVerificationError::AlreadySeenTwice { .. }) => {
            debug!(
                %slot,
                %validator_index,
                "Two valid inclusion lists were already seen"
            );
            Ok(())
        }
        Err(InclusionListVerificationError::EmptyTransactions) => {
            debug!(
                %slot,
                %validator_index,
                "Not publishing an inclusion list with no transactions"
            );
            Ok(())
        }
        Err(
            e @ (InclusionListVerificationError::BeaconChainError(_)
            | InclusionListVerificationError::BeaconStateError(_)
            | InclusionListVerificationError::UnableToReadSlot),
        ) => {
            error!(%slot, error = ?e, "Internal error verifying inclusion list");
            Err(warp_utils::reject::custom_server_error(format!(
                "internal error verifying inclusion list: {e}"
            )))
        }
        Err(e) => {
            warn!(
                %slot,
                %validator_index,
                error = ?e,
                "Inclusion list failed gossip verification"
            );
            Err(warp_utils::reject::custom_bad_request(format!(
                "inclusion list failed gossip verification: {e}"
            )))
        }
    }
}
