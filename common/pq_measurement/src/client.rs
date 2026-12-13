//! Shared BN/VC configuration. Deployment identity is independent of process identity.
use crate::{Config, ExportSettings, Recorder, install_global};
use serde_json::{Value, json};
use std::time::Duration;

pub struct AggregateTransports {
    pub gossipsub: bool,
    pub waggle: Option<(Duration, Duration)>,
    pub wap: bool,
    pub covering_proof: Option<crate::wap::Strategy>,
}

impl Default for AggregateTransports {
    fn default() -> Self {
        Self {
            gossipsub: true,
            waggle: None,
            wap: false,
            covering_proof: None,
        }
    }
}

/// Validate the common family selector without reading environment or enabling any signal.
/// Duplicate selectors within one list are idempotent; empty/unknown selectors are errors.
pub fn event_families(value: &str) -> Result<String, String> {
    if value.split(',').all(|family| {
        matches!(
            family,
            "pq" | "cl" | "bandwidth" | "cl-ptc" | "cl-attestation" | "wap"
        )
    }) {
        let has = |selector| value.split(',').any(|family| family == selector);
        if has("wap") && !has("pq") {
            return Err("--telemetry-events=wap requires pq in --telemetry-events".into());
        }
        Ok(["pq", "cl", "bandwidth", "cl-ptc", "cl-attestation", "wap"]
            .into_iter()
            .filter(|family| value.split(',').any(|v| v == *family))
            .collect::<Vec<_>>()
            .join(","))
    } else {
        Err("--telemetry-events accepts pq,cl,bandwidth,cl-ptc,cl-attestation,wap (comma-separated, case-sensitive, no whitespace or empty selectors)".into())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn start(
    role: &str,
    network: &str,
    genesis_root: String,
    genesis_time: u64,
    slot_duration: Duration,
    client_commit: &str,
    prover: Option<(&str, Option<usize>)>,
    wap: bool,
) -> Result<(), String> {
    start_families(
        role,
        network,
        genesis_root,
        genesis_time,
        slot_duration,
        client_commit,
        prover,
        true,
        false,
        false,
        false,
        AggregateTransports {
            wap,
            ..Default::default()
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn start_families(
    role: &str,
    network: &str,
    genesis_root: String,
    genesis_time: u64,
    slot_duration: Duration,
    client_commit: &str,
    prover: Option<(&str, Option<usize>)>,
    pq_enabled: bool,
    cl_enabled: bool,
    bandwidth_enabled: bool,
    execution_enabled: bool,
    transports: AggregateTransports,
) -> Result<(), String> {
    start_with_votes(
        role,
        network,
        genesis_root,
        genesis_time,
        slot_duration,
        client_commit,
        prover,
        pq_enabled,
        cl_enabled,
        bandwidth_enabled,
        execution_enabled,
        Default::default(),
        transports,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn start_with_votes(
    role: &str,
    network: &str,
    genesis_root: String,
    genesis_time: u64,
    slot_duration: Duration,
    client_commit: &str,
    prover: Option<(&str, Option<usize>)>,
    pq_enabled: bool,
    cl_enabled: bool,
    bandwidth_enabled: bool,
    execution_enabled: bool,
    votes: crate::cl_votes::Profiles,
    transports: AggregateTransports,
) -> Result<(), String> {
    let bn = role == "bn";
    let settings = ExportSettings::from_env(&format!("lighthouse-{role}"))?;
    if settings.ignored_instance_id {
        tracing::warn!(
            "Ignoring configured service.instance.id for telemetry events; a fresh process UUID is required"
        );
    }
    if bandwidth_enabled {
        for key in ["eth.deployment.ref", "eth.subscription_config.ref"] {
            if let Some(value) = settings.resources.get(key)
                && (value.is_empty() || value.len() > 256)
            {
                return Err(format!(
                    "{key} must contain 1..256 bytes for bandwidth telemetry"
                ));
            }
        }
    }
    let node_id = &settings.node_id;
    let covering_proof = transports.covering_proof;
    let wap_selected = transports.wap;
    let observes_wap = wap_selected && bn && transports.waggle.is_some();
    let aggregate_transports = aggregate_context(bn, transports);
    let mut data = json!({
        "network":network,"genesis_root":genesis_root,"genesis_unix_ns":Duration::from_secs(genesis_time).as_nanos().to_string(),
        "slot_ns":slot_duration.as_nanos().to_string(),"client_commit":if client_commit.is_empty(){"unavailable"}else{client_commit},
        "hardware_ref":std::env::var("PQ_MEASUREMENT_HARDWARE_REF").unwrap_or_else(|_|"unavailable:CPU model, allocation, quota, affinity, memory limit and execution environment; deployment must supply host metadata".into()),
        "metrics_node_ref":format!("deployment:{node_id}"),"schedule_ref":"per-duty collection/broadcast/proposal timestamps",
        "aggregate_transports":aggregate_transports,
        "instrumentation_revision":"lighthouse-eth.telemetry/0.6 (spec 2644078, registry 0.12.0); aggregate submissions use the beacon-processor ingress or the scheduler ready-work send, whose refusal is a rejected admission at its return while acceptance time is not exposed; dependency holds are reported at retention or discard; summaries close resolved at the deciding hook and are never emitted pending or unknown (evicted attempts stay counted loss); nominal publication targets and actual abandonment cutoffs; bounded original decoded vote/bitlist metadata; actual committee length when verifier consults it; WOOF sizes omit GossipSub representations and retain reconstructed proof length; WOOF metadata-only identities can remain unbound; exact committee state root not exposed by cloned/advanced states; received compressed payload size not exposed, publication size measured from existing compression; traffic nominal UTC boundaries use fixed observer-start paired anchor; no wall-step reanchor",
        "hooks":{
            "validation_start":if bn{"network_beacon_processor::process_gossip_aggregate, process_waggle_aggregate and per-item PQ batch callback; after inline SSZ decode and queue admission; submitted is stamped before send_gossip_aggregate try_send, or at the reprocess scheduler ready-work send for a retry"}else{"not_exposed"},
            "validation_batching":if bn{"individual"}else{"not_applicable"},
            "validation_batch":if bn{"attestation_verification::batch_verify_aggregated_attestations_observed detects PQ inputs and loops over VerifiedAggregatedAttestation::verify with per-item start/finish callbacks; single/reprocess gossip, WOOF reconstructed aggregates and HTTP aggregate submission also verify individually; no inseparable PQ batch invocation"}else{"not_applicable: validator client submits to the beacon node and has no aggregate gossip validation"},
            "validation_finish":if bn{"single/reprocess: public chain verifier returns including SSE registration; PQ executor batch: per-item lower-level verifier returns before SSE registration; both before fork-choice/proposal-pool insertion; elapsed validation includes state and committee lookup, internal lock waiting, and proof verification"}else{"not_exposed"},
            "usable":if bn{"BeaconChain::add_to_block_inclusion_pool_with_origin after production op_pool.insert_pq_attestation_with_outcome"}else{"not_exposed"},
            "backend_start":if bn{"pq_prover::in_process::aggregate immediately before lean_vm::aggregate"}else{"not_exposed: aggregation backend is in BN"},
            "backend_finish":if bn{"pq_prover::in_process::aggregate immediately after lean_vm::aggregate returns"}else{"not_exposed"},
            "backend_scope":"one synchronous lean_vm::aggregate call; native internal lock waiting included; child decoding, caller gathering, output serialization and final policy checks excluded; fixed native inputs admitted on existing blocking worker; no additional queue introduced",
            "caller_scope":if bn{"not_exposed; submission counters unavailable for Tokio blocking executor; aggregate traffic: compressed decoded copies including invalid entries before filtering, TX successful per-peer queue insertion; full scopes in traffic records; no NIC bytes or whole-frame predecode failures"}else{"not_exposed; validator client has no gossip stack"},
            "proof_verify_scope":"not_exposed"
        },"unavailable":[]
    });
    let mut unavailable = vec![];
    if let Some((revision, threads)) = prover {
        data["prover_revision"] = json!(revision);
        data["proof_parameters"] = json!({"log_inv_rate":2,"backend":"leanvm-in-process"});
        if let Some(threads) = threads.filter(|n| *n > 0) {
            data["effective_prover_threads"] = json!(threads);
        } else {
            unavailable.push("effective_prover_threads");
        }
    } else {
        unavailable.extend([
            "prover_revision",
            "proof_parameters",
            "effective_prover_threads",
        ]);
    }
    data["unavailable"] = json!(unavailable);
    let cl_context = cl_enabled.then(|| {
        crate::cl::context(
            &genesis_root,
            genesis_time,
            slot_duration,
            client_commit,
            node_id,
            execution_enabled,
        )
    });
    if wap_selected {
        data["wap"] = crate::wap::context(observes_wap);
        let version = if observes_wap && let Some(strategy) = covering_proof {
            data["wap"]["acceleration"] = strategy.context();
            "14783f8"
        } else {
            "d3bbf2f"
        };
        if let Some(revision) = data["instrumentation_revision"].as_str() {
            data["instrumentation_revision"] =
                json!(format!("{revision}. Native WAP spec {version}."));
        }
    }
    let producer = settings.resources.get("eth.cl.producer.ref").cloned();
    let mut config = Config::from_settings(settings, format!("lighthouse-{role}"), data)?;
    config.pq_enabled = pq_enabled;
    config.wap_enabled = observes_wap;
    config.cl_context_data = cl_context;
    config.bandwidth_context_data = bandwidth_enabled.then(|| {
        let resource = |key: &str| {
            config
                .settings
                .resources
                .get(key)
                .map_or("unknown", String::as_str)
        };
        bandwidth_context(
            network,
            &genesis_root,
            genesis_time,
            slot_duration,
            client_commit,
            resource("eth.deployment.ref"),
            resource("eth.subscription_config.ref"),
        )
    });
    if votes.enabled() {
        let deployment_ref = config
            .settings
            .resources
            .get("eth.deployment.ref")
            .cloned()
            .unwrap_or_else(|| format!("deployment:{}", config.node_id));
        config.vote_config = Some(crate::cl_votes::Config {
            profiles: votes,
            genesis_root,
            genesis_time,
            slot_duration,
            client_revision: if client_commit.is_empty() {
                "unknown".into()
            } else {
                client_commit.into()
            },
            deployment_ref,
        });
    }
    let recorder = Recorder::start(config)?;
    install_global(recorder)
        .map_err(|_| "measurement recorder already initialized in this process".to_owned())?;
    if cl_enabled {
        crate::cl::start(slot_duration, producer);
    }
    Ok(())
}

pub(crate) fn aggregate_context(bn: bool, transports: AggregateTransports) -> Value {
    let mut aggregate_transports = if bn && transports.gossipsub {
        json!({"gossipsub":{
            "identity_rule":"ethereum-altair:sha256(domain4||topic_len_le_u64||topic||uncompressed_ssz)[0..20]",
            "receipt":{"code_location":"lighthouse_network::service::inject_gs_event before SSZ decode","decompression":"before","deduplication":"before"},
            "incomplete_receive":{"coverage":"not_applicable","code_location":"GossipSub delivers complete payloads without a native partial-object tracker"},
            "publish":{
                "code_location":"network::observe_publication before the network channel send; lighthouse_network::Service::publish_observed around the libp2p publish API; cache retries expose invocation only",
                "acceptance":"peer_queue",
                "origin_dispatch":"first gossipsub payload observer TX callback during the native whole-object publish invocation, after the peer queue accepts the payload"
            }
        }})
    } else {
        json!({})
    };
    if bn && let Some((push_phase, request_delay)) = transports.waggle {
        let duration = |value: Duration| {
            u32::try_from(value.as_millis())
                .map_or_else(|_| json!({"missing":"not_exposed"}), |ms| json!(ms))
        };
        aggregate_transports["waggle"] = json!({
            "identity_rule":"woof-aggregate-id-v1",
            "receipt":{"code_location":"AggregateDisseminationService::process_complete after signed aggregate assembly before beacon processor admission","decompression":"before","deduplication":"before"},
            "incomplete_receive":{"coverage":"observed","code_location":"native tracker removal, local origin takeover, canonical assembly failure and graceful topic shutdown; abrupt task loss is counted if the tracker drops"},
            "publish":{
                "code_location":"AggregateDisseminationSenders::publish before topic routing/try_send, then AggregateDisseminationService::publish native origin result; queue acceptance timestamp is unavailable",
                "acceptance":"origin_admission",
                "origin_dispatch":"first successful Aggregate::observe_sent peer handoff, of queued pieces or of metadata, during the initial local push/announcement; closes at native return, later dispatch outside coverage"
            },
            "reconstruction":{
                "coverage":"observed", "code_location":"Aggregate::on_chunk_valid before push and proof assembly",
                "condition":"native retention of the validated signed header and every required inclusion-validated proof chunk"
            },
            "piece_progress":{
                "coverage":"observed","format":"woof_all_64_v1",
                "code_location":"validated header retention and first validated index insertion in the native remote tracker",
                "sampling_policy":if transports.wap {crate::wap::SAMPLING_POLICY} else {crate::waggle::SAMPLING_POLICY}
            },
            "dissemination_policy":{
                "push_phase_ms":duration(push_phase), "request_delay_ms":duration(request_delay)
            }
        });
    }
    aggregate_transports
}

/// The traffic-context body before the gossip observer adds its series descriptors.
pub(crate) fn bandwidth_context(
    network: &str,
    genesis_root: &str,
    genesis_time: u64,
    slot_duration: Duration,
    client_commit: &str,
    deployment_ref: &str,
    subscription_config_ref: &str,
) -> Value {
    json!({
        "network":network, "genesis_validators_root":genesis_root,
        "genesis_time_unix_ns":Duration::from_secs(genesis_time).as_nanos().to_string(),
        "slot_duration_ns":slot_duration.as_nanos().to_string(), "client_version":if client_commit.is_empty(){"unknown"}else{client_commit},
        "network_library_revision":"dc4d0e43e4cf90fa241cc73120752a60e4209936", "instrumentation_revision":"lighthouse bandwidth registry 0.13.0 (spec 51beb1f); selected I/O, coherent optional topic partition and native TX frames",
        "deployment_ref":deployment_ref,"subscription_config_ref":subscription_config_ref
    })
}

#[cfg(test)]
mod tests {
    use super::event_families;

    #[test]
    fn cl_context_does_not_claim_execution_without_an_el() {
        for execution_enabled in [false, true] {
            let context = crate::cl::context(
                &format!("0x{:064x}", 1),
                0,
                std::time::Duration::from_secs(12),
                "test",
                "node",
                execution_enabled,
            );
            let coverage = context["coverage"].as_array().unwrap();
            assert_eq!(
                coverage[0]["hooks"]["execution_validation"]["status"],
                "not_applicable"
            );
            assert_eq!(
                coverage[1]["hooks"]["execution_validation"]["status"],
                if execution_enabled {
                    "available"
                } else {
                    "not_applicable"
                }
            );
            assert_eq!(
                coverage[1]["hooks"]["payload_available"]["status"],
                "available"
            );
        }
    }

    #[test]
    fn event_family_selection_is_explicit_and_bounded() {
        assert_eq!(
            event_families("bandwidth,pq,cl,bandwidth").unwrap(),
            "pq,cl,bandwidth"
        );
        assert_eq!(event_families("bandwidth").unwrap(), "bandwidth");
        assert_eq!(event_families("pq").unwrap(), "pq");
        assert_eq!(event_families("pq,pq").unwrap(), "pq");
        assert_eq!(event_families("cl").unwrap(), "cl");
        assert_eq!(event_families("cl,pq,cl").unwrap(), "pq,cl");
        assert_eq!(event_families("wap,pq,wap").unwrap(), "pq,wap");
        assert_eq!(event_families("wap,cl,pq").unwrap(), "pq,cl,wap");
        for value in [
            "",
            "pq,",
            ",pq",
            "pq,,pq",
            "PQ",
            " pq",
            "pq ",
            "*",
            "pq.*",
            "eth.cl",
            "pq,eth.cl",
            "cl-readiness",
            "pq,cl-readiness",
            "wap",
            "cl,wap",
        ] {
            assert!(event_families(value).is_err(), "{value}");
        }
    }
}
