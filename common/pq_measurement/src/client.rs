//! Shared BN/VC configuration. Deployment identity is independent of process identity.
use crate::{Config, ExportSettings, Recorder, install_global};
use serde_json::{Value, json};
use std::time::Duration;

pub struct AggregateTransports {
    pub gossipsub: bool,
    pub waggle: Option<(Duration, Duration)>,
    pub wap: bool,
    pub covering_proof: bool,
}

impl Default for AggregateTransports {
    fn default() -> Self {
        Self {
            gossipsub: true,
            waggle: None,
            wap: false,
            covering_proof: false,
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
        "instrumentation_revision":"lighthouse-eth.telemetry/0.6 (spec 2644078, registry 0.12.0). Beacon processor or retry ready-work send. Admission stamped at refused return only. Dependency holds at retention/discard. Resolved summaries at deciding hook, evictions counted as loss. Nominal targets and actual cutoffs. Bounded vote/bitlist, actual committee size if consulted, cloned state root unavailable. WOOF reconstructed proof size only, metadata ID may stay unbound. Compressed size from publication only. UTC traffic bins use fixed observer-start anchor.",
        "hooks":{
            "validation_start":if bn{"Network processor process_gossip_aggregate, process_waggle_aggregate or PQ batch item after SSZ decode and admission. Submitted before try_send or retry ready-work send."}else{"not_exposed"},
            "validation_batching":if bn{"individual"}else{"not_applicable"},
            "validation_batch":if bn{"PQ batch loops over VerifiedAggregatedAttestation::verify with per-item callbacks. Single, retry, WOOF and HTTP also verify individually."}else{"not_applicable: validator client submits to the beacon node and has no aggregate gossip validation"},
            "validation_finish":if bn{"Public verifier return after SSE registration for single/retry, lower-level verifier return before SSE for batch. Includes state, committee, locks and proof. Before fork choice and pool."}else{"not_exposed"},
            "usable":if bn{"BeaconChain::add_to_block_inclusion_pool_with_origin after production op_pool.insert_pq_attestation_with_outcome"}else{"not_exposed"},
            "backend_start":if bn{"pq_prover::in_process::aggregate immediately before lean_vm::aggregate"}else{"not_exposed: aggregation backend is in BN"},
            "backend_finish":if bn{"pq_prover::in_process::aggregate immediately after lean_vm::aggregate returns"}else{"not_exposed"},
            "backend_scope":"Synchronous lean_vm::aggregate including locks on existing blocking worker. Excludes child decoding, input gathering, serialization and final policy.",
            "caller_scope":if bn{"not_exposed for blocking executor. Traffic counts compressed decoded copies before filtering and per-peer TX admissions. Excludes NIC and predecode failures."}else{"not_exposed; validator client has no gossip stack"},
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
        let version = if observes_wap && covering_proof {
            data["wap"]["acceleration"] = crate::wap::Strategy::context();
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
                "code_location":"network::observe_publication before channel send, Service::publish_observed around libp2p. Cache retries expose invocation only.",
                "acceptance":"peer_queue",
                "origin_dispatch":"First payload TX callback after peer queue acceptance during publish"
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
            "receipt":{"code_location":"AggregateDisseminationService::process_complete after assembly before processor admission","decompression":"before","deduplication":"before"},
            "incomplete_receive":{"coverage":"observed","code_location":"Tracker removal, local takeover, assembly failure or topic shutdown. Abrupt loss counted on drop."},
            "publish":{
                "code_location":"AggregateDisseminationSenders::publish before routing/send then service publish result. Acceptance untimed.",
                "acceptance":"origin_admission",
                "origin_dispatch":"First Aggregate::observe_sent peer handoff of queued piece or metadata in initial push/announcement. Ends at publish return."
            },
            "reconstruction":{
                "coverage":"observed", "code_location":"Aggregate::on_chunk_valid before push and proof assembly",
                "condition":"Validated signed header and all inclusion-checked chunks retained"
            },
            "piece_progress":{
                "coverage":"observed","format":"woof_all_64_v1",
                "code_location":"Remote tracker verified header and first valid retention per index",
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

    #[tokio::test]
    async fn production_wap_context_fits_startup_budget() {
        // A recorder installs process-global state. Exercise the actual BN entry point
        // in a clean child for each profile mix, without touching the runner's env.
        const CASE: &str = "LIGHTHOUSE_TEST_WAP_STARTUP";
        const STARTED: &str = "WAP recorder started";
        let Ok(case) = std::env::var(CASE) else {
            for case in ["devnet-4", "bandwidth", "dual", "pq-only"] {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        std::thread::current().name().unwrap(),
                        "--nocapture",
                    ])
                    .env_clear()
                    .env(CASE, case)
                    .env(
                        "OTEL_RESOURCE_ATTRIBUTES",
                        "eth.node.id=lighthouse-geth-control-large-unshaped-1",
                    )
                    .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                    .output()
                    .unwrap();
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(
                    output.status.success() && stdout.contains(STARTED),
                    "startup failed for {case}: {stdout}\n{}",
                    String::from_utf8_lossy(&output.stderr),
                );
            }
            return;
        };
        let cl = case != "pq-only";
        let bandwidth = matches!(case.as_str(), "bandwidth" | "dual");
        let votes = if cl {
            crate::cl_votes::Profiles::parse(
                "cl-ptc,cl-attestation",
                Some("6,10,18,26"),
                Some("4,8,16,24"),
                32,
            )
            .unwrap()
        } else {
            Default::default()
        };
        let commit = "a".repeat(40);
        super::start_with_votes(
            "bn",
            "testnet",
            format!("0x{:064x}", 1),
            1_797_000_000,
            std::time::Duration::from_secs(12),
            &commit,
            Some((&commit, None)),
            true,
            cl,
            bandwidth,
            true,
            votes,
            super::AggregateTransports {
                covering_proof: true,
                gossipsub: case == "dual",
                waggle: Some((std::time::Duration::ZERO, std::time::Duration::ZERO)),
                wap: true,
            },
        )
        .unwrap();
        assert!(crate::wap::enabled());
        assert_eq!(crate::cl_global().is_some(), cl);
        assert_eq!(crate::bandwidth_global().is_some(), bandwidth);
        println!("{STARTED}");
    }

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
