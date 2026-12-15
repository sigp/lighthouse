//! Client configuration of the telemetry-event families. Deployment identity is independent
//! of process identity.
use crate::{Config, ExportSettings, Recorder, install_global};
use serde_json::{Value, json};
use std::time::Duration;

/// Validate the common family selector without reading environment or enabling any signal.
/// Duplicate selectors within one list are idempotent; empty/unknown selectors are errors.
pub fn event_families(value: &str) -> Result<String, String> {
    if value.split(',').all(|family| {
        matches!(
            family,
            "cl" | "orbit" | "bandwidth" | "cl-attestation" | "cl-ptc"
        )
    }) {
        Ok(["cl", "orbit", "bandwidth", "cl-attestation", "cl-ptc"]
            .into_iter()
            .filter(|family| value.split(',').any(|v| v == *family))
            .collect::<Vec<_>>()
            .join(","))
    } else {
        Err("--telemetry-events accepts cl,orbit,bandwidth,cl-attestation,cl-ptc (comma-separated, case-sensitive, no whitespace or empty selectors)".into())
    }
}

/// The rust-libp2p revision this workspace pins (`[workspace.dependencies] libp2p`). The
/// measurement contexts name it; `lighthouse_network` has a test that keeps it in step.
pub const NETWORK_LIBRARY_REVISION: &str = "9eb8691cd760418305baab4d87c8f4e23573222f";

/// Chain and build identity for the context records. Nothing here is a secret.
pub struct Identity<'a> {
    pub network: &'a str,
    pub genesis_validators_root: String,
    pub genesis_time: u64,
    pub slot_duration: Duration,
    pub client_commit: &'a str,
    pub execution_enabled: bool,
    /// A separately gossiped execution payload envelope is scheduled on this network.
    pub envelope_scheduled: bool,
}

/// Whether this build's gossipsub exposes the payload-copy boundaries of the bandwidth profile.
pub const PAYLOAD_OBSERVER: bool = cfg!(feature = "gossipsub-payload-observer");

/// The `OTEL_*` export settings of this process, validated for the selected families.
fn settings(service_name: &str) -> Result<ExportSettings, String> {
    let settings = ExportSettings::from_env(service_name)?;
    for key in [
        "eth.deployment.ref",
        "eth.subscription_config.ref",
        "eth.cl.producer.ref",
    ] {
        if let Some(value) = settings.resources.get(key)
            && (value.is_empty() || value.len() > 256)
        {
            return Err(format!("{key} must contain 1..256 bytes"));
        }
    }
    Ok(settings)
}

/// Fail at CLI validation, before any service starts, when the environment cannot be used.
pub fn validate_env() -> Result<(), String> {
    settings("lighthouse-bn").map(|_| ())
}

/// Start the enabled families for a beacon node. Standard `OTEL_*` variables configure export;
/// nothing here enables or configures general tracing. Must be called inside a Tokio runtime.
pub fn start_families(
    identity: Identity<'_>,
    cl_enabled: bool,
    bandwidth_enabled: bool,
    orbit: Option<crate::orbit::Context>,
    votes: crate::cl_votes::Profiles,
) -> Result<(), String> {
    if !cl_enabled && !bandwidth_enabled && orbit.is_none() && !votes.enabled() {
        return Ok(());
    }
    let settings = settings("lighthouse-bn")?;
    if settings.ignored_instance_id {
        tracing::warn!(
            "Ignoring configured service.instance.id for telemetry events; a fresh process UUID is required"
        );
    }
    if bandwidth_enabled && !PAYLOAD_OBSERVER {
        tracing::warn!(
            "Bandwidth telemetry is enabled but this build has no gossipsub payload observer; the traffic context records copy boundaries as unavailable and no gossip copy counters are exported"
        );
    }
    let library = if PAYLOAD_OBSERVER {
        format!("{NETWORK_LIBRARY_REVISION}+gossipsub-payload-observer")
    } else {
        NETWORK_LIBRARY_REVISION.to_owned()
    };
    let commit = if identity.client_commit.is_empty() {
        "unknown"
    } else {
        identity.client_commit
    };
    let resource = |key: &str| {
        settings
            .resources
            .get(key)
            .map_or("unknown", String::as_str)
            .to_owned()
    };
    let cl_context = cl_enabled.then(|| {
        crate::cl::context(
            &identity.genesis_validators_root,
            identity.genesis_time,
            identity.slot_duration,
            commit,
            &settings
                .resources
                .get("eth.deployment.ref")
                .cloned()
                .unwrap_or_else(|| format!("deployment:{}", settings.node_id)),
            identity.execution_enabled,
            identity.envelope_scheduled,
            &library,
        )
    });
    let bandwidth_context = bandwidth_enabled.then(|| {
        bandwidth_context(
            identity.network,
            &identity.genesis_validators_root,
            identity.genesis_time,
            identity.slot_duration,
            commit,
            &resource("eth.deployment.ref"),
            &resource("eth.subscription_config.ref"),
            &library,
        )
    });
    let producer = settings.resources.get("eth.cl.producer.ref").cloned();
    let deployment = resource("eth.deployment.ref");
    let mut config = Config::from_settings(settings, "lighthouse-bn")?;
    config.cl_context_data = cl_context;
    config.orbit_context_data = orbit.map(|orbit| {
        crate::orbit::context(
            &identity.genesis_validators_root,
            identity.genesis_time,
            identity.slot_duration,
            commit,
            &deployment,
            orbit,
        )
    });
    config.bandwidth_context_data = bandwidth_context;
    if votes.enabled() {
        config.vote_config = Some(crate::cl_votes::Config {
            profiles: votes,
            genesis_root: identity.genesis_validators_root,
            genesis_time: identity.genesis_time,
            slot_duration: identity.slot_duration,
            client_revision: commit.to_owned(),
            deployment_ref: deployment,
            producer_ref: producer.clone(),
        });
    }
    let recorder = Recorder::start(config)?;
    install_global(recorder)
        .map_err(|_| "telemetry event recorder already initialized in this process".to_owned())?;
    if cl_enabled {
        crate::cl::start(identity.slot_duration, producer);
    }
    Ok(())
}

/// The traffic-context body before the gossip observer adds its series descriptors.
#[allow(clippy::too_many_arguments)]
pub fn start_validator_orbit(
    genesis_validators_root: &str,
    genesis_time: u64,
    slot_duration: Duration,
    client_revision: &str,
    orbit: crate::orbit::Context,
) -> Result<(), String> {
    let settings = settings("lighthouse-vc")?;
    if settings.ignored_instance_id {
        tracing::warn!(
            "Ignoring configured service.instance.id for telemetry events; a fresh process UUID is required"
        );
    }
    let deployment = settings
        .resources
        .get("eth.deployment.ref")
        .map_or("unknown", String::as_str);
    let context = crate::orbit::context(
        genesis_validators_root,
        genesis_time,
        slot_duration,
        client_revision,
        deployment,
        orbit,
    );
    let mut config = Config::from_settings(settings, "lighthouse-vc")?;
    config.orbit_context_data = Some(context);
    let recorder = Recorder::start(config)?;
    install_global(recorder)
        .map_err(|_| "telemetry event recorder already initialized in this process".to_owned())
}

pub(crate) fn bandwidth_context(
    network: &str,
    genesis_root: &str,
    genesis_time: u64,
    slot_duration: Duration,
    client_commit: &str,
    deployment_ref: &str,
    subscription_config_ref: &str,
    network_library_revision: &str,
) -> Value {
    json!({
        "network":network, "genesis_validators_root":genesis_root,
        "genesis_time_unix_ns":Duration::from_secs(genesis_time).as_nanos().to_string(),
        "slot_duration_ns":slot_duration.as_nanos().to_string(), "client_version":client_commit,
        "network_library_revision":network_library_revision,
        "instrumentation_revision":"lighthouse-bandwidth/spec-fbd0188-registry-0.19.0; cumulative gossip payload-copy counters",
        "deployment_ref":deployment_ref,"subscription_config_ref":subscription_config_ref
    })
}

#[cfg(test)]
mod tests {
    use super::event_families;

    #[test]
    fn cl_context_claims_only_instrumented_block_hooks() {
        for (execution_enabled, envelope_scheduled) in [(false, false), (true, false), (true, true)]
        {
            let context = crate::cl::context(
                &format!("0x{:064x}", 1),
                0,
                std::time::Duration::from_secs(12),
                "test",
                "node",
                execution_enabled,
                envelope_scheduled,
                "test-libp2p",
            );
            let coverage = context["coverage"].as_array().unwrap();
            assert_eq!(coverage.len(), 1 + usize::from(envelope_scheduled));
            let hooks = &coverage[0]["hooks"];
            assert_eq!(coverage[0]["object_kind"], "beacon_block");
            for hook in [
                "handoff",
                "network_result",
                "receipt",
                "decode",
                "validation",
                "import",
            ] {
                assert_eq!(hooks[hook]["status"], "available", "{hook}");
            }
            // The operations exist on embedded-payload forks but are not instrumented: never
            // `not_applicable`, and never `available` without stage rows.
            assert_eq!(hooks["payload_available"]["status"], "not_exposed");
            assert_eq!(
                hooks["execution_validation"]["status"],
                if execution_enabled {
                    "not_exposed"
                } else {
                    "not_applicable"
                }
            );
            for hook in hooks.as_object().unwrap().values() {
                let text = hook["description"].as_str().unwrap();
                assert!(!text.is_empty() && text.len() <= 2048);
            }
            if envelope_scheduled {
                assert_eq!(coverage[1]["object_kind"], "execution_payload_envelope");
                for hook in coverage[1]["hooks"].as_object().unwrap().values() {
                    assert_eq!(hook["status"], "not_exposed");
                }
            }
        }
    }

    #[test]
    fn event_family_selection_is_explicit_and_bounded() {
        assert_eq!(
            event_families("bandwidth,cl,bandwidth").unwrap(),
            "cl,bandwidth"
        );
        assert_eq!(event_families("bandwidth").unwrap(), "bandwidth");
        assert_eq!(event_families("cl").unwrap(), "cl");
        assert_eq!(event_families("cl,cl").unwrap(), "cl");
        assert_eq!(event_families("orbit").unwrap(), "orbit");
        assert_eq!(event_families("orbit,cl").unwrap(), "cl,orbit");
        assert_eq!(
            event_families("bandwidth,orbit,cl").unwrap(),
            "cl,orbit,bandwidth"
        );
        for value in [
            "",
            "cl,",
            ",cl",
            "cl,,cl",
            "CL",
            " cl",
            "cl ",
            "*",
            "pq",
            "pq,cl",
            "eth.cl",
            "cl-readiness",
        ] {
            assert!(event_families(value).is_err(), "{value}");
        }
    }
}
