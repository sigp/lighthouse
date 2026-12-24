use crate::{
    build_block_contents,
    version::{
        ResponseIncludesVersion, add_builder_url_header, add_consensus_block_value_header,
        add_consensus_version_header, add_execution_payload_blinded_header,
        add_execution_payload_included_header, add_execution_payload_value_header,
        add_ssz_content_type_header, beacon_response, inconsistent_fork_rejection,
    },
};
use beacon_chain::graffiti_calculator::GraffitiSettings;
use beacon_chain::{
    BeaconBlockResponseWrapper, BeaconChain, BeaconChainTypes, PayloadEnvelopeContents,
    ProduceBlockVerification,
};
use eth2::types::{
    self as api_types, ProduceBlockV3Metadata, RandaoRevealQuery, SkipRandaoVerification,
};
use eth2::{
    beacon_response::ForkVersionedResponse,
    types::{BlockAndEnvelope, ProduceBlockV4Metadata},
};
use sensitive_url::SensitiveUrl;
use ssz::Encode;
use std::sync::Arc;
use tracing::{debug, instrument};
use types::{execution::BlockProductionVersion, *};
use warp::{
    http::response::Builder,
    reply::{Reply, Response},
};

/// If default boost factor is provided in validator/blocks v3 request, we will skip the calculation
/// to keep the precision.
const DEFAULT_BOOST_FACTOR: u64 = 100;

/// `randao_reveal_placeholder` is whether the reveal of the request is the placeholder that
/// stands for "no reveal": the point at infinity before Izar, the VRF proof of zeroes from Izar on.
pub fn get_randao_verification(
    query: &api_types::ValidatorBlocksQuery,
    randao_reveal_placeholder: bool,
) -> Result<ProduceBlockVerification, warp::Rejection> {
    let randao_verification = if query.skip_randao_verification == SkipRandaoVerification::Yes {
        if !randao_reveal_placeholder {
            return Err(warp_utils::reject::custom_bad_request(
                "randao_reveal must be point-at-infinity, or the VRF proof of zeroes from the Izar \
                 fork on, if verification is skipped"
                    .into(),
            ));
        }
        ProduceBlockVerification::NoVerification
    } else {
        ProduceBlockVerification::VerifyRandao
    };

    Ok(randao_verification)
}

/// The BLS signature that the `randao_reveal` of `query` carries, for the endpoints and the
/// forks before Izar.
fn bls_randao_reveal(
    query: &api_types::ValidatorBlocksQuery,
) -> Result<bls::Signature, warp::Rejection> {
    match &query.randao_reveal {
        RandaoRevealQuery::Signature(signature) => signature.decompress().map_err(|e| {
            warp_utils::reject::custom_bad_request(format!(
                "randao reveal is not a valid BLS signature: {:?}",
                e
            ))
        }),
        RandaoRevealQuery::VrfProof(_) => Err(warp_utils::reject::custom_bad_request(
            "randao_reveal must be a BLS signature before the Izar fork".to_string(),
        )),
    }
}

/// The RANDAO reveal that the `randao_reveal` of `query` carries for a block of `fork_name`,
/// and whether it is the placeholder for "no reveal".
///
/// From Izar on the reveal is the VRF proof of the proposer for the slot, SSZ-encoded.
fn randao_reveal_for_fork(
    query: &api_types::ValidatorBlocksQuery,
    fork_name: ForkName,
) -> Result<(RandaoReveal, bool), warp::Rejection> {
    if !fork_name.izar_enabled() {
        let signature = bls_randao_reveal(query)?;
        let is_infinity = signature.is_infinity();
        return Ok((signature.into(), is_infinity));
    }
    match &query.randao_reveal {
        RandaoRevealQuery::VrfProof(proof) => {
            let is_zero = proof.iter().all(|node| node.is_zero());
            Ok((proof.clone().into(), is_zero))
        }
        RandaoRevealQuery::Signature(_) => Err(warp_utils::reject::custom_bad_request(
            "randao_reveal must be the SSZ-encoded VRF proof of the proposer from the Izar fork on"
                .to_string(),
        )),
    }
}

#[instrument(
    name = "lh_produce_block_v4",
    skip_all,
    fields(%slot)
)]
pub async fn produce_block_v4<T: BeaconChainTypes>(
    accept_header: Option<api_types::Accept>,
    chain: Arc<BeaconChain<T>>,
    slot: Slot,
    query: api_types::ValidatorBlocksQuery,
    builder_config: api_types::BuilderConfig,
) -> Result<Response, warp::Rejection> {
    // `produceBlockV4` is the Gloas block-production endpoint.
    let fork_name = chain.spec.fork_name_at_slot::<T::EthSpec>(slot);
    if !fork_name.gloas_enabled() {
        return Err(warp_utils::reject::custom_bad_request(
            "produceBlockV4 is only valid for Gloas and later".to_string(),
        ));
    }

    let include_payload = query.include_payload.ok_or_else(|| {
        warp_utils::reject::custom_bad_request(
            "include_payload query parameter is required".to_string(),
        )
    })?;

    // The resolved builder config is threaded into block production, where it drives direct-builder
    // bid requests and the gossip/direct bid policy (see `produce_block_on_state_gloas`).
    debug!(
        %slot,
        builders = builder_config.builders.len(),
        "Received produceBlockV4 request"
    );

    let (randao_reveal, randao_reveal_placeholder) = randao_reveal_for_fork(&query, fork_name)?;

    let randao_verification = get_randao_verification(&query, randao_reveal_placeholder)?;

    // Gloas takes its bid boost policy from `builder_config` (global for gossip, per-builder for
    // direct), so the V3-style `builder_boost_factor` query param is not used on this path.
    let graffiti_settings = GraffitiSettings::new(query.graffiti, query.graffiti_policy);

    let (
        block,
        _block_state,
        consensus_block_value,
        execution_payload_value,
        payload_contents,
        builder_url,
    ) = chain
        .produce_block_with_verification_gloas(
            randao_reveal,
            slot,
            graffiti_settings,
            randao_verification,
            builder_config,
        )
        .await
        .map_err(|e| {
            warp_utils::reject::custom_bad_request(format!("failed to fetch a block: {:?}", e))
        })?;

    let payload_contents = include_payload.then_some(payload_contents).flatten();

    build_response_v4::<T>(
        block,
        consensus_block_value,
        execution_payload_value,
        payload_contents,
        builder_url,
        accept_header,
        &chain.spec,
    )
}

#[instrument(
    name = "lh_produce_block_v3",
    skip_all,
    fields(%slot)
)]
pub async fn produce_block_v3<T: BeaconChainTypes>(
    accept_header: Option<api_types::Accept>,
    chain: Arc<BeaconChain<T>>,
    slot: Slot,
    query: api_types::ValidatorBlocksQuery,
) -> Result<Response, warp::Rejection> {
    let randao_reveal = bls_randao_reveal(&query)?;

    let randao_verification = get_randao_verification(&query, randao_reveal.is_infinity())?;
    let builder_boost_factor = if query.builder_boost_factor == Some(DEFAULT_BOOST_FACTOR) {
        None
    } else {
        query.builder_boost_factor
    };

    let graffiti_settings = GraffitiSettings::new(query.graffiti, query.graffiti_policy);

    let block_response_type = chain
        .produce_block_with_verification(
            randao_reveal,
            slot,
            graffiti_settings,
            randao_verification,
            builder_boost_factor,
            BlockProductionVersion::V3,
        )
        .await
        .map_err(|e| {
            warp_utils::reject::custom_bad_request(format!("failed to fetch a block: {:?}", e))
        })?;

    build_response_v3(chain, block_response_type, accept_header)
}

pub fn build_response_v4<T: BeaconChainTypes>(
    block: BeaconBlock<T::EthSpec, FullPayload<T::EthSpec>>,
    consensus_block_value: u64,
    execution_payload_value: Uint256,
    payload_contents: Option<PayloadEnvelopeContents<T::EthSpec>>,
    builder_url: Option<SensitiveUrl>,
    accept_header: Option<api_types::Accept>,
    spec: &ChainSpec,
) -> Result<Response, warp::Rejection> {
    // Stringify the winning builder's URL only here, at the `Eth-Builder-Url` header boundary; it is
    // kept as a redacted `SensitiveUrl` everywhere upstream.
    let builder_url = builder_url.map(|url| url.expose_full().to_string());
    let fork_name = block
        .to_ref()
        .fork_name(spec)
        .map_err(inconsistent_fork_rejection)?;
    let consensus_block_value_wei =
        Uint256::from(consensus_block_value) * Uint256::from(1_000_000_000u64);
    let execution_payload_included = payload_contents.is_some();

    let metadata = ProduceBlockV4Metadata {
        consensus_version: fork_name,
        consensus_block_value: consensus_block_value_wei,
        execution_payload_value,
        execution_payload_included,
        builder_url: builder_url.clone(),
    };

    let add_v4_headers = |res: Response| {
        let res = add_consensus_version_header(res, fork_name);
        let res = add_consensus_block_value_header(res, consensus_block_value_wei);
        let res = add_execution_payload_value_header(res, execution_payload_value);
        let res = add_execution_payload_included_header(res, execution_payload_included);
        add_builder_url_header(res, builder_url.as_deref())
    };

    // When the payload is included, bundle the block with the execution payload envelope, blobs and
    // KZG proofs ([`BlockAndEnvelope`]); otherwise return only the block.
    let data = match payload_contents {
        Some((execution_payload_envelope, kzg_proofs, blobs)) => Ok(BlockAndEnvelope {
            block,
            execution_payload_envelope: Arc::unwrap_or_clone(execution_payload_envelope),
            kzg_proofs,
            blobs: Arc::unwrap_or_clone(blobs),
        }),
        None => Err(block),
    };

    match accept_header {
        Some(api_types::Accept::Ssz) => {
            let ssz_bytes = match &data {
                Ok(block_and_envelope) => block_and_envelope.as_ssz_bytes(),
                Err(block) => block.as_ssz_bytes(),
            };
            Builder::new()
                .status(200)
                .body(ssz_bytes)
                .map(add_ssz_content_type_header)
                .map(add_v4_headers)
                .map_err(|e| -> warp::Rejection {
                    warp_utils::reject::custom_server_error(format!(
                        "failed to create response: {}",
                        e
                    ))
                })
        }
        _ => {
            let response = match data {
                Ok(block_and_envelope) => warp::reply::json(&ForkVersionedResponse {
                    version: fork_name,
                    metadata,
                    data: block_and_envelope,
                })
                .into_response(),
                Err(block) => warp::reply::json(&ForkVersionedResponse {
                    version: fork_name,
                    metadata,
                    data: block,
                })
                .into_response(),
            };
            Ok(add_v4_headers(response))
        }
    }
}

pub fn build_response_v3<T: BeaconChainTypes>(
    chain: Arc<BeaconChain<T>>,
    block_response: BeaconBlockResponseWrapper<T::EthSpec>,
    accept_header: Option<api_types::Accept>,
) -> Result<Response, warp::Rejection> {
    let fork_name = block_response
        .fork_name(&chain.spec)
        .map_err(inconsistent_fork_rejection)?;
    let execution_payload_value = block_response.execution_payload_value();
    let consensus_block_value = block_response.consensus_block_value_wei();
    let execution_payload_blinded = block_response.is_blinded();

    let metadata = ProduceBlockV3Metadata {
        consensus_version: fork_name,
        execution_payload_blinded,
        execution_payload_value,
        consensus_block_value,
    };

    let block_contents = build_block_contents::build_block_contents(fork_name, block_response)?;

    match accept_header {
        Some(api_types::Accept::Ssz) => Builder::new()
            .status(200)
            .body(block_contents.as_ssz_bytes())
            .map(add_ssz_content_type_header)
            .map(|res| add_consensus_version_header(res, fork_name))
            .map(|res| add_execution_payload_blinded_header(res, execution_payload_blinded))
            .map(|res| add_execution_payload_value_header(res, execution_payload_value))
            .map(|res| add_consensus_block_value_header(res, consensus_block_value))
            .map_err(|e| -> warp::Rejection {
                warp_utils::reject::custom_server_error(format!("failed to create response: {}", e))
            }),
        _ => Ok(warp::reply::json(&ForkVersionedResponse {
            version: fork_name,
            metadata,
            data: block_contents,
        })
        .into_response())
        .map(|res| add_consensus_version_header(res, fork_name))
        .map(|res| add_execution_payload_blinded_header(res, execution_payload_blinded))
        .map(|res| add_execution_payload_value_header(res, execution_payload_value))
        .map(|res| add_consensus_block_value_header(res, consensus_block_value)),
    }
}

pub async fn produce_blinded_block_v2<T: BeaconChainTypes>(
    accept_header: Option<api_types::Accept>,
    chain: Arc<BeaconChain<T>>,
    slot: Slot,
    query: api_types::ValidatorBlocksQuery,
) -> Result<Response, warp::Rejection> {
    let randao_reveal = bls_randao_reveal(&query)?;

    let randao_verification = get_randao_verification(&query, randao_reveal.is_infinity())?;
    let graffiti_settings = GraffitiSettings::new(query.graffiti, query.graffiti_policy);

    let block_response_type = chain
        .produce_block_with_verification(
            randao_reveal,
            slot,
            graffiti_settings,
            randao_verification,
            None,
            BlockProductionVersion::BlindedV2,
        )
        .await
        .map_err(warp_utils::reject::unhandled_error)?;

    build_response_v2(chain, block_response_type, accept_header)
}

#[instrument(
    name = "lh_produce_block_v2",
    skip_all,
    fields(%slot)
)]
pub async fn produce_block_v2<T: BeaconChainTypes>(
    accept_header: Option<api_types::Accept>,
    chain: Arc<BeaconChain<T>>,
    slot: Slot,
    query: api_types::ValidatorBlocksQuery,
) -> Result<Response, warp::Rejection> {
    let randao_reveal = bls_randao_reveal(&query)?;

    let randao_verification = get_randao_verification(&query, randao_reveal.is_infinity())?;
    let graffiti_settings = GraffitiSettings::new(query.graffiti, query.graffiti_policy);

    let block_response_type = chain
        .produce_block_with_verification(
            randao_reveal,
            slot,
            graffiti_settings,
            randao_verification,
            None,
            BlockProductionVersion::FullV2,
        )
        .await
        .map_err(warp_utils::reject::unhandled_error)?;

    build_response_v2(chain, block_response_type, accept_header)
}

pub fn build_response_v2<T: BeaconChainTypes>(
    chain: Arc<BeaconChain<T>>,
    block_response: BeaconBlockResponseWrapper<T::EthSpec>,
    accept_header: Option<api_types::Accept>,
) -> Result<Response, warp::Rejection> {
    let fork_name = block_response
        .fork_name(&chain.spec)
        .map_err(inconsistent_fork_rejection)?;

    let block_contents = build_block_contents::build_block_contents(fork_name, block_response)?;

    match accept_header {
        Some(api_types::Accept::Ssz) => Builder::new()
            .status(200)
            .body(block_contents.as_ssz_bytes())
            .map(add_ssz_content_type_header)
            .map(|res| add_consensus_version_header(res, fork_name))
            .map_err(|e| {
                warp_utils::reject::custom_server_error(format!("failed to create response: {}", e))
            }),
        _ => Ok(warp::reply::json(&beacon_response(
            ResponseIncludesVersion::Yes(fork_name),
            block_contents,
        ))
        .into_response()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn izar_requires_a_proof_and_skips_verification_only_for_the_placeholder() {
        let mut query = api_types::ValidatorBlocksQuery {
            randao_reveal: VrfProof::default().into(),
            graffiti: None,
            skip_randao_verification: SkipRandaoVerification::Yes,
            include_payload: None,
            builder_boost_factor: None,
            graffiti_policy: None,
        };
        assert!(randao_reveal_for_fork(&query, ForkName::Heze).is_err());
        let (_, empty) = randao_reveal_for_fork(&query, ForkName::Izar).unwrap();
        assert!(matches!(
            get_randao_verification(&query, empty),
            Ok(ProduceBlockVerification::NoVerification)
        ));
        let mut proof = VrfProof::default();
        proof[0] = Bytes40::repeat_byte(1);
        query.randao_reveal = proof.into();
        let (_, empty) = randao_reveal_for_fork(&query, ForkName::Izar).unwrap();
        assert!(get_randao_verification(&query, empty).is_err());
        query.skip_randao_verification = SkipRandaoVerification::No;
        assert!(matches!(
            get_randao_verification(&query, empty),
            Ok(ProduceBlockVerification::VerifyRandao)
        ));
        query.randao_reveal = bls::SignatureBytes::empty().into();
        assert!(randao_reveal_for_fork(&query, ForkName::Izar).is_err());
    }
}
