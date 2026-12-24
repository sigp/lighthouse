//! The SDK LogExporter API discards OTLP acknowledgements. Use the same Logs protobuf
//! transformer and generated gRPC client here so the worker can account for the response.
use super::Entry;
use crate::{Config, Protocol};
use opentelemetry_proto::{
    tonic::collector::logs::v1::{
        ExportLogsServiceRequest, ExportLogsServiceResponse, logs_service_client::LogsServiceClient,
    },
    transform::{
        common::tonic::ResourceAttributesWithSchema, logs::tonic::group_logs_by_resource_and_scope,
    },
};
use opentelemetry_sdk::{Resource, logs::LogBatch};
use prost::Message;
use reqwest::{
    StatusCode,
    header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue},
};
use std::time::Duration;
use tonic::{
    Code,
    codec::CompressionEncoding,
    metadata::{MetadataKey, MetadataMap},
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity},
};

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const PROTOBUF: &str = "application/x-protobuf";

pub(super) enum Outcome {
    Full,
    Warning,
    Rejected(u64),
}

pub(super) enum ExportError {
    // Avoid waiting through a separate timeout for every family on a stalled collector.
    Unavailable,
    Failed,
}

enum Client {
    Grpc {
        client: LogsServiceClient<Channel>,
        metadata: MetadataMap,
    },
    Http {
        client: reqwest::Client,
        headers: HeaderMap,
        endpoint: String,
    },
}

pub(crate) struct Exporter {
    client: Client,
    resource: ResourceAttributesWithSchema,
    timeout: Duration,
}

impl Exporter {
    pub(crate) fn new(config: &Config, resource: &Resource) -> Result<Self, String> {
        let settings = &config.settings;
        let client = match settings.protocol {
            Protocol::Grpc => {
                let mut channel = Endpoint::from_shared(config.endpoint.clone())
                    .map_err(|_| "invalid OTLP gRPC endpoint")?
                    .connect_timeout(config.export_timeout)
                    .timeout(config.export_timeout);
                if config.endpoint.starts_with("https://") {
                    let mut tls = ClientTlsConfig::new().with_native_roots();
                    if let Some(cert) = &settings.certificate {
                        tls = tls.ca_certificate(Certificate::from_pem(cert));
                    }
                    if let (Some(cert), Some(key)) =
                        (&settings.client_certificate, &settings.client_key)
                    {
                        tls = tls.identity(Identity::from_pem(cert, key));
                    }
                    channel = channel
                        .tls_config(tls)
                        .map_err(|_| "invalid OTLP gRPC TLS configuration")?;
                }
                let mut metadata = MetadataMap::new();
                for (key, value) in &settings.headers {
                    metadata.insert(
                        MetadataKey::from_bytes(key.as_bytes())
                            .map_err(|_| "invalid OTLP metadata name")?,
                        value.parse().map_err(|_| "invalid OTLP metadata value")?,
                    );
                }
                let mut client = LogsServiceClient::new(channel.connect_lazy())
                    .max_decoding_message_size(MAX_RESPONSE_BYTES);
                if settings.gzip {
                    // Tonic 0.13 limits the wire frame before decompressing it. Request
                    // gzip stays supported while acknowledgements use bounded identity encoding.
                    client = client.send_compressed(CompressionEncoding::Gzip);
                }
                Client::Grpc { client, metadata }
            }
            Protocol::HttpProtobuf => {
                let mut headers = HeaderMap::new();
                for (key, value) in &settings.headers {
                    headers.insert(
                        HeaderName::from_bytes(key.as_bytes())
                            .map_err(|_| "invalid OTLP header name")?,
                        HeaderValue::from_str(value).map_err(|_| "invalid OTLP header value")?,
                    );
                }
                headers.insert(CONTENT_TYPE, HeaderValue::from_static(PROTOBUF));
                let mut client = reqwest::Client::builder()
                    .timeout(config.export_timeout)
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never());
                if let Some(cert) = &settings.certificate {
                    client = client.add_root_certificate(
                        reqwest::Certificate::from_pem(cert)
                            .map_err(|_| "invalid OTLP CA certificate")?,
                    );
                }
                if let (Some(cert), Some(key)) =
                    (&settings.client_certificate, &settings.client_key)
                {
                    let mut pem = cert.clone();
                    pem.push(b'\n');
                    pem.extend(key);
                    client = client.identity(
                        reqwest::Identity::from_pem(&pem)
                            .map_err(|_| "invalid OTLP client identity")?,
                    );
                }
                Client::Http {
                    client: client
                        .build()
                        .map_err(|_| "failed to configure OTLP HTTP client")?,
                    headers,
                    endpoint: config.endpoint.clone(),
                }
            }
        };
        Ok(Self {
            client,
            resource: resource.into(),
            timeout: config.export_timeout,
        })
    }

    pub(super) async fn export(&mut self, records: &[Entry]) -> Result<Outcome, ExportError> {
        let request = request(&self.resource, records);
        let response = tokio::time::timeout(self.timeout, self.client.send(request))
            .await
            .map_err(|_| ExportError::Unavailable)??;
        let Some(partial) = response.partial_success else {
            return Ok(Outcome::Full);
        };
        let rejected =
            u64::try_from(partial.rejected_log_records).map_err(|_| ExportError::Failed)?;
        match rejected {
            0 if partial.error_message.is_empty() => Ok(Outcome::Full),
            0 => Ok(Outcome::Warning),
            count if count <= records.len() as u64 => Ok(Outcome::Rejected(count)),
            _ => Err(ExportError::Failed),
        }
    }
}

impl Client {
    async fn send(
        &mut self,
        request: ExportLogsServiceRequest,
    ) -> Result<ExportLogsServiceResponse, ExportError> {
        match self {
            Self::Grpc { client, metadata } => {
                let mut request = tonic::Request::new(request);
                *request.metadata_mut() = metadata.clone();
                client
                    .export(request)
                    .await
                    .map(tonic::Response::into_inner)
                    .map_err(|status| match status.code() {
                        Code::Unavailable
                        | Code::DeadlineExceeded
                        | Code::Cancelled
                        | Code::ResourceExhausted => ExportError::Unavailable,
                        _ => ExportError::Failed,
                    })
            }
            Self::Http {
                client,
                headers,
                endpoint,
            } => {
                let mut response = client
                    .post(endpoint.as_str())
                    .headers(headers.clone())
                    .body(request.encode_to_vec())
                    .send()
                    .await
                    .map_err(|_| ExportError::Unavailable)?;
                match response.status() {
                    StatusCode::OK => (),
                    StatusCode::TOO_MANY_REQUESTS
                    | StatusCode::BAD_GATEWAY
                    | StatusCode::SERVICE_UNAVAILABLE
                    | StatusCode::GATEWAY_TIMEOUT => return Err(ExportError::Unavailable),
                    _ => return Err(ExportError::Failed),
                }
                if response.headers().get(CONTENT_TYPE).is_some_and(|header| {
                    header
                        .to_str()
                        .ok()
                        .and_then(|value| value.split(';').next())
                        .is_none_or(|media_type| !media_type.trim().eq_ignore_ascii_case(PROTOBUF))
                }) {
                    return Err(ExportError::Failed);
                }
                let mut body = Vec::new();
                // Limit the decoded body as well as the wire response, including gzip/chunked reads.
                while let Some(chunk) = response.chunk().await.map_err(|error| {
                    if error.is_timeout() {
                        ExportError::Unavailable
                    } else {
                        ExportError::Failed
                    }
                })? {
                    if chunk.len() > MAX_RESPONSE_BYTES.saturating_sub(body.len()) {
                        return Err(ExportError::Failed);
                    }
                    body.extend_from_slice(&chunk);
                }
                ExportLogsServiceResponse::decode(body.as_slice()).map_err(|_| ExportError::Failed)
            }
        }
    }
}

pub(super) fn request(
    resource: &ResourceAttributesWithSchema,
    records: &[Entry],
) -> ExportLogsServiceRequest {
    let entries: Vec<_> = records
        .iter()
        .map(|(record, scope)| (record, scope))
        .collect();
    ExportLogsServiceRequest {
        resource_logs: group_logs_by_resource_and_scope(LogBatch::new(&entries), resource),
    }
}
