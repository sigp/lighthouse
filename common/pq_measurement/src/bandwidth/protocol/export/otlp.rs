use super::SendMetrics;
use crate::Protocol;
use flate2::{Compression, write::GzEncoder};
use opentelemetry_proto::tonic::collector::metrics::v1::{
    ExportMetricsServiceRequest, ExportMetricsServiceResponse,
    metrics_service_client::MetricsServiceClient,
};
use opentelemetry_sdk::error::{OTelSdkError, OTelSdkResult};
use prost::Message;
use reqwest::header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use std::{io::Write, time::Duration};
use tokio::runtime::Handle;
use tonic::{
    codec::CompressionEncoding,
    metadata::MetadataMap,
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity},
};
use url::Url;

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
enum Client {
    Grpc {
        client: MetricsServiceClient<Channel>,
        headers: MetadataMap,
    },
    Http {
        client: reqwest::Client,
        endpoint: Url,
        headers: HeaderMap,
        gzip: bool,
    },
}

pub(crate) struct Sender {
    runtime: Handle,
    client: Client,
    timeout: Duration,
}

impl Sender {
    pub(crate) fn from_env(protocol: Protocol) -> Result<Self, String> {
        let get = |name: &str| std::env::var(name).ok();
        Self::with_settings(protocol, get)
    }

    pub(super) fn with_settings(
        protocol: Protocol,
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        let specific = |suffix: &str| get(&format!("OTEL_EXPORTER_OTLP_METRICS_{suffix}"));
        let general = |suffix: &str| get(&format!("OTEL_EXPORTER_OTLP_{suffix}"));
        let setting = |suffix: &str| specific(suffix).or_else(|| general(suffix));
        let timeout = Duration::from_millis(
            specific("TIMEOUT")
                .and_then(|v| v.parse().ok())
                .or_else(|| general("TIMEOUT").and_then(|v| v.parse().ok()))
                .unwrap_or(10_000),
        );
        let gzip = match setting("COMPRESSION").as_deref() {
            None | Some("" | "none") => false,
            Some("gzip") => true,
            _ => return Err("OTLP Metrics compression must be none or gzip".into()),
        };
        let read_pem = |suffix: &str| -> Result<Option<Vec<u8>>, String> {
            setting(suffix)
                .filter(|value| !value.is_empty())
                .map(|path| {
                    std::fs::read(path)
                        .map_err(|_| format!("cannot read OTLP Metrics {suffix} file"))
                })
                .transpose()
        };
        let ca = read_pem("CERTIFICATE")?;
        let client_certificate = read_pem("CLIENT_CERTIFICATE")?;
        let client_key = read_pem("CLIENT_KEY")?;
        let identity = match (client_certificate, client_key) {
            (Some(certificate), Some(key)) => Some((certificate, key)),
            (None, None) => None,
            _ => {
                return Err(
                    "OTLP Metrics client certificate and key must be supplied together".into(),
                );
            }
        };
        let require_tls = ca.is_some() || identity.is_some();
        let mut headers = HeaderMap::new();
        if let Some(configured) = setting("HEADERS") {
            headers.extend(configured.split(',').filter_map(|pair| {
                let (name, value) = pair.split_once('=')?;
                let value = value.trim();
                Some((
                    HeaderName::from_bytes(name.trim().as_bytes()).ok()?,
                    HeaderValue::from_str(
                        &crate::settings::decode(value).unwrap_or_else(|_| value.into()),
                    )
                    .ok()?,
                ))
            }));
        }
        let client = match protocol {
            Protocol::Grpc => {
                let address = setting("ENDPOINT").unwrap_or_else(|| "http://localhost:4317".into());
                let mut endpoint = Endpoint::from_shared(address.clone())
                    .map_err(|_| "invalid OTLP Metrics gRPC endpoint")?
                    .connect_timeout(timeout)
                    .timeout(timeout);
                if address.starts_with("https://") {
                    let mut tls = ClientTlsConfig::new().with_native_roots();
                    if let Some(ca) = &ca {
                        tls = tls.ca_certificate(Certificate::from_pem(ca));
                    }
                    if let Some((certificate, key)) = &identity {
                        tls = tls.identity(Identity::from_pem(certificate, key));
                    }
                    endpoint = endpoint
                        .tls_config(tls)
                        .map_err(|_| "invalid OTLP Metrics TLS configuration")?;
                } else if require_tls {
                    return Err("OTLP Metrics trust/mTLS settings require an https endpoint".into());
                }
                let mut client = MetricsServiceClient::new(endpoint.connect_lazy())
                    .max_decoding_message_size(MAX_RESPONSE_BYTES);
                if gzip {
                    client = client.send_compressed(CompressionEncoding::Gzip);
                }
                Client::Grpc {
                    client,
                    headers: MetadataMap::from_headers(headers),
                }
            }
            Protocol::HttpProtobuf => {
                let endpoint = specific("ENDPOINT")
                    .and_then(|endpoint| Url::parse(&endpoint).ok())
                    .or_else(|| {
                        let mut url = Url::parse(&general("ENDPOINT")?).ok()?;
                        url.set_path(&format!("{}/v1/metrics", url.path().trim_end_matches('/')));
                        Some(url)
                    })
                    .or_else(|| Url::parse("http://localhost:4318/v1/metrics").ok())
                    .filter(|url| {
                        matches!(url.scheme(), "http" | "https") && url.host_str().is_some()
                    })
                    .ok_or("invalid OTLP Metrics HTTP endpoint")?;
                if require_tls && endpoint.scheme() != "https" {
                    return Err("OTLP Metrics trust/mTLS settings require an https endpoint".into());
                }
                let mut builder = reqwest::Client::builder()
                    .timeout(timeout)
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never());
                if let Some(ca) = &ca {
                    builder = builder.add_root_certificate(
                        reqwest::Certificate::from_pem(ca)
                            .map_err(|_| "invalid OTLP Metrics CA certificate")?,
                    );
                }
                if let Some((mut certificate, key)) = identity {
                    certificate.push(b'\n');
                    certificate.extend_from_slice(&key);
                    builder = builder.identity(
                        reqwest::Identity::from_pem(&certificate)
                            .map_err(|_| "invalid OTLP Metrics client identity")?,
                    );
                }
                Client::Http {
                    client: builder
                        .build()
                        .map_err(|_| "failed to configure OTLP Metrics HTTP client")?,
                    endpoint,
                    headers,
                    gzip,
                }
            }
        };
        Ok(Self {
            runtime: Handle::try_current().map_err(|_| "OTLP Metrics requires a Tokio runtime")?,
            client,
            timeout,
        })
    }
}

impl SendMetrics for Sender {
    async fn send(&self, request: ExportMetricsServiceRequest) -> OTelSdkResult {
        let client = self.client.clone();
        let timeout = self.timeout;
        // Serialize HTTP requests before dispatching to the async runtime.
        let mut http_payload = None;
        if let Client::Http { gzip, .. } = &client {
            let payload = request.encode_to_vec();
            http_payload = Some(if *gzip {
                let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
                encoder
                    .write_all(&payload)
                    .and_then(|_| encoder.finish())
                    .map_err(|_| {
                        OTelSdkError::InternalFailure("OTLP Metrics HTTP gzip failed".into())
                    })?
            } else {
                payload
            });
        }
        // PeriodicReader exports from its own worker. Network deadlines and reqwest
        // connections use the recorder's Tokio runtime, just as the rest of telemetry.
        self.runtime
            .spawn(async move {
                tokio::time::timeout(timeout, async move {
                    let response = match client {
                        Client::Grpc {
                            mut client,
                            headers,
                        } => {
                            let mut request = tonic::Request::new(request);
                            *request.metadata_mut() = headers;
                            client
                                .export(request)
                                .await
                                .map_err(|err| {
                                    OTelSdkError::InternalFailure(format!(
                                        "OTLP Metrics gRPC status {}",
                                        err.code()
                                    ))
                                })?
                                .into_inner()
                        }
                        Client::Http {
                            client,
                            endpoint,
                            mut headers,
                            gzip,
                        } => {
                            if gzip {
                                headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                            }
                            headers.insert(
                                CONTENT_TYPE,
                                HeaderValue::from_static("application/x-protobuf"),
                            );
                            let mut response = client
                                .post(endpoint)
                                .headers(headers)
                                .body(http_payload.ok_or_else(|| {
                                    OTelSdkError::InternalFailure(
                                        "OTLP Metrics HTTP payload unavailable".into(),
                                    )
                                })?)
                                .send()
                                .await
                                .map_err(|_| {
                                    OTelSdkError::InternalFailure(
                                        "OTLP Metrics HTTP request failed".into(),
                                    )
                                })?;
                            let status = response.status();
                            if !status.is_success() {
                                return Err(OTelSdkError::InternalFailure(format!(
                                    "OTLP Metrics HTTP status {status}"
                                )));
                            }
                            let mut body = Vec::new();
                            while let Some(chunk) = response.chunk().await.map_err(|_| {
                                OTelSdkError::InternalFailure(
                                    "OTLP Metrics HTTP response failed".into(),
                                )
                            })? {
                                if chunk.len() > MAX_RESPONSE_BYTES.saturating_sub(body.len()) {
                                    return Err(OTelSdkError::InternalFailure(
                                        "OTLP Metrics HTTP response exceeds limit".into(),
                                    ));
                                }
                                body.extend_from_slice(&chunk);
                            }
                            ExportMetricsServiceResponse::decode(body.as_slice()).map_err(|_| {
                                OTelSdkError::InternalFailure(
                                    "OTLP Metrics HTTP response is invalid protobuf".into(),
                                )
                            })?
                        }
                    };
                    if response
                        .partial_success
                        .is_some_and(|partial| partial.rejected_data_points != 0)
                    {
                        return Err(OTelSdkError::InternalFailure(
                            "OTLP Metrics partial rejection".into(),
                        ));
                    }
                    Ok(())
                })
                .await
                .map_err(|_| OTelSdkError::Timeout(timeout))?
            })
            .await
            .map_err(|_| OTelSdkError::InternalFailure("OTLP Metrics worker stopped".into()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use opentelemetry_proto::tonic::collector::metrics::v1::{
        ExportMetricsPartialSuccess,
        metrics_service_server::{MetricsService, MetricsServiceServer},
    };
    use std::io::Read;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;

    #[derive(Clone, Copy)]
    struct GrpcCollector;

    #[tonic::async_trait]
    impl MetricsService for GrpcCollector {
        async fn export(
            &self,
            request: tonic::Request<ExportMetricsServiceRequest>,
        ) -> Result<tonic::Response<ExportMetricsServiceResponse>, tonic::Status> {
            assert_eq!(
                request.metadata().get("authorization").unwrap(),
                "Bearer test-metrics"
            );
            assert_eq!(request.into_inner(), ExportMetricsServiceRequest::default());
            Ok(tonic::Response::new(ExportMetricsServiceResponse {
                partial_success: Some(ExportMetricsPartialSuccess {
                    rejected_data_points: 1,
                    error_message: String::new(),
                }),
            }))
        }
    }

    #[tokio::test]
    async fn metrics_grpc_uses_signal_settings_gzip_and_reports_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(
                    MetricsServiceServer::new(GrpcCollector)
                        .accept_compressed(CompressionEncoding::Gzip),
                )
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        let sender = Sender::with_settings(Protocol::Grpc, |key| match key {
            "OTEL_EXPORTER_OTLP_ENDPOINT" => Some("http://127.0.0.1:1".into()),
            "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT" => Some(endpoint.clone()),
            "OTEL_EXPORTER_OTLP_METRICS_COMPRESSION" => Some("gzip".into()),
            "OTEL_EXPORTER_OTLP_HEADERS" => Some("authorization=wrong".into()),
            "OTEL_EXPORTER_OTLP_METRICS_HEADERS" => {
                Some("authorization=Bearer%20test-metrics".into())
            }
            _ => None,
        })
        .unwrap();
        let error = sender
            .send(ExportMetricsServiceRequest::default())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("partial rejection"));
        server.abort();
    }

    #[tokio::test]
    async fn metrics_http_keeps_endpoint_path_and_handles_none_gzip_and_acknowledgement() {
        for gzip in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}/collector", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert_eq!(line.trim_end(), "POST /collector/v1/metrics HTTP/1.1");
                let mut authorization = false;
                let mut compression = false;
                let mut length = None;
                loop {
                    line.clear();
                    stream.read_line(&mut line).await.unwrap();
                    if matches!(line.as_str(), "\r\n" | "") {
                        break;
                    }
                    let (key, value) = line.trim_end().split_once(':').unwrap();
                    match key {
                        "content-length" => length = Some(value.trim().parse().unwrap()),
                        "authorization" => authorization = value.trim() == "Bearer test-metrics",
                        "content-encoding" => compression = value.trim() == "gzip",
                        _ => (),
                    }
                }
                assert!(authorization);
                assert_eq!(compression, gzip);
                let mut body = vec![0; length.unwrap_or(0)];
                stream.read_exact(&mut body).await.unwrap();
                if gzip {
                    let mut decompressed = Vec::new();
                    GzDecoder::new(body.as_slice())
                        .read_to_end(&mut decompressed)
                        .unwrap();
                    body = decompressed;
                }
                assert_eq!(
                    ExportMetricsServiceRequest::decode(body.as_slice()).unwrap(),
                    ExportMetricsServiceRequest::default(),
                );
                let response = ExportMetricsServiceResponse {
                    partial_success: Some(ExportMetricsPartialSuccess {
                        rejected_data_points: i64::from(gzip),
                        error_message: String::new(),
                    }),
                }
                .encode_to_vec();
                stream.write_all(format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/x-protobuf\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    response.len(),
                ).as_bytes()).await.unwrap();
                stream.write_all(&response).await.unwrap();
            });
            let sender = Sender::with_settings(Protocol::HttpProtobuf, |key| match key {
                "OTEL_EXPORTER_OTLP_ENDPOINT" => Some(endpoint.clone()),
                "OTEL_EXPORTER_OTLP_METRICS_COMPRESSION" => {
                    Some(if gzip { "gzip" } else { "none" }.into())
                }
                "OTEL_EXPORTER_OTLP_METRICS_HEADERS" => {
                    Some("authorization=Bearer%20test-metrics".into())
                }
                _ => None,
            })
            .unwrap();
            let result = sender.send(ExportMetricsServiceRequest::default()).await;
            if gzip {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("partial rejection")
                );
            } else {
                result.unwrap();
            }
            server.await.unwrap();
        }
    }
}
