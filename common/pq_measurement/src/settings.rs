//! Validated standard OTLP Logs settings. Parsing is independent of process-global mutation.
use std::{collections::BTreeMap, time::Duration};
use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Grpc,
    HttpProtobuf,
}
#[derive(Clone)]
pub struct ExportSettings {
    pub endpoint: String,
    pub protocol: Protocol,
    pub node_id: String,
    pub service_name: String,
    pub resources: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub gzip: bool,
    pub timeout: Duration,
    pub certificate: Option<Vec<u8>>,
    pub client_certificate: Option<Vec<u8>>,
    pub client_key: Option<Vec<u8>>,
    pub ignored_instance_id: bool,
}
impl std::fmt::Debug for ExportSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportSettings")
            .field("protocol", &self.protocol)
            .field("gzip", &self.gzip)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}
impl ExportSettings {
    pub fn from_env(default_service_name: &str) -> Result<Self, String> {
        let mut values = BTreeMap::new();
        for name in ["OTEL_RESOURCE_ATTRIBUTES", "OTEL_SERVICE_NAME"]
            .into_iter()
            .map(str::to_owned)
            .chain(
                [
                    "ENDPOINT",
                    "PROTOCOL",
                    "HEADERS",
                    "COMPRESSION",
                    "TIMEOUT",
                    "CERTIFICATE",
                    "CLIENT_CERTIFICATE",
                    "CLIENT_KEY",
                ]
                .into_iter()
                .flat_map(|suffix| {
                    [
                        format!("OTEL_EXPORTER_OTLP_{suffix}"),
                        format!("OTEL_EXPORTER_OTLP_LOGS_{suffix}"),
                    ]
                }),
            )
        {
            match std::env::var(&name) {
                Ok(value) => {
                    values.insert(name, value);
                }
                Err(std::env::VarError::NotPresent) => {}
                Err(std::env::VarError::NotUnicode(_)) => {
                    return Err(format!("{name} must be UTF-8"));
                }
            }
        }
        Self::parse(default_service_name, |name| values.get(name).cloned())
    }
    pub(crate) fn parse(
        default_service_name: &str,
        raw_get: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        // OTel treats the empty string as unset. Whitespace is not an empty value.
        let get = |name: &str| raw_get(name).filter(|value| !value.is_empty());
        let setting = |suffix: &str| {
            get(&format!("OTEL_EXPORTER_OTLP_LOGS_{suffix}"))
                .or_else(|| get(&format!("OTEL_EXPORTER_OTLP_{suffix}")))
        };
        let protocol = match setting("PROTOCOL").as_deref().unwrap_or("grpc") {
            "grpc" => Protocol::Grpc,
            "http/protobuf" => Protocol::HttpProtobuf,
            _ => return Err("OTLP Logs protocol must be grpc or http/protobuf".into()),
        };
        let endpoint = if let Some(endpoint) = get("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT") {
            endpoint
        } else if let Some(base) = get("OTEL_EXPORTER_OTLP_ENDPOINT") {
            validate_url(&base, protocol)?;
            if protocol == Protocol::HttpProtobuf {
                let mut url = Url::parse(&base).map_err(|_| "invalid OTLP endpoint")?;
                url.set_path(&format!("{}/v1/logs", url.path().trim_end_matches('/')));
                url.to_string()
            } else {
                base
            }
        } else {
            match protocol {
                Protocol::Grpc => "http://localhost:4317",
                Protocol::HttpProtobuf => "http://localhost:4318/v1/logs",
            }
            .into()
        };
        validate_url(&endpoint, protocol)?;
        let mut resources = parse_pairs(
            get("OTEL_RESOURCE_ATTRIBUTES").as_deref().unwrap_or(""),
            "OTEL_RESOURCE_ATTRIBUTES",
        )?;
        let node_id = resources
            .get("eth.node.id")
            .cloned()
            .ok_or("OTEL_RESOURCE_ATTRIBUTES must provide eth.node.id")?;
        if node_id.trim().is_empty() || node_id.len() > 256 {
            return Err("eth.node.id must contain 1 to 256 bytes".into());
        }
        let service_name = get("OTEL_SERVICE_NAME")
            .or_else(|| resources.get("service.name").cloned())
            .unwrap_or_else(|| default_service_name.into());
        if service_name.trim().is_empty() || service_name.len() > 256 {
            return Err("service.name must contain 1 to 256 bytes".into());
        }
        let ignored_instance_id = resources.remove("service.instance.id").is_some();
        resources.insert("service.name".into(), service_name.clone());
        let headers = parse_pairs(setting("HEADERS").as_deref().unwrap_or(""), "OTLP headers")?;
        for (key, value) in &headers {
            reqwest::header::HeaderName::from_bytes(key.as_bytes())
                .map_err(|_| "invalid OTLP header name")?;
            reqwest::header::HeaderValue::from_str(value)
                .map_err(|_| "invalid OTLP header value")?;
            if protocol == Protocol::Grpc
                && (key.ends_with("-bin") || key.bytes().any(|b| b.is_ascii_uppercase()))
            {
                return Err("OTLP gRPC headers require lowercase ASCII names; binary headers are unsupported".into());
            }
            if protocol == Protocol::Grpc {
                tonic::metadata::MetadataValue::<tonic::metadata::Ascii>::try_from(value.as_str())
                    .map_err(|_| "invalid OTLP gRPC metadata value")?;
            }
        }
        let gzip = match setting("COMPRESSION").as_deref() {
            None => false,
            Some("gzip") => true,
            _ => return Err("OTLP Logs compression must be unset (uncompressed) or gzip".into()),
        };
        if !gzip
            && protocol == Protocol::Grpc
            && [
                "OTEL_EXPORTER_OTLP_LOGS_COMPRESSION",
                "OTEL_EXPORTER_OTLP_COMPRESSION",
            ]
            .iter()
            .any(|name| raw_get(name).is_some_and(|value| value.is_empty()))
        {
            // The pinned SDK rereads compression and has no public explicit-uncompressed
            // override. Do not mutate the process environment in a running multithreaded node.
            return Err("the pinned gRPC SDK cannot accept an empty compression variable; unset it for uncompressed export".into());
        }
        if gzip && protocol == Protocol::HttpProtobuf {
            return Err("OTLP/HTTP gzip is unsupported by the pinned SDK; use grpc gzip or a local Collector".into());
        }
        let timeout = match setting("TIMEOUT") {
            None => Duration::from_secs(10),
            Some(value) => Duration::from_millis(
                value
                    .parse::<u64>()
                    .map_err(|_| "OTLP timeout must be positive integer milliseconds")?,
            ),
        };
        if timeout.is_zero() {
            return Err("OTLP timeout must be positive".into());
        }
        let read = |name: &str| -> Result<Option<Vec<u8>>, String> {
            setting(name)
                .map(|path| {
                    std::fs::read(path).map_err(|_| format!("cannot read OTLP {name} file"))
                })
                .transpose()
        };
        let certificate = read("CERTIFICATE")?;
        let client_certificate = read("CLIENT_CERTIFICATE")?;
        let client_key = read("CLIENT_KEY")?;
        if client_certificate.is_some() != client_key.is_some() {
            return Err("OTLP client certificate and key must be supplied together".into());
        }
        if (certificate.is_some() || client_key.is_some()) && !endpoint.starts_with("https://") {
            return Err("OTLP trust/mTLS settings require an https endpoint".into());
        }
        if let Some(cert) = &certificate {
            reqwest::Certificate::from_pem(cert).map_err(|_| "invalid OTLP CA certificate PEM")?;
        }
        if let (Some(cert), Some(key)) = (&client_certificate, &client_key) {
            let mut pem = cert.clone();
            pem.push(b'\n');
            pem.extend(key);
            reqwest::Identity::from_pem(&pem).map_err(|_| "invalid OTLP client identity PEM")?;
        }
        Ok(Self {
            endpoint,
            protocol,
            node_id,
            service_name,
            resources,
            headers,
            gzip,
            timeout,
            certificate,
            client_certificate,
            client_key,
            ignored_instance_id,
        })
    }
}
pub(crate) fn validate_url(endpoint: &str, protocol: Protocol) -> Result<Url, String> {
    let url = Url::parse(endpoint).map_err(|_| "invalid OTLP Logs endpoint URL")?;
    if endpoint.trim() != endpoint
        || !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        return Err("OTLP Logs endpoint requires http/https host, no credentials or fragment, and a nonzero port".into());
    }
    if protocol == Protocol::Grpc && (!matches!(url.path(), "" | "/") || url.query().is_some()) {
        return Err("OTLP gRPC endpoint paths and queries are unsupported".into());
    }
    Ok(url)
}
fn decode(value: &str) -> Result<String, String> {
    let mut bytes = Vec::with_capacity(value.len());
    let mut iter = value.bytes();
    while let Some(byte) = iter.next() {
        if byte == b'%' {
            let digit = |b: u8| (b as char).to_digit(16).map(|v| v as u8);
            let high = iter
                .next()
                .and_then(digit)
                .ok_or("invalid percent encoding in OTel settings")?;
            let low = iter
                .next()
                .and_then(digit)
                .ok_or("invalid percent encoding in OTel settings")?;
            bytes.push(high * 16 + low);
        } else {
            bytes.push(byte)
        }
    }
    String::from_utf8(bytes).map_err(|_| "OTel settings must be UTF-8".into())
}
fn parse_pairs(value: &str, name: &str) -> Result<BTreeMap<String, String>, String> {
    let mut result = BTreeMap::new();
    if value.is_empty() {
        return Ok(result);
    }
    for pair in value.split(',') {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| format!("malformed {name} key/value list"))?;
        let key = decode(key.trim())?;
        let value = decode(value.trim())?;
        if key.is_empty() {
            return Err(format!("empty key in {name}"));
        }
        if result.insert(key, value).is_some() {
            return Err(format!("duplicate key in {name}"));
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(entries: &[(&str, &str)]) -> Result<ExportSettings, String> {
        let mut values: BTreeMap<String, String> = [(
            "OTEL_RESOURCE_ATTRIBUTES".into(),
            "eth.node.id=node-a".into(),
        )]
        .into();
        values.extend(entries.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        ExportSettings::parse("lighthouse-bn", |key| values.get(key).cloned())
    }
    #[test]
    fn standard_protocol_endpoint_precedence_and_signal_path() {
        let defaults = parse(&[]).unwrap();
        assert_eq!(defaults.protocol, Protocol::Grpc);
        assert_eq!(defaults.endpoint, "http://localhost:4317");
        let specific = parse(&[
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
            ("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector/base/"),
            (
                "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
                "https://collector/custom/logs",
            ),
        ])
        .unwrap();
        assert_eq!(specific.protocol, Protocol::HttpProtobuf);
        assert_eq!(specific.endpoint, "https://collector/custom/logs");
        let general = parse(&[
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector/base/"),
        ])
        .unwrap();
        assert_eq!(general.endpoint, "https://collector/base/v1/logs");
        assert_eq!(
            parse(&[("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")])
                .unwrap()
                .endpoint,
            "http://localhost:4318/v1/logs"
        );
        assert_eq!(
            parse(&[("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "")])
                .unwrap()
                .endpoint,
            "http://localhost:4317"
        );
        assert!(parse(&[("OTEL_EXPORTER_OTLP_PROTOCOL", "http/json")]).is_err());
    }
    #[test]
    fn headers_identity_compression_and_timeout_are_validated() {
        let parsed = parse(&[
            ("OTEL_EXPORTER_OTLP_HEADERS", "authorization=discarded"),
            (
                "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
                "authorization=Bearer%20example%2Cvalue,x-test=a+b%3Dc",
            ),
            ("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", "gzip"),
            ("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", "1250"),
            (
                "OTEL_RESOURCE_ATTRIBUTES",
                "eth.node.id=node-a,service.instance.id=ignored,deployment.environment.name=devnet",
            ),
            ("OTEL_SERVICE_NAME", "custom-bn"),
        ])
        .unwrap();
        assert_eq!(parsed.headers["authorization"], "Bearer example,value");
        assert_eq!(parsed.headers["x-test"], "a+b=c");
        assert!(parsed.gzip);
        assert_eq!(parsed.timeout, Duration::from_millis(1250));
        assert_eq!(parsed.service_name, "custom-bn");
        assert!(parsed.ignored_instance_id);
        assert!(!parsed.resources.contains_key("service.instance.id"));
        assert!(!format!("{parsed:?}").contains("Bearer"));
        for (name, value) in [
            ("OTEL_RESOURCE_ATTRIBUTES", ""),
            ("OTEL_RESOURCE_ATTRIBUTES", "eth.node.id="),
            ("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", "0"),
            ("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", "NaN"),
            ("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", "zstd"),
            ("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", "none"),
            ("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", ""),
            ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "broken"),
            ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "authorization=%zz"),
            ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "authorization=a%0Db"),
            ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x=a,x=b"),
            ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x-bin=raw"),
        ] {
            assert!(parse(&[(name, value)]).is_err(), "{name}")
        }
        assert!(
            parse(&[
                ("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http/protobuf"),
                ("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", "gzip")
            ])
            .is_err()
        );
        assert!(parse(&[("OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE", "/definitely/missing")]).is_err());
    }
    #[test]
    fn empty_settings_use_standard_fallback_except_sdk_grpc_compression_limitation() {
        let parsed = parse(&[
            ("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", ""),
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", ""),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector/base"),
            ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", ""),
            ("OTEL_EXPORTER_OTLP_HEADERS", "authorization=Bearer%20test"),
            ("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", ""),
            ("OTEL_EXPORTER_OTLP_TIMEOUT", "42"),
            ("OTEL_SERVICE_NAME", ""),
            ("OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE", ""),
            ("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", ""),
        ])
        .unwrap();
        assert_eq!(parsed.endpoint, "https://collector/base/v1/logs");
        assert_eq!(parsed.protocol, Protocol::HttpProtobuf);
        assert_eq!(parsed.timeout, Duration::from_millis(42));
        assert_eq!(parsed.service_name, "lighthouse-bn");
        assert_eq!(parsed.headers["authorization"], "Bearer test");
        assert!(
            parse(&[
                ("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", ""),
                ("OTEL_EXPORTER_OTLP_COMPRESSION", "gzip")
            ])
            .unwrap()
            .gzip
        );
    }
}
