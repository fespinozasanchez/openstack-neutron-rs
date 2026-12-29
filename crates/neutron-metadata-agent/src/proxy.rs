//! Unix-domain-socket metadata proxy matching `neutron/common/metadata.py`
//! and `neutron/agent/ovn/metadata/server_socket.py`, operating on raw bytes
//! (permanently eliminating Python's `TypeError: encode() argument 'encoding' must be str, not None`).

use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use neutron_config::MetadataAgentConfig;
use neutron_ovn::OVN_SB_DB;
use neutron_ovn::ovsdb::{OvsdbClient, OvsdbTlsConfig, ovsdb_map_get};
use sha2::Sha256;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tracing::warn;

const MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const NETWORK_ID_HEADER: &str = "x-ovn-network-id";

#[derive(Debug, Error)]
pub enum MetadataError {
    #[error("malformed HTTP metadata request: {0}")]
    BadRequest(String),
    #[error("missing required metadata header: {0}")]
    MissingHeader(&'static str),
    #[error("port binding not found for network={network_id} ip={ip}")]
    PortNotFound { network_id: String, ip: String },
    #[error("ambiguous port bindings ({count}) for network={network_id} ip={ip}")]
    AmbiguousPort {
        network_id: String,
        ip: String,
        count: usize,
    },
    #[error("upstream metadata server unavailable: {0}")]
    UpstreamUnavailable(String),
    #[error("upstream metadata error: {0}")]
    Upstream(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Computes lowercase hex HMAC-SHA256 signature matching
/// `neutron.common.utils.sign_instance_id`.
pub fn sign_instance_id(secret: &str, instance_id: &str) -> String {
    let mut mac = match Hmac::<Sha256>::new_from_slice(secret.as_bytes()) {
        Ok(m) => m,
        Err(_) => return String::new(),
    };
    mac.update(instance_id.as_bytes());
    let digest = mac.finalize().into_bytes();
    bytes_to_lower_hex(&digest)
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[derive(Debug, Clone)]
pub struct ParsedMetadataRequest {
    pub method: String,
    pub path_and_query: String,
    pub http_version: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl ParsedMetadataRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn client_ip(&self) -> Option<&str> {
        self.header("x-forwarded-for")
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

pub fn parse_raw_http_request(raw: &[u8]) -> Result<ParsedMetadataRequest, MetadataError> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| MetadataError::BadRequest("missing CRLFCRLF terminator".into()))?;
    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| MetadataError::BadRequest("request headers must be valid UTF-8".into()))?;
    let body = raw[header_end + 4..].to_vec();

    let mut lines = head.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| MetadataError::BadRequest("empty request line".into()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| MetadataError::BadRequest("missing method".into()))?
        .to_ascii_uppercase();
    let path_and_query = parts
        .next()
        .ok_or_else(|| MetadataError::BadRequest("missing path".into()))?
        .to_string();
    let http_version = parts
        .next()
        .unwrap_or("HTTP/1.1")
        .to_string();
    if !path_and_query.starts_with('/') {
        return Err(MetadataError::BadRequest("path must start with /".into()));
    }
    if !http_version.starts_with("HTTP/1.") {
        return Err(MetadataError::BadRequest("unsupported HTTP version".into()));
    }

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(MetadataError::BadRequest("malformed header line".into()));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "x-forwarded-for" {
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        } else {
            headers.insert(key, val);
        }
    }

    Ok(ParsedMetadataRequest {
        method,
        path_and_query,
        http_version,
        headers,
        body,
    })
}

/// Formats an HTTP/1.x response using raw binary bytes (never crashes on binary
/// payloads or missing charset) while preserving HAProxy's empty-200 quirk.
pub fn format_http_response(
    http_version: &str,
    status_code: u16,
    reason: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let mut head = format!("{http_version} {status_code} {reason}\r\n");
    let mut has_content_type = false;
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if lower == "content-length" || lower == "transfer-encoding" || lower == "connection" {
            continue;
        }
        if lower == "content-type" {
            has_content_type = true;
        }
        // Prevent header injection.
        let clean_v = v.replace(['\r', '\n'], "");
        head.push_str(k);
        head.push_str(": ");
        head.push_str(&clean_v);
        head.push_str("\r\n");
    }
    if !has_content_type {
        head.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    }
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    head.push_str("Connection: close\r\n\r\n");

    let mut out = Vec::with_capacity(head.len() + body.len() + 4);
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body);
    if status_code == 200 && body.is_empty() {
        // Matches upstream `metadata.py`: HAProxy expects trailing CRLFCRLF on empty 200.
        out.extend_from_slice(b"\r\n\r\n");
    }
    out
}

pub fn format_error_response(http_version: &str, status_code: u16, title: &str, msg: &str) -> Vec<u8> {
    let body = format!(
        "<html><head><title>{title}</title></head><body><h1>{title}</h1><p>{msg}</p></body></html>"
    );
    let headers = vec![("Content-Type".to_string(), "text/html; charset=UTF-8".to_string())];
    format_http_response(http_version, status_code, title, &headers, body.as_bytes())
}

#[async_trait]
pub trait MetadataPortLookup: Send + Sync {
    async fn lookup_instance(
        &self,
        network_id: &str,
        remote_ip: &str,
    ) -> Result<(String, String), MetadataError>;
}

pub struct OvnSbPortLookup {
    sb_client: OvsdbClient,
    cache: tokio::sync::RwLock<Option<(std::time::Instant, Vec<serde_json::Value>)>>,
    cache_ttl: Duration,
}

impl OvnSbPortLookup {
    pub fn new(sb_connections: Vec<String>) -> Self {
        Self::with_tls(sb_connections, None)
    }

    pub fn with_tls(sb_connections: Vec<String>, sb_tls: Option<OvsdbTlsConfig>) -> Self {
        Self {
            sb_client: OvsdbClient::with_tls(sb_connections, sb_tls),
            cache: tokio::sync::RwLock::new(None),
            cache_ttl: Duration::from_secs(3),
        }
    }

    fn resolve_from_bindings(
        bindings: &[serde_json::Value],
        network_id: &str,
        remote_ip: &str,
    ) -> Result<(String, String), MetadataError> {
        let matches =
            OvsdbClient::filter_port_bindings_by_network_ip(bindings, network_id, remote_ip, None);
        match matches.len() {
            0 => Err(MetadataError::PortNotFound {
                network_id: network_id.to_string(),
                ip: remote_ip.to_string(),
            }),
            1 => {
                let ext = matches[0].get("external_ids").ok_or_else(|| {
                    MetadataError::PortNotFound {
                        network_id: network_id.to_string(),
                        ip: remote_ip.to_string(),
                    }
                })?;
                let dev_id = ovsdb_map_get(ext, "neutron:device_id")
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| MetadataError::PortNotFound {
                        network_id: network_id.to_string(),
                        ip: remote_ip.to_string(),
                    })?;
                let proj_id = ovsdb_map_get(ext, "neutron:project_id").unwrap_or_default();
                Ok((dev_id.to_string(), proj_id.to_string()))
            }
            n => Err(MetadataError::AmbiguousPort {
                network_id: network_id.to_string(),
                ip: remote_ip.to_string(),
                count: n,
            }),
        }
    }
}

#[async_trait]
impl MetadataPortLookup for OvnSbPortLookup {
    async fn lookup_instance(
        &self,
        network_id: &str,
        remote_ip: &str,
    ) -> Result<(String, String), MetadataError> {
        {
            let guard = self.cache.read().await;
            if let Some((fetched_at, ref cached_bindings)) = *guard
                && fetched_at.elapsed() < self.cache_ttl
            {
                match Self::resolve_from_bindings(cached_bindings, network_id, remote_ip) {
                    Ok(found) => return Ok(found),
                    Err(MetadataError::AmbiguousPort { .. }) => {
                        return Self::resolve_from_bindings(cached_bindings, network_id, remote_ip);
                    }
                    Err(_) => {}
                }
            }
        }

        let bindings = self
            .sb_client
            .list_sb_port_bindings(OVN_SB_DB)
            .await
            .map_err(|e| MetadataError::UpstreamUnavailable(e.to_string()))?;
        let res = Self::resolve_from_bindings(&bindings, network_id, remote_ip);
        {
            let mut guard = self.cache.write().await;
            *guard = Some((std::time::Instant::now(), bindings));
        }
        res
    }
}

#[derive(Debug, Clone)]
pub struct UpstreamResponse {
    pub status_code: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[async_trait]
pub trait MetadataForwarder: Send + Sync {
    async fn forward(
        &self,
        req: &ParsedMetadataRequest,
        instance_id: &str,
        project_id: &str,
        remote_ip: &str,
        signature: &str,
    ) -> Result<UpstreamResponse, MetadataError>;
}

pub struct ReqwestMetadataForwarder {
    client: reqwest::Client,
    base_url: String,
}

impl ReqwestMetadataForwarder {
    pub fn new(cfg: &MetadataAgentConfig) -> Result<Self, MetadataError> {
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.proxy_timeout_secs.max(1)))
            .danger_accept_invalid_certs(cfg.nova_metadata_insecure);
        if let Some(ca_path) = cfg.auth_ca_cert.as_deref().filter(|s| !s.trim().is_empty()) {
            if !cfg.nova_metadata_insecure {
                let pem = std::fs::read(ca_path).map_err(|e| {
                    MetadataError::Upstream(format!("failed to read CA cert {ca_path}: {e}"))
                })?;
                let cert = reqwest::Certificate::from_pem(&pem).map_err(|e| {
                    MetadataError::Upstream(format!("invalid CA cert {ca_path}: {e}"))
                })?;
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder
            .build()
            .map_err(|e| MetadataError::Upstream(e.to_string()))?;

        let host_port = if cfg.nova_metadata_host.contains(':')
            && !cfg.nova_metadata_host.starts_with('[')
        {
            format!("[{}]:{}", cfg.nova_metadata_host, cfg.nova_metadata_port)
        } else {
            format!("{}:{}", cfg.nova_metadata_host, cfg.nova_metadata_port)
        };
        let base_url = format!("{}://{}", cfg.nova_metadata_protocol, host_port);
        Ok(Self { client, base_url })
    }
}

#[async_trait]
impl MetadataForwarder for ReqwestMetadataForwarder {
    async fn forward(
        &self,
        req: &ParsedMetadataRequest,
        instance_id: &str,
        project_id: &str,
        remote_ip: &str,
        signature: &str,
    ) -> Result<UpstreamResponse, MetadataError> {
        let url = format!("{}{}", self.base_url, req.path_and_query);
        let method = reqwest::Method::from_bytes(req.method.as_bytes())
            .map_err(|_| MetadataError::BadRequest(format!("invalid HTTP method: {}", req.method)))?;

        let mut builder = self
            .client
            .request(method, &url)
            .header("X-Forwarded-For", remote_ip)
            .header("X-Instance-ID", instance_id)
            .header("X-Tenant-ID", project_id)
            .header("X-Instance-ID-Signature", signature);

        if !req.body.is_empty() {
            builder = builder.body(req.body.clone());
        }

        let resp = builder
            .send()
            .await
            .map_err(|e| MetadataError::UpstreamUnavailable(e.to_string()))?;

        let status = resp.status();
        let status_code = status.as_u16();
        let reason = status
            .canonical_reason()
            .unwrap_or("OK")
            .to_string();
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_string())))
            .collect();
        let body = resp
            .bytes()
            .await
            .map_err(|e| MetadataError::Upstream(e.to_string()))?
            .to_vec();

        if matches!(status_code, 200 | 400 | 403 | 404 | 409 | 500 | 502 | 503 | 504) {
            if status_code == 403 {
                warn!("Remote Nova metadata server returned 403 Forbidden (check shared secret)");
            }
            Ok(UpstreamResponse {
                status_code,
                reason,
                headers,
                body,
            })
        } else {
            Err(MetadataError::Upstream(format!(
                "Unexpected response code: {status_code}"
            )))
        }
    }
}

/// Core metadata request handler (decoupled from Unix sockets for full unit & mutation testing).
pub async fn process_metadata_request(
    raw: &[u8],
    shared_secret: &str,
    lookup: &dyn MetadataPortLookup,
    forwarder: &dyn MetadataForwarder,
) -> Vec<u8> {
    let req = match parse_raw_http_request(raw) {
        Ok(r) => r,
        Err(e) => return format_error_response("HTTP/1.1", 400, "400 Bad Request", &e.to_string()),
    };
    let ver = req.http_version.as_str();

    let Some(network_id) = req.header(NETWORK_ID_HEADER).filter(|s| !s.is_empty()) else {
        return format_error_response(ver, 400, "400 Bad Request", "Missing X-OVN-Network-ID");
    };
    let Some(remote_ip) = req.client_ip() else {
        return format_error_response(ver, 400, "400 Bad Request", "Missing X-Forwarded-For");
    };

    let (instance_id, project_id) = match lookup.lookup_instance(network_id, remote_ip).await {
        Ok(pair) => pair,
        Err(MetadataError::PortNotFound { .. }) => {
            return format_error_response(
                ver,
                404,
                "404 Not Found",
                "The resource could not be found.",
            );
        }
        Err(MetadataError::AmbiguousPort { .. }) => {
            return format_error_response(
                ver,
                500,
                "500 Internal Server Error",
                "Multiple ports matched the source address.",
            );
        }
        Err(e) => {
            warn!(error = %e, "Metadata port lookup failed");
            return format_error_response(
                ver,
                503,
                "503 Service Unavailable",
                "Metadata backend temporarily unavailable.",
            );
        }
    };

    let sig = sign_instance_id(shared_secret, &instance_id);
    match forwarder
        .forward(&req, &instance_id, &project_id, remote_ip, &sig)
        .await
    {
        Ok(up) => format_http_response(ver, up.status_code, &up.reason, &up.headers, &up.body),
        Err(MetadataError::UpstreamUnavailable(_)) => format_error_response(
            ver,
            503,
            "503 Service Unavailable",
            "The remote metadata server is temporarily unavailable. Please try again later.",
        ),
        Err(e) => format_error_response(ver, 502, "502 Bad Gateway", &e.to_string()),
    }
}

pub async fn handle_unix_connection(
    mut stream: UnixStream,
    shared_secret: &str,
    lookup: &dyn MetadataPortLookup,
    forwarder: &dyn MetadataForwarder,
) {
    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    let mut expected_total: Option<usize> = None;

    loop {
        match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > MAX_REQUEST_BYTES {
                    let resp = format_error_response(
                        "HTTP/1.1",
                        400,
                        "400 Bad Request",
                        "Request exceeded size limit",
                    );
                    let _ = stream.write_all(&resp).await;
                    let _ = stream.shutdown().await;
                    return;
                }
                if expected_total.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        let content_len = head
                            .lines()
                            .filter_map(|l| l.split_once(':'))
                            .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        expected_total = Some(pos + 4 + content_len);
                    }
                }
                if let Some(total) = expected_total {
                    if raw.len() >= total {
                        break;
                    }
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }

    if raw.is_empty() {
        return;
    }

    let response = process_metadata_request(&raw, shared_secret, lookup, forwarder).await;
    let _ = stream.write_all(&response).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}
