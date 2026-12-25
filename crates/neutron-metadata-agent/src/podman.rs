//! Pure-Rust Podman Libpod v4 REST API client over `/run/podman/podman.sock`
//! for dynamic `neutron_ovn_metadata_agent_haproxy_ovnmeta-<network_id>` sidecars.

use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

pub const SIDECAR_NAME_PREFIX: &str = "neutron_ovn_metadata_agent_haproxy_ovnmeta-";
const PODMAN_API_VERSION: &str = "/v4.0.0/libpod";
const MAX_PODMAN_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum PodmanError {
    #[error("Podman socket I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Podman API HTTP {status}: {body}")]
    Http { status: u16, body: String },
    #[error("Podman API protocol error: {0}")]
    Protocol(String),
}

pub fn sidecar_container_name(network_id: &str) -> String {
    format!("{SIDECAR_NAME_PREFIX}{network_id}")
}

/// Extracts `<network_id>` from a sidecar container name if it matches the
/// Kolla/Neutron naming convention.
pub fn parse_network_id_from_container_name(name: &str) -> Option<String> {
    let clean = name.trim_start_matches('/');
    clean
        .strip_prefix(SIDECAR_NAME_PREFIX)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Builds the Libpod v4 `ContainerCreate` JSON spec placing HAProxy directly
/// inside `/run/netns/ovnmeta-<network_id>` without requiring `privileged: true`.
pub fn build_haproxy_container_spec(
    network_id: &str,
    image: &str,
    config_path: &str,
    metadata_socket_host_dir: &str,
    metadata_socket_container_dir: &str,
) -> Value {
    let name = sidecar_container_name(network_id);
    let netns_path = format!("/run/netns/ovnmeta-{network_id}");
    json!({
        "name": name,
        "image": image,
        "command": ["-W", "-db", "-f", config_path],
        "netns": {
            "nsmode": "path",
            "value": netns_path
        },
        "cap_add": ["NET_BIND_SERVICE", "SETUID", "SETGID"],
        "mounts": [
            {
                "type": "bind",
                "source": metadata_socket_host_dir,
                "destination": metadata_socket_container_dir,
                "options": ["rw", "rbind"]
            }
        ],
        "labels": {
            "managed-by": "neutron-ovn-metadata-agent-rs",
            "neutron.network_id": network_id
        },
        "restart_policy": "unless-stopped"
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarStatus {
    pub network_id: String,
    pub running: bool,
}

#[async_trait]
pub trait SidecarManager: Send + Sync {
    async fn list_sidecars(&self) -> Result<Vec<SidecarStatus>, PodmanError>;
    async fn ensure_running(&self, network_id: &str, config_path: &str) -> Result<(), PodmanError>;
    async fn remove_sidecar(&self, network_id: &str) -> Result<(), PodmanError>;
}

pub struct PodmanSidecarManager {
    socket_path: String,
    haproxy_image: String,
    metadata_socket_host_dir: String,
    metadata_socket_container_dir: String,
}

impl PodmanSidecarManager {
    pub fn new(
        socket_path: String,
        haproxy_image: String,
        metadata_socket_host_dir: String,
        metadata_socket_container_dir: String,
    ) -> Self {
        Self {
            socket_path,
            haproxy_image,
            metadata_socket_host_dir,
            metadata_socket_container_dir,
        }
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, String), PodmanError> {
        let mut stream = tokio::time::timeout(
            Duration::from_secs(10),
            UnixStream::connect(&self.socket_path),
        )
        .await
        .map_err(|_| PodmanError::Protocol("timeout connecting to podman.sock".into()))??;

        let payload = match body {
            Some(v) => serde_json::to_vec(v)
                .map_err(|e| PodmanError::Protocol(format!("JSON encode error: {e}")))?,
            None => Vec::new(),
        };

        let mut req = format!(
            "{method} {PODMAN_API_VERSION}{path} HTTP/1.1\r\nHost: d\r\nConnection: close\r\n"
        );
        if !payload.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        req.push_str("\r\n");

        stream.write_all(req.as_bytes()).await?;
        if !payload.is_empty() {
            stream.write_all(&payload).await?;
        }
        stream.flush().await?;

        let mut raw = Vec::with_capacity(4096);
        let mut buf = [0u8; 4096];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(30), stream.read(&mut buf))
                .await
                .map_err(|_| PodmanError::Protocol("timeout reading podman.sock response".into()))??;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if raw.len() > MAX_PODMAN_RESPONSE_BYTES {
                return Err(PodmanError::Protocol("podman response exceeded limit".into()));
            }
        }

        parse_podman_http_response(&raw)
    }
}

pub fn parse_podman_http_response(raw: &[u8]) -> Result<(u16, String), PodmanError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| PodmanError::Protocol("missing HTTP header terminator".into()))?;
    let head = std::str::from_utf8(&raw[..sep])
        .map_err(|_| PodmanError::Protocol("invalid UTF-8 headers".into()))?;
    let status_line = head.lines().next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| PodmanError::Protocol(format!("malformed status line: {status_line}")))?;

    let is_chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
    let raw_body = &raw[sep + 4..];
    let body_bytes = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };
    let body = String::from_utf8_lossy(&body_bytes).into_owned();
    Ok((status, body))
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, PodmanError> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_str = std::str::from_utf8(&input[..pos])
            .map_err(|_| PodmanError::Protocol("invalid chunk length UTF-8".into()))?
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let len = usize::from_str_radix(len_str, 16)
            .map_err(|_| PodmanError::Protocol(format!("invalid chunk size: {len_str}")))?;
        input = &input[pos + 2..];
        if len == 0 {
            break;
        }
        if input.len() < len {
            return Err(PodmanError::Protocol("truncated chunk body".into()));
        }
        out.extend_from_slice(&input[..len]);
        input = &input[len..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    Ok(out)
}

#[async_trait]
impl SidecarManager for PodmanSidecarManager {
    async fn list_sidecars(&self) -> Result<Vec<SidecarStatus>, PodmanError> {
        let (status, body) = self.request("GET", "/containers/json?all=true", None).await?;
        if status >= 400 {
            return Err(PodmanError::Http { status, body });
        }
        let arr: Vec<Value> = serde_json::from_str(&body)
            .map_err(|e| PodmanError::Protocol(format!("invalid container list JSON: {e}")))?;
        let mut out = Vec::new();
        for c in arr {
            let names = c
                .get("Names")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let state = c.get("State").and_then(|v| v.as_str()).unwrap_or("");
            let running = state.eq_ignore_ascii_case("running");
            for n in names {
                if let Some(net_id) = n.as_str().and_then(parse_network_id_from_container_name) {
                    out.push(SidecarStatus {
                        network_id: net_id,
                        running,
                    });
                    break;
                }
            }
        }
        Ok(out)
    }

    async fn ensure_running(&self, network_id: &str, config_path: &str) -> Result<(), PodmanError> {
        let name = sidecar_container_name(network_id);
        let (check_status, _) = self
            .request("GET", &format!("/containers/{name}/json"), None)
            .await?;

        if check_status == 404 {
            let spec = build_haproxy_container_spec(
                network_id,
                &self.haproxy_image,
                config_path,
                &self.metadata_socket_host_dir,
                &self.metadata_socket_container_dir,
            );
            let (create_status, create_body) = self
                .request("POST", "/containers/create", Some(&spec))
                .await?;
            if create_status >= 400 {
                return Err(PodmanError::Http {
                    status: create_status,
                    body: create_body,
                });
            }
        } else if check_status >= 400 {
            return Err(PodmanError::Http {
                status: check_status,
                body: format!("inspect {name} failed"),
            });
        }

        let (start_status, start_body) = self
            .request("POST", &format!("/containers/{name}/start"), None)
            .await?;
        // 304 = already started (idempotent).
        if start_status >= 400 && start_status != 304 {
            return Err(PodmanError::Http {
                status: start_status,
                body: start_body,
            });
        }
        Ok(())
    }

    async fn remove_sidecar(&self, network_id: &str) -> Result<(), PodmanError> {
        let name = sidecar_container_name(network_id);
        let (status, body) = self
            .request("DELETE", &format!("/containers/{name}?force=true"), None)
            .await?;
        if status >= 400 && status != 404 {
            return Err(PodmanError::Http { status, body });
        }
        Ok(())
    }
}
