use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use std::io::BufReader;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::{error, warn};

#[derive(Debug, Error)]
pub enum OvnError {
    #[error("OVSDB connection error: {0}")]
    Connect(String),
    #[error("OVSDB transaction error: {0}")]
    Transaction(String),
    #[error("OVSDB protocol error: {0}")]
    Protocol(String),
}

/// Optional TLS / mTLS certificate paths for `ssl:` OVSDB endpoints.
#[derive(Debug, Clone, Default)]
pub struct OvsdbTlsConfig {
    pub private_key: Option<String>,
    pub certificate: Option<String>,
    pub ca_cert: Option<String>,
}

impl OvsdbTlsConfig {
    pub fn from_opts(
        private_key: Option<String>,
        certificate: Option<String>,
        ca_cert: Option<String>,
    ) -> Option<Self> {
        let pk = private_key.filter(|s| !s.trim().is_empty());
        let cert = certificate.filter(|s| !s.trim().is_empty());
        let ca = ca_cert.filter(|s| !s.trim().is_empty());
        if pk.is_none() && cert.is_none() && ca.is_none() {
            None
        } else {
            Some(Self {
                private_key: pk,
                certificate: cert,
                ca_cert: ca,
            })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OvsdbEndpoint {
    Tcp(String),
    Ssl(String),
    Unix(String),
}

impl OvsdbEndpoint {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains("://") {
            return None;
        }
        if let Some(addr) = trimmed.strip_prefix("ssl:") {
            let addr = addr.trim();
            if addr.is_empty() {
                None
            } else {
                Some(Self::Ssl(addr.to_string()))
            }
        } else if let Some(addr) = trimmed.strip_prefix("tcp:") {
            let addr = addr.trim();
            if addr.is_empty() {
                None
            } else {
                Some(Self::Tcp(addr.to_string()))
            }
        } else if let Some(path) = trimmed.strip_prefix("unix:") {
            let path = path.trim();
            if path.is_empty() {
                None
            } else {
                Some(Self::Unix(path.to_string()))
            }
        } else if let Some(rest) = trimmed.strip_prefix('[') {
            let (_host, after_bracket) = rest.split_once(']')?;
            let port = after_bracket.strip_prefix(':')?;
            if port.parse::<u16>().is_ok() {
                Some(Self::Tcp(trimmed.to_string()))
            } else {
                None
            }
        } else if let Some((host, port)) = trimmed.split_once(':') {
            let host_lower = host.to_ascii_lowercase();
            let is_non_tcp_scheme = matches!(
                host_lower.as_str(),
                "udp" | "http" | "https" | "ws" | "wss" | "ftp" | "file" | "ptcp" | "pssl" | "punix"
            );
            if !host.is_empty() && !is_non_tcp_scheme && port.parse::<u16>().is_ok() {
                Some(Self::Tcp(trimmed.to_string()))
            } else {
                None
            }
        } else {
            None
        }
    }

    fn addr(&self) -> &str {
        match self {
            Self::Tcp(a) | Self::Ssl(a) | Self::Unix(a) => a.as_str(),
        }
    }

    fn is_ssl(&self) -> bool {
        matches!(self, Self::Ssl(_))
    }

    fn display(&self) -> String {
        match self {
            Self::Tcp(a) => format!("tcp:{a}"),
            Self::Ssl(a) => format!("ssl:{a}"),
            Self::Unix(p) => format!("unix:{p}"),
        }
    }
}

/// Pure-Rust async RFC 7047 OVSDB JSON-RPC 1.0 client with TLS (`ssl:`) and
/// multi-endpoint RAFT leader failover.
#[derive(Clone)]
pub struct OvsdbClient {
    endpoints: Vec<OvsdbEndpoint>,
    tls: Option<OvsdbTlsConfig>,
    tls_connector: Option<Arc<TlsConnector>>,
    tls_init_error: Option<String>,
    timeout: Duration,
}

impl std::fmt::Debug for OvsdbClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OvsdbClient")
            .field("endpoints", &self.endpoints)
            .field("tls", &self.tls)
            .field("tls_configured", &self.tls_connector.is_some())
            .field("tls_init_error", &self.tls_init_error)
            .field("timeout", &self.timeout)
            .finish()
    }
}

fn extract_host_for_tls(addr: &str) -> Result<ServerName<'static>, OvnError> {
    let host = if let Some(rest) = addr.strip_prefix('[') {
        rest.split_once(']')
            .map(|(h, _)| h)
            .ok_or_else(|| OvnError::Connect(format!("Invalid IPv6 OVSDB address: {addr}")))?
    } else if let Some((h, _port)) = addr.rsplit_once(':') {
        h
    } else {
        addr
    };
    ServerName::try_from(host.to_string())
        .map_err(|e| OvnError::Connect(format!("Invalid TLS server name '{host}': {e}")))
}

fn build_tls_connector(cfg: &OvsdbTlsConfig) -> Result<TlsConnector, OvnError> {
    let ca_path = cfg.ca_cert.as_deref().ok_or_else(|| {
        OvnError::Connect(
            "OVSDB ssl: endpoint requires ca_cert (refusing insecure plaintext downgrade)".into(),
        )
    })?;
    let ca_bytes = std::fs::read(ca_path)
        .map_err(|e| OvnError::Connect(format!("Failed reading OVSDB CA cert '{ca_path}': {e}")))?;
    let mut ca_reader = BufReader::new(ca_bytes.as_slice());
    let mut root_store = RootCertStore::empty();
    let certs: Vec<_> = rustls_pemfile::certs(&mut ca_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| OvnError::Connect(format!("Failed parsing OVSDB CA cert '{ca_path}': {e}")))?;
    if certs.is_empty() {
        return Err(OvnError::Connect(format!(
            "OVSDB CA cert file '{ca_path}' contains no certificates"
        )));
    }
    for cert in certs {
        root_store
            .add(cert)
            .map_err(|e| OvnError::Connect(format!("Failed adding OVSDB CA cert: {e}")))?;
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| OvnError::Connect(format!("Failed configuring TLS versions: {e}")))?
        .with_root_certificates(root_store);

    let client_cfg = match (cfg.certificate.as_deref(), cfg.private_key.as_deref()) {
        (Some(cert_path), Some(key_path)) => {
            let cert_bytes = std::fs::read(cert_path).map_err(|e| {
                OvnError::Connect(format!("Failed reading OVSDB client cert '{cert_path}': {e}"))
            })?;
            let mut cert_reader = BufReader::new(cert_bytes.as_slice());
            let client_certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| {
                    OvnError::Connect(format!("Failed parsing OVSDB client cert '{cert_path}': {e}"))
                })?;
            if client_certs.is_empty() {
                return Err(OvnError::Connect(format!(
                    "OVSDB client cert file '{cert_path}' contains no certificates"
                )));
            }
            let key_bytes = std::fs::read(key_path).map_err(|e| {
                OvnError::Connect(format!("Failed reading OVSDB private key '{key_path}': {e}"))
            })?;
            let mut key_reader = BufReader::new(key_bytes.as_slice());
            let client_key = rustls_pemfile::private_key(&mut key_reader)
                .map_err(|e| {
                    OvnError::Connect(format!("Failed parsing OVSDB private key '{key_path}': {e}"))
                })?
                .ok_or_else(|| {
                    OvnError::Connect(format!(
                        "OVSDB private key file '{key_path}' contains no key"
                    ))
                })?;
            builder
                .with_client_auth_cert(client_certs, client_key)
                .map_err(|e| OvnError::Connect(format!("Invalid OVSDB mTLS cert/key pair: {e}")))?
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(OvnError::Connect(
                "OVSDB mTLS requires both certificate and private_key".into(),
            ));
        }
        (None, None) => builder.with_no_client_auth(),
    };

    Ok(TlsConnector::from(Arc::new(client_cfg)))
}

impl OvsdbClient {
    pub fn new(raw_connections: Vec<String>) -> Self {
        Self::with_tls(raw_connections, None)
    }

    pub fn with_tls(raw_connections: Vec<String>, tls: Option<OvsdbTlsConfig>) -> Self {
        let endpoints: Vec<OvsdbEndpoint> = raw_connections
            .iter()
            .filter_map(|c| OvsdbEndpoint::parse(c))
            .collect();
        let has_ssl = endpoints.iter().any(OvsdbEndpoint::is_ssl);
        let (tls_connector, tls_init_error) = if has_ssl {
            match tls.as_ref() {
                Some(cfg) => match build_tls_connector(cfg) {
                    Ok(conn) => (Some(Arc::new(conn)), None),
                    Err(e) => (None, Some(e.to_string())),
                },
                None => (
                    None,
                    Some(
                        "OVSDB ssl: endpoint configured without TLS certificates (ca_cert required; refusing plaintext downgrade)"
                            .to_string(),
                    ),
                ),
            }
        } else {
            (None, None)
        };
        Self {
            endpoints,
            tls,
            tls_connector,
            tls_init_error,
            timeout: Duration::from_secs(8),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn is_configured(&self) -> bool {
        !self.endpoints.is_empty()
    }

    pub fn has_tls_endpoints(&self) -> bool {
        self.endpoints.iter().any(OvsdbEndpoint::is_ssl)
    }

    pub fn tls_config(&self) -> Option<&OvsdbTlsConfig> {
        self.tls.as_ref()
    }

    async fn exchange_json<S>(
        &self,
        stream: S,
        label: &str,
        payload: &[u8],
    ) -> Result<Value, OvnError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let (mut reader, mut writer) = tokio::io::split(stream);
        tokio::time::timeout(self.timeout, writer.write_all(payload))
            .await
            .map_err(|_| OvnError::Connect(format!("Timeout writing to {label}")))?
            .map_err(|e| OvnError::Connect(format!("Write {label} failed: {e}")))?;

        // RFC 7047 OVSDB JSON-RPC 1.0 streams raw JSON objects without a trailing newline.
        let raw_json = tokio::time::timeout(self.timeout, read_json_object(&mut reader))
            .await
            .map_err(|_| OvnError::Connect(format!("Timeout reading from {label}")))??;

        let resp: Value = serde_json::from_slice(&raw_json)
            .map_err(|e| OvnError::Protocol(format!("Invalid JSON: {e}")))?;
        if let Some(err) = resp.get("error").filter(|e| !e.is_null()) {
            return Err(OvnError::Transaction(err.to_string()));
        }
        Ok(resp.get("result").cloned().unwrap_or(Value::Null))
    }

    async fn call_endpoint(
        &self,
        ep: &OvsdbEndpoint,
        method: &str,
        params: Value,
    ) -> Result<Value, OvnError> {
        let addr = ep.addr();
        let label = ep.display();
        let req = json!({
            "id": 1,
            "method": method,
            "params": params
        });
        let payload = serde_json::to_vec(&req).map_err(|e| OvnError::Protocol(e.to_string()))?;

        match ep {
            OvsdbEndpoint::Tcp(_) => {
                let tcp = tokio::time::timeout(self.timeout, TcpStream::connect(addr))
                    .await
                    .map_err(|_| OvnError::Connect(format!("Timeout connecting to {label}")))?
                    .map_err(|e| OvnError::Connect(format!("Connect {label} failed: {e}")))?;
                self.exchange_json(tcp, &label, &payload).await
            }
            OvsdbEndpoint::Ssl(_) => {
                let connector = self.tls_connector.as_ref().ok_or_else(|| {
                    OvnError::Connect(self.tls_init_error.clone().unwrap_or_else(|| {
                        format!("TLS connector unavailable for {label} (refusing plaintext downgrade)")
                    }))
                })?;
                let server_name = extract_host_for_tls(addr)?;
                let tcp = tokio::time::timeout(self.timeout, TcpStream::connect(addr))
                    .await
                    .map_err(|_| OvnError::Connect(format!("Timeout connecting to {label}")))?
                    .map_err(|e| OvnError::Connect(format!("Connect {label} failed: {e}")))?;
                let tls_stream =
                    tokio::time::timeout(self.timeout, connector.connect(server_name, tcp))
                        .await
                        .map_err(|_| {
                            OvnError::Connect(format!("TLS handshake timeout for {label}"))
                        })?
                        .map_err(|e| {
                            OvnError::Connect(format!("TLS handshake failed for {label}: {e}"))
                        })?;
                self.exchange_json(tls_stream, &label, &payload).await
            }
            OvsdbEndpoint::Unix(path) => {
                #[cfg(unix)]
                {
                    let unix =
                        tokio::time::timeout(self.timeout, tokio::net::UnixStream::connect(path))
                            .await
                            .map_err(|_| OvnError::Connect(format!("Timeout connecting to {label}")))?
                            .map_err(|e| OvnError::Connect(format!("Connect {label} failed: {e}")))?;
                    self.exchange_json(unix, &label, &payload).await
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    Err(OvnError::Connect(format!(
                        "Unix sockets are not supported on this platform: {label}"
                    )))
                }
            }
        }
    }

    /// Executes an OVSDB `transact` across configured endpoints, automatically failing over
    /// to another RAFT node if the current endpoint is not the cluster leader.
    pub async fn transact(&self, db: &str, operations: Vec<Value>) -> Result<Vec<Value>, OvnError> {
        if self.endpoints.is_empty() {
            return Ok(Vec::new());
        }
        let mut params = Vec::with_capacity(operations.len() + 1);
        params.push(Value::String(db.to_string()));
        params.extend(operations);
        let params_val = Value::Array(params);

        let mut last_err = OvnError::Connect("No OVSDB endpoints configured".into());
        for ep in &self.endpoints {
            match self.call_endpoint(ep, "transact", params_val.clone()).await {
                Ok(Value::Array(results)) => {
                    let is_not_leader = results.iter().any(|r| {
                        r.get("error")
                            .and_then(|e| e.as_str())
                            .map(|s| s.eq_ignore_ascii_case("not leader"))
                            .unwrap_or(false)
                    });
                    if is_not_leader {
                        continue;
                    }
                    if let Some(err_obj) = results.iter().find(|r| r.get("error").is_some()) {
                        return Err(OvnError::Transaction(err_obj.to_string()));
                    }
                    return Ok(results);
                }
                Ok(other) => {
                    return Err(OvnError::Protocol(format!("Unexpected transact result: {other}")));
                }
                Err(e) => {
                    warn!("OVSDB endpoint {} failed: {e}", ep.display());
                    last_err = e;
                }
            }
        }
        error!("All OVSDB endpoints failed for {db}: {last_err}");
        Err(last_err)
    }

    pub async fn select(
        &self,
        db: &str,
        table: &str,
        where_clauses: Vec<Value>,
        columns: Option<Vec<&str>>,
    ) -> Result<Vec<Value>, OvnError> {
        let mut op = serde_json::Map::new();
        op.insert("op".into(), json!("select"));
        op.insert("table".into(), json!(table));
        op.insert("where".into(), Value::Array(where_clauses));
        if let Some(cols) = columns {
            op.insert("columns".into(), json!(cols));
        }
        let res = self.transact(db, vec![Value::Object(op)]).await?;
        Ok(res
            .first()
            .and_then(|r| r.get("rows"))
            .and_then(|r| r.as_array())
            .cloned()
            .unwrap_or_default())
    }

    pub async fn list_logical_switches(&self, db: &str) -> Result<Vec<Value>, OvnError> {
        self.select(db, "Logical_Switch", vec![], Some(vec!["_uuid", "name", "external_ids"]))
            .await
    }

    pub async fn list_logical_switch_ports(&self, db: &str) -> Result<Vec<Value>, OvnError> {
        self.select(
            db,
            "Logical_Switch_Port",
            vec![],
            Some(vec!["_uuid", "name", "type", "up", "external_ids"]),
        )
        .await
    }

    pub async fn list_logical_routers(&self, db: &str) -> Result<Vec<Value>, OvnError> {
        self.select(db, "Logical_Router", vec![], Some(vec!["_uuid", "name", "external_ids"]))
            .await
    }

    pub async fn list_sb_chassis(&self, db: &str) -> Result<Vec<Value>, OvnError> {
        self.select(
            db,
            "Chassis",
            vec![],
            Some(vec!["_uuid", "name", "hostname", "other_config", "external_ids"]),
        )
        .await
    }

    /// Ensures `Chassis_Private.external_ids[key]` is set on `chassis_name` without
    /// overwriting an existing value for that key or clobbering sibling keys.
    /// Matches upstream `sb_idl.db_add('Chassis_Private', chassis, 'external_ids', {k: v})`.
    pub async fn ensure_chassis_private_external_id(
        &self,
        db: &str,
        chassis_name: &str,
        key: &str,
        value: &str,
    ) -> Result<Option<String>, OvnError> {
        if !self.is_configured() {
            return Ok(None);
        }
        let rows = self
            .select(
                db,
                "Chassis_Private",
                vec![json!(["name", "==", chassis_name])],
                Some(vec!["_uuid", "name", "external_ids"]),
            )
            .await?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        if let Some(existing) = row.get("external_ids").and_then(|m| ovsdb_map_get(m, key)) {
            return Ok(Some(existing.to_string()));
        }
        self.transact(
            db,
            vec![json!({
                "op": "mutate",
                "table": "Chassis_Private",
                "where": [["name", "==", chassis_name]],
                "mutations": [["external_ids", "insert", ovsdb_map(&[(key, value)])]]
            })],
        )
        .await?;
        Ok(Some(value.to_string()))
    }

    pub async fn list_sb_port_bindings(&self, db: &str) -> Result<Vec<Value>, OvnError> {
        self.select(
            db,
            "Port_Binding",
            vec![],
            Some(vec![
                "_uuid",
                "logical_port",
                "type",
                "up",
                "mac",
                "chassis",
                "external_ids",
            ]),
        )
        .await
    }

    /// Reads local OVS `Open_vSwitch` table `external_ids:system-id` to identify
    /// this node's own OVN chassis name.
    pub async fn get_local_system_id(&self) -> Result<Option<String>, OvnError> {
        let rows = self
            .select(
                "Open_vSwitch",
                "Open_vSwitch",
                vec![],
                Some(vec!["external_ids"]),
            )
            .await?;
        Ok(rows
            .first()
            .and_then(|r| r.get("external_ids"))
            .and_then(|ext| ovsdb_map_get(ext, "system-id"))
            .map(str::to_string))
    }

    /// Lists `Port_Binding` rows for a given Neutron `network_id` matching
    /// `ip` (and optional `mac`), 1:1 with `get_network_port_bindings_by_ip`.
    pub fn filter_port_bindings_by_network_ip<'a>(
        bindings: &'a [Value],
        network_id: &str,
        ip: &str,
        mac: Option<&str>,
    ) -> Vec<&'a Value> {
        let expected_net_name = format!("neutron-{network_id}");
        bindings
            .iter()
            .filter(|b| {
                let Some(ext) = b.get("external_ids") else {
                    return false;
                };
                let net_matches = ovsdb_map_get(ext, "neutron:network_name")
                    == Some(expected_net_name.as_str())
                    || ovsdb_map_get(ext, "neutron:network_id") == Some(network_id);
                if !net_matches {
                    return false;
                }
                let Some(mac_field) = b.get("mac") else {
                    return false;
                };
                let entries = extract_ovsdb_strings(mac_field);
                let mac_lower = mac.map(|m| m.to_ascii_lowercase());
                entries.iter().any(|entry| {
                    let mut parts = entry.split_whitespace();
                    let Some(entry_mac) = parts.next() else {
                        return false;
                    };
                    if let Some(ref want_mac) = mac_lower {
                        if !entry_mac.eq_ignore_ascii_case(want_mac) {
                            return false;
                        }
                    }
                    parts.any(|addr| addr == ip)
                })
            })
            .collect()
    }
}

/// Extracts string entries from either a JSON string or an OVSDB `["set", [...]]`.
pub fn extract_ovsdb_strings(val: &Value) -> Vec<String> {
    if let Some(s) = val.as_str() {
        return vec![s.to_string()];
    }
    if let Some(arr) = val.as_array() {
        if arr.first().and_then(|v| v.as_str()) == Some("set") {
            if let Some(items) = arr.get(1).and_then(|v| v.as_array()) {
                return items
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
            }
        }
    }
    Vec::new()
}

async fn read_json_object<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Vec<u8>, OvnError> {
    let mut out = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut depth: i32 = 0;
    let mut started = false;
    let mut in_string = false;
    let mut escaped = false;

    loop {
        let n = reader
            .read(&mut chunk)
            .await
            .map_err(|e| OvnError::Connect(format!("Read failed: {e}")))?;
        if n == 0 {
            return Err(OvnError::Protocol("Unexpected EOF before complete JSON object".into()));
        }
        for &b in &chunk[..n] {
            if !started {
                if b == b'{' {
                    started = true;
                    depth = 1;
                    out.push(b);
                }
                continue;
            }
            out.push(b);
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
            } else {
                match b {
                    b'"' => in_string = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(out);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Encodes key-value string pairs into OVSDB `["map", [[k, v], ...]]` format.
pub fn ovsdb_map(pairs: &[(&str, &str)]) -> Value {
    let items: Vec<Value> = pairs.iter().map(|(k, v)| json!([k, v])).collect();
    json!(["map", items])
}

/// Encodes key-value string pairs from owned strings into OVSDB `["map", [[k, v], ...]]`.
pub fn ovsdb_string_map(pairs: &[(String, String)]) -> Value {
    let items: Vec<Value> = pairs.iter().map(|(k, v)| json!([k, v])).collect();
    json!(["map", items])
}

/// Encodes key-value integer pairs into OVSDB `["map", [[k, int], ...]]` format
/// (used by OVN NB `QoS.bandwidth` for `rate` and `burst`).
pub fn ovsdb_int_map(pairs: &[(&str, i64)]) -> Value {
    let items: Vec<Value> = pairs.iter().map(|(k, v)| json!([k, v])).collect();
    json!(["map", items])
}

/// Extracts all string `(key, value)` pairs from an OVSDB `["map", [[k, v], ...]]` field.
pub fn ovsdb_map_entries(val: &Value) -> Vec<(String, String)> {
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    if arr.first().and_then(Value::as_str) != Some("map") {
        return Vec::new();
    }
    let Some(pairs) = arr.get(1).and_then(Value::as_array) else {
        return Vec::new();
    };
    pairs
        .iter()
        .filter_map(|p| {
            let pair = p.as_array()?;
            let k = pair.first()?.as_str()?;
            let v = pair.get(1)?.as_str()?;
            Some((k.to_string(), v.to_string()))
        })
        .collect()
}

/// Encodes a slice of values into OVSDB `["set", [...]]` format.
pub fn ovsdb_set(items: Vec<Value>) -> Value {
    json!(["set", items])
}

/// Extracts a string key from an OVSDB `["map", [[k, v], ...]]` field.
pub fn ovsdb_map_get<'a>(val: &'a Value, key: &str) -> Option<&'a str> {
    let arr = val.as_array()?;
    if arr.first()?.as_str()? != "map" {
        return None;
    }
    for pair in arr.get(1)?.as_array()? {
        let p = pair.as_array()?;
        if p.first()?.as_str() == Some(key) {
            return p.get(1)?.as_str();
        }
    }
    None
}
