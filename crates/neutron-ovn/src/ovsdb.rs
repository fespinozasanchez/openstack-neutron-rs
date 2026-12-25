use serde_json::{Value, json};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::warn;

#[derive(Debug, Error)]
pub enum OvnError {
    #[error("OVSDB connection error: {0}")]
    Connect(String),
    #[error("OVSDB transaction error: {0}")]
    Transaction(String),
    #[error("OVSDB protocol error: {0}")]
    Protocol(String),
}

/// Pure-Rust async RFC 7047 OVSDB JSON-RPC 1.0 client with multi-endpoint RAFT leader failover.
#[derive(Debug, Clone)]
pub struct OvsdbClient {
    endpoints: Vec<String>,
    timeout: Duration,
}

impl OvsdbClient {
    pub fn new(raw_connections: Vec<String>) -> Self {
        let endpoints = raw_connections
            .into_iter()
            .map(|c| {
                c.strip_prefix("tcp:")
                    .or_else(|| c.strip_prefix("ssl:"))
                    .unwrap_or(&c)
                    .to_string()
            })
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            endpoints,
            timeout: Duration::from_secs(8),
        }
    }

    pub fn is_configured(&self) -> bool {
        !self.endpoints.is_empty()
    }

    async fn call_endpoint(&self, addr: &str, method: &str, params: Value) -> Result<Value, OvnError> {
        let stream = tokio::time::timeout(self.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| OvnError::Connect(format!("Timeout connecting to {addr}")))?
            .map_err(|e| OvnError::Connect(format!("Connect {addr} failed: {e}")))?;

        let (mut reader, mut writer) = stream.into_split();
        let req = json!({
            "id": 1,
            "method": method,
            "params": params
        });
        let payload = serde_json::to_vec(&req).map_err(|e| OvnError::Protocol(e.to_string()))?;

        tokio::time::timeout(self.timeout, writer.write_all(&payload))
            .await
            .map_err(|_| OvnError::Connect(format!("Timeout writing to {addr}")))?
            .map_err(|e| OvnError::Connect(format!("Write {addr} failed: {e}")))?;

        // RFC 7047 OVSDB JSON-RPC 1.0 streams raw JSON objects without a trailing newline.
        let raw_json = tokio::time::timeout(self.timeout, read_json_object(&mut reader))
            .await
            .map_err(|_| OvnError::Connect(format!("Timeout reading from {addr}")))??;

        let resp: Value = serde_json::from_slice(&raw_json)
            .map_err(|e| OvnError::Protocol(format!("Invalid JSON: {e}")))?;
        if let Some(err) = resp.get("error").filter(|e| !e.is_null()) {
            return Err(OvnError::Transaction(err.to_string()));
        }
        Ok(resp.get("result").cloned().unwrap_or(Value::Null))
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
                    warn!("OVSDB endpoint {ep} failed: {e}");
                    last_err = e;
                }
            }
        }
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
        self.select(db, "Chassis", vec![], Some(vec!["_uuid", "name", "hostname", "external_ids"]))
            .await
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
