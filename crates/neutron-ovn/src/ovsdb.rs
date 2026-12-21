use serde_json::{Value, json};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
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

        let (reader, mut writer) = stream.into_split();
        let req = json!({
            "id": 1,
            "method": method,
            "params": params
        });
        let mut payload = serde_json::to_vec(&req).map_err(|e| OvnError::Protocol(e.to_string()))?;
        payload.push(b'\n');

        tokio::time::timeout(self.timeout, writer.write_all(&payload))
            .await
            .map_err(|_| OvnError::Connect(format!("Timeout writing to {addr}")))?
            .map_err(|e| OvnError::Connect(format!("Write {addr} failed: {e}")))?;

        let mut buf_reader = BufReader::new(reader);
        let mut line = String::new();
        tokio::time::timeout(self.timeout, buf_reader.read_line(&mut line))
            .await
            .map_err(|_| OvnError::Connect(format!("Timeout reading from {addr}")))?
            .map_err(|e| OvnError::Connect(format!("Read {addr} failed: {e}")))?;

        let resp: Value =
            serde_json::from_str(&line).map_err(|e| OvnError::Protocol(format!("Invalid JSON: {e}")))?;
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
